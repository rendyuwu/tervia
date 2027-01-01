//! The provider is a single record, never a renderer-supplied or renderer-landed envelope.
use super::*;
use crate::modules::assistant::{PortableProvider, Snapshot};
use serde_json::json;
use tauri::Webview;
use zeroize::Zeroizing;

pub(super) const SLOT: &str = "assistant:provider";
pub(super) const REFUSED: &str = "sync: SSH assistant provider unavailable or invalid";

pub(super) fn name(keys: &SyncKeys) -> String {
    object_name(keys, "assistant", "provider")
}

pub(super) fn reject_injected(envelopes: &[Envelope]) -> Result<(), String> {
    if envelopes.iter().any(|e| e.kind == "assistant") {
        return Err(REFUSED.into());
    }
    Ok(())
}

fn local(
    value: Option<PortableProvider>,
    stamp: Option<u64>,
    device: &str,
    now: u64,
) -> Option<Envelope> {
    let (record, secrets) = match value {
        Some(p) => (
            json!({"id":"provider", "provider": p.provider}),
            Some(json!({"key": p.key})),
        ),
        None if now.saturating_sub(stamp?) < TOMBSTONE_TTL_MS => (Value::Null, None),
        None => return None,
    };
    Some(Envelope {
        v: WIRE_VERSION,
        kind: "assistant".into(),
        id: "provider".into(),
        updated_at: stamp,
        device: device.into(),
        deleted: record.is_null(),
        record,
        secrets,
    })
}

fn value(e: &Envelope) -> Result<Option<PortableProvider>, String> {
    if e.kind != "assistant" || e.id != "provider" || e.v != WIRE_VERSION || e.device.is_empty() {
        return Err(REFUSED.into());
    }
    if e.deleted {
        return (e.updated_at.is_some() && e.record.is_null() && e.secrets.is_none())
            .then_some(None)
            .ok_or_else(|| REFUSED.into());
    }
    let record = e
        .record
        .as_object()
        .filter(|m| m.len() == 2 && m.get("id").and_then(Value::as_str) == Some("provider"))
        .ok_or(REFUSED)?;
    let provider = serde_json::from_value(record.get("provider").ok_or(REFUSED)?.clone())
        .map_err(|_| REFUSED)?;
    let key = e
        .secrets
        .as_ref()
        .and_then(Value::as_object)
        .filter(|m| m.len() == 1)
        .and_then(|m| m.get("key"))
        .and_then(Value::as_str)
        .ok_or(REFUSED)?;
    let p = PortableProvider {
        provider,
        key: Zeroizing::new(key.to_owned()),
    };
    p.valid().then_some(Some(p)).ok_or_else(|| REFUSED.into())
}

// A legacy purge strips `secrets` from every kind it opens. Keep this extension
// inside the encrypted JSON, outside that field, until merge needs the key.
pub(super) fn encode(mut e: Envelope) -> Result<Zeroizing<String>, String> {
    let provider = value(&e)?;
    e.secrets = None;
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(flatten)]
        envelope: Envelope,
        #[serde(rename = "assistantKey", skip_serializing_if = "Option::is_none")]
        key: Option<&'a str>,
    }
    serde_json::to_string(&Wire {
        envelope: e,
        key: provider.as_ref().map(|p| p.key.as_str()),
    })
    .map(Zeroizing::new)
    .map_err(|_| REFUSED.into())
}

pub(super) fn decode(mut raw: Value) -> Result<Envelope, String> {
    let map = raw.as_object_mut().ok_or(REFUSED)?;
    if map.get("updatedAt").is_some_and(|v| !v.is_u64())
        || map.keys().any(|k| {
            !matches!(
                k.as_str(),
                "kind"
                    | "id"
                    | "device"
                    | "v"
                    | "updatedAt"
                    | "deleted"
                    | "record"
                    | "assistantKey"
            )
        })
    {
        return Err(REFUSED.into());
    }
    let key = map.remove("assistantKey");
    let mut e: Envelope = serde_json::from_value(raw).map_err(|_| REFUSED)?;
    e.secrets = key.map(|k| json!({"key":k}));
    value(&e)?;
    Ok(e)
}

#[cfg_attr(test, derive(Default))]
pub(super) struct Reconcile {
    pub local: Option<Envelope>,
    pub winner: Option<Envelope>,
    pub transfer: Arc<Transfer>,
}
impl Reconcile {
    pub fn resolve(
        &mut self,
        remote: Option<Envelope>,
        report: &mut PullReport,
        empty: bool,
        now: u64,
    ) -> Result<(), String> {
        match (self.local.as_ref(), remote) {
            (Some(mine), Some(other)) => {
                let merged = merge(mine, &other).map_err(|_| REFUSED)?;
                report.assistant_owed = content_differs(&merged.envelope, &other);
                if merged.changed || merged.secrets_changed {
                    self.winner = Some(merged.envelope);
                }
            }
            (None, Some(other)) => self.winner = Some(other),
            (Some(mine), None) => {
                if !empty
                    && mine
                        .updated_at
                        .is_some_and(|u| now.saturating_sub(u) >= TOMBSTONE_TTL_MS)
                {
                    report.records.push(Reconciled {
                        kind: mine.kind.clone(),
                        id: mine.id.clone(),
                        outcome: Outcome::LocalOnly { stale: true },
                    });
                } else {
                    report.assistant_owed = true;
                }
            }
            (None, None) => {}
        }
        report.pending += usize::from(report.assistant_owed);
        Ok(())
    }
}

pub(super) fn skip(report: &mut PullReport, keys: &SyncKeys) {
    report.etags.remove(SLOT);
    report.pending -= usize::from(report.assistant_owed);
    report.assistant_owed = false;
    report.records.retain(|r| r.kind != "assistant");
    let name = name(keys);
    report.quarantined.retain(|q| q.name != name);
}

pub(super) fn refuse(report: &mut PullReport, keys: &SyncKeys) {
    skip(report, keys);
    let name = name(keys);
    report.quarantined.push(Quarantined {
        name,
        reason: REFUSED.into(),
    });
}

pub(super) async fn snapshot(
    w: &Webview,
    session: &SyncSession,
    now: u64,
) -> Option<(Snapshot, Reconcile)> {
    let snapshot = Snapshot::read(w).await.ok()?;
    let local = local(snapshot.provider(), snapshot.stamp(), &session.device, now);
    Some((
        snapshot,
        Reconcile {
            local,
            winner: None,
            transfer: session.transfer.clone(),
        },
    ))
}

pub(super) async fn land(
    w: &Webview,
    session: &SyncSession,
    snapshot: Snapshot,
    winner: Option<Envelope>,
) -> bool {
    let Some(e) = winner else {
        return snapshot.current(w).await && session.transfer.active();
    };
    let Ok(provider) = value(&e) else {
        return false;
    };
    let transfer = session.transfer.clone();
    let Some(_write) = transfer.admit() else {
        return false;
    };
    snapshot
        .replace(w, provider, e.updated_at, move || transfer.active())
        .await
        .is_ok()
}

pub(super) async fn publish<F: std::future::Future<Output = bool>>(
    provider: &dyn SyncProvider,
    keys: &SyncKeys,
    prefix: &str,
    mine: &Envelope,
    transfer: &Transfer,
    current: impl Fn() -> F,
) -> Result<String, String> {
    let object = object_key(prefix, &name(keys));
    let cas = provider.capabilities().cas;
    let mut retry = true;
    loop {
        let remote = provider.get(&object).await.map_err(|_| REFUSED)?;
        let mut etag = None;
        if let Some(remote) = remote {
            let other = open_envelope(keys, &remote.bytes).map_err(|_| REFUSED)?;
            value(&other)?;
            let winner = merge(mine, &other).map_err(|_| REFUSED)?.envelope;
            if !content_differs(&winner, &other) {
                return Ok(remote.etag);
            }
            if cas {
                etag = Some(remote.etag);
            }
        }
        let bytes = seal_envelope(keys, mine)?;
        if !current().await {
            return Err(REFUSED.into());
        }
        let _write = transfer.admit().ok_or(REFUSED)?;
        match provider.put(&object, bytes, etag.as_deref()).await {
            Err(ProviderError::PreconditionFailed) if retry => retry = false,
            result => return result.map_err(|_| REFUSED.into()),
        }
    }
}

pub(super) async fn flush(
    w: &Webview,
    session: &SyncSession,
    snapshot: Option<(Snapshot, Reconcile)>,
) -> Result<String, String> {
    let (snapshot, slot) = snapshot.ok_or(REFUSED)?;
    let Some(local) = slot.local else {
        return Err(REFUSED.into());
    };
    if !session.transfer.active() {
        return Err(REFUSED.into());
    }
    publish(
        session.provider.as_ref(),
        &session.keys,
        &session.remote.prefix,
        &local,
        &session.transfer,
        || snapshot.current(w),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assistant_only_forget_expires_and_keyless_requires_explicit_loopback() {
        assert!(local(None, None, "a", 10).is_none());
        assert!(local(None, Some(1), "a", TOMBSTONE_TTL_MS + 1).is_none());
        let tombstone = local(None, Some(1), "a", TOMBSTONE_TTL_MS).unwrap();
        assert!(tombstone.deleted && tombstone.secrets.is_none());
        let p:PortableProvider=serde_json::from_value(json!({"provider":{"protocol":"openai","model":"m","baseUrl":"http://127.0.0.1","auth":"localNone"},"key":""})).unwrap();
        let mut live = local(Some(p), None, "a", 10).unwrap();
        assert!(value(&live).unwrap().unwrap().key.is_empty());
        live.secrets = None;
        assert!(value(&live).is_err());
        let mut report = PullReport {
            pending: 2,
            assistant_owed: true,
            ..Default::default()
        };
        let (_, keys) = new_keyfile("fixture").unwrap();
        refuse(&mut report, &keys);
        assert_eq!(report.pending, 1);
        assert!(!report.assistant_owed && report.etags.is_empty());
    }
}
