use super::*;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Emitter;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Never serialized: imports and sync must replace the same device state they read.
pub(crate) struct Snapshot {
    doc: u64,
    epoch: u64,
    edit: Option<Uuid>,
    device: Device,
}

impl Snapshot {
    pub(super) fn configured(doc: u64, device: Device, id: Uuid) -> Self {
        Self {
            doc,
            epoch: GATE.lock_or_recover().epoch,
            edit: Some(id),
            device,
        }
    }

    pub async fn read(w: &Webview) -> Result<Self> {
        let doc = main(w)?;
        let epoch = {
            let g = GATE.lock_or_recover();
            if g.editing.is_some() || g.locked {
                return Err(Error::Busy);
            }
            g.epoch
        };
        let device = device(w.app_handle()).await;
        let snapshot = Self {
            doc,
            epoch,
            edit: None,
            device,
        };
        snapshot.check(&GATE.lock_or_recover())?;
        Ok(snapshot)
    }

    fn check(&self, g: &Gate) -> Result<()> {
        if g.document != self.doc || g.epoch != self.epoch || g.editing != self.edit {
            return Err(Error::Stale);
        }
        if self.edit.is_none()
            && (g.locked
                || self.device.config.state == Setup::Locked
                || g.live.as_ref().is_some_and(|s| {
                    s.auth.changing
                        || Some(&s.policy) != self.device.policy.as_ref()
                        || Some(s.profile.as_ref()) != self.device.profile.as_ref()
                }))
        {
            return Err(Error::Policy);
        }
        Ok(())
    }

    pub async fn current(&self, w: &Webview) -> bool {
        let Ok(fresh) = Self::read(w).await else {
            return false;
        };
        self.doc == fresh.doc
            && self.epoch == fresh.epoch
            && self.device.policy == fresh.device.policy
            && self.device.profile == fresh.device.profile
    }

    pub fn provider(&self) -> Option<PortableProvider> {
        self.device.profile.as_ref().map(|p| PortableProvider {
            provider: p.provider.clone(),
            key: p.key.clone(),
        })
    }

    pub fn stamp(&self) -> Option<u64> {
        let p = self.device.policy.as_ref()?;
        p.provider_updated_at.or(p.provider_deleted_at)
    }

    pub async fn replace(
        self,
        w: &Webview,
        value: Option<PortableProvider>,
        stamp: Option<u64>,
        current: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<()> {
        if main(w)? != self.doc || (value.is_none() && stamp.is_none()) {
            return Err(Error::Stale);
        }
        self.commit(
            w.app_handle().clone(),
            value.map(PortableProvider::into_profile),
            stamp,
            current,
        )
        .await
        .map(|_| ())
    }

    pub(super) async fn commit(
        self,
        app: AppHandle,
        next: Option<Profile>,
        stamp: Option<u64>,
        current: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<Config> {
        tauri::async_runtime::spawn_blocking(move || {
            let id = self.edit.unwrap_or_else(Uuid::new_v4);
            let previous = self.device.config.generation;
            let result = self.device.change(&app, next, stamp, || {
                let mut g = GATE.lock_or_recover();
                self.check(&g).map_err(|_| ())?;
                if !current() {
                    return Err(());
                }
                if self.edit.is_none() {
                    g.reserve_edit(id);
                }
                Ok(())
            });
            {
                let mut g = GATE.lock_or_recover();
                if g.editing != Some(id) || self.doc != g.document {
                    return Err(Error::Stale);
                }
                g.editing = None;
                g.locked = result.is_err();
                g.epoch = g.epoch.wrapping_add(1);
            }
            if self.edit.is_none() {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.emit(
                        crate::modules::events::ASSISTANT_PROVIDER_CHANGED,
                        serde_json::json!({"previousGeneration":previous}),
                    );
                }
            }
            result.map(|d| d.config).map_err(|_| Error::Secret)
        })
        .await
        .map_err(|_| Error::Secret)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_snapshot_never_reuses_reset_or_an_old_document_or_epoch() {
        let mut gate = Gate::default();
        let mut snapshot = Snapshot {
            doc: 0,
            epoch: 0,
            edit: None,
            device: Device::locked(),
        };
        assert!(snapshot.check(&gate).is_err());
        snapshot.device.config.state = Setup::Missing;
        assert!(snapshot.check(&gate).is_ok());
        gate.document = 1;
        assert!(snapshot.check(&gate).is_err());
        gate.document = 0;
        gate.reserve_edit(Uuid::new_v4());
        assert!(snapshot.check(&gate).is_err());
        gate.editing = None;
        assert!(snapshot.check(&gate).is_err());
    }
}
