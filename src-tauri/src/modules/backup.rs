//! Passphrase-encrypted blobs for the connection backup, reached from the
//! Hosts page's Export button.
//!
//! An exported backup carries every credential that lives in the OS keychain -
//! SSH passwords, private keys and key passphrases; RDP passwords; vault
//! identity passwords; vault key bodies and passphrases; and the SSH assistant
//! provider with its API key - so it can
//! never be written as plaintext: the file ends up on a USB stick, in
//! Downloads, or in a synced folder. This module plus
//! `src-tauri/src/modules/aesgcm.rs` is the whole crypto surface; everything
//! above it in JS handles only the already-sealed blob.
//!
//! One format lives here (`tervia-connections`), and it seals the WHOLE
//! payload - five collections (hosts, groups, identities, keys, forward
//! rules) and every credential - so the plaintext never leaves this process.
//! On export, JS passes keychain REFERENCES and [`backup_seal_payload`] reads
//! the values itself. On import, [`backup_open_payload`] returns only the
//! metadata - the five collections with no credential in them - and parks the
//! credentials here behind a handle; JS validates the metadata, says which
//! ids survived, and [`backup_apply_secrets`] writes those straight to the
//! keychain. That is the same property `rdp_open`'s keychain reference exists
//! to protect, extended to the backup path. There used to be an exception - an
//! older format handed decrypted credentials back to JS - and there no longer
//! is one.
//!
//! The plaintext buffers and private provider use `Zeroizing`, but intermediate
//! `serde_json::Value` trees can still leave copies in allocator memory.
//!
//! This lives in the host process rather than the webview because
//! `crypto.subtle` is gated to secure contexts and the app origin is plain
//! http (the same reason `crypto.randomUUID` is unavailable).
//!
//! Construction: PBKDF2-HMAC-SHA256 over the passphrase with a random 16-byte
//! salt, then AES-256-GCM with a random 12-byte nonce - the second half in
//! `src-tauri/src/modules/aesgcm.rs`, shared with the sync module. Salt and
//! nonce are generated per seal and stored beside the ciphertext; neither is
//! secret.
//! GCM's authentication tag is what makes a wrong passphrase, a truncated
//! file, or a flipped byte all fail closed as "wrong passphrase or corrupt
//! file" rather than yielding garbage that the importer would try to parse.

use crate::modules::assistant::{self, PortableProvider, Snapshot};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::{
    aead::NONCE_LEN,
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{LazyLock, Mutex};
use tauri::{AppHandle, Manager, Webview};
use zeroize::Zeroizing;

use crate::modules::aesgcm::{open_with_key, seal_with_key};
use crate::modules::secrets::{read_secret, write_secrets, SecretsState};

/// Deliberately high: the passphrase is user-chosen and the file is offline,
/// so an attacker gets unlimited guesses. OWASP's 2023 floor for
/// PBKDF2-HMAC-SHA256 is 600k. Stored in the envelope rather than hardcoded on
/// the read path so raising it later still opens older backups.
const PBKDF2_ITERATIONS: u32 = 600_000;
const SALT_LEN: usize = 16;

#[derive(Serialize, Deserialize)]
pub struct SealedBlob {
    /// Named so a future format change is a value check, not a guess.
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    let iters =
        NonZeroU32::new(iterations).ok_or_else(|| "backup: iteration count is zero".to_string())?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    Ok(key)
}

/// Encrypt `plaintext` under `passphrase`. Returns the blob to embed in the
/// export file. An empty passphrase is refused here rather than in the UI so
/// the guarantee holds no matter which caller reaches this.
///
/// Not a command: exports go through [`backup_seal_payload`], which is the
/// only caller, so there is no reason to expose a general-purpose encrypt-this
/// entry point to the webview.
fn seal_blob(plaintext: String, passphrase: &str) -> Result<SealedBlob, String> {
    let plaintext = Zeroizing::new(plaintext);
    if passphrase.is_empty() {
        return Err("backup: a passphrase is required".into());
    }
    let mut salt = [0u8; SALT_LEN];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| "backup: random salt failed".to_string())?;

    let key = derive_key(passphrase, &salt, PBKDF2_ITERATIONS)?;
    let (nonce, buf) = seal_with_key(&key, plaintext.as_bytes())?;

    Ok(SealedBlob {
        kdf: "pbkdf2-hmac-sha256".into(),
        iterations: PBKDF2_ITERATIONS,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(&buf),
    })
}

/// Decrypt a blob produced by [`seal_blob`]. Every failure below - wrong
/// passphrase, tampered ciphertext, truncated file - is reported with the same
/// message on purpose: distinguishing them tells an attacker which guess was
/// closer, and none of them is separately actionable for the user.
fn open_blob(blob: SealedBlob, passphrase: &str) -> Result<String, String> {
    if blob.kdf != "pbkdf2-hmac-sha256" {
        return Err(format!(
            "backup: unsupported key derivation \"{}\"",
            blob.kdf
        ));
    }
    let salt = B64
        .decode(&blob.salt)
        .map_err(|_| "backup: malformed salt".to_string())?;
    let nonce_bytes = B64
        .decode(&blob.nonce)
        .map_err(|_| "backup: malformed nonce".to_string())?;
    let buf = B64
        .decode(&blob.ciphertext)
        .map_err(|_| "backup: malformed ciphertext".to_string())?;
    let nonce: [u8; NONCE_LEN] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "backup: malformed nonce".to_string())?;

    let key = derive_key(passphrase, &salt, blob.iterations)?;
    let plain = open_with_key(&key, &nonce, buf, "backup")?;
    String::from_utf8(plain).map_err(|_| "backup: decrypted data is not valid UTF-8".into())
}

/// Where one secret lives in the keychain, and where it belongs inside the
/// sealed payload.
///
/// The same shape on the way out and the way back in. `group`, `id` and `field`
/// are the three levels of the path inside the payload JSON and are supplied by
/// the caller verbatim, so this module holds no knowledge of either protocol's
/// field names - `password` versus `privateKey`, or which of `hostSecrets`,
/// `identitySecrets` and `keySecrets` a credential belongs to - all decided in
/// `src/modules/backup/file.ts`.
#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SecretRef {
    /// Top-level key of the payload object, e.g. `hostSecrets` or `keySecrets`.
    group: String,
    /// Connection id: the second level.
    id: String,
    /// Field name: the third level, e.g. `password`.
    field: String,
    service: String,
    account: String,
}

const PROVIDER_ERROR: &str = "backup: SSH assistant provider is unavailable";
impl SecretRef {
    fn reserved(&self) -> bool {
        self.group == "keySecrets" && self.id.is_empty()
    }
}

/// Insert `values` into `payload` at each ref's `group`/`id`/`field` path.
///
/// Refuses to write into a group the payload already carries. That guard is not
/// theoretical bookkeeping: the caller sends five inventory collections - hosts,
/// groups, identities, keys, rules - and a secret group is meant to never match
/// one of those names. This is the guard against exactly that: without it, a
/// `group` that collided with `hosts` would replace the whole host inventory
/// with a credential map, and the export would still report success.
fn merge_payload(
    payload: &str,
    values: &[(SecretRef, Zeroizing<String>)],
    assistant: Option<&PortableProvider>,
) -> Result<String, String> {
    let mut root: Map<String, Value> = serde_json::from_str(payload)
        .map_err(|_| "backup: the payload is not a JSON object".to_string())?;
    if root.contains_key("keySecrets") {
        return Err("backup: reserved keySecrets group".into());
    }
    for (r, _) in values {
        if r.reserved() {
            return Err("backup: reserved credential".into());
        }
        if root.contains_key(&r.group) {
            return Err(format!(
                "backup: the payload already carries a \"{}\" key",
                r.group
            ));
        }
    }
    for (r, value) in values {
        let group = root
            .entry(r.group.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(group) = group.as_object_mut() else {
            continue;
        };
        let entry = group
            .entry(r.id.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(entry) = entry.as_object_mut() {
            entry.insert(r.field.clone(), Value::String(value.to_string()));
        }
    }
    if let Some(value) = assistant {
        let keys = root
            .entry("keySecrets")
            .or_insert_with(|| Value::Object(Map::new()));
        keys[""] = serde_json::json!({"assistant":value});
    }
    let plain = serde_json::to_string(&root).map_err(|_| "backup: invalid payload".to_string());
    if let Some(Value::String(key)) = root
        .get_mut("keySecrets")
        .and_then(|v| v.pointer_mut("//assistant/key"))
    {
        zeroize::Zeroize::zeroize(key);
    }
    plain
}

#[derive(Serialize)]
pub struct Export {
    blob: SealedBlob,
    assistant: Option<&'static str>,
}

/// Seal a payload, reading every credential out of the keychain here rather
/// than taking it from the caller.
///
/// `payload` is the caller's inventory as JSON - today the five collections
/// (hosts, groups, identities, keys, forward rules). Rust reserves the empty
/// key ID for the assistant. `refs` say which ordinary keychain
/// entries to fold into it. A reference that resolves to nothing is skipped, not
/// an error - a connection whose password was never saved is ordinary.
#[tauri::command]
pub async fn backup_seal_payload(
    app: AppHandle,
    webview: Webview,
    payload: String,
    refs: Vec<SecretRef>,
    passphrase: String,
) -> Result<Export, String> {
    if passphrase.is_empty() {
        return Err("backup: a passphrase is required".into());
    }
    let snapshot = Snapshot::read(&webview).await.map_err(|_| PROVIDER_ERROR)?;
    let provider = snapshot.provider();
    let passphrase = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<SecretsState>();
        let mut values = Vec::new();
        for r in refs {
            if r.reserved() {
                return Err("backup: reserved credential".into());
            }
            // A keychain read that FAILS is propagated rather than skipped: an
            // export that silently omits a credential is worse than one that
            // refuses, because the file looks complete until the day it is needed.
            if let Some(v) = read_secret(&app, &state, &r.service, &r.account)? {
                if !v.is_empty() {
                    values.push((r, v));
                }
            }
        }
        let plaintext = merge_payload(&payload, &values, provider.as_ref())?;
        Ok(Export {
            blob: seal_blob(plaintext, &passphrase)?,
            assistant: provider.as_ref().map(PortableProvider::dialect),
        })
    })
    .await
    .map_err(|_| "backup: export failed")?
}

/// Credentials decrypted out of a backup, waiting for the importer to say
/// which connection ids survived validation.
struct Held {
    groups: Map<String, Value>,
    assistant: Option<Result<(PortableProvider, Snapshot), ()>>,
}

/// Parked payloads, oldest first.
///
/// Process-global rather than Tauri-managed state so the whole import path
/// stays inside this module. The cap is what bounds the damage if a caller ever
/// fails to release: an abandoned import holds its credentials until four more
/// imports have run, not until the app exits.
static HELD: LazyLock<Mutex<Vec<(u32, Held)>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);
const MAX_HELD: usize = 4;

fn hold(held: Held) -> Result<u32, String> {
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let mut store = HELD.lock().map_err(|_| POISONED.to_string())?;
    while store.len() >= MAX_HELD {
        store.remove(0);
    }
    store.push((handle, held));
    Ok(handle)
}

fn release(handle: u32) -> Result<(), String> {
    let mut store = HELD.lock().map_err(|_| POISONED.to_string())?;
    store.retain(|(h, _)| *h != handle);
    Ok(())
}

const POISONED: &str = "backup: the import store is poisoned";

/// The value one ref points at, or `None` when nothing usable is parked there.
fn pick(groups: &Map<String, Value>, r: &SecretRef) -> Option<String> {
    if r.reserved() {
        return None;
    }
    groups
        .get(&r.group)?
        .get(&r.id)?
        .get(&r.field)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Split the named groups out of a decrypted payload. Returns the remainder as
/// JSON plus the groups that were removed.
struct Split {
    payload: String,
    groups: Map<String, Value>,
    assistant: Option<Result<PortableProvider, ()>>,
}
fn split_payload(plain: &str, groups: &[String]) -> Result<Split, String> {
    let mut root: Map<String, Value> = serde_json::from_str(plain)
        .map_err(|_| "backup: the decrypted payload is not a JSON object".to_string())?;
    // Old readers already withhold keySecrets. The empty ID is never a vault key.
    let assistant = root
        .get_mut("keySecrets")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.remove(""))
        .map(|mut slot| {
            let slot = slot.as_object_mut().filter(|m| m.len() == 1).ok_or(())?;
            let value: PortableProvider =
                serde_json::from_value(slot.remove("assistant").ok_or(())?).map_err(|_| ())?;
            value.valid().then_some(value).ok_or(())
        });
    let mut taken = Map::new();
    for g in groups {
        if let Some(v) = root.remove(g) {
            taken.insert(g.clone(), v);
        }
    }
    let rest = serde_json::to_string(&Value::Object(root)).map_err(|e| e.to_string())?;
    Ok(Split {
        payload: rest,
        groups: taken,
        assistant,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenedPayload {
    /// Pass to [`backup_apply_secrets`], then to [`backup_release`].
    handle: u32,
    has_assistant: bool,
    /// The payload with every requested group removed: the caller's inventory
    /// metadata with no credential left in it, safe to hand to the webview's
    /// validator. Today that inventory is the five collections; what this side
    /// guarantees is only that the named groups are gone.
    payload: String,
}

/// Open a payload: return the metadata, park the credentials.
///
/// The two-step shape exists so validation can stay on the JS side, where the
/// trust-boundary rules for an imported connection already live, without the
/// credentials having to travel with it. `groups` names the payload keys to
/// withhold.
#[tauri::command]
pub async fn backup_open_payload(
    webview: Webview,
    blob: SealedBlob,
    passphrase: String,
    groups: Vec<String>,
) -> Result<OpenedPayload, String> {
    let snapshot = Snapshot::read(&webview).await;
    let passphrase = Zeroizing::new(passphrase);
    let Split {
        payload,
        groups,
        assistant,
    } = tauri::async_runtime::spawn_blocking(move || {
        let plain = Zeroizing::new(open_blob(blob, &passphrase)?);
        split_payload(&plain, &groups)
    })
    .await
    .map_err(|_| "backup: open failed")??;
    let assistant = assistant.map(|value| Ok((value?, snapshot.map_err(|_| ())?)));
    Ok(OpenedPayload {
        has_assistant: assistant.is_some(),
        handle: hold(Held { groups, assistant })?,
        payload,
    })
}

#[derive(Serialize)]
pub struct Applied {
    written: Vec<bool>,
    assistant: Option<&'static str>,
}

/// Write the parked credentials the importer asked for into the keychain.
///
/// Returns one flag per ref, in order, saying whether anything was actually
/// stored - which is what lets the importer report "imported without stored
/// credentials" without ever seeing the credentials.
///
/// Write the ordinary batch first. A refused provider cannot undo those flags.
#[tauri::command]
pub async fn backup_apply_secrets(
    app: AppHandle,
    webview: Webview,
    handle: u32,
    refs: Vec<SecretRef>,
) -> Result<Applied, String> {
    if refs.iter().any(SecretRef::reserved) {
        return Err("backup: reserved credential".into());
    }
    // Take once under the lock and write outside it: a keychain write is a file
    // write plus, on Windows, a DPAPI call, and holding a process-global mutex
    // across that would serialize every concurrent import behind the slowest.
    let held = take(handle)?;
    let written = tauri::async_runtime::spawn_blocking(move || {
        let values: Vec<_> = refs.iter().map(|r| pick(&held.groups, r)).collect();
        let entries: Vec<(&str, &str, &str)> = refs
            .iter()
            .zip(&values)
            .filter_map(|(r, v)| {
                v.as_deref()
                    .map(|v| (r.service.as_str(), r.account.as_str(), v))
            })
            .collect();
        if !entries.is_empty() {
            write_secrets(&app, &app.state::<SecretsState>(), &entries)?;
        }
        Ok::<Vec<bool>, String>(values.iter().map(Option::is_some).collect())
    })
    .await
    .map_err(|_| "backup: credential import failed")??;
    let assistant = match held.assistant {
        None => None,
        Some(Err(())) => Some("refused"),
        Some(Ok((provider, snapshot))) => {
            let label = provider.dialect();
            Some(
                if snapshot
                    .replace(&webview, Some(provider), Some(assistant::now_ms()), || true)
                    .await
                    .is_ok()
                {
                    label
                } else {
                    "refused"
                },
            )
        }
    };
    Ok(Applied { written, assistant })
}

fn take(handle: u32) -> Result<Held, String> {
    let mut store = HELD.lock().map_err(|_| POISONED.to_string())?;
    let index = store
        .iter()
        .position(|(h, _)| *h == handle)
        .ok_or("backup: that import is no longer open")?;
    Ok(store.remove(index).1)
}

/// Drop a parked payload. Releasing an unknown or already-released handle is
/// deliberately not an error: the importer calls this from a `finally`, which
/// also runs on the path where opening itself failed.
#[tauri::command]
pub async fn backup_release(handle: u32) -> Result<(), String> {
    release(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn merge_secrets(
        payload: &str,
        values: &[(SecretRef, Zeroizing<String>)],
    ) -> Result<String, String> {
        merge_payload(payload, values, None)
    }
    fn split_groups(
        plain: &str,
        groups: &[String],
    ) -> Result<(String, Map<String, Value>), String> {
        let split = split_payload(plain, groups)?;
        Ok((split.payload, split.groups))
    }

    fn seal(pt: &str, pw: &str) -> SealedBlob {
        seal_blob(pt.into(), pw).expect("seal")
    }
    fn open(b: SealedBlob, pw: &str) -> Result<String, String> {
        open_blob(b, pw)
    }
    fn secret_ref(group: &str, id: &str, field: &str) -> SecretRef {
        SecretRef {
            group: group.into(),
            id: id.into(),
            field: field.into(),
            service: "tervia-ssh".into(),
            account: format!("{id}::{field}"),
        }
    }
    /// A keychain value as `merge_secrets` takes it.
    fn zz(v: &str) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(v.to_string())
    }

    /// A blob sealed by the build that came BEFORE the AES-GCM pair moved out
    /// of this module into its own leaf, pasted in as a literal.
    ///
    /// The provenance is the whole value. A vector generated after that move
    /// is a round-trip test with extra steps: it proves the code agrees with
    /// itself, which [`round_trips`] already says. Only a literal that predates
    /// the move catches a SYMMETRIC mistake - argument order swapped on both
    /// halves, AAD introduced on both halves, the nonce and the salt exchanged
    /// on both halves - each of which round-trips green while breaking every
    /// backup file a user has already exported.
    ///
    /// So this must never be regenerated to make it pass. If it fails, the
    /// on-disk format changed and every existing export stopped opening.
    #[test]
    fn a_blob_sealed_before_the_extraction_still_opens() {
        let blob = SealedBlob {
            kdf: "pbkdf2-hmac-sha256".into(),
            iterations: 600_000,
            salt: "7aw3WpydpuX8SM5xXQ8kCg==".into(),
            nonce: "viAKCz2DY1lxIN92".into(),
            ciphertext: "XjlFeALKXGhGJFEBfWTJmpwxQwtSElMhsA7JDvoqzhMKghZl2krRlOOFamog\
                         MDg7rNcKDRof4972JfpM2uBn4GeCcogMNBA="
                .into(),
        };
        assert_eq!(
            open(blob, "golden").unwrap(),
            "golden — ✓ 日本語 {\"c-1\":{\"password\":\"hunter2\"}}"
        );
    }

    #[test]
    fn round_trips() {
        let pt = r#"{"c-1":{"password":"hunter2"}}"#;
        assert_eq!(
            open(seal(pt, "correct horse"), "correct horse").unwrap(),
            pt
        );
    }

    #[test]
    fn wrong_passphrase_fails_closed() {
        // The whole point of the auth tag: a bad passphrase must not yield
        // plausible-looking bytes for the importer to parse.
        let err = open(seal("secret", "right"), "wrong").unwrap_err();
        assert!(err.contains("wrong passphrase"), "unexpected error: {err}");
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let mut b = seal("secret", "pw");
        let mut raw = B64.decode(&b.ciphertext).unwrap();
        raw[0] ^= 0x01;
        b.ciphertext = B64.encode(&raw);
        assert!(open(b, "pw").is_err());
    }

    #[test]
    fn empty_passphrase_is_refused() {
        assert!(seal_blob("x".into(), "").is_err());
    }

    #[test]
    fn salt_and_nonce_differ_per_seal() {
        // Same plaintext and passphrase must never produce the same bytes, or
        // two exports would reveal that nothing changed between them.
        let (a, b) = (seal("same", "pw"), seal("same", "pw"));
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn unicode_survives() {
        let pt = "kunci rahasia — ✓ 日本語";
        assert_eq!(open(seal(pt, "pw"), "pw").unwrap(), pt);
    }

    // --- payload assembly: group names are arbitrary, the caller's own ----

    #[test]
    fn merge_places_each_secret_at_its_path() {
        let merged = merge_secrets(
            r#"{"connections":[{"id":"c-1"}],"rdpConnections":[]}"#,
            &[
                (secret_ref("secrets", "c-1", "password"), zz("hunter2")),
                (secret_ref("secrets", "c-1", "privateKey"), zz("KEY")),
                (secret_ref("rdpSecrets", "r-1", "password"), zz("rdp-pw")),
            ],
        )
        .unwrap();
        let v: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(v["secrets"]["c-1"]["password"], "hunter2");
        assert_eq!(v["secrets"]["c-1"]["privateKey"], "KEY");
        assert_eq!(v["rdpSecrets"]["r-1"]["password"], "rdp-pw");
        // The inventory the caller sent must come through untouched.
        assert_eq!(v["connections"][0]["id"], "c-1");
        assert!(v["rdpConnections"].as_array().unwrap().is_empty());
    }

    #[test]
    fn merge_refuses_to_overwrite_an_existing_key() {
        // The failure this prevents: a group named `connections` would replace
        // the whole inventory with a credential map, and the export would still
        // report success.
        let err = merge_secrets(
            r#"{"connections":[{"id":"c-1"}]}"#,
            &[(secret_ref("connections", "c-1", "password"), zz("pw"))],
        )
        .unwrap_err();
        assert!(err.contains("already carries"), "unexpected error: {err}");
    }

    #[test]
    fn merge_rejects_a_payload_that_is_not_an_object() {
        assert!(merge_secrets("[1,2]", &[]).is_err());
        assert!(merge_secrets("not json", &[]).is_err());
    }

    #[test]
    fn merge_with_no_refs_is_a_passthrough() {
        // The shape of an export with no credentials saved anywhere: still a
        // valid payload, just with no secret groups in it.
        let out = merge_secrets(r#"{"connections":[],"rdpConnections":[]}"#, &[]).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v.get("secrets").is_none());
    }

    // --- import: split, pick, park - group names are arbitrary here too ---

    #[test]
    fn split_withholds_only_the_named_groups() {
        let sealed_plain = merge_secrets(
            r#"{"connections":[{"id":"c-1","host":"example.com"}],"rdpConnections":[]}"#,
            &[(secret_ref("secrets", "c-1", "password"), zz("hunter2"))],
        )
        .unwrap();
        let (rest, taken) =
            split_groups(&sealed_plain, &["secrets".into(), "rdpSecrets".into()]).unwrap();
        // What goes to the webview: metadata, no credentials.
        assert!(rest.contains("example.com"));
        assert!(!rest.contains("hunter2"), "credential leaked into {rest}");
        assert_eq!(taken["secrets"]["c-1"]["password"], "hunter2");
        // A group the file never had is simply absent, not an error.
        assert!(taken.get("rdpSecrets").is_none());
    }

    #[test]
    fn split_withholds_all_three_secret_groups() {
        // The property three groups buys over one: none of hostSecrets,
        // identitySecrets or keySecrets plaintext reaches `rest` - the JSON
        // that goes to the webview's validator - while every one of them is
        // still reachable through `pick` afterwards.
        let sealed_plain = merge_secrets(
            r#"{"connections":[{"id":"c-1","host":"example.com"}]}"#,
            &[
                (secret_ref("hostSecrets", "c-1", "password"), zz("hunter2")),
                (
                    secret_ref("identitySecrets", "i-1", "passphrase"),
                    zz("id-pass"),
                ),
                (
                    secret_ref("keySecrets", "k-1", "privateKey"),
                    zz("KEYMATERIAL"),
                ),
            ],
        )
        .unwrap();
        let (rest, taken) = split_groups(
            &sealed_plain,
            &[
                "hostSecrets".into(),
                "identitySecrets".into(),
                "keySecrets".into(),
            ],
        )
        .unwrap();
        for needle in ["hunter2", "id-pass", "KEYMATERIAL"] {
            assert!(!rest.contains(needle), "{needle} leaked into {rest}");
        }
        assert_eq!(
            pick(&taken, &secret_ref("hostSecrets", "c-1", "password")),
            Some("hunter2".to_string())
        );
        assert_eq!(
            pick(&taken, &secret_ref("identitySecrets", "i-1", "passphrase")),
            Some("id-pass".to_string())
        );
        assert_eq!(
            pick(&taken, &secret_ref("keySecrets", "k-1", "privateKey")),
            Some("KEYMATERIAL".to_string())
        );
    }

    #[test]
    fn reserved_provider_never_reaches_metadata_or_a_ref() {
        let raw = r#"{"keySecrets":{"":{"assistant":{"provider":{"protocol":"openai","baseUrl":"https://example.invalid","model":"fixture","auth":"key"},"key":"dummy-api-key"}},"k":{"privateKey":"disk"}}}"#;
        let (meta, _) = split_groups(raw, &[]).unwrap();
        assert!(!meta.contains("dummy-api-key"));
        assert!(merge_secrets(raw, &[]).is_err());
        let forged = secret_ref("keySecrets", "", "assistant");
        assert!(merge_secrets("{}", &[(forged.clone(), zz("x"))]).is_err());
        let (_, groups) = split_groups(raw, &["keySecrets".into()]).unwrap();
        assert!(pick(&groups, &forged).is_none());
        assert_eq!(
            pick(&groups, &secret_ref("keySecrets", "k", "privateKey")).as_deref(),
            Some("disk")
        );
    }

    #[test]
    fn assistant_v3_is_complete_private_and_strict() {
        let raw = serde_json::json!({"provider":{"protocol":"anthropic","baseUrl":"https://example.invalid","model":"fixture","auth":"key","effort":"low"},"key":"dummy-api-key"});
        let provider: PortableProvider = serde_json::from_value(raw.clone()).unwrap();
        let refs = [
            (
                secret_ref("hostSecrets", "ssh", "password"),
                zz("fixture-ssh"),
            ),
            (
                secret_ref("hostSecrets", "rdp", "password"),
                zz("fixture-rdp"),
            ),
            (
                secret_ref("keySecrets", "k", "privateKey"),
                zz("fixture-key"),
            ),
        ];
        for entries in [&refs[..0], &refs[..]] {
            let plain = merge_payload("{}", entries, Some(&provider)).unwrap();
            let blob = seal(&plain, "test");
            assert!(!serde_json::to_string(&blob)
                .unwrap()
                .contains("dummy-api-key"));
            let plain = open(blob, "test").unwrap();
            let result =
                split_payload(&plain, &["hostSecrets".into(), "keySecrets".into()]).unwrap();
            assert_eq!(result.payload, "{}");
            assert!(result.assistant.unwrap().unwrap() == provider);
            assert!(result.groups["keySecrets"].get("").is_none());
            for (r, v) in entries {
                assert!(pick(&result.groups, r).as_deref() == Some(v.as_str()));
            }
        }
        for (path, val) in [
            ("/provider/baseUrl", "http://example.invalid"),
            ("/provider/auth", "localNone"),
            ("/provider/effort", "minimal"),
            ("/key", ""),
            ("/key", "x\ny"),
        ] {
            let mut bad = raw.clone();
            *bad.pointer_mut(path).unwrap() = val.into();
            let payload = serde_json::json!({"keySecrets":{"":{"assistant":bad}}});
            let split = split_payload(&payload.to_string(), &[]).unwrap();
            assert!(matches!(split.assistant, Some(Err(()))));
            assert!(!split.payload.contains("assistant"));
        }
        let mut extra = raw;
        extra["rules"] = serde_json::json!([]);
        assert!(serde_json::from_value::<PortableProvider>(extra).is_err());
        assert!(split_payload("{}", &[]).unwrap().assistant.is_none());
    }

    #[test]
    fn split_rejects_a_non_object_payload() {
        assert!(split_groups("[]", &["secrets".into()]).is_err());
    }

    #[test]
    fn pick_finds_a_value_and_refuses_anything_else() {
        let (_, groups) = split_groups(
            r#"{"secrets":{"c-1":{"password":"pw","privateKey":"","keyPassphrase":7}}}"#,
            &["secrets".into()],
        )
        .unwrap();
        assert_eq!(
            pick(&groups, &secret_ref("secrets", "c-1", "password")),
            Some("pw".to_string())
        );
        // An empty string is "no credential", not a credential of length zero:
        // storing it would set the hasPassword flag on a connection that then
        // fails the backend's "no credentials" guard at dial time.
        assert_eq!(
            pick(&groups, &secret_ref("secrets", "c-1", "privateKey")),
            None
        );
        // A non-string is junk from a hand-edited file.
        assert_eq!(
            pick(&groups, &secret_ref("secrets", "c-1", "keyPassphrase")),
            None
        );
        assert_eq!(
            pick(&groups, &secret_ref("secrets", "c-2", "password")),
            None
        );
        assert_eq!(
            pick(&groups, &secret_ref("rdpSecrets", "c-1", "password")),
            None
        );
    }

    /// `HELD` is process-global, so the two tests that assert on its contents
    /// have to take turns: cargo runs tests in parallel, and one test's inserts
    /// would otherwise evict the other's handle before it looked for it.
    static PARK_GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn a_released_handle_is_gone_and_releasing_twice_is_fine() {
        let _guard = PARK_GUARD.lock().unwrap();
        let mut groups = Map::new();
        groups.insert("secrets".into(), Value::Object(Map::new()));
        let handle = hold(Held {
            groups,
            assistant: Some(Err(())),
        })
        .unwrap();
        assert!(HELD.lock().unwrap().iter().any(|(h, _)| *h == handle));
        assert!(take(handle).unwrap().assistant.is_some());
        assert!(take(handle).is_err());
        release(handle).unwrap();
        assert!(!HELD.lock().unwrap().iter().any(|(h, _)| *h == handle));
        release(handle).unwrap();
    }

    #[test]
    fn the_park_evicts_the_oldest_rather_than_growing() {
        // An importer that never releases must not accumulate credentials for
        // the process's lifetime.
        let _guard = PARK_GUARD.lock().unwrap();
        let handles: Vec<u32> = (0..MAX_HELD + 2)
            .map(|_| {
                hold(Held {
                    groups: Map::new(),
                    assistant: None,
                })
                .unwrap()
            })
            .collect();
        let store = HELD.lock().unwrap();
        assert!(store.len() <= MAX_HELD);
        let newest = handles.last().copied().unwrap();
        assert!(store.iter().any(|(h, _)| *h == newest));
        let oldest = handles[0];
        assert!(!store.iter().any(|(h, _)| *h == oldest));
    }

    #[test]
    fn a_sealed_export_leaks_no_metadata() {
        // A sealed blob leaks no metadata - not the hostname, the username, the
        // port, or a keychain credential. This is all Rust ever sees of an
        // export; the envelope wrapped around it is TypeScript's concern. The
        // username sits inside the host's `credential` object rather than on
        // the row itself, which is where the SSH inline-credentials type puts
        // it.
        //
        // Every needle is a run of five or more characters drawn ENTIRELY from
        // the base64 alphabet, and that is what makes each one discriminating.
        // The ciphertext is base64, so a needle carrying a `.` - the dotted
        // host, say - can only fire if the encoding itself breaks, which reads
        // as coverage without being any; and a short run turns up in base64
        // output by chance, which makes an assertion flaky rather than strict.
        // Hence a distinctive label inside the host rather than the whole
        // dotted name, a distinctive username rather than a four-character one,
        // and 54321 for the port rather than the real default 22.
        let needles = ["vpsalpha", "svcdeploy", "hunter2", "54321"];
        let plain = merge_secrets(
            r#"{"hosts":[{"id":"h-1","name":"vps","protocol":"ssh","host":"vpsalpha.example.com","port":54321,"credential":{"kind":"inline","hostId":"h-1","user":"svcdeploy","authMode":"password","hasPassword":true,"hasPrivateKey":false,"hasKeyPassphrase":false}}],"groups":[],"identities":[],"keys":[],"rules":[]}"#,
            &[(secret_ref("hostSecrets", "h-1", "password"), zz("hunter2"))],
        )
        .unwrap();
        // Negative assertions below are free to pass if a needle is simply
        // absent from the fixture, so a dropped field would read as coverage
        // instead of a hole. This confirms every needle is actually present
        // before the sealing loop gets to claim it hid them.
        for needle in needles {
            assert!(
                plain.contains(needle),
                "{needle} is missing from the fixture"
            );
        }
        let blob = seal(&plain, "pw");
        // Collected rather than asserted one at a time so a leak names every
        // needle it exposed, instead of stopping at whichever comes first.
        let leaked: Vec<&str> = needles
            .into_iter()
            .filter(|n| blob.ciphertext.contains(n))
            .collect();
        assert!(leaked.is_empty(), "readable in the sealed blob: {leaked:?}");
        assert_eq!(open(blob, "pw").unwrap(), plain);
    }
}
