//! Only Settings owns `config`. Main writes the same file for status, etags and dirty slots.
use super::*;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

pub(crate) const SETTINGS_FILE: &str = "tervia-sync.json";

pub(crate) fn settings_path() -> Option<PathBuf> {
    Some(crate::modules::ids::app_data_dir()?.join(SETTINGS_FILE))
}

const INVALID: &str = "sync: cannot read sync settings";
const LIMIT: u64 = 10 * 1024 * 1024;

pub(super) fn read_settings(path: &Path) -> Result<Value, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(_) => return Err(INVALID.into()),
    };
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= LIMIT)
    {
        return Err(INVALID.into());
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.len() as u64 > LIMIT {
        return Err(INVALID.into());
    }
    crate::modules::strict_json::parse(&bytes).map_err(|_| INVALID.into())
}

fn enabled(settings: &Value) -> bool {
    settings["config"]["enabled"] == true && settings["config"]["carrySecrets"] == true
}

// The fields that name a remote. WebDAV never sends the hidden S3 bucket.
#[derive(Clone)]
pub(super) struct Remote {
    pub provider: String,
    pub endpoint: String,
    pub bucket: Option<String>,
    pub prefix: String,
}

impl Remote {
    fn matches(&self, settings: &Value) -> bool {
        let c = &settings["config"];
        c["provider"] == self.provider
            && c["endpoint"] == self.endpoint
            && c["prefix"] == self.prefix
            && self.bucket.as_ref().is_none_or(|b| c["bucket"] == *b)
    }
}

impl SyncState {
    pub(super) fn register(
        &self,
        path: &Path,
        remote: Remote,
        provider: Arc<dyn SyncProvider>,
        keys: Arc<SyncKeys>,
        device: String,
    ) -> Result<(), String> {
        // A settings save can overtake the keyfile GET.
        let _guard = self.settings.lock().map_err(|_| POISONED)?;
        let saved = read_settings(path)?;
        if !remote.matches(&saved) || saved["config"]["enabled"] != true {
            return Err("sync: settings changed while opening the session".into());
        }
        self.set(Some(SyncSession {
            keys,
            provider,
            remote,
            device,
            transfer: self.transfer(Some(&saved)),
        }))
    }

    pub(super) fn transfer(&self, settings: Option<&Value>) -> Arc<Transfer> {
        Arc::new(Transfer(Mutex::new(
            settings.is_some_and(enabled).then(|| self.writes.clone()),
        )))
    }

    pub(crate) fn write_settings(
        &self,
        path: &Path,
        content: &str,
        settings_window: bool,
    ) -> Result<(), String> {
        if content.len() as u64 > LIMIT {
            return Err(INVALID.into());
        }
        let _guard = self.settings.lock().map_err(|_| POISONED)?;
        let mut next =
            crate::modules::strict_json::parse(content.as_bytes()).map_err(|_| INVALID)?;
        let map = next.as_object_mut().ok_or(INVALID)?;
        // A stale whole-file write from the scheduler must not undo an opt-out.
        if !settings_window {
            let mut saved = read_settings(path)?;
            if let Some(config) = saved.get_mut("config") {
                map.insert("config".into(), config.take());
            } else {
                map.remove("config");
            }
        }
        let bytes = serde_json::to_vec(&next).map_err(|_| INVALID)?;
        if bytes.len() as u64 > LIMIT {
            return Err(INVALID.into());
        }
        if let Ok(session) = self.open() {
            if !enabled(&next) || !session.remote.matches(&next) {
                session.transfer.revoke();
            }
        }
        crate::modules::fs::atomic::atomic_write(path, &bytes).map_err(|e| e.to_string())
    }
}
