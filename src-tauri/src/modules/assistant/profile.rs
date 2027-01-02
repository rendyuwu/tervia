use crate::modules::{
    fs::atomic,
    ids, net,
    secrets::SecretsState,
    ssh::jobs::policy::{self, Mode, Rule},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tauri::{AppHandle, Manager};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Protocol {
    Openai,
    Anthropic,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Auth {
    Key,
    LocalNone,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Effort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Provider {
    pub(super) protocol: Protocol,
    pub(super) base_url: String,
    pub(super) model: String,
    pub(super) auth: Auth,
    pub(super) effort: Option<Effort>,
}

impl Provider {
    pub(super) fn model_key(&self) -> impl Fn(&str) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut root = DefaultHasher::new();
        (
            self.protocol == Protocol::Openai,
            self.endpoint("models").ok(),
        )
            .hash(&mut root);
        move |model| {
            let mut h = root.clone();
            model.hash(&mut h);
            h.finish()
        }
    }
    pub(super) fn endpoint(&self, route: &str) -> Result<url::Url, ()> {
        let raw = &self.base_url;
        if !policy::safe(raw)
            || raw.contains(['\\', '?', '#', '@'])
            || raw.chars().any(char::is_whitespace)
        {
            return Err(());
        }
        let mut url = url::Url::parse(raw).map_err(|_| ())?;
        if net::redirect_host_blocked(&url) || url.host().is_none() || url.port() == Some(0) {
            return Err(());
        }
        match self.auth {
            Auth::Key if raw.starts_with("https://") && url.scheme() == "https" => (),
            Auth::LocalNone if url.scheme() == "http" => {
                let authority = raw
                    .strip_prefix("http://")
                    .ok_or(())?
                    .split('/')
                    .next()
                    .ok_or(())?;
                let literal = authority
                    .parse::<std::net::SocketAddr>()
                    .map(|a| a.ip())
                    .or_else(|_| {
                        authority
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<std::net::IpAddr>()
                    })
                    .map_err(|_| ())?;
                if !literal.is_loopback() {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
        url.path_segments_mut()
            .map_err(|_| ())?
            .pop_if_empty()
            .extend(route.split('/'));
        Ok(url)
    }
    pub(super) fn valid(&self) -> bool {
        policy::safe(&self.model)
            && self.model.trim() == self.model
            && self.endpoint("models").is_ok()
            && !matches!(
                (self.protocol, self.effort),
                (Protocol::Anthropic, Some(Effort::None | Effort::Minimal))
            )
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PortableProvider {
    pub provider: Provider,
    pub key: Zeroizing<String>,
}
impl PortableProvider {
    pub fn dialect(&self) -> &'static str {
        match self.provider.protocol {
            Protocol::Openai => "openai",
            Protocol::Anthropic => "anthropic",
        }
    }
    pub(super) fn into_profile(self) -> Profile {
        Profile {
            generation: Uuid::new_v4(),
            provider: self.provider,
            key: self.key,
        }
    }
    pub fn valid(&self) -> bool {
        self.provider.valid_key(&self.key)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Profile {
    pub generation: Uuid,
    pub provider: Provider,
    pub key: Zeroizing<String>,
}
impl Profile {
    pub fn reusable(&self, draft: &Provider, generation: Option<Uuid>) -> bool {
        Some(self.generation) == generation
            && self.provider.protocol == draft.protocol
            && self.provider.base_url == draft.base_url
            && self.provider.auth == draft.auth
    }
    pub fn valid(&self) -> bool {
        !self.generation.is_nil() && self.provider.valid_key(&self.key)
    }
}
impl Provider {
    fn valid_key(&self, key: &str) -> bool {
        key.len() <= CAP as usize
            && self.model.len() <= CAP as usize
            && self.base_url.len() <= CAP as usize
            && self.valid()
            && match self.auth {
                Auth::LocalNone => key.is_empty(),
                Auth::Key => {
                    !key.is_empty()
                        && key.bytes().all(|b| b.is_ascii_graphic())
                        && !self.model.contains(key)
                        && !self.base_url.contains(key)
                }
            }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Setup {
    #[serde(rename = "setup")]
    Missing,
    Disabled,
    Ready,
    Locked,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub(super) provider: Option<Provider>,
    pub(super) generation: Option<Uuid>,
    pub(super) state: Setup,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Account {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub base: Mode,
    pub rules: Vec<Rule>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Policy {
    version: u8,
    pub revision: Uuid,
    pub generation: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_updated_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_deleted_at: Option<u64>,
    pub accounts: Vec<Account>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            revision: Uuid::new_v4(),
            generation: None,
            provider_updated_at: None,
            provider_deleted_at: None,
            accounts: Vec::new(),
        }
    }
}

const CAP: u64 = 64 * 1024;
static STORE: Mutex<()> = Mutex::new(());
fn path() -> Result<PathBuf, ()> {
    Ok(ids::app_data_dir().ok_or(())?.join("tervia-assistant.json"))
}

fn load(path: &Path) -> Result<Option<Policy>, ()> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(CAP + 1).read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.len() as u64 > CAP {
        return Err(());
    }
    let p: Policy = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if p.version != 1
        || p.revision.is_nil()
        || p.generation.is_some_and(|v| v.is_nil())
        || (p.provider_updated_at.is_some() && p.generation.is_none())
        || (p.provider_deleted_at.is_some() && p.generation.is_some())
    {
        return Err(());
    }
    for (i, a) in p.accounts.iter().enumerate() {
        if a.port == 0
            || !policy::safe(&a.host)
            || !policy::safe(&a.user)
            || !matches!(a.base, Mode::Read | Mode::Ask)
            || policy::expand(&a.rules).is_none()
            || p.accounts[..i]
                .iter()
                .any(|b| a.host == b.host && a.port == b.port && a.user == b.user)
        {
            return Err(());
        }
    }
    Ok(Some(p))
}

impl Policy {
    fn persist(&mut self, path: &Path, previous: Option<&Policy>) -> Result<(), ()> {
        if load(path)?.as_ref() != previous {
            return Err(());
        }
        self.replace(path)
    }
    fn replace(&mut self, path: &Path) -> Result<(), ()> {
        self.revision = Uuid::new_v4();
        let bytes = serde_json::to_vec(self).map_err(|_| ())?;
        if bytes.len() as u64 > CAP {
            return Err(());
        }
        fs::create_dir_all(path.parent().ok_or(())?).map_err(|_| ())?;
        #[cfg(unix)]
        atomic::atomic_write_mode(path, &bytes, 0o600).map_err(|_| ())?;
        #[cfg(windows)]
        atomic::atomic_write(path, &bytes).map_err(|_| ())?;
        if load(path)?.as_ref() != Some(self) {
            return Err(());
        }
        Ok(())
    }
    pub fn save(&mut self, previous: &Policy) -> Result<(), ()> {
        let _guard = STORE.lock().map_err(|_| ())?;
        self.persist(&path()?, Some(previous))
    }
}

fn configuration(policy: Option<&Policy>, profile: Option<&Profile>, linux: bool) -> Config {
    let state = match (policy, profile) {
        (None, None) => Setup::Missing,
        (Some(p), None) if p.generation.is_none() || (linux && p.provider_updated_at.is_none()) => {
            Setup::Disabled
        }
        (Some(p), Some(s)) if p.generation == Some(s.generation) && s.valid() => Setup::Ready,
        _ => Setup::Locked,
    };
    let valid = profile.filter(|_| state == Setup::Ready);
    Config {
        provider: valid.map(|s| s.provider.clone()),
        generation: valid.map(|s| s.generation),
        state,
    }
}

pub(super) struct Device {
    pub policy: Option<Policy>,
    pub profile: Option<Profile>,
    pub config: Config,
}
impl Device {
    pub fn locked() -> Self {
        Self {
            policy: None,
            profile: None,
            config: Config {
                state: Setup::Locked,
                provider: None,
                generation: None,
            },
        }
    }
    pub fn read(app: &AppHandle) -> Result<Self, ()> {
        let _guard = STORE.lock().map_err(|_| ())?;
        let policy = load(&path()?)?;
        let profile = read_secret(app)?;
        let config = configuration(policy.as_ref(), profile.as_ref(), cfg!(target_os = "linux"));
        if config.state == Setup::Locked {
            return Err(());
        }
        Ok(Self {
            policy,
            profile,
            config,
        })
    }
    pub fn change(
        &self,
        app: &AppHandle,
        next: Option<Profile>,
        stamp: Option<u64>,
        reserve: impl FnOnce() -> Result<(), ()>,
    ) -> Result<Self, ()> {
        let _guard = STORE.lock().map_err(|_| ())?;
        let file = path()?;
        if self.config.state != Setup::Locked
            && (load(&file)? != self.policy || read_secret(app)? != self.profile)
        {
            return Err(());
        }
        if next.as_ref().is_some_and(|p| !p.valid()) {
            return Err(());
        }
        reserve()?;
        self.write(&file, next, stamp, |next| {
            let encoded = next
                .map(|p| serde_json::to_string(p).map(Zeroizing::new))
                .transpose()
                .map_err(|_| ())?;
            app.state::<SecretsState>()
                .set_assistant_profile(app, encoded)?;
            read_secret(app)
        })
    }
    fn write(
        &self,
        file: &Path,
        next: Option<Profile>,
        stamp: Option<u64>,
        write_secret: impl FnOnce(Option<&Profile>) -> Result<Option<Profile>, ()>,
    ) -> Result<Self, ()> {
        let mut policy = self.policy.clone().unwrap_or_default();
        policy.generation = None;
        policy.provider_updated_at = None;
        policy.provider_deleted_at = None;
        if self.config.state == Setup::Locked {
            policy.replace(file)?;
        } else {
            policy.persist(file, self.policy.as_ref())?;
        }
        if write_secret(next.as_ref())? != next {
            return Err(());
        }
        let old = policy.clone();
        if let Some(s) = &next {
            policy.generation = Some(s.generation);
            policy.provider_updated_at = stamp;
        } else {
            policy.provider_deleted_at = stamp;
        }
        policy.persist(file, Some(&old))?;
        let config = configuration(Some(&policy), next.as_ref(), cfg!(target_os = "linux"));
        Ok(Self {
            policy: Some(policy),
            profile: next,
            config,
        })
    }
}
fn read_secret(app: &AppHandle) -> Result<Option<Profile>, ()> {
    app.state::<SecretsState>()
        .assistant_profile(app)?
        .map(|v| serde_json::from_str(&v).map_err(|_| ()))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stored() -> Profile {
        Profile {
            generation: Uuid::new_v4(),
            provider: Provider {
                protocol: Protocol::Openai,
                base_url: "https://example.invalid/v1".into(),
                model: "fixture/model".into(),
                auth: Auth::Key,
                effort: None,
            },
            key: Zeroizing::new("fixture-secret".into()),
        }
    }
    #[test]
    fn privacy_generation_and_restart() {
        let mut policy = Policy::default();
        let profile = stored();
        assert_eq!(configuration(None, None, false).state, Setup::Missing);
        assert_eq!(
            configuration(Some(&policy), None, false).state,
            Setup::Disabled
        );
        assert_eq!(
            configuration(Some(&policy), Some(&profile), false).state,
            Setup::Locked
        );
        policy.generation = Some(profile.generation);
        assert_eq!(
            configuration(Some(&policy), None, false).state,
            Setup::Locked
        );
        assert_eq!(
            configuration(Some(&policy), None, true).state,
            Setup::Disabled
        );
        let cfg = configuration(Some(&policy), Some(&profile), true);
        assert_eq!(cfg.state, Setup::Ready);
        assert!(!serde_json::to_string(&cfg)
            .unwrap()
            .contains("fixture-secret"));
        policy.generation = Some(Uuid::new_v4());
        assert_eq!(
            configuration(Some(&policy), Some(&profile), true).state,
            Setup::Locked
        );
        assert!(configuration(None, Some(&profile), true).provider.is_none());
        assert!(serde_json::from_str::<Provider>(r#"{"baseUrl":"http://127.0.0.1","auth":"localNone","model":"x","protocol":"openai","key":"foo"}"#).is_err());
    }
    #[test]
    fn provider_stamps_distinguish_missing_keys_from_legacy_linux() {
        let file = std::env::temp_dir().join(format!("tervia-policy-{}", Uuid::new_v4()));
        let profile = stored();
        use serde_json::Value;
        let mut raw = serde_json::to_value(Policy::default()).unwrap();
        raw["generation"] = serde_json::json!(profile.generation);
        raw["providerUpdatedAt"] = 123.into();
        fs::write(&file, raw.to_string()).unwrap();
        let policy = load(&file).unwrap().unwrap();
        assert_eq!(
            configuration(Some(&policy), None, true).state,
            Setup::Locked
        );
        let config = configuration(Some(&policy), Some(&profile), true);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("sessionOnly"));
        raw["providerDeletedAt"] = 124.into();
        fs::write(&file, raw.to_string()).unwrap();
        assert!(load(&file).is_err());
        raw["providerUpdatedAt"] = Value::Null;
        fs::write(&file, raw.to_string()).unwrap();
        assert!(load(&file).is_err());
        raw["generation"] = Value::Null;
        fs::write(&file, raw.to_string()).unwrap();
        assert!(load(&file).is_ok());
        fs::remove_file(file).unwrap();
    }
    #[test]
    fn privacy_key_scope_and_urls() {
        let profile = stored();
        let mut p = profile.provider.clone();
        assert!(p.endpoint("models").is_ok());
        assert!(profile.reusable(&p, Some(profile.generation)));
        assert!(!profile.reusable(&p, None));
        p.protocol = Protocol::Anthropic;
        assert!(!profile.reusable(&p, Some(profile.generation)));
        p.effort = Some(Effort::Minimal);
        assert!(!p.valid());
        p.effort = Some(Effort::High);
        assert!(p.valid());
        for url in [
            "http://127.0.0.1",
            "http://example.invalid",
            "https://user@host",
            "https://host/?key=foo",
            "https://host/#x",
            "https://169.254.169.254",
            "https://[fe80::1]",
            "https://metadata.google.internal",
        ] {
            p.base_url = url.into();
            assert!(!p.valid());
        }
        p.auth = Auth::LocalNone;
        for url in [
            "http://localhost",
            "http://192.168.1.1",
            "http://127.1",
            "http://0x7f000001",
            "http://127.0.0.1@elsewhere.invalid",
        ] {
            p.base_url = url.into();
            assert!(!p.valid());
        }
        for url in ["http://127.0.0.1:8080/v1", "http://[::1]/v1/"] {
            p.base_url = url.into();
            assert!(p.valid());
            assert!(p.endpoint("models").unwrap().path().ends_with("/v1/models"));
        }
    }
    #[test]
    fn saved_restrictions_survive_reopen_and_checked_edits() {
        let file = std::env::temp_dir().join(format!("tervia-policy-{}", Uuid::new_v4()));
        let profile = stored();
        let mut policy = Policy {
            generation: Some(profile.generation),
            accounts: vec![Account {
                host: "example.invalid".into(),
                port: 22,
                user: "fixture".into(),
                base: Mode::Read,
                rules: vec![Rule {
                    id: Uuid::new_v4(),
                    effect: policy::Effect::Block,
                    program: "/fixture".into(),
                    args: vec![],
                    cwd: "/".into(),
                }],
            }],
            ..Policy::default()
        };
        policy.persist(&file, None).unwrap();
        let saved = load(&file).unwrap().unwrap();
        assert!(saved == policy);
        assert_eq!(
            configuration(Some(&saved), Some(&profile), false).state,
            Setup::Ready
        );
        let d = Device {
            config: configuration(Some(&saved), Some(&profile), false),
            profile: Some(profile),
            policy: Some(saved.clone()),
        };
        let new = d
            .write(&file, Some(stored()), Some(42), |p| Ok(p.cloned()))
            .unwrap();
        let transferred = load(&file).unwrap().unwrap();
        assert!(transferred.accounts == saved.accounts);
        assert_ne!(new.config.generation, d.config.generation);
        assert_ne!(transferred.revision, saved.revision);
        policy = transferred.clone();
        policy.accounts[0].base = Mode::Ask;
        policy.persist(&file, Some(&transferred)).unwrap();
        assert_ne!(saved.revision, policy.revision);
        assert!(policy.clone().persist(&file, Some(&saved)).is_err());
        let reopened = load(&file).unwrap().unwrap();
        assert_eq!(reopened.accounts[0].base, Mode::Ask);
        assert_eq!(reopened.accounts[0].rules, saved.accounts[0].rules);
        let mut invalid = reopened;
        invalid.accounts[0].base = Mode::Auto;
        fs::write(&file, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(load(&file).is_err());
        fs::remove_file(file).unwrap();
    }

    #[test]
    fn replacement_verifies_before_publishing_or_deleting() {
        let file = std::env::temp_dir().join(format!("tervia-provider-{}", Uuid::new_v4()));
        let clean = Device {
            policy: None,
            profile: None,
            config: configuration(None, None, true),
        };
        let old = clean
            .write(&file, Some(stored()), Some(2), |p| Ok(p.cloned()))
            .unwrap();
        let mut replacement = stored();
        replacement.key = Zeroizing::new("another-dummy".into());
        assert!(old
            .write(&file, Some(replacement), Some(3), |_| Ok(old
                .profile
                .clone()))
            .is_err());
        let disabled = load(&file).unwrap().unwrap();
        assert!(
            disabled.generation.is_none()
                && disabled.provider_deleted_at.is_none()
                && disabled.provider_updated_at.is_none()
        );
        assert!(old
            .write(&file, None, Some(4), |_| panic!("stale"))
            .is_err());
        let recovered = Device::locked()
            .write(&file, None, None, |_| Ok(None))
            .unwrap();
        assert!(recovered
            .policy
            .as_ref()
            .unwrap()
            .provider_deleted_at
            .is_none());
        let live = recovered
            .write(&file, Some(stored()), Some(5), |p| Ok(p.cloned()))
            .unwrap();
        let forgotten = live.write(&file, None, Some(6), |_| Ok(None)).unwrap();
        assert_eq!(forgotten.policy.unwrap().provider_deleted_at, Some(6));
        assert!(!fs::read_to_string(&file)
            .unwrap()
            .contains("fixture-secret"));
        fs::remove_file(file).unwrap();
    }

    #[test]
    fn privacy_interrupted_policy_write() {
        let file = std::env::temp_dir().join(format!("tervia-policy-{}", Uuid::new_v4()));
        let mut p = Policy::default();
        p.persist(&file, None).unwrap();
        let previous = load(&file).unwrap().unwrap();
        assert!(p.persist(&file, None).is_err());
        p.generation = Some(Uuid::new_v4());
        p.persist(&file, Some(&previous)).unwrap();
        assert!(p.persist(&file, Some(&previous)).is_err());
        std::fs::write(&file, b"{").unwrap();
        assert!(load(&file).is_err());
        std::fs::write(&file, vec![0; 65537]).unwrap();
        assert!(load(&file).is_err());
        std::fs::remove_file(file).unwrap();
    }
}
