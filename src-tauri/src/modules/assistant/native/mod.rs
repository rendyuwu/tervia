//! The renderer can request review, never submit a decision or read credential input.
use super::{
    images::Draft,
    profile::{Auth, Profile, Protocol, Provider},
    provider, Error, Gate, Result, GATE,
};
use crate::modules::lockext::LockExt;
use tauri::AppHandle;
use tokio::sync::oneshot;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(test)]
mod tests;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Action {
    #[default]
    Deny,
    Accept,
    List,
    More,
}
#[derive(Default)]
struct Answer {
    action: Action,
    values: Vec<String>,
    checked: bool,
    secret: Zeroizing<String>,
}

struct Field {
    name: &'static str,
    value: String,
    choices: Vec<String>,
}
impl Field {
    fn text(name: &'static str, value: &str) -> Self {
        Self {
            name,
            value: value.into(),
            choices: Vec::new(),
        }
    }
    fn menu(name: &'static str, value: &str, choices: &[&str]) -> Self {
        Self {
            name,
            value: value.into(),
            choices: choices.iter().map(|v| v.to_string()).collect(),
        }
    }
}
struct Form {
    title: &'static str,
    body: String,
    accept: &'static str,
    fields: Vec<Field>,
    images: Draft,
    challenge: bool,
    configure: bool,
    more: bool,
}
impl Form {
    fn new(title: &'static str, body: String, accept: &'static str) -> Self {
        Self {
            title,
            body,
            accept,
            fields: vec![],
            images: Draft::default(),
            challenge: false,
            configure: false,
            more: false,
        }
    }
}
fn accepts(challenge: Option<&str>, answer: &Answer) -> bool {
    answer.action == Action::Accept
        && challenge.is_none_or(|target| {
            answer.checked && answer.values.first().is_some_and(|s| s == target)
        })
}

pub(super) struct Pending {
    id: Uuid,
    cancel: oneshot::Sender<()>,
}
impl Pending {
    pub fn cancel(self) {
        let _ = self.cancel.send(());
    }
}
struct Review<'a> {
    app: &'a AppHandle,
    id: Uuid,
}
impl Drop for Review<'_> {
    fn drop(&mut self) {
        let mut gate = GATE.lock_or_recover();
        if gate.review.as_ref().is_some_and(|p| p.id == self.id) {
            gate.review = None;
        }
        drop(gate);
        platform::dismiss(self.app, self.id);
    }
}
fn review_failed(app: &AppHandle) -> Error {
    use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
    app.dialog()
        .message("The native review could not be displayed. No approval was granted.")
        .title("Assistant")
        .kind(MessageDialogKind::Error)
        .show(|_| {});
    Error::Cancelled
}

async fn ask(app: &AppHandle, form: Form, valid: &impl Fn(&Gate) -> bool) -> Result<Answer> {
    let (cancel, mut revoked) = oneshot::channel();
    let id = Uuid::new_v4();
    {
        let mut gate = GATE.lock_or_recover();
        if gate.review.is_some() {
            return Err(Error::Busy);
        }
        if !valid(&gate) {
            return Err(Error::Stale);
        }
        gate.review = Some(Pending { id, cancel });
    }
    let _review = Review { app, id };
    let (tx, rx) = oneshot::channel();
    platform::show(app, id, form, tx).map_err(|_| review_failed(app))?;
    let answer = tokio::select! {
        biased;
        _ = &mut revoked => return Err(Error::Stale),
        result = rx => result,
    };
    let mut gate = GATE.lock_or_recover();
    if !gate.review.as_ref().is_some_and(|p| p.id == id) || !valid(&gate) {
        return Err(Error::Stale);
    }
    gate.review = None;
    drop(gate);
    answer.map_err(|_| review_failed(app))
}
#[cfg(any(windows, test))]
fn update_popup(
    active: &mut Option<(Uuid, usize)>,
    id: Uuid,
    hwnd: Option<usize>,
) -> Option<usize> {
    if hwnd.is_none() && active.is_none_or(|(token, _)| token != id) {
        return None;
    }
    // A revoked review's dismissal can arrive after the next popup registers.
    std::mem::replace(active, hwnd.map(|handle| (id, handle))).map(|(_, old)| old)
}

fn current(id: Uuid) -> bool {
    GATE.lock_or_recover()
        .review
        .as_ref()
        .is_some_and(|p| p.id == id)
}

pub(super) async fn confirm(
    app: &AppHandle,
    title: &'static str,
    body: String,
    accept: &'static str,
    challenge: Option<&str>,
    images: Draft,
    valid: impl Fn(&Gate) -> bool,
) -> Result<()> {
    let mut form = Form::new(title, body, accept);
    if challenge.is_some() {
        form.fields
            .push(Field::text("Type the displayed user@host:port", ""));
        form.challenge = true;
    }
    form.images = images;
    decision(challenge, ask(app, form, &valid).await)
}

fn decision(challenge: Option<&str>, answer: Result<Answer>) -> Result<()> {
    accepts(challenge, &answer?)
        .then_some(())
        .ok_or(Error::Denied)
}

const DEFAULT: &str = "Provider default";
const LEVELS: &[&str] = &[
    DEFAULT, "none", "minimal", "low", "medium", "high", "xhigh", "max",
];
fn values(p: &Provider) -> Vec<String> {
    vec![
        if p.protocol == Protocol::Openai {
            "OpenAI"
        } else {
            "Anthropic"
        }
        .into(),
        p.base_url.clone(),
        if p.auth == Auth::Key {
            "API key"
        } else {
            "Keyless loopback"
        }
        .into(),
        p.model.clone(),
        p.effort
            .and_then(|v| serde_json::to_value(v).ok())
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| DEFAULT.into()),
    ]
}
fn draft(a: &Answer, saved: Option<&Profile>, generation: Option<Uuid>) -> Option<Profile> {
    let [protocol, base_url, auth, model, level] = a.values.as_slice() else {
        return None;
    };
    let mut provider = Provider {
        protocol: match protocol.as_str() {
            "OpenAI" => Protocol::Openai,
            "Anthropic" => Protocol::Anthropic,
            _ => return None,
        },
        base_url: base_url.clone(),
        auth: match auth.as_str() {
            "API key" => Auth::Key,
            "Keyless loopback" => Auth::LocalNone,
            _ => return None,
        },
        model: model.clone(),
        effort: if level == DEFAULT {
            None
        } else {
            Some(serde_json::from_value(serde_json::Value::String(level.clone())).ok()?)
        },
    };
    provider.endpoint("models").ok()?;
    let saved = saved.filter(|s| s.reusable(&provider, generation));
    if saved.is_none_or(|s| s.provider.model != provider.model) {
        provider.effort = None;
    }
    let key = match provider.auth {
        Auth::LocalNone if a.secret.is_empty() => Zeroizing::new(String::new()),
        Auth::LocalNone => return None,
        Auth::Key if a.secret.is_empty() => saved?.key.clone(),
        Auth::Key => a.secret.clone(),
    };
    if !key.is_empty()
        && (!key.bytes().all(|b| b.is_ascii_graphic())
            || base_url.contains(key.as_str())
            || model.contains(key.as_str()))
    {
        return None;
    }
    Some(Profile {
        generation: Uuid::new_v4(),
        provider,
        key,
    })
}

pub(super) async fn configure(
    app: &AppHandle,
    saved: &super::Device,
    valid: impl Fn(&Gate) -> bool,
) -> Result<Profile> {
    let mut prior = saved.profile.clone();
    let mut fields = prior
        .as_ref()
        .map(|s| values(&s.provider))
        .unwrap_or_else(|| {
            vec![
                "OpenAI".into(),
                String::new(),
                "API key".into(),
                String::new(),
                DEFAULT.into(),
            ]
        });
    let mut page: Option<provider::Page> = None;
    let mut notice = String::new();
    loop {
        let mut form=Form::new("Assistant setup",format!("{notice}\nAPI root including version, e.g. https://example.invalid/v1. List models and More send a GET to this destination with the chosen dialect and credential, not chat or SSH data. Leave the masked key blank to keep the current key only for the same root, dialect and auth. Clipboard history may retain pasted keys. Keyless HTTP requires a literal loopback address. Model IDs are case-sensitive. Effort support is unverified unless reported. Higher effort may increase latency and cost. Changing endpoint or model resets effort. Encrypted backups include the provider and key. Sync carries both when private key and provider transfer is on. {}", if cfg!(target_os="linux"){"Linux saves the key in the user-only secrets file, not encrypted."}else{""}),"Save");
        form.configure = true;
        form.more = page.as_ref().is_some_and(|p| p.next.is_some());
        let mut model = Field::text("Model (select or type)", &fields[3]);
        if let Some(p) = &page {
            model.choices = p.models.iter().map(|m| m.id.clone()).collect();
        }
        form.fields = vec![
            Field::menu("Dialect", &fields[0], &["OpenAI", "Anthropic"]),
            Field::text("API root", &fields[1]),
            Field::menu(
                "Authentication",
                &fields[2],
                &["API key", "Keyless loopback"],
            ),
            model,
            Field::menu("Reasoning effort", &fields[4], LEVELS),
        ];
        let a = ask(app, form, &valid).await?;
        if a.action == Action::Deny || a.values.len() != 5 {
            return Err(Error::Denied);
        }
        let changed = a.values[..3] != fields[..3] || !a.secret.is_empty();
        if changed {
            page = None;
        }
        fields.clone_from(&a.values);
        let Some(p) = draft(&a, prior.as_ref(), prior.as_ref().map(|s| s.generation)) else {
            notice = "Invalid endpoint, authentication or key. Enter a key for a new destination."
                .into();
            continue;
        };
        let reset = fields[4] != DEFAULT && p.provider.effort.is_none();
        fields = values(&p.provider);
        match a.action {
            Action::Accept => {
                if reset {
                    notice = "Effort reset to Provider default. Review before saving.".into();
                } else if !p.valid() {
                    notice =
                        "Enter an exact model ID and a supported effort for this dialect.".into();
                } else if page.as_ref().is_some_and(|v| {
                    v.models.iter().any(|m| {
                        m.id == p.provider.model
                            && p.provider.effort.is_some_and(|level| !m.permits(level))
                    })
                }) {
                    notice="This model reports that effort is unsupported. Choose Provider default or another level.".into();
                } else {
                    return Ok(p);
                }
            }
            Action::List | Action::More => {
                let cursor = if a.action == Action::More {
                    let Some(c) = page.as_ref().and_then(|v| v.next.as_deref()) else {
                        notice = "Destination changed. List models again.".into();
                        prior = Some(p);
                        continue;
                    };
                    Some(c)
                } else {
                    None
                };
                if !valid(&GATE.lock_or_recover()) {
                    return Err(Error::Stale);
                }
                let current = super::device(app).await;
                if current.profile != saved.profile
                    || current.policy != saved.policy
                    || current.config.state != saved.config.state
                {
                    return Err(Error::Stale);
                }
                let waiting = Form::new(
                    "List models",
                    format!(
                        "Requesting a model page from {}. Cancel to return to manual entry.",
                        p.provider.base_url
                    ),
                    "Return to setup",
                );
                let response = tokio::select! {
                    biased;
                    answer = ask(app, waiting, &valid) => {
                        answer?;
                        Err(provider::Failure::Cancelled)
                    },
                    result = provider::catalog(&p, cursor, || valid(&GATE.lock_or_recover())) => result,
                };
                if !valid(&GATE.lock_or_recover()) {
                    return Err(Error::Stale);
                }
                if let Ok(list) = &response {
                    // Keep negative declarations across pages and cancelled setup, never the catalog.
                    let key = p.provider.model_key();
                    let rejected = list
                        .models
                        .iter()
                        .filter(|m| m.rejects_images())
                        .map(|m| key(&m.id))
                        .collect::<Vec<_>>();
                    let mut g = GATE.lock_or_recover();
                    if !valid(&g) {
                        return Err(Error::Stale);
                    }
                    for key in rejected {
                        if g.text_only.len() >= super::MAX_IMAGE_VETOES {
                            break;
                        }
                        g.text_only.insert(key);
                    }
                }
                notice = match &response {
                    Ok(_) => {
                        "Choose an ID or enter one manually. No model was selected automatically."
                    }
                    Err(e @ provider::Failure::Authentication) => e.reason(),
                    Err(_) => "Models unavailable or invalid. Enter an ID manually.",
                }
                .into();
                page = response.ok();
            }
            Action::Deny => return Err(Error::Denied),
        }
        prior = Some(p);
    }
}
