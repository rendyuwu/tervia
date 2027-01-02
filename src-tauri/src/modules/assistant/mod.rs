//! One document, one opt-in chat and a serial task. Only Stop signals a committed job.
mod authority;
mod events;
mod gesture;
pub(crate) mod images;
mod native;
mod profile;
mod provider;
mod task;
pub(crate) use task::{Effect, Frame};
mod transfer;
pub(crate) use profile::PortableProvider;
pub(crate) use transfer::{now_ms, Snapshot};
#[cfg(test)]
mod tests;
mod wire;
use crate::modules::{
    lockext::LockExt,
    rdp::{self, RdpSession},
    ssh::{
        self,
        jobs::{
            self,
            policy::{self, Decision, Mode, Rule},
            Job, State, Stop, Stream,
        },
        SshSession, SshShell,
    },
};
use authority::Authority;
use images::{Draft, Thumbnail};
use profile::{Account, Config, Device, Policy, Profile, Setup};
use provider::{context::Context, Generation, Usage};
use serde_json::Value;
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Mutex,
    },
};
use tauri::{ipc::Channel, AppHandle, Manager, Webview};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::{oneshot, watch};
use uuid::Uuid;
use wire::*;
pub(crate) use wire::{Error, Target};

#[derive(Clone)]
pub(crate) struct Screen {
    pub epoch: u64,
    pub width: u16,
    pub height: u16,
    pub image: Arc<images::Frozen>,
}

enum Transport {
    Ssh {
        session: Arc<SshSession>,
        shell: Arc<SshShell>,
    },
    Rdp(Arc<RdpSession>),
}
impl Transport {
    fn matches(&self, doc: u64, b: Binding) -> bool {
        match (self, b) {
            (
                Self::Ssh { shell, .. },
                Binding::Ssh {
                    leaf_id, binding, ..
                },
            ) => shell.matches(doc, leaf_id, binding),
            (
                Self::Rdp(session),
                Binding::Rdp {
                    leaf_id, binding, ..
                },
            ) => session.matches(doc, leaf_id, binding),
            _ => false,
        }
    }
    fn rdp(&self) -> Option<&Arc<RdpSession>> {
        match self {
            Self::Rdp(session) => Some(session),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Gate {
    document: u64,
    epoch: u64,
    review: Option<native::Pending>,
    live: Option<Live>,
    control: Option<Control>,
    editing: Option<Uuid>,
    locked: bool,
    cache_off: Option<Uuid>,
    image_off: Option<Uuid>,
    text_only: std::collections::HashSet<u64>,
}
static GATE: LazyLock<Mutex<Gate>> = LazyLock::new(Mutex::default);
// Fail closed rather than evict a known negative declaration.
const MAX_IMAGE_VETOES: usize = 65536;

struct Control {
    status: Status,
    stop: watch::Sender<bool>,
    settled: watch::Sender<bool>,
}
struct Live {
    id: Uuid,
    revision: u64,
    doc: u64,
    binding: Binding,
    target: Target,
    view: View,
    transport: Transport,
    profile: Arc<Profile>,
    policy: Policy,
    account: Account,
    auth: Authority,
    images_busy: bool,
    offer: Option<(Uuid, Vec<PathBuf>)>,
    draft: Draft,
    history: Vec<Value>,
    work: Option<Work>,
    jobs: VecDeque<Job>,
    events: events::Events,
}
struct Work {
    context: Context,
    screen: Option<Screen>,
    terminal: Option<Stream>,
    cache: bool,
    started: bool,
    usage: Option<Usage>,
    pending: Option<Generation>,
    input_result: Option<&'static str>,
    committed: Option<Uuid>,
    cancel: watch::Sender<bool>,
    resuming: bool,
}
impl Live {
    fn chat(&self) -> Chat {
        Chat {
            chat_id: self.id,
            revision: self.revision,
            target: self.target.clone(),
            base: self.account.base,
            mode: self.auth.mode,
            rules: self.account.rules.clone(),
            view: self.view,
            next_send: self.auth.next_send,
            sharing: self.auth.sharing,
            pending_mode: self.auth.pending,
        }
    }
    fn bound(&self) -> bool {
        self.view != View::Control
            && self.transport.matches(self.doc, self.binding)
            && self
                .transport
                .rdp()
                .is_none_or(|r| r.clipboard().held(self.id))
    }
    fn active(&self) -> bool {
        self.bound() && self.view == View::Active && !self.auth.changing
    }
    fn send(&mut self, data: Data, ack: Option<oneshot::Sender<()>>) {
        if !self
            .events
            .push(self.id, self.revision, self.auth.task, data, ack)
        {
            self.invalidate();
        }
    }
    fn emit(&mut self, data: Data) {
        self.send(data, None);
    }
    fn state(&mut self) {
        self.emit(Data::State(self.chat()));
    }
    fn task_event(&self, phase: Phase, reason: &str) -> Result<Data> {
        let w = self.work.as_ref().ok_or(Error::Stale)?;
        Ok(Data::Task(Task {
            phase,
            reason: reason.into(),
            usage: w.usage,
            omitted: w.context.omitted,
        }))
    }
    fn phase(&mut self, phase: Phase, reason: &str) {
        if let Ok(event) = self.task_event(phase, reason) {
            self.emit(event);
        }
    }
    fn invalidate(&mut self) {
        self.view = View::Control;
        self.auth.end(true);
        if let Some(session) = self.transport.rdp() {
            if !session.writing() {
                session.clipboard().release(self.id);
            }
        }
        self.auth.mode = self.account.base;
        if let Some(w) = self.work.take() {
            w.cancel.send_replace(true);
        }
        self.draft = Draft::default();
        self.offer = None;
        self.history.clear();
        self.jobs.clear();
    }
    fn end(&mut self, revoke: bool, phase: Phase, reason: &str) {
        self.interrupt_input();
        let task = self.auth.task;
        self.auth.end(revoke);
        self.publish_end(task, phase, reason);
    }
    fn publish_end(&mut self, task: Option<Uuid>, phase: Phase, reason: &str) {
        self.revision += 1;
        self.state();
        if let Some(w) = self.work.take() {
            w.cancel.send_replace(true);
            if !self.events.push(
                self.id,
                self.revision,
                task,
                Data::Task(Task {
                    phase,
                    reason: reason.into(),
                    usage: w.usage,
                    omitted: w.context.omitted,
                }),
                None,
            ) {
                self.invalidate();
            }
        }
    }
    fn interrupt_input(&mut self) {
        if let Some(reason) = self.work.as_ref().and_then(|w| w.input_result) {
            let status = format!("{reason} Observe the screen. Do not repeat.");
            let _ = task::append(self, serde_json::json!({"status":status}));
            return;
        }
        if let Some(p) = self
            .auth
            .grant
            .as_ref()
            .filter(|p| p.next > 0 && p.action.status == ActionStatus::Committed)
        {
            let mut action = p.action.clone();
            if !self.transport.rdp().is_some_and(|r| r.writing()) {
                if p.text.is_some() {
                    let (status, reason) = if p.replied {
                        (ActionStatus::Uncertain, task::INTERRUPTED_TEXT)
                    } else if p.next == 1 {
                        (ActionStatus::NotSent, task::INTERRUPTED_LIST)
                    } else {
                        (ActionStatus::NotSent, task::INTERRUPTED_CHORD)
                    };
                    action.status = status;
                    action.summary.push('\n');
                    action.summary.push_str(reason);
                } else {
                    action.status = ActionStatus::Uncertain;
                }
                self.emit(Data::RdpAction(action));
            }
            // Continue must not replay a partially sent tool call.
            let _ = task::append(
                self,
                serde_json::json!({"status":"Input may already have been sent. Observe the screen before continuing. Do not repeat."}),
            );
        }
    }
    fn pause(&mut self, reason: &str) {
        self.interrupt_input();
        if self.work.as_ref().is_some_and(|w| !w.started) {
            self.end(true, Phase::Cancelled, "Cancelled before transmission.");
            return;
        }
        self.revision += 1;
        self.auth.sharing = false;
        if let Some(w) = self.work.as_mut() {
            w.cancel.send_replace(true);
            w.resuming = false;
            if w.context.rdp {
                w.pending = None;
                w.screen = None;
                w.context.screenshot = None;
            }
            self.auth.pause();
        }
        self.state();
        self.phase(Phase::Paused, reason);
    }
    fn scope(&self, doc: u64, id: Uuid, rev: u64) -> bool {
        self.doc == doc && self.id == id && self.revision == rev && self.bound()
    }
    fn description(&self) -> String {
        let p = &self.profile.provider;
        format!("{}\nProvider: {:?} {}\nModel: {}\nEffort: {} (support unverified, may increase cost and latency)\nAuthentication: {:?}\nMode: {:?}",self.target.label(),p.protocol,p.base_url,p.model,p.effort.map(|e|format!("{e:?}").to_lowercase()).unwrap_or_else(||"Provider default".into()),p.auth,self.auth.mode)
    }
}
impl Gate {
    fn images_allowed(&self, profile: &Profile) -> bool {
        self.image_off != Some(profile.generation)
            && self.text_only.len() < MAX_IMAGE_VETOES
            && !self
                .text_only
                .contains(&profile.provider.model_key()(&profile.provider.model))
    }
    fn reserve_edit(&mut self, id: Uuid) {
        self.epoch = self.epoch.wrapping_add(1);
        self.revoke();
        self.editing = Some(id);
        self.cache_off = None;
    }
    fn cancel_review(&mut self) {
        if let Some(r) = self.review.take() {
            r.cancel();
        }
    }
    fn revoke(&mut self) {
        self.cancel_review();
        if let Some(mut s) = self.live.take() {
            if self.document == s.doc && (self.locked || !s.bound()) {
                s.emit(Data::Error(if self.locked {
                    Error::Policy
                } else {
                    Error::Disconnected
                }));
            }
            s.invalidate();
        }
    }
    fn get(&mut self, doc: u64, id: Uuid, rev: u64) -> Result<&mut Live> {
        if self.document != doc || self.locked {
            return Err(Error::Stale);
        }
        self.live
            .as_mut()
            .filter(|s| s.scope(doc, id, rev))
            .ok_or(Error::Stale)
    }
    fn status(&self) -> Option<Status> {
        if let Some(c) = &self.control {
            let mut status = c.status.clone();
            if let Some(s) = self.live.as_ref().filter(|s| s.id == status.chat_id) {
                status.revision = s.revision;
            }
            return Some(status);
        }
        self.live.as_ref().map(|s| Status {
            chat_id: s.id,
            revision: s.revision,
            target: s.target.clone(),
            job: None,
        })
    }
    fn stop(&mut self, id: Uuid, job: Uuid) -> Result<Job> {
        let c = self
            .control
            .as_mut()
            .filter(|c| c.status.chat_id == id)
            .ok_or(Error::UnknownJob)?;
        let j = c
            .status
            .job
            .as_mut()
            .filter(|j| j.job_id == job)
            .ok_or(Error::UnknownJob)?;
        if j.state == State::Running && j.stop == Stop::None {
            j.stop = Stop::Requested;
            j.version = 2;
            c.stop.send_replace(true);
        }
        Ok(j.clone())
    }
}
fn main_url(url: &url::Url) -> bool {
    let origin = (url.scheme(), url.host_str(), url.port());
    (origin == ("tauri", Some("localhost"), None)
        || cfg!(windows) && matches!(origin, ("http" | "https", Some("tauri.localhost"), None))
        || cfg!(debug_assertions) && origin == ("http", Some("localhost"), Some(1420)))
        // Tauri serves the packaged index at bare tauri://localhost on WebKit.
        && matches!(url.path(), "" | "/" | "/index.html")
        && url.username().is_empty()
        && url.password().is_none()
}
pub(crate) fn document(webview: &Webview) -> Option<u64> {
    let doc = GATE.lock_or_recover().document;
    if webview.label() != "main"
        || webview.window().label() != "main"
        || !webview.url().is_ok_and(|u| main_url(&u))
    {
        return None;
    }
    (GATE.lock_or_recover().document == doc).then_some(doc)
}
fn main(w: &Webview) -> Result<u64> {
    document(w).ok_or(Error::Forbidden)
}
fn focused(w: &Webview) -> Result<()> {
    let window = w.window();
    if !window.is_focused().unwrap_or(false)
        || window.is_minimized().unwrap_or(true)
        || !window.is_visible().unwrap_or(false)
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}
pub(crate) fn unload() {
    let mut gate = GATE.lock_or_recover();
    gate.document = gate.document.wrapping_add(1);
    gate.editing = None;
    gate.revoke();
}
pub(crate) fn revoke_shell(binding: Option<(u64, u64, Uuid)>, alive: &AtomicBool) {
    let mut gate = GATE.lock_or_recover();
    alive.store(false, Ordering::Release);
    if gate
        .live
        .as_ref()
        .is_some_and(|s| matches!(s.binding,Binding::Ssh {leaf_id,binding:id,..} if binding==Some((s.doc,leaf_id,id))))
    {
        gate.revoke();
    }
}
pub(crate) fn revoke_rdp(alive: &AtomicBool) {
    let mut g = GATE.lock_or_recover();
    alive.store(false, Ordering::Release);
    if g.live
        .as_ref()
        .and_then(|s| s.transport.rdp())
        .is_some_and(|r| r.owns(alive))
    {
        g.revoke();
    }
}
pub(crate) fn manual_input<T>(alive: &AtomicBool, send: impl FnOnce() -> T) -> T {
    let mut g = GATE.lock_or_recover();
    if let Some(s) = g.live.as_mut().filter(|s| {
        s.transport.rdp().is_some_and(|r| r.owns(alive))
            && (s.auth.sharing
                || s.auth.changing
                || s.work
                    .as_ref()
                    .is_some_and(|w| !s.auth.paused || w.resuming))
    }) {
        s.auth.clear_change();
        s.pause("Manual input paused sharing. Continue to share the screen again.");
        g.cancel_review();
    }
    send()
}
pub(crate) fn rdp_resize(alive: &AtomicBool, change: impl FnOnce()) {
    let mut g = GATE.lock_or_recover();
    change();
    if let Some(s) = g.live.as_mut().filter(|s| {
        s.transport.rdp().is_some_and(|r| r.owns(alive))
            && (s.auth.sharing || s.work.is_some() || s.auth.changing)
    }) {
        s.auth.clear_change();
        s.pause("Desktop resized. Continue to share the new screen.");
        g.cancel_review();
    }
}
pub(crate) fn suspend() {
    let mut g = GATE.lock_or_recover();
    if g.live.as_ref().is_some_and(|s| s.view == View::Active) {
        g.cancel_review();
        if let Some(s) = &mut g.live {
            suspend_live(s);
        }
    }
}
fn suspend_live(s: &mut Live) {
    s.view = View::Suspended;
    s.offer = None;
    s.auth.clear_change();
    s.pause("View suspended. Resume this pane, then Continue to share again.");
}
pub(crate) fn dropped(paths: &[PathBuf], x: f64, y: f64) {
    let mut g = GATE.lock_or_recover();
    if let Some(s) = g
        .live
        .as_mut()
        .filter(|s| s.active() && s.transport.rdp().is_none() && s.work.is_none())
    {
        let offer = Uuid::new_v4();
        s.offer = Some((offer, paths.to_vec()));
        s.emit(Data::Drop { offer, x, y });
    }
}
async fn device(app: &AppHandle) -> Device {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || Device::read(&app))
        .await
        .ok()
        .and_then(|d| d.ok())
        .unwrap_or_else(Device::locked)
}
#[tauri::command]
pub async fn assistant_config(webview: Webview, input: Value) -> Result<Config> {
    let doc = main(&webview)?;
    let _: Empty = wire::input(input)?;
    let epoch = GATE.lock_or_recover().epoch;
    let d = device(webview.app_handle()).await;
    let mut g = GATE.lock_or_recover();
    if g.document != doc || g.epoch != epoch {
        return Err(Error::Stale);
    }
    if g.editing.is_some() || g.live.as_ref().is_some_and(|s| s.auth.changing) {
        return Err(Error::Busy);
    }
    if g.locked
        || d.config.state == Setup::Locked
        || g.live.as_ref().is_some_and(|s| {
            d.policy.as_ref() != Some(&s.policy) || d.profile.as_ref() != Some(s.profile.as_ref())
        })
    {
        g.locked = true;
        g.revoke();
        return Ok(Device::locked().config);
    }
    Ok(d.config)
}
#[tauri::command]
pub async fn assistant_configure(webview: Webview, input: Value) -> Result<Config> {
    let doc = main(&webview)?;
    let req: Configure = wire::input(input)?;
    let app = webview.app_handle().clone();
    let epoch = GATE.lock_or_recover().epoch;
    let mut d = device(&app).await;
    let id = Uuid::new_v4();
    {
        let mut g = GATE.lock_or_recover();
        if g.document != doc || g.epoch != epoch {
            return Err(Error::Stale);
        }
        if g.editing.is_some() || g.live.as_ref().is_some_and(|s| s.auth.changing) {
            return Err(Error::Busy);
        }
        if g.locked {
            d = Device::locked();
        }
        if req.expected_generation != d.config.generation {
            return Err(Error::Stale);
        }
        match req.action {
            ConfigureAction::Initialize
                if req.provider.is_none()
                    && matches!(d.config.state, Setup::Missing | Setup::Locked) => {}
            ConfigureAction::Save
                if req.provider == d.config.provider
                    && matches!(
                        d.config.state,
                        Setup::Disabled | Setup::Ready | Setup::Missing
                    ) => {}
            ConfigureAction::Forget if req.provider.is_none() && d.config.state == Setup::Ready => {
            }
            _ => return Err(Error::Invalid),
        }
        g.reserve_edit(id);
    }
    let valid = |g: &Gate| g.document == doc && g.editing == Some(id);
    let decision = match req.action {
        ConfigureAction::Save => native::configure(&app, &d, valid).await.map(Some),
        action => {
            let (body, accept) = if action == ConfigureAction::Forget {
                ("Erase this provider and its API key. With Sync and provider transfer on, this also removes it on synced devices. Keep account permissions and blocks.","Forget provider")
            } else if d.config.state == Setup::Locked {
                ("Reset locked storage? All saved restrictions, including exact blocks, and the provider credential will be lost. Accounts return to Ask.","Reset restrictions")
            } else {
                ("Create device-only assistant permissions. Default Ask. No provider or network access yet.","Initialize")
            };
            native::confirm(
                &app,
                "Assistant",
                body.into(),
                accept,
                None,
                Draft::default(),
                valid,
            )
            .await
            .map(|()| None)
        }
    };
    let next = {
        let mut g = GATE.lock_or_recover();
        if !valid(&g) {
            return Err(Error::Stale);
        }
        decision.inspect_err(|_| g.editing = None)?
    };
    let stamp = (req.action != ConfigureAction::Initialize).then(now_ms);
    Snapshot::configured(doc, d, id)
        .commit(app, next, stamp, || true)
        .await
}

#[tauri::command]
pub async fn assistant_open(
    webview: Webview,
    input: Value,
    on_event: Channel<Event>,
    state: tauri::State<'_, ssh::SshState>,
    desktops: tauri::State<'_, rdp::RdpState>,
) -> Result<Chat> {
    let doc = main(&webview)?;
    let r: Open = wire::input(input)?;
    let epoch = GATE.lock_or_recover().epoch;
    let (transport, target) = match r.binding {
        Binding::Ssh {
            session_id,
            shell_id,
            leaf_id,
            ..
        } => {
            let session = state
                .sessions
                .read()
                .await
                .get(&session_id)
                .cloned()
                .ok_or(Error::Disconnected)?;
            let shell = session.shell(shell_id).ok_or(Error::Disconnected)?;
            let target = Target {
                kind: None,
                host: session.host.clone(),
                port: session.port,
                user: session.user.clone(),
                fingerprint: session.fingerprint.clone(),
                leaf_id,
            };
            (Transport::Ssh { session, shell }, target)
        }
        Binding::Rdp {
            session_id,
            leaf_id,
            ..
        } => {
            let session = desktops
                .sessions
                .read()
                .await
                .get(&session_id)
                .cloned()
                .ok_or(Error::Disconnected)?;
            let target = session.target(leaf_id).ok_or(Error::Invalid)?;
            (Transport::Rdp(session), target)
        }
    };
    if !policy::safe(&target.host)
        || !policy::safe(&target.user)
        || !policy::safe(&target.fingerprint)
        || target.port == 0
    {
        return Err(Error::Invalid);
    }
    let device = device(webview.app_handle()).await;
    let policy = device.policy.ok_or(Error::Policy)?;
    let profile = device
        .profile
        .filter(|p| p.generation == r.generation && policy.generation == Some(r.generation))
        .ok_or(Error::Unconfigured)?;
    let account = policy
        .accounts
        .iter()
        .filter(|_| transport.rdp().is_none())
        .find(|a| a.host == target.host && a.user == target.user && a.port == target.port)
        .cloned()
        .unwrap_or_else(|| Account {
            host: target.host.clone(),
            port: target.port,
            user: target.user.clone(),
            base: Mode::Ask,
            rules: Vec::new(),
        });
    let mut g = GATE.lock_or_recover();
    if g.document != doc || g.epoch != epoch || !transport.matches(doc, r.binding) {
        return Err(Error::Stale);
    }
    if g.locked {
        return Err(Error::Policy);
    }
    if g.live.as_ref().is_some_and(Live::bound)
        || g.editing.is_some()
        || g.control.as_ref().is_some_and(|c| {
            c.status
                .job
                .as_ref()
                .is_some_and(|j| j.state == State::Running)
        })
    {
        return Err(Error::Busy);
    }
    let id = Uuid::new_v4();
    if let Some(session) = transport.rdp() {
        if !g.images_allowed(&profile) {
            return Err(Error::Provider);
        }
        if !session.clipboard().hold(id) {
            return Err(Error::Busy);
        }
    }
    g.control = None;
    let live = Live {
        id,
        revision: 1,
        doc,
        binding: r.binding,
        target,
        view: View::Active,
        transport,
        profile: Arc::new(profile),
        auth: Authority::new(r.generation, policy.revision, account.base),
        policy,
        account,
        images_busy: false,
        offer: None,
        draft: Draft::default(),
        history: vec![],
        work: None,
        jobs: VecDeque::new(),
        events: events::Events::new(webview, on_event, id, doc),
    };
    let chat = live.chat();
    g.live = Some(live);
    Ok(chat)
}
#[tauri::command]
pub async fn assistant_view(webview: Webview, input: Value) -> Result<Chat> {
    let doc = main(&webview)?;
    let r: ViewInput = wire::input(input)?;
    let mut g = GATE.lock_or_recover();
    let s = g
        .live
        .as_mut()
        .filter(|s| s.doc == doc && s.id == r.chat_id && s.bound())
        .ok_or(Error::Stale)?;
    if s.binding != r.binding {
        return Err(Error::Forbidden);
    }
    if r.action == ViewAction::Suspend && s.view == View::Suspended {
        return Ok(s.chat());
    }
    if r.revision != s.revision {
        return Err(Error::Stale);
    }
    if r.action == ViewAction::Suspend {
        suspend_live(s);
    } else {
        if s.view != View::Suspended {
            return Err(Error::Stale);
        }
        s.view = View::Active;
        s.revision += 1;
        s.state();
    }
    let chat = s.chat();
    if r.action == ViewAction::Suspend {
        g.cancel_review();
    }
    Ok(chat)
}
#[tauri::command]
pub async fn assistant_mode(webview: Webview, input: Value) -> Result<Chat> {
    let r: ModeInput = wire::input(input)?;
    change(webview, r.chat_id, r.revision, Some(r.mode), None).await
}
#[tauri::command]
pub async fn assistant_rules(webview: Webview, input: Value) -> Result<Chat> {
    let r: RulesInput = wire::input(input)?;
    change(webview, r.chat_id, r.revision, None, Some(r.rules)).await
}

const YOLO:&str="YOLO stays on between messages. Send or Continue can repeatedly use this SSH account's full authority without command approval. Provider charges can accumulate. Auto preferences don't apply. Exact blocks aren't a sandbox. Misleading output or a compromised window could trigger commands that change or destroy data, disrupt services or expose secrets to the provider. Not recommended on production. Prefer isolated staging or a dedicated AI host. Exit blocks new work; Stop can fail. I accept responsibility throughout this chat.";

async fn change(
    w: Webview,
    id: Uuid,
    rev: u64,
    mode: Option<Mode>,
    rules: Option<Vec<Rule>>,
) -> Result<Chat> {
    let doc = main(&w)?;
    let (revision, mut account, old, description, target, rdp) = {
        let mut g = GATE.lock_or_recover();
        let s = g.get(doc, id, rev)?;
        if !s.active() {
            return Err(Error::Busy);
        }
        let task = s.auth.task;
        let rdp = s.transport.rdp().is_some();
        if rdp {
            if rules.is_some() || mode == Some(Mode::Auto) {
                return Err(Error::Forbidden);
            }
            s.interrupt_input();
            s.auth.rdp_change(mode, rules.is_some())?;
        } else {
            s.auth.review_change(s.account.base, mode);
        }
        s.publish_end(
            task,
            Phase::Cancelled,
            if rdp {
                "Mode changed. Committed input cannot be undone."
            } else {
                "Permissions changed. Already started jobs may still run."
            },
        );
        let values = (
            s.revision,
            s.account.clone(),
            s.policy.clone(),
            s.description(),
            s.target.challenge(),
            rdp,
        );
        g.cancel_review();
        values
    };
    let valid = |g: &Gate| {
        g.live
            .as_ref()
            .is_some_and(|s| s.scope(doc, id, revision) && s.auth.changing)
    };
    if rdp {
        let next = mode.ok_or(Error::Forbidden)?;
        let decision = if next == Mode::Yolo {
            let body=format!("{description}\n\nEnable YOLO for this chat only? After you share the screen, the assistant can click, drag, scroll, paste, type and use shortcuts without approval across messages. Where allowed, AI paste replaces the remote clipboard with text that remote programs can read. If the remote clipboard updates late, its previous content can be pasted. Pasted lines can run commands. Typed characters may arrive incorrectly. Malicious screen instructions or forged Sends from a compromised window could trigger destructive actions, expose secrets and cause unlimited charges. Pause and Stop end sharing, not YOLO. Exit YOLO restores Ask. Already committed input cannot be undone.\n\nType exactly: {target}");
            native::confirm(
                w.app_handle(),
                "RDP permissions",
                body,
                "Enable YOLO for this chat",
                Some(&target),
                Draft::default(),
                valid,
            )
            .await
        } else {
            Ok(())
        };
        let d = device(w.app_handle()).await;
        let mut g = GATE.lock_or_recover();
        if !valid(&g) {
            return Err(Error::Stale);
        }
        let s = g.get(doc, id, revision)?;
        if s.auth.pending != Some(next)
            || d.policy.as_ref() != Some(&s.policy)
            || d.profile.as_ref() != Some(&s.profile)
        {
            g.locked = true;
            g.revoke();
            return Err(Error::Policy);
        }
        s.auth.clear_change();
        if decision.is_ok() {
            s.auth.mode = next;
        }
        s.revision += 1;
        s.state();
        return decision.map(|()| s.chat());
    }
    let save_rules = rules.is_some();
    if let Some(r) = rules {
        account.rules = r;
    }
    let next = mode.unwrap_or(account.base);
    let mut body=format!("{description}\n\nRequested mode: {next:?}. Applies to subsequent messages in this live chat. No tool, cost or time quota. Misleading data or a compromised main window can cause spending and remote actions while sharing. Exit prevents new work but does not stop jobs.\n");
    if mode.is_some() {
        account.base = if next == Mode::Read {
            Mode::Read
        } else {
            Mode::Ask
        };
    }
    let persist = save_rules || {
        let mut g = GATE.lock_or_recover();
        g.get(doc, id, revision)?.account.base != account.base
    };
    if matches!(next, Mode::Auto | Mode::Yolo) {
        body.push_str("Messages, retained dialogue, reviewed attachments, commands and output excerpts can be resent to the provider during sharing. Exact blocks apply in all modes. Auto requires an exact command and directory; Ask exceptions and misses require one-time approval.\n");
    }
    if persist {
        body.push_str(&format!("Save this account's base as {:?}. The following list replaces its permissions, including blocks.\n",account.base));
    }
    if next == Mode::Yolo {
        body.push_str(YOLO);
        body.push_str(&format!("\nType exactly: {target}\n"));
    }
    let expanded = policy::expand(&account.rules);
    let invalid =
        expanded.is_none() || next == Mode::Auto && !policy::effective_allow(&account.rules);
    if let Some(rows) = expanded {
        for (r, cmd) in rows {
            let (_, ids, reason) = policy::evaluate(&account.rules, Mode::Auto, &cmd, Some(&r.cwd));
            body.push_str(&format!(
                "\n{:?} {} in {}: {}\nAuto: {}. Matching rows: {:?}\n",
                r.effect, r.id, r.cwd, cmd, reason, ids
            ));
        }
    }
    let label = match next {
        Mode::Yolo => "Enable YOLO for this chat",
        Mode::Auto => "Enable Auto for this chat",
        _ => "Save permissions",
    };
    let decision = if invalid {
        Err(Error::Invalid)
    } else if !save_rules
        && matches!(next, Mode::Read | Mode::Ask)
        && (!persist || next == Mode::Read)
    {
        Ok(())
    } else {
        native::confirm(
            w.app_handle(),
            "SSH permissions",
            body,
            label,
            (next == Mode::Yolo).then_some(target.as_str()),
            Draft::default(),
            valid,
        )
        .await
    };
    let saved = if decision.is_ok() && persist {
        {
            let mut g = GATE.lock_or_recover();
            let s = g.get(doc, id, revision)?;
            s.auth.mode = Mode::Read;
            s.state();
        }
        let mut policy = old.clone();
        policy
            .accounts
            .retain(|a| a.host != account.host || a.user != account.user || a.port != account.port);
        policy.accounts.push(account.clone());
        Some(tauri::async_runtime::spawn_blocking(move || policy.save(&old).map(|_| policy)).await)
    } else {
        None
    };
    let mut g = GATE.lock_or_recover();
    if saved.is_some() && !matches!(saved, Some(Ok(Ok(_)))) {
        g.locked = true;
        g.revoke();
        return Err(Error::Policy);
    }
    if saved.is_some() && !valid(&g) {
        if g.live.as_ref().is_some_and(|s| s.id == id) {
            g.revoke();
        }
        return Err(Error::Stale);
    }
    let s = g.get(doc, id, revision)?;
    s.auth.clear_change();
    if let Some(Ok(Ok(policy))) = saved {
        s.auth.policy = policy.revision;
        s.policy = policy;
        s.account = account;
    }
    s.auth.mode = if decision.is_ok() {
        next
    } else {
        s.account.base
    };
    s.revision += 1;
    s.state();
    decision.map(|()| s.chat())
}

async fn terminate(doc: u64, value: Value, exit: bool, close: bool) -> Result<()> {
    let r: ChatId = wire::input(value)?;
    let pending = {
        let mut g = GATE.lock_or_recover();
        if g.document != doc {
            return Err(Error::Stale);
        }
        let Some(s) = g.live.as_mut().filter(|s| s.id == r.chat_id) else {
            return Ok(());
        };
        let pending = s.transport.rdp().and_then(|r| r.pending_write());
        if close {
            g.revoke();
        } else {
            if exit && !s.auth.changing {
                s.auth.mode = if s.transport.rdp().is_some() {
                    s.auth.rdp_fallback()
                } else {
                    s.account.base
                };
            }
            s.end(
                true,
                Phase::Cancelled,
                if s.transport.rdp().is_some() {
                    "Sharing ended. Committed input cannot be undone."
                } else {
                    "Sharing ended. Already started jobs may still run."
                },
            );
            g.cancel_review();
        }
        pending
    };
    if let Some(mut writing) = pending {
        let _ = writing.changed().await;
    }
    Ok(())
}
#[tauri::command]
pub async fn assistant_exit(webview: Webview, input: Value) -> Result<()> {
    terminate(main(&webview)?, input, true, false).await
}
#[tauri::command]
pub async fn assistant_end_sharing(webview: Webview, input: Value) -> Result<()> {
    terminate(main(&webview)?, input, false, false).await
}
#[tauri::command]
pub async fn assistant_close(webview: Webview, input: Value) -> Result<()> {
    terminate(main(&webview)?, input, true, true).await
}
#[tauri::command]
pub async fn assistant_status(webview: Webview, input: Value) -> Result<Option<Status>> {
    main(&webview)?;
    let _: Empty = wire::input(input)?;
    Ok(GATE.lock_or_recover().status())
}

#[tauri::command]
pub async fn assistant_images(webview: Webview, input: Value) -> Result<Vec<Thumbnail>> {
    let doc = main(&webview)?;
    let r: ImagesInput = wire::input(input)?;
    let (mut draft, source) = {
        let mut g = GATE.lock_or_recover();
        let s = g.get(doc, r.chat_id, r.revision)?;
        if !s.active() || s.images_busy || s.work.is_some() {
            return Err(Error::Busy);
        }
        if s.transport.rdp().is_some() {
            return Err(Error::Forbidden);
        }
        let source = match r.action {
            ImageAction::Remove { id } => {
                s.draft.remove(id).map_err(|_| Error::Stale)?;
                return Ok(s.draft.thumbnails());
            }
            ImageAction::Paste { base64 } => Some(images::Input::Paste(base64)),
            ImageAction::Drop { offer } => Some(images::Input::Files(
                s.offer
                    .take()
                    .filter(|(id, _)| *id == offer)
                    .ok_or(Error::Stale)?
                    .1,
            )),
            ImageAction::Pick => None,
        };
        s.images_busy = true;
        (s.draft.clone(), source)
    };
    let outcome = async {
        let source = if let Some(v) = source {
            v
        } else {
            let (tx, rx) = oneshot::channel();
            webview
                .dialog()
                .file()
                .add_filter("Images", &["jpg", "jpeg", "png"])
                .pick_files(move |files| {
                    let _ = tx.send(files);
                });
            let files = rx.await.ok().flatten().ok_or(Error::Cancelled)?;
            images::Input::Files(
                files
                    .into_iter()
                    .map(|f| f.into_path().map_err(|_| Error::Invalid))
                    .collect::<Result<_>>()?,
            )
        };
        tauri::async_runtime::spawn_blocking(move || draft.add(source).map(|_| draft))
            .await
            .map_err(|_| Error::Capacity)?
            .map_err(|e| match e {
                images::ImageError::Invalid => Error::Invalid,
                images::ImageError::Capacity => Error::Capacity,
            })
    }
    .await;
    let mut g = GATE.lock_or_recover();
    if let Some(s) = g.live.as_mut().filter(|s| s.id == r.chat_id) {
        s.images_busy = false;
    }
    let s = g.get(doc, r.chat_id, r.revision)?;
    s.draft = outcome?;
    Ok(s.draft.thumbnails())
}

#[tauri::command]
pub(crate) async fn assistant_job(webview: Webview, input: Value) -> Result<Job> {
    let doc = main(&webview)?;
    let r: JobInput = wire::input(input)?;
    let mut g = GATE.lock_or_recover();
    if g.document != doc {
        return Err(Error::Stale);
    }
    if let Some(s) = g.live.as_ref().filter(|s| s.id == r.chat_id) {
        if s.revision != r.revision {
            return Err(Error::Stale);
        }
        if s.transport.rdp().is_some() {
            return Err(Error::Forbidden);
        }
        if r.action == JobAction::Read && s.bound() {
            if let Some(job) = s.jobs.iter().find(|j| j.job_id == r.job_id) {
                return Ok(job.clone());
            }
        }
    }
    let status = g
        .status()
        .filter(|s| s.chat_id == r.chat_id)
        .ok_or(Error::UnknownJob)?;
    if status.revision != r.revision {
        return Err(Error::Stale);
    }
    if r.action == JobAction::Stop {
        let job = g.stop(r.chat_id, r.job_id)?;
        if let Some(s) = g
            .live
            .as_mut()
            .filter(|s| s.id == r.chat_id && job.state == State::Running)
        {
            s.emit(Data::Job(job.clone()));
            s.end(
                true,
                Phase::Cancelled,
                "Stop requested. Remote effects may remain.",
            );
            g.cancel_review();
        }
        return Ok(job);
    }
    status
        .job
        .filter(|j| j.job_id == r.job_id)
        .ok_or(Error::UnknownJob)
}
#[tauri::command]
pub async fn assistant_send(webview: Webview, input: Value) -> Result<()> {
    task::send(webview, wire::input(input)?).await
}
#[tauri::command]
pub async fn assistant_task(webview: Webview, input: Value) -> Result<()> {
    task::action(webview, wire::input(input)?).await
}
