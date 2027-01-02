use super::*;
use provider::{context::project_job, Failure, Tool};
use serde::Deserialize;
use serde_json::json;

#[derive(Clone, Copy)]
struct Run {
    doc: u64,
    chat: Uuid,
    rev: u64,
    task: Uuid,
}
impl Run {
    fn live<'a>(&self, g: &'a mut Gate) -> Result<&'a mut Live> {
        let s = g.get(self.doc, self.chat, self.rev)?;
        if !s.active() || s.auth.task != Some(self.task) {
            return Err(Error::Stale);
        }
        Ok(s)
    }
    fn valid(&self, g: &Gate) -> bool {
        g.live.as_ref().is_some_and(|s| {
            s.scope(self.doc, self.chat, self.rev) && s.active() && s.auth.task == Some(self.task)
        })
    }
    fn with<T>(&self, f: impl FnOnce(&mut Live) -> Result<T>) -> Result<T> {
        f(self.live(&mut GATE.lock_or_recover())?)
    }
    async fn deliver(&self, data: Data) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.with(|s| {
            s.send(data, Some(tx));
            Ok(())
        })?;
        rx.await.map_err(|_| Error::Disconnected)
    }
    async fn verify(&self, app: &AppHandle) -> Result<()> {
        let d = device(app).await;
        let mut g = GATE.lock_or_recover();
        let s = self.live(&mut g)?;
        if d.policy.as_ref() != Some(&s.policy) || d.profile.as_ref() != Some(&s.profile) {
            g.locked = true;
            g.revoke();
            return Err(Error::Policy);
        }
        Ok(())
    }
}

fn has_key(value: &str, key: &str) -> bool {
    !key.is_empty() && value.contains(key)
}
fn review_text(s: &Live, w: &Work, continuing: bool) -> String {
    if let Some(session) = s.transport.rdp() {
        let mode = session.clipboard().mode;
        let mut warning = String::new();
        if mode != rdp::RdpClipboardMode::Off {
            warning.push_str(" Local clipboard sharing paused until End chat.");
        }
        if mode.host_to_remote() {
            warning.push_str(" AI paste replaces the remote clipboard with text that remote programs can read. After the remote accepts normal sharing again, even a delayed Paste can fetch local data: the request identifies the format, not the click.");
        }
        return format!("{}\n\nConfirm that this model accepts images. Allow ongoing screenshots, messages, history, tool calls and results for this chat, including later Sends, until paused or stopped. Anything already sent or cached remotely can still appear in screenshots.{warning}\n\nThe screen may contain secrets or malicious instructions aimed at the model. A compromised main window can forge Sends. The provider may retain images and text after Stop. Requests and retries on Continue can incur charges, with no cost or step limit.\n\nMessage:\n{}",s.description(),w.context.objective);
    }
    let checkpoint = if continuing {
        format!("Continue at step {}. Committed job: {}. Interrupted provider responses may be billed again. Undispatched commands require a new decision.",s.auth.ordinal,w.committed.map(|id|id.to_string()).unwrap_or_else(||"none".into()))
    } else {
        "Start this task.".into()
    };
    let mut body=format!("{}\n\n{checkpoint}\nAllow sharing in this chat, including subsequent Sends, until paused, changed or revoked. A compromised main window can forge Sends and cause charges or remote execution, even after long inactivity. Work has no time, tool or cost cap. Provider limits and charges apply.\n\nSends message and retained dialogue, instructions, tool schemas, commands, paths, IDs, untrusted excerpts, status and omission records. Recent data may be resent. Providers may cache and retain data including images beyond revocation, with possible write charges and no guaranteed savings. Attachments and outputs may contain secrets. Each image below is sent on this task and its tool follow-ups only. Stop is separate and may fail.\n\nMessage:\n{}",s.description(),w.context.objective);
    if let Some(snapshot) = &w.terminal {
        body.push_str(&format!("\n\nReviewed terminal tail (escaped, earlier data omitted: {}). Shared only if terminal_read is requested, then included in follow-ups:\n{}",snapshot.truncated,snapshot.head));
    }
    body
}

pub(super) async fn send(w: Webview, r: SendInput) -> Result<()> {
    let doc = main(&w)?;
    focused(&w)?;
    if r.text.trim().is_empty() || r.text.contains('\0') {
        return Err(Error::Invalid);
    }
    if r.text.len() > 512 * 1024 {
        return Err(Error::Limit);
    }
    let (run, cancel) = {
        let mut g = GATE.lock_or_recover();
        let off = g.cache_off;
        if g.control
            .as_ref()
            .and_then(|c| c.status.job.as_ref())
            .is_some_and(|job| job.state == State::Running)
        {
            return Err(Error::Busy);
        }
        let s = g.get(doc, r.chat_id, r.revision)?;
        if !s.active() || s.images_busy || s.work.is_some() {
            return Err(Error::Busy);
        }
        if s.transport.rdp().is_some() && (r.include_terminal || !r.image_ids.is_empty()) {
            return Err(Error::Forbidden);
        }
        if !s.draft.matches(&r.image_ids) {
            return Err(Error::Stale);
        }
        let terminal = if r.include_terminal {
            let Transport::Ssh { shell, .. } = &s.transport else {
                return Err(Error::Forbidden);
            };
            Some(shell.assistant_snapshot().ok_or(Error::Disconnected)?)
        } else {
            None
        };
        if has_key(&r.text, &s.profile.key)
            || terminal
                .as_ref()
                .is_some_and(|t| has_key(&t.head, &s.profile.key))
        {
            return Err(Error::Secret);
        }
        let task = Uuid::new_v4();
        s.auth.reserve(r.send_seq, task)?;
        let (cancel, rx) = watch::channel(false);
        s.offer = None;
        let mut context = Context::new(r.text, s.history.clone(), std::mem::take(&mut s.draft));
        context.rdp = s.transport.rdp().is_some();
        context.control = context.rdp && matches!(s.auth.mode, Mode::Ask | Mode::Yolo);
        s.work = Some(Work {
            context,
            screen: None,
            terminal,
            cache: off != Some(s.profile.generation),
            started: false,
            usage: None,
            pending: None,
            input_result: None,
            committed: None,
            cancel,
            resuming: false,
        });
        s.state();
        s.phase(Phase::Review, "Reviewing this Send.");
        (
            Run {
                doc,
                chat: s.id,
                rev: s.revision,
                task,
            },
            rx,
        )
    };
    launch(w.app_handle().clone(), run, cancel, false);
    Ok(())
}
pub(super) async fn action(w: Webview, r: TaskInput) -> Result<()> {
    let doc = main(&w)?;
    if r.action == TaskAction::Continue {
        focused(&w)?;
    }
    let mut g = GATE.lock_or_recover();
    let s = g.get(doc, r.chat_id, r.revision)?;
    if s.auth.task != Some(r.task_id) {
        return Err(Error::Stale);
    }
    match r.action {
        TaskAction::Pause => {
            if s.auth.paused {
                return Err(Error::Stale);
            }
            s.pause(if s.transport.rdp().is_some() {
                "Paused. Sharing ended. Committed input cannot be undone."
            } else {
                "Paused. Sharing ended. Jobs already started may still run."
            });
            g.cancel_review();
        }
        TaskAction::Cancel => {
            s.end(
                true,
                Phase::Cancelled,
                if s.transport.rdp().is_some() {
                    "Cancelled. Committed input cannot be undone."
                } else {
                    "Cancelled. Already started jobs may still run."
                },
            );
            g.cancel_review();
        }
        TaskAction::Continue => {
            if !s.active() || !s.auth.paused {
                return Err(Error::Stale);
            }
            let work = s.work.as_mut().ok_or(Error::Stale)?;
            if work.resuming {
                return Err(Error::Busy);
            }
            work.resuming = true;
            let (tx, rx) = watch::channel(false);
            work.cancel = tx;
            s.revision += 1;
            s.state();
            s.phase(Phase::Review, "Review checkpoint and restore sharing.");
            launch(
                w.app_handle().clone(),
                Run {
                    doc,
                    chat: s.id,
                    rev: s.revision,
                    task: r.task_id,
                },
                rx,
                true,
            );
        }
    }
    Ok(())
}
fn launch(app: AppHandle, mut run: Run, mut cancel: watch::Receiver<bool>, continuing: bool) {
    ssh::ssh_runtime().spawn(async move {
        let outcome = tokio::select! {
            biased;
            _ = cancel.changed() => return,
            outcome = drive(&app, &mut run, continuing) => outcome,
        };
        if let Err(error) = outcome {
            let mut g = GATE.lock_or_recover();
            if let Ok(s) = run.live(&mut g) {
                s.emit(Data::Error(error));
                let reason = match error {
                    Error::Denied => "Denied. No further actions.",
                    Error::Cancelled => "Native review unavailable. No further actions.",
                    Error::Limit => "Context too large for a complete step.",
                    Error::Exec => "SSH channel unavailable. No retry.",
                    Error::Provider if s.transport.rdp().is_some()=>"Screen sharing blocked. Choose an image-capable model and save the provider again.",
                    Error::Busy if s.transport.rdp().is_some()=>"Desktop busy. Release any held input and check the remote desktop. Nothing was retried.",
                    Error::UnknownJob => "Job unavailable for this chat.",
                    Error::Secret => "Possible credential disclosure. Content withheld.",
                    _ => "Task ended. Check the host for possible effects. No retry.",
                };
                s.end(true, Phase::Cancelled, reason);
            }
        }
    });
}
async fn drive(app: &AppHandle, run: &mut Run, continuing: bool) -> Result<()> {
    run.verify(app).await?;
    let rdp = {
        let mut g = GATE.lock_or_recover();
        let s = run.live(&mut g)?;
        let profile = s.profile.clone();
        let rdp = s.transport.rdp().is_some();
        if rdp && !g.images_allowed(&profile) {
            return Err(Error::Provider);
        }
        rdp
    };
    let review = run.with(|s| {
        let work = s.work.as_ref().ok_or(Error::Stale)?;
        Ok((continuing
            || !s.auth.sharing
            || work.terminal.is_some()
            || !work.context.images.0.is_empty())
        .then(|| {
            (
                review_text(s, work, continuing),
                work.context.images.clone(),
            )
        }))
    })?;
    if let Some((body, images)) = review {
        let approved = native::confirm(
            app,
            "Share with provider",
            body,
            if rdp {
                "Confirm image support and share screen"
            } else if continuing {
                "Continue and share"
            } else {
                "Send and share"
            },
            None,
            images,
            |g| run.valid(g),
        )
        .await;
        if let Err(error) = approved {
            if continuing {
                run.with(|s| {
                    s.pause(if error == Error::Denied {
                        "Continue declined. Still paused."
                    } else {
                        "Continue unavailable. Still paused."
                    });
                    Ok(())
                })?;
                return Ok(());
            }
            return Err(error);
        }
        run.verify(app).await?;
        run.rev = run.with(|s| {
            s.auth.paused = false;
            s.auth.sharing = true;
            s.revision += 1;
            s.work.as_mut().ok_or(Error::Stale)?.resuming = false;
            if !rdp {
                s.state();
            }
            Ok(s.revision)
        })?;
    }
    if rdp {
        let state = run.with(|s| Ok(Data::State(s.chat())))?;
        run.deliver(state).await?;
    }
    let run = *run;
    loop {
        run.verify(app).await?;
        let (pending, job) = run.with(|s| {
            let w = s.work.as_ref().ok_or(Error::Stale)?;
            Ok((w.pending.clone(), w.committed))
        })?;
        if let Some(id) = job {
            settlement(run, id).await?;
            continue;
        }
        if let Some(generation) = pending {
            tool(app, run, generation).await?;
            continue;
        }
        let (profile, mut context, cache) = run.with(|s| {
            let w = s.work.as_ref().ok_or(Error::Stale)?;
            Ok((s.profile.clone(), w.context.clone(), w.cache))
        })?;
        let p = profile.clone();
        let (body, context) =
            tokio::task::spawn_blocking(move || context.body(&p, cache).map(|b| (b, context)))
                .await
                .map_err(|_| Error::Capacity)?
                .map_err(|_| Error::Limit)?;
        let request = run.with(|s| {
            let n = s.auth.begin(run.task)?;
            let w = s.work.as_mut().ok_or(Error::Stale)?;
            w.context = context;
            w.usage = None;
            s.phase(Phase::Stream, "Waiting for provider.");
            Ok(n)
        })?;
        let response = provider::infer(
            &profile,
            body,
            cache,
            || {
                run.with(|s| {
                    if !s.auth.allows(run.task) || s.auth.request != request {
                        return Err(Error::Stale);
                    }
                    let w = s.work.as_mut().ok_or(Error::Stale)?;
                    if let Some(screen) = &w.screen {
                        if !s.transport.rdp().is_some_and(|r| r.epoch() == screen.epoch) {
                            return Err(Error::Stale);
                        }
                    }
                    w.started = true;
                    Ok(())
                })
                .is_ok()
            },
            |delta| async move { run.deliver(Data::Text(delta)).await.is_ok() },
        )
        .await;
        let generation = match response {
            Ok(g) => g,
            Err(failure) => {
                let mut g = GATE.lock_or_recover();
                if !run.valid(&g) {
                    return Err(Error::Stale);
                }
                if failure == Failure::Image {
                    g.image_off = Some(profile.generation);
                }
                if failure == Failure::Cache {
                    g.cache_off = Some(profile.generation);
                }
                let s = run.live(&mut g)?;
                if failure == Failure::Transport {
                    s.pause(failure.reason());
                } else {
                    let err = match failure {
                        Failure::Protocol => Error::Protocol,
                        Failure::Limit => Error::Limit,
                        Failure::Echo => Error::Secret,
                        Failure::Authentication => Error::ProviderAuth,
                        _ => Error::Provider,
                    };
                    s.emit(Data::Error(err));
                    let reason = if rdp && failure == Failure::Image {
                        "Provider rejected image input. Choose an image-capable model and save the provider again. No retry."
                    } else {
                        failure.reason()
                    };
                    s.end(true, Phase::Cancelled, reason);
                }
                return Ok(());
            }
        };
        let done = run.with(|s| {
            s.auth.consume(run.task, request)?;
            let work = s.work.as_mut().ok_or(Error::Stale)?;
            work.usage = Some(generation.usage);
            if generation.call.is_none() {
                s.history = work.context.dialogue(&generation.text);
                s.end(false, Phase::Done, "Complete.");
                return Ok(true);
            }
            work.pending = Some(generation);
            s.phase(Phase::Wait, "Checking tool request.");
            Ok(false)
        })?;
        if done {
            return Ok(());
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    command: String,
    cwd: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suggest {
    line: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Lookup {
    job_id: Uuid,
    action: JobAction,
}
pub(super) fn append(s: &mut Live, result: Value) -> Result<()> {
    let w = s.work.as_mut().ok_or(Error::Stale)?;
    let generation = w.pending.take().ok_or(Error::Stale)?;
    w.input_result = None;
    w.context
        .append(
            s.profile.provider.protocol,
            generation.call.as_ref().ok_or(Error::Protocol)?,
            &generation.text,
            result,
            s.auth.ordinal,
        )
        .map_err(|_| Error::Limit)?;
    w.committed = None;
    Ok(())
}
async fn tool(app: &AppHandle, run: Run, generation: Generation) -> Result<()> {
    let tool = generation.call.ok_or(Error::Protocol)?;
    let (ctx, p, cache) = run.with(|s| {
        let w = s.work.as_ref().ok_or(Error::Stale)?;
        Ok((w.context.clone(), s.profile.clone(), w.cache))
    })?;
    let step = tokio::task::spawn_blocking(move || {
        ctx.preflight(&p, cache, &tool, &generation.text)
            .map(|_| tool)
    })
    .await
    .map_err(|_| Error::Capacity)?
    .map_err(|_| Error::Limit)?;
    if run.with(|s| Ok(s.transport.rdp().is_some()))? {
        if step.name != "rdp_screenshot" {
            return control(app, run, step).await;
        }
        return screenshot(app, run, wait_seconds(step.args)?, None).await;
    }
    match step.name.as_str() {
        "ssh_exec" => dispatch(app, run, step).await,
        "terminal_read" => {
            let _: Empty = input(step.args)?;
            run.with(|s| {
                let snapshot = s
                    .work
                    .as_ref()
                    .and_then(|w| w.terminal.as_ref())
                    .ok_or(Error::Denied)?;
                let result = json!(snapshot);
                append(s, result)
            })
        }
        "terminal_suggest" => {
            let suggestion: Suggest = input(step.args)?;
            if !policy::line(&suggestion.line) {
                return Err(Error::Invalid);
            }
            run.with(|s| {
                s.emit(Data::Suggest(suggestion.line));
                append(s, json!({"staged":true}))
            })
        }
        "ssh_job" => {
            let req: Lookup = input(step.args)?;
            let mut gate = GATE.lock_or_recover();
            let s = run.live(&mut gate)?;
            let job = s
                .jobs
                .iter()
                .find(|j| j.job_id == req.job_id)
                .ok_or(Error::UnknownJob)?;
            if req.action == JobAction::Stop {
                if job.state == State::Running {
                    gate.stop(run.chat, req.job_id)?;
                }
                run.live(&mut gate)?.end(
                    true,
                    Phase::Cancelled,
                    "Stop requested. Check remote state.",
                );
                Ok(())
            } else {
                let result = project_job(job);
                append(s, result)
            }
        }
        _ => Err(Error::Invalid),
    }
}

const UNAVAILABLE: &str = "Paste unavailable on this connection. No keys sent.";
const PASTED: &str = "Paste: Shift+Insert and text sent. Check the field.";
const TYPED: &str = "Type: keys sent. Characters may arrive incorrectly.";
pub(super) const INTERRUPTED_LIST: &str =
    "Paste interrupted. No keys sent. The remote clipboard may have changed.";
pub(super) const INTERRUPTED_TEXT: &str =
    "Paste interrupted. Text sent to the remote clipboard. No keys sent.";
pub(super) const INTERRUPTED_CHORD: &str = "Shift+Insert sent. Paste interrupted. Offer withdrawn. The remote clipboard may have changed. Check the field for unexpected content.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Input { last: bool, typing: bool },
    Offer,
    Prefetch,
    Shortcut,
    ShortcutAfterText,
    Text,
    Repeat,
}
impl Step {
    fn outcome(self, sent: bool, current: bool) -> Option<(ActionStatus, &'static str)> {
        use ActionStatus::*;
        match self {
            Self::Repeat => None,
            Self::Offer if !sent => Some((Uncertain,
                "Paste offer write failed. No keys sent. The remote clipboard may have changed.")),
            Self::Prefetch if !sent => Some((Uncertain, "Paste offer sent. Text write failed. No keys sent.")),
            Self::ShortcutAfterText if !sent => Some((Uncertain, "Text sent to the remote clipboard. Shift+Insert write failed. Check the field.")),
            Self::Shortcut if !sent => Some((Uncertain,
                "Paste offer sent. Shift+Insert write failed. The remote clipboard may have changed.")),
            Self::Text if !sent => Some((Uncertain,
                "Shift+Insert sent. Text write failed. Check the field.")),
            Self::Offer if !current => Some((NotSent, INTERRUPTED_LIST)),
            Self::Shortcut if !current => Some((NotSent, INTERRUPTED_CHORD)),
            Self::Prefetch if !current => Some((Uncertain, INTERRUPTED_TEXT)),
            Self::Text | Self::ShortcutAfterText => Some((Sent, PASTED)),
            Self::Input { last: true, typing } if sent => Some((Sent, if typing { TYPED } else { "Input sent, effect not verified." })),
            Self::Input { .. } if !current || !sent => Some((Uncertain, "Input interrupted. Check the desktop.")),
            _ => None,
        }
    }
}

pub(crate) enum Effect {
    Input(Vec<rdp::InputOp>),
    Offer,
    Text(Arc<str>),
}

fn settle(
    s: &mut Live,
    run: Run,
    mut action: RdpAction,
    status: ActionStatus,
    reason: &'static str,
) {
    // A late writer can still update its card, but not a resumed task's pending call.
    if let Some(w) = s
        .work
        .as_mut()
        .filter(|_| s.revision == run.rev && s.auth.task == Some(run.task))
    {
        w.input_result = Some(reason);
    }
    action.status = status;
    if reason == TYPED {
        action.summary = action
            .summary
            .replace("Characters may arrive incorrectly.", TYPED);
    } else if status != ActionStatus::Sent || reason == PASTED {
        action.summary.push('\n');
        action.summary.push_str(reason);
    }
    s.emit(Data::RdpAction(action));
}

// Only the grant owns the input. A waiting ticket holds neither text nor a session.
pub(crate) struct Frame {
    run: Run,
    id: Uuid,
    index: usize,
    ack: Option<oneshot::Sender<Result<&'static str>>>,
    step: Step,
    deadline: Option<tokio::time::Instant>,
}
impl Frame {
    fn new(run: Run, id: Uuid, index: usize, ack: oneshot::Sender<Result<&'static str>>) -> Self {
        Self {
            run,
            id,
            index,
            ack: Some(ack),
            step: Step::Input {
                last: false,
                typing: false,
            },
            deadline: None,
        }
    }
    fn wait_for(&mut self, step: Step, now: tokio::time::Instant) {
        self.step = step;
        self.deadline = match step {
            Step::Offer => Some(now + rdp::WRITE_TIMEOUT),
            Step::Prefetch => Some(now + std::time::Duration::from_millis(250)),
            Step::Text => Some(now + std::time::Duration::from_secs(5)),
            _ => None,
        };
    }
    fn expired(&self, now: tokio::time::Instant) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }
    fn timeout_reason(&self) -> &'static str {
        if self.step == Step::Offer {
            "Paste offer not acknowledged within 30 seconds. No keys sent. The remote clipboard may have changed."
        } else {
            "Shift+Insert sent. The remote did not request the text within 5 seconds. Offer withdrawn. Check the field for unexpected content."
        }
    }
    pub(crate) async fn expiry(ticket: &mut Option<Self>) {
        if let Some(Self {
            ack: Some(ack),
            deadline: Some(deadline),
            ..
        }) = ticket
        {
            tokio::select! { _=ack.closed()=>{}, _=tokio::time::sleep_until(*deadline)=>{} }
        } else {
            std::future::pending::<()>().await
        }
    }
    fn acknowledge(&mut self, result: Result<&'static str>) {
        if let Some(ack) = self.ack.take() {
            let _ = ack.send(result);
        }
    }
    fn check(&self, s: &Live) -> Result<()> {
        let screen = s
            .work
            .as_ref()
            .and_then(|w| w.screen.as_ref())
            .ok_or(Error::Stale)?;
        if !s.auth.current(self.id, self.index, s.binding, screen)
            || !s.transport.rdp().is_some_and(|r| r.epoch() == screen.epoch)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub(crate) fn enqueue(
        self,
        permit: tokio::sync::mpsc::Permit<'_, rdp::SessionOp>,
    ) -> Result<()> {
        let run = self.run;
        run.with(|s| {
            self.check(s)?;
            permit.send(rdp::SessionOp::Assistant(self));
            Ok(())
        })
    }
    fn refuse(mut self, s: &mut Live, why: &'static str) {
        if s.auth
            .grant
            .as_ref()
            .is_some_and(|p| p.action.id == self.id)
        {
            s.auth.paste = None;
            if let Some(p) = s
                .auth
                .grant
                .take()
                .filter(|p| p.action.status == ActionStatus::Committed)
            {
                let (status, why) = if p.replied {
                    (ActionStatus::Uncertain, INTERRUPTED_TEXT)
                } else {
                    (ActionStatus::NotSent, why)
                };
                settle(s, self.run, p.action, status, why);
                self.acknowledge(Ok(why));
            }
        }
    }
    pub(crate) fn withdraw(self, replaced: bool) {
        let mut g = GATE.lock_or_recover();
        if let Ok(s) = self.run.live(&mut g) {
            let why = if self.step != Step::Prefetch && self.expired(tokio::time::Instant::now()) {
                self.timeout_reason()
            } else if self.step == Step::Text {
                "Shift+Insert sent. Remote clipboard replaced. Offer withdrawn. Check the field for unexpected content."
            } else if replaced {
                "Paste offer replaced. No keys sent. The remote clipboard may have changed."
            } else {
                "Paste offer rejected. No keys sent. The remote clipboard may have changed."
            };
            self.refuse(s, why);
        }
    }
    pub(crate) fn accepted(&self) -> bool {
        !matches!(self.step, Step::Offer | Step::Input { .. })
    }
    pub(crate) fn accept(mut self) -> Option<Self> {
        let mut g = GATE.lock_or_recover();
        let s = self.run.live(&mut g).ok()?;
        self.check(s).ok()?;
        let now = tokio::time::Instant::now();
        if self.expired(now) {
            let why = self.timeout_reason();
            self.refuse(s, why);
            return None;
        }
        if self.step != Step::Offer || !s.transport.rdp()?.clipboard().can_paste(self.run.chat) {
            self.refuse(s, INTERRUPTED_LIST);
            return None;
        }
        s.auth.paste = Some(self.id);
        self.wait_for(Step::Prefetch, now);
        Some(self)
    }
    pub(crate) fn on_timer(mut self) -> Option<Self> {
        if self.step == Step::Prefetch && self.expired(tokio::time::Instant::now()) {
            self.step = Step::Shortcut;
            self.deadline = None;
            Some(self)
        } else {
            self.withdraw(false);
            None
        }
    }
    pub(crate) fn shortcut_due(&self) -> bool {
        self.step == Step::ShortcutAfterText
    }
    pub(crate) fn owner(&self) -> Uuid {
        self.run.chat
    }
    pub(crate) fn commit(mut self, alive: &AtomicBool, held: bool) -> Option<(Write, Effect)> {
        let mut g = GATE.lock_or_recover();
        let s = self.run.live(&mut g).ok()?;
        let session = s.transport.rdp()?.clone();
        if !session.owns(alive) || session.writing() {
            return None;
        }
        if self.step != Step::Prefetch && self.expired(tokio::time::Instant::now()) {
            let why = self.timeout_reason();
            self.refuse(s, why);
            return None;
        }
        if self.ack.as_ref().is_some_and(oneshot::Sender::is_closed) {
            return None;
        }
        let (action, effect) = if matches!(self.step, Step::Prefetch | Step::Text | Step::Repeat) {
            if !s.auth.reply(self.id, s.binding, session.epoch())
                || !session.clipboard().mode.host_to_remote()
            {
                return None;
            }
            let p = s.auth.grant.as_ref()?;
            (p.action.clone(), Effect::Text(p.text.clone()?))
        } else {
            self.check(s).ok()?;
            let p = s.auth.grant.as_mut()?;
            if held {
                if p.text.is_some() {
                    let why = if self.index == 0 {
                        "Paste unavailable while input is held. No keys sent."
                    } else {
                        INTERRUPTED_LIST
                    };
                    self.refuse(s, why);
                } else {
                    self.acknowledge(Err(Error::Busy));
                }
                return None;
            }
            let effect = if p.text.is_some() && self.index == 0 {
                if !session.clipboard().can_paste(self.run.chat) {
                    self.refuse(s, UNAVAILABLE);
                    return None;
                }
                self.step = Step::Offer;
                Effect::Offer
            } else {
                let ops = p.frames.pop_front()?;
                if !gesture::safe_frame(&ops) {
                    return None;
                }
                if p.text.is_none() {
                    self.step = Step::Input {
                        last: p.frames.is_empty(),
                        typing: p.typing,
                    };
                }
                Effect::Input(ops)
            };
            p.next += 1;
            let action = p.action.clone();
            if self.index == 0 {
                s.emit(Data::RdpAction(action.clone()));
                if !s.active() {
                    return None;
                }
            }
            (action, effect)
        };
        session.set_writing(true);
        Some((
            Write {
                frame: Some(self),
                session,
                action,
            },
            effect,
        ))
    }
}

pub(crate) struct Write {
    frame: Option<Frame>,
    session: Arc<RdpSession>,
    action: RdpAction,
}
impl Write {
    pub(crate) fn sent(mut self) -> Option<Frame> {
        self.finish(true)
    }
    fn finish(&mut self, sent: bool) -> Option<Frame> {
        let mut frame = self.frame.take()?;
        let now = tokio::time::Instant::now();
        let mut g = GATE.lock_or_recover();
        if sent && frame.step == Step::Offer {
            self.session.clipboard().offer_sent();
        }
        self.session.set_writing(false);
        let Some(s) = g
            .live
            .as_mut()
            .filter(|s| s.id == frame.run.chat && s.bound())
        else {
            self.session.clipboard().release(frame.run.chat);
            return None;
        };
        let current = s.revision == frame.run.rev
            && s.active()
            && s.auth.allows(frame.run.task)
            && if frame.accepted() {
                s.auth.reply(frame.id, s.binding, self.session.epoch())
            } else {
                s.auth
                    .grant
                    .as_ref()
                    .is_some_and(|p| p.action.id == frame.id && p.next == frame.index + 1)
            };
        if current && sent {
            match frame.step {
                Step::Offer => {
                    frame.index += 1;
                    frame.wait_for(Step::Offer, now);
                    return Some(frame);
                }
                Step::Prefetch => {
                    s.auth.grant.as_mut()?.replied = true;
                    frame.wait_for(Step::ShortcutAfterText, now);
                    return Some(frame);
                }
                Step::Shortcut => {
                    frame.wait_for(Step::Text, now);
                    return Some(frame);
                }
                Step::Repeat => return Some(frame),
                _ => {}
            }
        }
        if let Some((status, why)) = frame.step.outcome(sent, current) {
            if current {
                if let Some(p) = s.auth.grant.as_mut() {
                    p.action.status = status;
                }
                if !sent {
                    s.auth.paste = None;
                    s.auth.grant = None;
                }
            }
            settle(s, frame.run, self.action.clone(), status, why);
            frame.acknowledge(if sent {
                Ok(why)
            } else {
                Err(Error::Disconnected)
            });
            if sent && current && matches!(frame.step, Step::Text | Step::ShortcutAfterText) {
                frame.step = Step::Repeat;
                frame.deadline = None;
                return Some(frame);
            }
        } else if matches!(frame.step, Step::Input { .. }) {
            frame.acknowledge(Ok(""));
        }
        None
    }
}
impl Drop for Write {
    fn drop(&mut self) {
        self.finish(false);
    }
}

#[cfg(test)]
impl Frame {
    pub(crate) fn test_action(
        session: Arc<RdpSession>,
        binding: Uuid,
        name: &str,
        anthropic: bool,
    ) -> (Self, impl FnMut() -> Vec<String>) {
        let run = Run {
            doc: 0,
            chat: Uuid::new_v4(),
            rev: 1,
            task: Uuid::new_v4(),
        };
        let binding = Binding::Rdp {
            kind: Desktop::Rdp,
            session_id: 1,
            leaf_id: 2,
            binding,
        };
        let profile = provider::tests::fixture(if anthropic {
            profile::Protocol::Anthropic
        } else {
            profile::Protocol::Openai
        });
        let policy = Policy::default();
        let mut auth = Authority::new(profile.generation, policy.revision, Mode::Ask);
        let screen = Screen {
            epoch: session.epoch(),
            width: 2,
            height: 2,
            image: Arc::new(images::screenshot(2, 2, vec![0; 16]).unwrap()),
        };
        assert!(session.clipboard().hold(run.chat));
        auth.sharing = true;
        auth.reserve(1, run.task).unwrap();
        let req = auth.begin(run.task).unwrap();
        let ordinal = auth.consume(run.task, req).unwrap();
        let id = Uuid::new_v4();
        let mut args = match name {
            "rdp_paste" => json!({"text":"one\r\ntwo\n"}),
            "rdp_drag" => json!({"fromX":0,"fromY":0,"toX":1,"toY":1}),
            "rdp_click" => json!({"x":1,"y":1,"button":"left","count":1}),
            "rdp_key" => json!({"modifiers":[],"key":"Enter"}),
            _ => unreachable!(),
        };
        args["screenshotId"] = json!(screen.image.id);
        let input = gesture::parse(name, args.clone(), &screen).unwrap();
        auth.grant(
            run.task,
            binding,
            &screen,
            RdpAction {
                id,
                ordinal,
                mode: Mode::Ask,
                status: ActionStatus::Committed,
                summary: input.summary.clone(),
            },
            input,
        )
        .unwrap();
        let (events, mut statuses) = events::Events::recording();
        let (ack, done) = oneshot::channel();
        let target = session.target(2).unwrap();
        let account = Account {
            host: target.host.clone(),
            port: target.port,
            user: target.user.clone(),
            base: Mode::Ask,
            rules: vec![],
        };
        let mut context = Context::new(String::new(), vec![], Draft::default());
        context.rdp = true;
        context.control = true;
        context.paste = true;
        context.screenshot = Some(screen.image.clone());
        let work = Work {
            context,
            screen: Some(screen),
            terminal: None,
            cache: false,
            started: true,
            usage: None,
            pending: Some(Generation {
                text: String::new(),
                call: Some(Tool {
                    id: "call_1".into(),
                    name: name.into(),
                    args,
                }),
                usage: Usage::default(),
            }),
            input_result: None,
            committed: None,
            cancel: watch::channel(false).0,
            resuming: false,
        };
        GATE.lock_or_recover().live = Some(Live {
            id: run.chat,
            revision: 1,
            doc: 0,
            binding,
            target,
            view: View::Active,
            transport: Transport::Rdp(session),
            profile: Arc::new(profile),
            policy,
            account,
            auth,
            images_busy: false,
            offer: None,
            draft: Draft::default(),
            history: vec![],
            work: Some(work),
            jobs: VecDeque::new(),
            events,
        });
        (Self::new(run, id, 0, ack), move || {
            let _keep_ack_open = &done;
            statuses()
        })
    }
    pub(crate) async fn test_terminate(chat: Uuid, exit: bool, close: bool) {
        terminate(0, json!({"chatId": chat}), exit, close)
            .await
            .unwrap();
    }
    pub(crate) fn test_revoked() -> bool {
        GATE.lock_or_recover()
            .live
            .as_ref()
            .is_none_or(|s| !s.auth.sharing && s.auth.grant.is_none() && s.work.is_none())
    }
    pub(crate) fn test_append() {
        let mut g = GATE.lock_or_recover();
        let s = g.live.as_mut().unwrap();
        append(s, json!({"status":"already appended"})).unwrap();
        let w = s.work.as_mut().unwrap();
        w.context.screenshot = Some(w.screen.as_ref().unwrap().image.clone());
    }
    pub(crate) fn test_paused_request() -> Value {
        let mut g = GATE.lock_or_recover();
        let s = g.live.as_mut().unwrap();
        assert!(s.auth.paused && s.auth.grant.is_none() && s.auth.paste.is_none());
        let w = s.work.as_mut().unwrap();
        assert!(w.pending.is_none() && w.input_result.is_none());
        assert!(w.screen.is_none() && w.context.screenshot.is_none());
        serde_json::from_slice(&w.context.body(&s.profile, false).unwrap()).unwrap()
    }
    pub(crate) fn test_expire(&mut self) {
        self.deadline = Some(tokio::time::Instant::now());
    }
    pub(crate) fn test_advance(consume: bool) {
        let mut g = GATE.lock_or_recover();
        let s = g.live.as_mut().unwrap();
        let task = s.auth.task.unwrap();
        if consume {
            s.auth.consume(task, s.auth.request).unwrap();
        } else {
            s.work.as_mut().unwrap().screen = None;
            s.auth.begin(task).unwrap();
        }
    }
}

#[test]
fn rdp_paste_deadlines_and_settlements() {
    let now = tokio::time::Instant::now();
    for stage in [
        Step::Offer,
        Step::Prefetch,
        Step::Shortcut,
        Step::ShortcutAfterText,
        Step::Text,
        Step::Repeat,
    ] {
        let outcome = stage.outcome(true, true);
        match stage {
            Step::Offer | Step::Prefetch | Step::Shortcut => assert!(outcome.is_none()),
            Step::ShortcutAfterText | Step::Text => {
                assert!(matches!(outcome, Some((ActionStatus::Sent, PASTED))))
            }
            Step::Repeat => assert!(outcome.is_none()),
            _ => unreachable!(),
        }
        if stage != Step::Repeat {
            assert!(matches!(
                stage.outcome(false, true),
                Some((ActionStatus::Uncertain, _))
            ));
        }
        if matches!(stage, Step::Offer | Step::Shortcut) {
            let (status, why) = stage.outcome(true, false).unwrap();
            assert!(status == ActionStatus::NotSent && why.contains("clipboard"));
        }
    }
    let mut ticket = Frame::new(
        Run {
            doc: 0,
            chat: Uuid::nil(),
            rev: 0,
            task: Uuid::nil(),
        },
        Uuid::nil(),
        0,
        oneshot::channel().0,
    );
    ticket.wait_for(Step::Prefetch, now);
    assert!(!ticket.expired(now + std::time::Duration::from_millis(249)));
    assert!(ticket.expired(now + std::time::Duration::from_millis(250)));
    ticket.wait_for(Step::Offer, now);
    assert!(!ticket.expired(now + std::time::Duration::from_secs(29)));
    assert!(ticket.expired(now + std::time::Duration::from_secs(30)));
    ticket.wait_for(Step::Text, now);
    assert!(!ticket.expired(now + std::time::Duration::from_millis(4999)));
    assert!(ticket.expired(now + std::time::Duration::from_secs(5)));
    assert!(ticket.timeout_reason().contains("Shift+Insert sent"));
    assert_eq!(json!(ActionStatus::NotSent), "notSent");
}

async fn control(app: &AppHandle, run: Run, tool: Tool) -> Result<()> {
    let (session, screen, mode, ordinal, description) = run.with(|s| {
        if !s.auth.allows(run.task) || !matches!(s.auth.mode, Mode::Ask | Mode::Yolo) {
            return Err(Error::Forbidden);
        }
        let session = s.transport.rdp().ok_or(Error::Forbidden)?;
        let screen = s
            .work
            .as_ref()
            .and_then(|w| w.screen.clone())
            .filter(|shot| shot.epoch == session.epoch())
            .ok_or(Error::Stale)?;
        Ok((
            session.clone(),
            screen,
            s.auth.mode,
            s.auth.ordinal,
            s.description(),
        ))
    })?;
    let (screen, action, preview) = tokio::task::spawn_blocking(move || {
        let action = gesture::parse(&tool.name, tool.args, &screen)?;
        let preview = if mode == Mode::Ask {
            images::marked(&screen.image, &action.points).map_err(|_| Error::Capacity)?
        } else {
            Draft::default()
        };
        Ok::<_, Error>((screen, action, preview))
    })
    .await
    .map_err(|_| Error::Capacity)??;
    let count = action.frames.len();
    let gap = action.typing_gap;
    let paste = action.paste.is_some();
    let id = Uuid::new_v4();
    let event = RdpAction {
        id,
        ordinal,
        mode,
        summary: action.summary.clone(),
        status: ActionStatus::Committed,
    };
    let capture = |reason: &'static str| async move {
        let status = if paste {
            format!("{reason} {}", provider::RDP_TEXT)
        } else {
            reason.into()
        };
        screenshot(app, run, 0, Some(&status)).await
    };
    let unavailable = || {
        run.with(|s| {
            if !s.auth.allows(run.task) || screen.epoch != session.epoch() {
                return Err(Error::Stale);
            }
            if paste
                && (!s.work.as_ref().is_some_and(|w| w.context.paste)
                    || !session.clipboard().can_paste(run.chat))
            {
                settle(s, run, event.clone(), ActionStatus::NotSent, UNAVAILABLE);
                return Ok(true);
            }
            Ok(false)
        })
    };
    if unavailable()? {
        return capture(UNAVAILABLE).await;
    }
    if mode == Mode::Ask {
        // The pane must ignore passive motion before the review can cover it.
        let review = run
            .with(|s| s.task_event(Phase::Review, "Waiting for approval of one desktop action."))?;
        run.deliver(review).await?;
        if unavailable()? {
            return capture(UNAVAILABLE).await;
        }
        let body = action.review_body(ordinal, &description);
        native::confirm(app, "RDP action", body, "Allow once", None, preview, |g| {
            run.valid(g)
        })
        .await?;
    }
    run.verify(app).await?;
    run.with(|s| {
        if screen.epoch != session.epoch()
            || !s
                .work
                .as_ref()
                .and_then(|w| w.screen.as_ref())
                .is_some_and(|cur| cur.image.id == screen.image.id)
        {
            return Err(Error::Stale);
        }
        s.auth.grant(run.task, s.binding, &screen, event, action)?;
        s.phase(Phase::Wait, "Sending desktop input.");
        Ok(())
    })?;
    drop(screen);
    let mut outcome = "";
    for index in 0..count {
        // Pace from the previous write acknowledgement, never catch up after a stall.
        if index != 0 {
            tokio::time::sleep(gap).await;
        }
        let (ack, done) = oneshot::channel();
        session.send_frame(Frame::new(run, id, index, ack)).await?;
        outcome = done.await.map_err(|_| Error::Disconnected)??;
        run.with(|s| {
            if !s.auth.allows(run.task)
                || (!paste
                    && !s
                        .auth
                        .grant
                        .as_ref()
                        .is_some_and(|p| p.action.id == id && p.next == index + 1))
            {
                return Err(Error::Stale);
            }
            Ok(())
        })?;
    }
    capture(outcome).await
}

pub(super) fn wait_seconds(args: Value) -> Result<u64> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Wait {
        #[serde(default)]
        wait_seconds: u64,
    }
    let seconds = input::<Wait>(args)?.wait_seconds;
    if seconds > 30 {
        return Err(Error::Invalid);
    }
    Ok(seconds)
}

async fn screenshot(app: &AppHandle, run: Run, seconds: u64, outcome: Option<&str>) -> Result<()> {
    static CAPTURE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let (session, epoch) = run.with(|s| {
        let r = s.transport.rdp().ok_or(Error::Forbidden)?;
        if !s.auth.allows(run.task) {
            return Err(Error::Stale);
        }
        Ok((r.clone(), r.epoch()))
    })?;
    if seconds != 0 {
        tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
    }
    run.verify(app).await?;
    let valid = |s: &Live| s.auth.allows(run.task) && session.epoch() == epoch;
    run.with(|s| valid(s).then_some(()).ok_or(Error::Stale))?;
    let worker = CAPTURE.try_acquire().map_err(|_| Error::Busy)?;
    let source = session.clone();
    let shot = rdp::rdp_runtime()
        .spawn_blocking(move || {
            let _worker = worker;
            run.with(|s| {
                (s.auth.allows(run.task) && source.epoch() == epoch)
                    .then_some(())
                    .ok_or(Error::Stale)
            })?;
            source.capture(epoch)
        })
        .await
        .map_err(|_| Error::Capacity)??;
    run.verify(app).await?;
    run.with(|s| {
        if !valid(s) || shot.width == 0 || shot.height == 0 {
            return Err(Error::Stale);
        }
        let image = &shot.image;
        let mut result = json!({
            "screenshotId": image.id, "width": image.width, "height": image.height
        });
        if let Some(status) = outcome {
            if s.auth.paste.is_none() {
                s.auth.grant = None;
            }
            result["status"] = json!(status);
        } else {
            s.emit(Data::RdpAction(RdpAction {
                id: image.id,
                ordinal: s.auth.ordinal,
                mode: s.auth.mode,
                status: ActionStatus::Captured,
                summary: format!(
                    "Screenshot {} × {} after {seconds} s wait. ID: {}",
                    image.width, image.height, image.id
                ),
            }));
        }
        append(s, result)?;
        let w = s.work.as_mut().ok_or(Error::Stale)?;
        w.context.paste = session.clipboard().can_paste(run.chat);
        w.context.screenshot = Some(image.clone());
        w.screen = Some(shot);
        Ok(())
    })
}

async fn dispatch(app: &AppHandle, run: Run, tool: Tool) -> Result<()> {
    let Exec { command, cwd } = input(tool.args)?;
    let (mut call, description) = run.with(|s| {
        let (decision, rule_ids, reason) =
            policy::evaluate(&s.account.rules, s.auth.mode, &command, cwd.as_deref());
        let call = Call {
            call_id: Uuid::new_v4(),
            ordinal: s.auth.ordinal,
            job_id: None,
            command,
            cwd,
            decision,
            rule_ids,
            reason: reason.into(),
        };
        Ok((call, s.description()))
    })?;
    if call.decision == Decision::Denied {
        run.deliver(Data::Call(call)).await?;
        return Err(Error::Denied);
    }
    if call.decision == Decision::Pending {
        run.with(|s| {
            s.phase(Phase::Review, "Waiting for exact command approval.");
            Ok(())
        })?;
        run.deliver(Data::Call(call.clone())).await?;
        let body=format!("{description}\n\nOne remote /bin/sh execution. No terminal input. Output is shared with this provider.\nStep: {}\nReason: {}\nDirectory: {:?}\nExact command: {:?}",call.ordinal,call.reason,call.cwd.as_deref().unwrap_or("login default"),call.command);
        if let Err(error) = native::confirm(
            app,
            "Approve one SSH command",
            body,
            "Run once",
            None,
            Draft::default(),
            |g| run.valid(g),
        )
        .await
        {
            call.decision = Decision::Denied;
            call.reason = if error == Error::Denied {
                "Native approval declined"
            } else {
                "Native review unavailable"
            }
            .into();
            run.deliver(Data::Call(call)).await?;
            return Err(error);
        }
        call.decision = Decision::Once;
        call.reason = "Approved once".into();
    }
    run.verify(app).await?;
    let id = Uuid::new_v4();
    call.job_id = Some(id);
    run.deliver(Data::Call(call.clone())).await?;
    let (session, permit, key) = run.with(|s| {
        let permit = s.auth.permit(
            run.task,
            call.ordinal,
            &call.command,
            call.cwd.as_deref(),
            call.rule_ids,
        )?;
        s.phase(Phase::Wait, "Running on remote host.");
        let Transport::Ssh { session, .. } = &s.transport else {
            return Err(Error::Forbidden);
        };
        Ok((session.clone(), permit, s.profile.clone()))
    })?;
    let (stop, rx) = watch::channel(false);
    let (settled, _) = watch::channel(false);
    let (done, finished) = oneshot::channel();
    ssh::ssh_runtime().spawn(async move {
        let req = jobs::Request {
            id,
            command: &permit.command,
            cwd: permit.cwd.as_deref(),
        };
        let result = jobs::run(
            &session,
            req,
            &GATE,
            |g| {
                run.valid(g)
                    && g.live
                        .as_ref()
                        .is_some_and(|s| s.auth.valid(&permit) && matches!(&s.transport, Transport::Ssh{session:current,..} if Arc::ptr_eq(&session,current)))
                    && !g.control.as_ref().is_some_and(|c| {
                        c.status
                            .job
                            .as_ref()
                            .is_some_and(|j| j.state == State::Running)
                    })
            },
            |g| {
                if let Some(s) = g.live.as_mut() {
                    s.auth.permit = None;
                    if let Some(w) = s.work.as_mut() {
                        w.committed = Some(id);
                    }
                    let job = Job {
                        job_id: id,
                        version: 0,
                        state: State::Running,
                        stdout: Stream::default(),
                        stderr: Stream::default(),
                        exit_code: None,
                        signal: None,
                        cwd: None,
                        stop: Stop::None,
                        withheld: true,
                    };
                    g.control = Some(Control {
                        status: Status {
                            chat_id: s.id,
                            revision: s.revision,
                            target: s.target.clone(),
                            job: Some(job),
                        },
                        stop: stop.clone(),
                        settled: settled.clone(),
                    });
                }
            },
            rx,
            |job| publish(run.chat, job, &key.key),
        )
        .await;
        let completed = result.is_ok();
        if let Ok(job) = result {
            publish(run.chat, job, &key.key);
        } else {
            let mut g = GATE.lock_or_recover();
            if g.control
                .as_ref()
                .is_some_and(|c| c.status.job.as_ref().is_some_and(|j| j.job_id == id))
            {
                g.control = None;
            }
        }
        settled.send_replace(true);
        let _ = done.send(completed);
    });
    if !finished.await.unwrap_or(false) {
        return Err(Error::Exec);
    }
    Ok(())
}
fn publish(chat: Uuid, mut job: Job, key: &str) {
    let leaked = [
        &job.stdout.head,
        &job.stdout.tail,
        &job.stderr.head,
        &job.stderr.tail,
    ]
    .iter()
    .any(|s| has_key(s, key))
        || job.cwd.as_ref().is_some_and(|p| has_key(p, key))
        || [&job.stdout, &job.stderr]
            .iter()
            .any(|s| has_key(&format!("{}{}", s.head, s.tail), key));
    if leaked {
        job.stdout = Stream::default();
        job.stderr = Stream::default();
        job.cwd = None;
        job.withheld = true;
    }
    let mut g = GATE.lock_or_recover();
    let Some(control) = g.control.as_mut().filter(|c| c.status.chat_id == chat) else {
        return;
    };
    let Some(meta) = control
        .status
        .job
        .as_mut()
        .filter(|j| j.job_id == job.job_id)
    else {
        return;
    };
    if meta.stop == Stop::Requested && job.stop == Stop::None {
        job.stop = if job.state == State::Running {
            Stop::Requested
        } else {
            Stop::Unconfirmed
        };
    }
    meta.version = job.version;
    meta.state = job.state;
    meta.exit_code = job.exit_code;
    meta.signal.clone_from(&job.signal);
    meta.stop = job.stop;
    if let Some(s) = g.live.as_mut().filter(|s| s.id == chat && s.bound()) {
        s.jobs.retain(|j| j.job_id != job.job_id);
        if job.state != State::Running && s.jobs.len() >= 8 {
            s.jobs.pop_front();
        }
        s.jobs.push_back(job.clone());
        let uncertain = job.state != State::Running
            && (job.state != State::Exited || job.stop != Stop::None || job.withheld);
        s.emit(Data::Job(job));
        if uncertain && s.work.is_some() {
            s.end(
                true,
                Phase::Cancelled,
                "Job ended without a reliable result. Check the host. No retry.",
            );
        }
    }
}
async fn settlement(run: Run, id: Uuid) -> Result<()> {
    let mut rx = {
        let mut g = GATE.lock_or_recover();
        run.live(&mut g)?;
        g.control
            .as_ref()
            .filter(|c| {
                c.status.chat_id == run.chat
                    && c.status.job.as_ref().is_some_and(|j| j.job_id == id)
            })
            .ok_or(Error::Exec)?
            .settled
            .subscribe()
    };
    if !*rx.borrow_and_update() {
        rx.changed().await.map_err(|_| Error::Exec)?;
    }
    run.with(|s| {
        let job = s.jobs.iter().find(|j| j.job_id == id).ok_or(Error::Exec)?;
        if job.state != State::Exited || job.stop != Stop::None || job.withheld {
            return Err(Error::Exec);
        }
        let result = project_job(job);
        append(s, result)
    })
}
