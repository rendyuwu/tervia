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
        if !s.draft.matches(&r.image_ids) {
            return Err(Error::Stale);
        }
        let terminal = if r.include_terminal {
            Some(s.shell.assistant_snapshot().ok_or(Error::Disconnected)?)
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
        s.work = Some(Work {
            context: Context::new(r.text, s.history.clone(), std::mem::take(&mut s.draft)),
            terminal,
            cache: off != Some(s.profile.generation),
            started: false,
            usage: None,
            pending: None,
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
            s.pause("Paused. Sharing ended. Jobs already started may still run.");
            g.cancel_review();
        }
        TaskAction::Cancel => {
            s.end(
                true,
                Phase::Cancelled,
                "Cancelled. Already started jobs may still run.",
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
            if continuing {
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
            s.state();
            Ok(s.revision)
        })?;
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
                    s.work.as_mut().ok_or(Error::Stale)?.started = true;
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
                    s.end(true, Phase::Cancelled, failure.reason());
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
fn append(s: &mut Live, result: Value) -> Result<()> {
    let w = s.work.as_mut().ok_or(Error::Stale)?;
    let generation = w.pending.take().ok_or(Error::Stale)?;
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
        Ok((s.session.clone(), permit, s.profile.clone()))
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
                        .is_some_and(|s| s.auth.valid(&permit) && Arc::ptr_eq(&session, &s.session))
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
