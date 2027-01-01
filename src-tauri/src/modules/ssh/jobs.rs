//! Non-interactive assistant channels. See KNOWN-LIMITS.md for Stop and channel limits.
pub(crate) mod policy;
use super::{shell_quote, SshSession};
use crate::modules::shell::ringbuffer::BoundedRingBuffer;
use russh::{ChannelMsg, Sig};
use serde::Serialize;
use std::{
    future::{poll_fn, Future},
    sync::Mutex,
    task::Poll,
    time::Duration,
};
use tokio::sync::watch;
use uuid::Uuid;

const EDGE: usize = 32 * 1024;

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct Stream {
    pub head: String,
    pub tail: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum State {
    Running,
    Exited,
    Signalled,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Stop {
    None,
    Requested,
    Confirmed,
    Unconfirmed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Job {
    pub job_id: Uuid,
    pub version: u64,
    pub state: State,
    pub stdout: Stream,
    pub stderr: Stream,
    pub exit_code: Option<u32>,
    pub signal: Option<String>,
    pub cwd: Option<String>,
    pub stop: Stop,
    pub withheld: bool,
}

struct Edges {
    head: Vec<u8>,
    tail: BoundedRingBuffer,
}

impl Edges {
    fn new() -> Self {
        Self {
            head: Vec::new(),
            tail: BoundedRingBuffer::new(EDGE),
        }
    }
    fn push(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(EDGE - self.head.len());
        self.head.extend_from_slice(&bytes[..n]);
        self.tail.push(&bytes[n..]);
    }
    fn stream(&self) -> Stream {
        let (tail, _, lost) = self.tail.read_from(0);
        Stream {
            head: String::from_utf8_lossy(&self.head).into_owned(),
            tail: String::from_utf8_lossy(&tail).into_owned(),
            truncated: lost != 0,
        }
    }
}

struct Output {
    nonce: Uuid,
    stdout: Edges,
    stderr: Edges,
    frame: Vec<u8>,
    cwd: Option<String>,
    group: Option<u32>,
    accepted: bool,
    closed: bool,
    failed: bool,
    status: Option<u32>,
    signal: Option<String>,
    ambiguous: bool,
}

impl Output {
    fn new(nonce: Uuid) -> Self {
        Self {
            nonce,
            stdout: Edges::new(),
            stderr: Edges::new(),
            frame: Vec::new(),
            cwd: None,
            group: None,
            accepted: false,
            closed: false,
            failed: false,
            status: None,
            signal: None,
            ambiguous: false,
        }
    }

    fn metadata(&mut self) -> bool {
        let Ok(frame) = std::str::from_utf8(&self.frame[1..]) else {
            return false;
        };
        let Some(data) = frame.strip_prefix(&format!("{}:", self.nonce)) else {
            return false;
        };
        if let Some(path) = data.strip_prefix("cwd:").and_then(|s| s.strip_suffix('\n')) {
            self.cwd = (path.starts_with('/') && !path.chars().any(char::is_control))
                .then(|| path.to_string());
        } else if let Some(group) = data.strip_prefix("group:") {
            self.group = group.parse::<u32>().ok().filter(|n| *n > 1);
        }
        true
    }

    fn stderr(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.frame.is_empty() {
                let n = bytes.iter().position(|b| *b == 0x1e).unwrap_or(bytes.len());
                self.stderr.push(&bytes[..n]);
                bytes = &bytes[n..];
                if bytes.is_empty() {
                    break;
                }
            }
            let b = bytes[0];
            bytes = &bytes[1..];
            if b == 0x1f {
                if !self.metadata() {
                    self.stderr.push(&self.frame);
                    self.stderr.push(&[b]);
                }
                self.frame.clear();
            } else {
                if b == 0x1e || self.frame.len() >= 8192 {
                    self.stderr.push(&self.frame);
                    self.frame.clear();
                }
                if self.frame.is_empty() && b != 0x1e {
                    self.stderr.push(&[b]);
                } else {
                    self.frame.push(b);
                }
            }
        }
    }

    fn accept(&mut self, msg: ChannelMsg) {
        match msg {
            ChannelMsg::Success => self.accepted = true,
            ChannelMsg::Failure => self.failed = true,
            ChannelMsg::Data { data } => self.stdout.push(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => self.stderr(&data),
            ChannelMsg::ExitStatus { exit_status } => {
                self.ambiguous |=
                    self.status.replace(exit_status).is_some() || self.signal.is_some();
            }
            ChannelMsg::ExitSignal { signal_name, .. } => {
                self.ambiguous |= self.status.is_some() || self.signal.is_some();
                self.signal = Some(match signal_name {
                    Sig::Custom(_) => "unknown".into(),
                    sig => format!("{sig:?}"),
                });
            }
            ChannelMsg::Close => self.closed = true,
            _ => (), // EOF does not imply status or close.
        }
    }

    fn snapshot(&self, job_id: Uuid, stop: Stop, settled: bool) -> Job {
        let state = if !settled {
            State::Running
        } else if self.failed && !self.accepted {
            State::Failed
        } else if !self.closed || self.ambiguous || !self.accepted || self.failed {
            State::Unknown
        } else if self.signal.is_some() {
            State::Signalled
        } else if self.status.is_some() {
            State::Exited
        } else {
            State::Unknown
        };
        Job {
            job_id,
            version: if settled { 3 } else { 1 },
            state,
            stdout: self.stdout.stream(),
            stderr: self.stderr.stream(),
            exit_code: self.status.filter(|_| state == State::Exited),
            signal: self.signal.clone().filter(|_| state == State::Signalled),
            cwd: self.cwd.clone(),
            stop: if settled && stop == Stop::Requested {
                Stop::Unconfirmed
            } else {
                stop
            },
            withheld: false,
        }
    }
}

pub(crate) struct Request<'a> {
    pub id: Uuid,
    pub command: &'a str,
    pub cwd: Option<&'a str>,
}

fn script(req: &Request<'_>, nonce: Uuid) -> String {
    // OpenSSH already creates a session leader. Running setsid again could escape its signal group.
    let body = r#"if command -v setsid >/dev/null 2>&1 && [ "$(ps -o pgid=,sid= -p $$ 2>/dev/null | awk '{print $1,$2}' 2>/dev/null)" = "$$ $$" ]; then printf '\036%s:group:%s\037' "$3" "$$" >&2; fi
if [ -n "$2" ]; then cd "$2" || exit 125; fi
trap 'printf "\036%s:cwd:" "$0" >&2; pwd -P >&2; printf "\037" >&2' 0
tervia_cmd=$1; set --; eval "$tervia_cmd""#;
    format!(
        "exec /bin/sh -c {} {nonce} {} {} {nonce}",
        shell_quote(body),
        shell_quote(req.command),
        shell_quote(req.cwd.unwrap_or(""))
    )
}

// russh Channel::exec awaits the bounded sender's reserve, then sends synchronously.
async fn enqueue<G, E>(
    gate: &Mutex<G>,
    send: impl Future<Output = Result<(), E>>,
    valid: impl Fn(&G) -> bool,
    burn: impl Fn(&mut G),
) -> bool {
    tokio::pin!(send);
    poll_fn(|cx| {
        let Ok(mut state) = gate.lock() else {
            return Poll::Ready(false);
        };
        if !valid(&state) {
            return Poll::Ready(false);
        }
        let result = std::task::ready!(send.as_mut().poll(cx));
        burn(&mut state);
        Poll::Ready(result.is_ok())
    })
    .await
}

async fn group_gone(s: &SshSession, group: u32) -> bool {
    let Ok(mut ch) = s.open_channel(Duration::from_secs(15), "verify stop").await else {
        return false;
    };
    let cmd = format!("groups=$(ps -e -o pgid=) || exit 2; printf '%s\\n' \"$groups\" | awk '$1 == {group} {{found=1}} $1 !~ /^[0-9]+$/ {{bad=1}} END {{exit (!NR || found || bad)}}'");
    if ch.exec(true, cmd).await.is_err() || ch.eof().await.is_err() {
        return false;
    }
    let mut out = Output::new(Uuid::new_v4());
    while let Some(msg) = ch.wait().await {
        out.accept(msg);
        if out.closed || out.failed {
            break;
        }
    }
    out.closed && out.accepted && !out.ambiguous && !out.failed && out.status == Some(0)
}

pub(crate) async fn run<G>(
    session: &SshSession,
    req: Request<'_>,
    gate: &Mutex<G>,
    valid: impl Fn(&G) -> bool,
    burn: impl Fn(&mut G),
    mut stop: watch::Receiver<bool>,
    progress: impl Fn(Job),
) -> Result<Job, ()> {
    let nonce = Uuid::new_v4();
    let mut ch = session
        .open_channel(Duration::from_secs(15), "assistant channel")
        .await
        .map_err(|_| ())?;
    if !enqueue(gate, ch.exec(true, script(&req, nonce)), valid, burn).await {
        let _ = ch.close().await;
        return Err(());
    }
    let mut output = Output::new(nonce);
    let mut requested = Stop::None;
    let mut listening = true;
    let mut notified = false;
    let delay = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(delay);
    if ch.eof().await.is_ok() {
        loop {
            tokio::select! {
                biased;
                changed=stop.changed(), if listening => {
                    listening=changed.is_ok();
                    if listening && *stop.borrow() {
                        listening=false;
                        requested=if ch.signal(Sig::KILL).await.is_ok() {Stop::Requested} else {Stop::Unconfirmed};
                    }
                }
                _=&mut delay, if !notified => {notified=true; progress(output.snapshot(req.id,requested,false));}
                msg=ch.wait() => {
                    let Some(msg)=msg else {break};
                    output.accept(msg);
                    if output.failed {let _=ch.close().await; break;}
                    if output.closed {break;}
                }
            }
        }
    }
    output.stderr.push(&output.frame);
    let mut job = output.snapshot(req.id, requested, true);
    if requested == Stop::Requested && job.signal.as_deref() == Some("KILL") {
        if let Some(group) = output.group {
            if group_gone(session, group).await {
                job.stop = Stop::Confirmed;
            }
        };
    }
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn enqueue_race() {
        for revoke_first in [true, false] {
            let gate = Mutex::new(Some(7));
            let (tx, mut rx) = mpsc::channel(1);
            tx.send(0).await.unwrap();
            let send = enqueue(&gate, tx.send(7), |p| *p == Some(7), |p| *p = None);
            tokio::pin!(send);
            assert!(futures_util::poll!(&mut send).is_pending());
            if revoke_first {
                *gate.lock().unwrap() = None;
            }
            assert_eq!(rx.recv().await, Some(0));
            assert_eq!(send.await, !revoke_first);
            assert_eq!(rx.try_recv().ok(), (!revoke_first).then_some(7));
            assert!(!enqueue(&gate, tx.send(7), |p| *p == Some(7), |p| *p = None).await);
            assert!(rx.try_recv().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn assistant_missing_helpers_preserve_only_command_stderr() {
        let id = Uuid::new_v4();
        let dir = std::env::temp_dir().join(format!("tervia-helpers-{id}"));
        std::fs::create_dir(&dir).unwrap();
        let req = Request {
            id,
            command: "printf fixture >&2",
            cwd: None,
        };
        for name in ["setsid", "ps"] {
            std::os::unix::fs::symlink("/usr/bin/true", dir.join(name)).unwrap();
        }
        let run = || {
            std::process::Command::new("/bin/sh")
                .args(["-c", &script(&req, id)])
                .env("PATH", &dir)
                .output()
                .unwrap()
        };
        let no_awk = run();
        std::fs::rename(dir.join("ps"), dir.join("awk")).unwrap();
        let no_ps = run();
        std::fs::remove_dir_all(dir).unwrap();
        for result in [no_awk, no_ps] {
            assert!(result.status.success());
            let mut output = Output::new(id);
            output.stderr(&result.stderr);
            assert_eq!(output.stderr.stream().head, "fixture");
            assert!(output.group.is_none());
        }
    }

    #[test]
    fn assistant_unconfirmed_stop() {
        let id = Uuid::new_v4();
        let mut output = Output::new(id);
        output.accept(ChannelMsg::Success);
        output.status = Some(0);
        let lost = output.snapshot(id, Stop::Requested, true);
        assert_eq!(lost.state, State::Unknown);
        assert_eq!(lost.stop, Stop::Unconfirmed);
        output.status = None;
        output.closed = true;
        assert_eq!(output.snapshot(id, Stop::None, true).state, State::Unknown);
        output.signal = Some("KILL".into());
        let no_group = output.snapshot(id, Stop::Requested, true);
        assert_eq!(no_group.state, State::Signalled);
        assert_eq!(no_group.stop, Stop::Unconfirmed);
        assert_eq!(
            output.snapshot(id, Stop::Requested, false).stop,
            Stop::Requested
        );
    }

    #[test]
    fn job_order() {
        for eof_first in [true, false] {
            let mut output = Output::new(Uuid::new_v4());
            output.accept(ChannelMsg::Success);
            output.stdout.push(b"first");
            let block = vec![b'x'; 1024 * 1024];
            for _ in 0..100 {
                output.stdout.push(&block);
            }
            output.stdout.push(b"last");
            let frame = format!("err\x1e{}:cwd:/tmp\n\x1fend", output.nonce);
            for byte in frame.as_bytes() {
                output.stderr(&[*byte]);
            }
            if eof_first {
                output.accept(ChannelMsg::Eof);
            }
            output.accept(ChannelMsg::ExitStatus { exit_status: 3 });
            if !eof_first {
                output.accept(ChannelMsg::Eof);
            }
            output.accept(ChannelMsg::Close);
            let job = output.snapshot(Uuid::new_v4(), Stop::None, true);
            assert_eq!(job.exit_code, Some(3));
            assert_eq!(job.cwd.as_deref(), Some("/tmp"));
            assert_eq!(job.stderr.head, "errend");
            assert!(
                job.stdout.truncated
                    && job.stdout.head.starts_with("first")
                    && job.stdout.tail.ends_with("last")
            );
            assert_eq!(
                (job.stdout.head.len(), job.stdout.tail.len()),
                (32768, 32768)
            );
        }
    }
}
