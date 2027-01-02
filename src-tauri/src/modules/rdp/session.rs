//! One RDP session: the connect sequence and the active-stage task.

mod gesture;
use crate::modules::assistant;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId, FormatDataResponse};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::connection_activation::{
    ConnectionActivationSequence, ConnectionActivationState,
};
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    ClientConnector, Config, ConnectionResult, ConnectorError, ConnectorErrorExt as _,
    ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, Operation};
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{fast_path, ActiveStage, ActiveStageOutput, SessionError};
use ironrdp_tokio::bytes::BytesMut;
use ironrdp_tokio::{FramedWrite, NetworkClient, TokioFramed};
use serde::Serialize;
// Only the test harnesses inspect a sink's payloads directly; the session
// itself only ever sends JSON, through `event_body`.
#[cfg(test)]
use tauri::ipc::InvokeResponseBody;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::modules::lockext::LockExt as _;

use super::cliprdr::{self, ClipboardShared, TerviaCliprdrBackend};
use super::frame::{self, encode_batch, Batch, FrameBatcher, FrameBuffer, Rect, HEADER_LEN};
use super::tls;
use super::{event_body, EventSink, InputOp, RdpClipboardMode, RdpOpenInput, RdpSecurityMode};
use super::{RdpSessionInfo, SessionOp};

type TlsFramed = TokioFramed<tokio_rustls::client::TlsStream<TcpStream>>;

/// TCP connect budget. Deliberately the same order as the SSH module's.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Budget for each of the three handshake legs (X.224, TLS, CredSSP + MCS +
/// capability exchange). Generous because CredSSP is several round trips and a
/// licence exchange can be slow on a first connect to a fresh host.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);

/// Maximum input events in one fastpath PDU. **Do not remove the chunking this
/// feeds; it is not an optimisation.**
///
/// `FastPathInput::new` rejects any slice outside `1..=255`
/// (`ironrdp-pdu` 0.8.0, `FastPathInput::new`) because `nEvents` is a single
/// byte on the wire, and `ActiveStage::process_fastpath_input` calls it on the
/// whole slice unconditionally and propagates the error
/// (`ironrdp-session` 0.10.0, `ActiveStage::process_fastpath_input`). The
/// session task treats that as fatal, so an over-long batch would not drop
/// input - it would emit `error` + `disconnected` and take the tab down.
///
/// This is reachable from ordinary use, with no attacker and no bug on the
/// frontend's side:
///
/// * a drag of 256 moves in one batch - a 1000 Hz `pointerrawupdate` with the
///   webview's main thread stalled ~300 ms gets there without trying;
/// * 128 characters pasted as keystrokes, which is 256
///   `unicodeDown`/`unicodeUp` events;
/// * a single `releaseAll`, on its own: `Database::release_all` walks a 512-bit
///   keyboard array plus five mouse buttons and appends every held one to the
///   same vector (`ironrdp-input` 0.6.0, `Database::release_all`).
///
/// Chunking has to happen on the *emitted* `FastPathInputEvent`s rather than on
/// the incoming operations: `Database::apply` emits zero, one or two events per
/// operation, so bounding the operation count would not bound this.
const MAX_FASTPATH_EVENTS: usize = 255;

/// Process the server's pointer updates rather than dropping them, and
/// composite the cursor into the framebuffer instead of emitting bitmaps.
///
/// **This pair deliberately differs from the 5a spike, which used
/// `enable_server_pointer: false`.** With that value
/// `fast_path::Processor::process_pointer_update` returns immediately for every
/// pointer PDU, and the `Pointer` capability set is advertised with a non-zero
/// cache size regardless - so the server keeps sending the cursor out of band
/// and IronRDP throws it away. The result is a desktop with no cursor at all,
/// not a server-composited one. `true` + `true` is what actually gets the
/// behaviour the MVP needs: `image.update_pointer` / `image.move_pointer`
/// composite the cursor into the framebuffer and report the affected region as
/// an ordinary `GraphicsUpdate`, so no `pointerBitmap` rendering is needed on
/// the frontend (that path is deferred). Upstream `ironrdp-client` defaults
/// to `enable_server_pointer: true` for the same reason; it pairs it with
/// software rendering off only because it has a native cursor to hand the
/// bitmap to, which a webview does not.
const ENABLE_SERVER_POINTER: bool = true;
const POINTER_SOFTWARE_RENDERING: bool = true;

/// Events pushed to the frontend over the session's IPC channel as JSON.
///
/// Control events only - pixels never travel here. A consumer that sees
/// `frameReady` pulls the encoded batch with `rdp_take_frame`; see that
/// command for why the channel is the wrong place for a framebuffer.
///
/// `rename_all` camelCases the variant *tags*; `rename_all_fields` is what
/// camelCases the fields inside struct variants. Both are load-bearing - the
/// SSH module lost a whole confirmation dialog to the missing second one.
#[derive(Serialize, Clone, Debug)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RdpEvent {
    /// The connect sequence reached the active stage. Also re-sent to a sink
    /// that arrives later via `rdp_attach`, which then calls `rdp_snapshot`
    /// for its first picture.
    Connected {
        desktop_width: u16,
        desktop_height: u16,
        server_fingerprint: String,
    },
    /// First-connect certificate confirmation request, emitted from inside the
    /// TLS handshake - so before CredSSP, i.e. before any credential is sent.
    /// The handshake blocks until the frontend answers with
    /// `rdp_confirm_cert(promptId, accept)`; rejecting aborts the connect.
    CertPrompt {
        prompt_id: String,
        fingerprint: String,
        host: String,
        subject: String,
        issuer: String,
    },
    /// The server changed the desktop size (Deactivation-Reactivation). The
    /// framebuffer has been rebuilt at this size and is blank; the server
    /// repaints it, so the next frames arrive as ordinary deltas.
    Resize { width: u16, height: u16 },
    /// Show the platform's default cursor.
    PointerDefault,
    /// Hide the cursor entirely.
    PointerHidden,
    /// Server-initiated cursor warp.
    PointerPosition { x: u16, y: u16 },
    /// The batcher has dirty rects waiting. Pull them with `rdp_take_frame`;
    /// the payload never travels on this channel. A spurious one (the batch
    /// was already drained by a pull in flight) is harmless - the pull just
    /// comes back empty.
    FrameReady,
    /// The session ended, for this reason. Always the last event, on every
    /// path: a remote hangup, a fault, and a local `rdp_close` all emit it
    /// (`close` sends it before aborting the task, since the abort means the
    /// task's own tail never runs). Treat it as idempotent - a local close
    /// racing a remote hangup can deliver two.
    Disconnected { reason: String },
    /// Something went wrong. Followed by `disconnected` when it was fatal.
    Error { message: String },
}

/// CredSSP only reaches for the network on Kerberos KDC round-trips. Tervia
/// passes `None` for `KerberosConfig`, so NTLM is the only mechanism and this
/// is never called. Kept as an explicit refusal rather than a silent stub so a
/// future Kerberos change fails loudly instead of hanging.
struct NoNetworkClient;

impl NetworkClient for NoNetworkClient {
    async fn send(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        log::warn!(
            "rdp: CredSSP asked for a KDC round-trip ({:?}); Kerberos is not implemented",
            request.protocol
        );
        Err(ConnectorError::general(
            "rdp: Kerberos is not supported; NTLM should never need a KDC network client",
        ))
    }
}

/// Shared handles the session task and the command layer both touch.
struct Shared {
    /// The authoritative framebuffer. Shared rather than task-private so
    /// `rdp_attach` / `rdp_snapshot` can take a keyframe without a round trip
    /// through the task. Every critical section is pure CPU work with no await
    /// inside it, so a plain `std::sync::Mutex` is correct here.
    image: Mutex<DecodedImage>,
    /// Dirty rects accumulated since the last pull. Shared rather than
    /// task-private because `rdp_take_frame` drains it from the command
    /// layer - that is what makes the transport a pull.
    ///
    /// LOCK ORDER: `batcher` is released before `image` is taken (see
    /// `RdpSession::take_frame`), and `add_mirror_sink` takes `dims`,
    /// releases it, then takes `mirrors` alone. Nothing ever takes `image`
    /// first. Keep it that way.
    batcher: Mutex<FrameBatcher>,
    /// Extra event sinks (the remote-access bridge / a second view).
    mirrors: Mutex<Vec<EventSink>>,
    /// Live desktop size, updated on reactivation.
    dims: Mutex<(u16, u16)>,
    alive: AtomicBool,
    epoch: AtomicU64,
    painted: AtomicBool,
    clipboard: Arc<ClipboardShared>,
}
impl Shared {
    fn deactivate(&self) {
        assistant::rdp_resize(&self.alive, || {
            self.painted.store(false, Ordering::Release);
            self.epoch.fetch_add(1, Ordering::AcqRel);
        });
    }
}

pub struct RdpSession {
    /// Batched input and resize requests, drained by the session task. The task
    /// owns the `ironrdp_input::Database` because it holds key/button state and
    /// suppresses no-op transitions, so it must be one long-lived instance per
    /// session rather than rebuilt per command.
    input_tx: mpsc::Sender<SessionOp>,
    writing: tokio::sync::watch::Sender<bool>,
    /// The active-stage task. Aborted on close.
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    /// Fires when the task exits, by `send` on a normal end or by the sender
    /// dropping on abort. Taken once by `rdp_open` to drive the janitor that
    /// evicts the id from `RdpState`.
    exit_signal: Mutex<Option<oneshot::Receiver<()>>>,
    shared: Arc<Shared>,
    /// The GUI's own sink. Held so `close` can emit the final `disconnected`
    /// itself: aborting the task means `run`'s tail never executes, so without
    /// this a locally-closed session would end silently and the documented
    /// "`disconnected` is always the last event" would be false for mirrors,
    /// which have no other way to learn the session is gone.
    primary: EventSink,
    host: String,
    username: String,
    domain: Option<String>,
    peer: std::net::SocketAddr,
    binding: std::sync::OnceLock<(u64, u64, Uuid)>,
    /// SHA-256 fingerprint the server actually presented. The frontend persists
    /// this on the saved connection and passes it back as
    /// `expectedCertFingerprint` on every later connect.
    fingerprint: String,
    created_at_ms: u64,
}

impl RdpSession {
    pub(super) fn bind(&self, doc: u64, leaf: u64) -> Option<Uuid> {
        let binding = Uuid::new_v4();
        self.binding.set((doc, leaf, binding)).ok()?;
        self.shared.alive.load(Ordering::Acquire).then_some(binding)
    }
    pub(crate) fn matches(&self, doc: u64, leaf: u64, binding: Uuid) -> bool {
        self.shared.alive.load(Ordering::Acquire)
            && self.binding.get() == Some(&(doc, leaf, binding))
    }
    pub(crate) fn owns(&self, alive: &AtomicBool) -> bool {
        std::ptr::eq(alive, &self.shared.alive)
    }
    pub(super) fn revoke(&self) {
        assistant::revoke_rdp(&self.shared.alive);
    }
    pub(crate) fn target(&self, leaf_id: u64) -> Option<assistant::Target> {
        use crate::modules::ssh::jobs::policy::line;
        if !line(&self.username) || self.username.trim() != self.username {
            return None;
        }
        let user = match self.domain.as_deref() {
            Some(d) if !d.is_empty() => {
                if !line(d) || d.trim() != d || d.contains('\\') {
                    return None;
                }
                format!("{d}\\{}", self.username)
            }
            _ => self.username.clone(),
        };
        Some(assistant::Target::rdp(
            self.peer,
            user,
            self.fingerprint.clone(),
            leaf_id,
        ))
    }
    pub(crate) fn clipboard(&self) -> &ClipboardShared {
        &self.shared.clipboard
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.shared.epoch.load(Ordering::Acquire)
    }
    pub(crate) fn capture(&self, epoch: u64) -> Result<assistant::Screen, assistant::Error> {
        let ready = || {
            self.shared.alive.load(Ordering::Acquire)
                && self.shared.painted.load(Ordering::Acquire)
                && self.epoch() == epoch
        };
        let (width, height, bytes) = {
            let image = self.shared.image.lock_or_recover();
            if !ready() {
                return Err(assistant::Error::Stale);
            }
            let (w, h) = (image.width(), image.height());
            (
                w,
                h,
                assistant::images::copy_screen(w, h, image.data())
                    .map_err(|_| assistant::Error::Capacity)?,
            )
        };
        let image = assistant::images::screenshot(width, height, bytes)
            .map_err(|_| assistant::Error::Capacity)?;
        if !ready() {
            return Err(assistant::Error::Stale);
        }
        Ok(assistant::Screen {
            epoch,
            width,
            height,
            image: Arc::new(image),
        })
    }

    pub(crate) fn writing(&self) -> bool {
        *self.writing.borrow()
    }
    pub(crate) fn set_writing(&self, writing: bool) {
        self.writing.send_replace(writing);
    }
    // Subscribe at revocation so a later gesture cannot extend teardown.
    pub(crate) fn pending_write(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        let mut writing = self.writing.subscribe();
        let pending = *writing.borrow_and_update();
        pending.then_some(writing)
    }
    async fn reserve_input(
        &self,
        deadline: Duration,
    ) -> Result<mpsc::Permit<'_, SessionOp>, assistant::Error> {
        tokio::time::timeout(deadline, self.input_tx.reserve())
            .await
            .map_err(|_| assistant::Error::Busy)?
            .map_err(|_| assistant::Error::Disconnected)
    }
    pub(crate) async fn send_frame(&self, frame: assistant::Frame) -> Result<(), assistant::Error> {
        let permit = self.reserve_input(WRITE_TIMEOUT).await?;
        frame.enqueue(permit)
    }

    /// Queue a batch of input operations. `Ok(true)` once queued, `Ok(false)`
    /// when the session task has fallen behind and the queue is full, `Err`
    /// once the task is gone.
    ///
    /// A full queue takes **none** of the batch rather than part of it, so the
    /// caller still holds every event and a re-sent batch cannot interleave
    /// with one already queued. Nothing is discarded here: a key transition or
    /// a `ReleaseAll` is never lost on this path, provided the caller keeps a
    /// rejected batch and retries it.
    pub fn send_input(&self, ops: Vec<InputOp>) -> Result<bool, String> {
        if ops.is_empty() {
            return Ok(true);
        }
        let manual = ops.iter().any(|op| matches!(op, InputOp::Op(_)));
        let send = || match self.input_tx.try_send(SessionOp::Input(ops)) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(_)) => Err("rdp: session is closed".to_string()),
        };
        if manual {
            assistant::manual_input(&self.shared.alive, send)
        } else {
            send()
        }
    }

    /// Queue a desktop-resize request. `Err` once the session task is gone.
    ///
    /// Queued, not applied: the server answers a monitor-layout PDU with a
    /// Deactivate All and reactivates at a size of its own choosing, which
    /// reaches consumers as the ordinary `resize` event.
    ///
    /// Waits for queue room instead of being rejected the way `send_input` is:
    /// a resize is at most ~4/s (the pane debounces 250 ms) and the frontend
    /// records the size it asked for before sending, so a rejected resize
    /// would never be re-asked. The wait is an async one, not a blocked
    /// thread, and it ends as `Err` the moment the task dies.
    pub async fn request_resize(
        &self,
        width: u16,
        height: u16,
        scale_factor: u32,
    ) -> Result<(), String> {
        assistant::rdp_resize(&self.shared.alive, || {});
        self.input_tx
            .send(SessionOp::Resize {
                width,
                height,
                scale_factor,
            })
            .await
            .map_err(|_| "rdp: session is closed".to_string())
    }

    /// Sync the clipboard across a pane focus edge.
    ///
    /// BLOCKING - the advertise reads arboard. Call from the RDP runtime's
    /// blocking pool.
    ///
    /// Focus-in advertises the host clipboard so a paste inside the remote
    /// finds it. Blur pulls whatever the remote last advertised, and blur is
    /// the right gesture for that rather than an eager fetch on every remote
    /// copy: leaving the pane is a PRECONDITION of any host-side paste (the
    /// user cannot paste into a host application while the pane holds the
    /// keyboard), so blur cannot miss a paste an eager fetch would have
    /// caught, and it is the latest moment still guaranteed to precede one.
    /// Fetching eagerly would instead put every copy-made-inside-the-remote on
    /// the wire - the common case in a remote desktop - which with images is
    /// multi-megabyte inbound reassembly on the loop that also serves frames,
    /// for data nobody pastes.
    pub fn clipboard_focus(&self, at: u64, focused: bool) {
        self.clipboard().focus(at, focused, &self.input_tx);
    }

    /// Encode `batch` against the current framebuffer. Empty rather than the
    /// `rectCount == 0` header the wire format tells the reader to treat as
    /// corrupt, which is what a batch caught mid-reactivation clips down to.
    ///
    /// The batch is built INSIDE the `image` lock, so a keyframe names the
    /// dimensions it was actually encoded from.
    fn encode(&self, batch: impl FnOnce(u16, u16) -> Batch) -> Vec<u8> {
        let image = self.shared.image.lock_or_recover();
        let (width, height) = (image.width(), image.height());
        let bytes = encode_batch(
            FrameBuffer {
                data: image.data(),
                width,
                height,
            },
            &batch(width, height),
        );
        if bytes.len() <= HEADER_LEN {
            return Vec::new();
        }
        bytes
    }

    /// Encode the current framebuffer as a full keyframe batch. Backs
    /// `rdp_snapshot`: unlike SSH there is no byte stream to replay, so a new
    /// consumer needs one whole frame before deltas mean anything.
    pub fn keyframe(&self) -> Vec<u8> {
        self.encode(Batch::keyframe)
    }

    /// Drain the batcher and encode it. Empty when nothing is pending.
    pub fn take_frame(&self) -> Vec<u8> {
        // Taken and released in its own scope, never nested inside `image`:
        // `encode` locks `image` next, and the reverse order is a deadlock.
        let batch = {
            let mut batcher = self.shared.batcher.lock_or_recover();
            batcher.take()
        };
        let Some(batch) = batch else {
            return Vec::new();
        };
        self.encode(|_, _| batch)
    }

    /// Register an extra sink and prime it with `connected`, after which it
    /// sees the same control events the primary does. The first picture comes
    /// from `rdp_snapshot`, which the mirror calls itself - it does not share
    /// the primary's batcher, since two consumers draining one batcher would
    /// steal each other's rects. Returns whether the session is still live.
    pub fn add_mirror_sink(&self, sink: EventSink) -> bool {
        // Primed before the lock, not under it: the session task's `emit`
        // takes `mirrors` for every event, so a `Channel::send` held under it
        // parks the task behind an IPC enqueue. Registering first instead
        // would let a `frameReady` reach the mirror ahead of its `connected`,
        // which the "`connected` first" contract forbids. The window this
        // leaves is an event emitted between the send and the push, costing
        // the mirror at most one `frameReady` for a snapshot it is about to
        // take anyway.
        let (width, height) = self.dims();
        let _ = sink.send(event_body(&RdpEvent::Connected {
            desktop_width: width,
            desktop_height: height,
            server_fingerprint: self.fingerprint.clone(),
        }));
        let mut mirrors = self.shared.mirrors.lock_or_recover();
        // Bound the live sink count: a buggy caller could call rdp_attach in a
        // loop, and every extra sink costs a full owned copy of every batch.
        // Evict the oldest.
        while mirrors.len() >= MAX_MIRROR_SINKS {
            mirrors.remove(0);
        }
        mirrors.push(sink);
        drop(mirrors);
        self.shared.alive.load(Ordering::Acquire)
    }

    pub fn dims(&self) -> (u16, u16) {
        *self.shared.dims.lock_or_recover()
    }

    /// Snapshot for `rdp_list_sessions`. `id` is owned by `RdpState`, so the
    /// caller fills it in.
    pub fn info(&self, id: u32) -> RdpSessionInfo {
        let (desktop_width, desktop_height) = self.dims();
        RdpSessionInfo {
            id,
            host: self.host.clone(),
            username: self.username.clone(),
            desktop_width,
            desktop_height,
            server_fingerprint: self.fingerprint.clone(),
            alive: self.shared.alive.load(Ordering::Acquire),
            created_at_ms: self.created_at_ms,
        }
    }

    pub fn take_exit_signal(&self) -> Option<oneshot::Receiver<()>> {
        self.exit_signal.lock_or_recover().take()
    }

    /// End the session. Aborting the task drops the TLS stream, which closes
    /// the TCP connection; the server then treats the RDP session as
    /// *disconnected* rather than logged off, which is what every other RDP
    /// client does on window close. A graceful `ShutdownRequest` would need a
    /// round trip and is not worth blocking a tab close on.
    ///
    /// The `disconnected` event is emitted HERE, before the abort, because
    /// aborting means `run`'s tail never runs. The caller of `rdp_close` already
    /// knows it closed the session, but attached mirrors do not, and they have
    /// no other way to find out.
    pub async fn close(self: Arc<Self>) {
        self.revoke();
        if let Some(mut writing) = self.pending_write() {
            let _ = writing.changed().await;
        }
        self.emit_all(&RdpEvent::Disconnected {
            reason: "closed by the client".to_owned(),
        });
        if let Some(task) = self.task.lock().await.take() {
            task.abort();
        }
    }

    /// Fan an event to the primary sink and every mirror, pruning dead ones.
    /// Mirrors `run`'s own `emit`; kept as a method so `close` can use it after
    /// the task is gone.
    fn emit_all(&self, event: &RdpEvent) {
        let body = event_body(event);
        let _ = self.primary.send(body.clone());
        let mut mirrors = self.shared.mirrors.lock_or_recover();
        mirrors.retain(|mirror| mirror.send(body.clone()).is_ok());
    }
}

impl Drop for RdpSession {
    fn drop(&mut self) {
        // Last-resort cleanup when the frontend hung up without calling
        // rdp_close.
        if let Ok(mut guard) = self.task.try_lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
    }
}

/// Idle time before the kernel starts probing, and the gap between probes.
///
/// An RDP session is almost entirely server-driven: the task sits in
/// `read_pdu()`, and the only writes are responses to server PDUs or user input.
/// So if the network dies silently there is nothing to fail against - no write
/// to error, no FIN to read - and `read_pdu()` simply never returns. The session
/// then hangs with no `disconnected`, and `rdp_list_sessions` keeps reporting
/// `alive: true`. Kernel keepalive is what turns that into a read error.
///
/// `30s` idle matches the SSH module's `KEEPALIVE` (`ssh/session.rs`), which
/// exists for the same failure. With `10s` probes and the platform default
/// retry count, a dead peer surfaces in roughly two minutes.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// How long one frame write may take to finish before the session is failed.
///
/// `Framed::write_all` is the other await the session task parks on, and it parks
/// the task that drains input as well: a peer that stops reading - a full socket
/// buffer, a stalled TCP window, a black-holed path - leaves the task inside the
/// write, so `input_rx` is not polled, the pane's keystrokes and clicks sit in the
/// queue and `alive` still reads `true`. That is the reported freeze. Keepalive
/// does not cover it: keepalive only fires against a DEAD peer, and this is a
/// live peer that stopped reading.
///
/// `30s` is above any congestion burst a working link recovers from (TCP's first
/// retransmit is about a second and backs off doubling, so five of them fit) and
/// below the ~2min keepalive needs to declare a dead peer, so a stalled write
/// fails naming the write rather than the vaguer read-side message.
///
/// The bound is on the write COMPLETING, not on progress within it, because
/// `FramedWrite::write_all` exposes no progress to bound instead: a multi-megabyte
/// clipboard paste onto a slow link can therefore end the session. Accepted - see
/// KNOWN-LIMITS.md for the entry and what would change it.
///
/// The write stays on this task rather than moving to one of its own. The halves
/// can be split, but they have to be reunited around every Deactivation All,
/// which reads and writes the same `Framed`, and an outbound queue would need a
/// full-queue policy on top of the input queue's - a second task and a second way
/// for a session to sit at `alive: true` with nothing draining it.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Live mirror sinks per session. Low because Tauri's channel API needs an
/// owned `Vec<u8>` per sink (see `ChannelTransport::deliver`), so each extra
/// mirror is a full copy of every batch - up to one framebuffer.
const MAX_MIRROR_SINKS: usize = 4;

/// Input/resize batches the session task may fall behind by. One batch is one
/// `rdp_input` call, and the pane flushes at most one per animation frame, so
/// this is about a second of input at 60 Hz. Deeper only hides a task that has
/// stopped draining (a `write_all` against a stalled peer, a reactivation),
/// which is the condition the frontend has to learn about rather than queue
/// behind.
const INPUT_QUEUE_DEPTH: usize = 64;

/// Turn on kernel TCP keepalive with a usable idle time.
///
/// tokio only offers `TcpSocket::set_keepalive(bool)`, which enables
/// SO_KEEPALIVE at the OS default idle - 7200 s on Linux - so it would satisfy
/// the letter of "keepalive is on" while leaving a dead session undetected for
/// two hours. Setting `TCP_KEEPIDLE`/`TCP_KEEPINTVL` needs socket2.
fn set_keepalive(tcp: &TcpStream) -> std::io::Result<()> {
    let params = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    socket2::SockRef::from(tcp).set_tcp_keepalive(&params)
}

/// Flatten an error's `Display` and its whole `source()` chain into one line.
///
/// This is not cosmetic. `ironrdp`'s error types print only the *kind*, and the
/// kind that matters most throws its cause away: `ConnectorErrorKind::Credssp(_)`
/// renders as the bare word `"CredSSP"`
/// (`ironrdp-connector` 0.9.0, `<ConnectorErrorKind as Display>::fmt`) and
/// hides the entire `sspi::Error` behind `source()`. An NLA failure - wrong
/// password, disabled account, no Remote Desktop Users membership, by far the
/// most likely thing a user hits - would otherwise reach the UI as one useless
/// word.
///
/// `ironrdp_error::Error::report()` walks the chain too, but prefixes the
/// crate's own `file:line`, which is noise in a user-visible string.
fn flatten(
    head: &dyn core::fmt::Display,
    source: Option<&(dyn core::error::Error + 'static)>,
) -> String {
    let mut out = head.to_string();
    let mut next = source;
    while let Some(err) = next {
        let text = err.to_string();
        // Some kinds already embed their cause (Negotiation does), so a naive
        // walk would print it twice.
        if !text.is_empty() && !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        next = err.source();
    }
    out
}

/// Turn a connect-sequence failure into something a user can act on.
///
/// The advice depends on the connection's security mode, because the same
/// server fails the two modes differently and a fixed sentence is false for one
/// of them: "Tervia already requests CredSSP" is not true of a connection that
/// offers TLS only.
///
/// `NegotiationFailure` gets explicit remediation because it is the most
/// actionable failure class in RDP: the server stating which security protocol
/// it wanted. `ConnectorErrorKind` is `#[non_exhaustive]`, hence the wildcards.
fn connect_error(context: &str, mode: RdpSecurityMode, err: &ConnectorError) -> String {
    use ironrdp_pdu::nego::FailureCode;

    let base = format!(
        "{context}: {}",
        flatten(err.kind(), core::error::Error::source(err))
    );
    let advice = match err.kind() {
        ConnectorErrorKind::Negotiation(failure) => match failure.code() {
            // NLA was offered and the server only speaks Standard RDP Security,
            // which is not offered at all - see `build_config`.
            FailureCode::SSL_NOT_ALLOWED_BY_SERVER => match mode {
                RdpSecurityMode::Nla => {
                    "Tervia requires Network Level Authentication and will not fall back to \
                     Standard RDP Security, which authenticates only after the session is already \
                     up. Enable NLA on the server (System Properties -> Remote -> \"Allow \
                     connections only from computers running Remote Desktop with Network Level \
                     Authentication\")."
                }
                // TLS was offered and the server refused that too.
                RdpSecurityMode::Tls => {
                    "The server is set to Standard RDP Security only, so it rejected TLS as well. \
                     Tervia does not implement Standard RDP Security: enable TLS or NLA on the \
                     server."
                }
            },
            FailureCode::SSL_CERT_NOT_ON_SERVER => {
                "The server has no usable TLS certificate. On Windows this usually means the \
                 Remote Desktop Configuration service could not create its self-signed \
                 certificate; restarting that service normally fixes it. A Linux host running \
                 xrdp sends this when its configured certificate or key file is not readable."
            }
            FailureCode::SSL_REQUIRED_BY_SERVER => match mode {
                RdpSecurityMode::Nla => {
                    "This should not happen - Tervia already requests CredSSP - so it usually \
                     means a middlebox or gateway rewrote the negotiation."
                }
                RdpSecurityMode::Tls => {
                    "This should not happen - this connection already offers TLS - so it usually \
                     means a middlebox or gateway rewrote the negotiation."
                }
            },
            FailureCode::HYBRID_REQUIRED_BY_SERVER => match mode {
                RdpSecurityMode::Nla => {
                    "This should not happen - Tervia already requests CredSSP - so it usually \
                     means a middlebox or gateway rewrote the negotiation."
                }
                RdpSecurityMode::Tls => {
                    "The server requires Network Level Authentication, which this connection's \
                     Security setting does not offer. Set it to NLA, or enable TLS on the \
                     server."
                }
            },
            FailureCode::SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER => {
                "The server wants certificate-based client authentication, which Tervia does not \
                 implement."
            }
            _ => return base,
        },
        // No failure code covers a server that falls back to Standard RDP
        // Security. It answers the negotiation with a *successful* confirm whose
        // selected protocol is 0, and the connector turns that empty
        // intersection into a reason string. The text is the pinned crate's
        // (`ironrdp-connector` 0.9.0, `Sequence::step`), which is what makes
        // matching on it stable for this build - and what the test pins.
        ConnectorErrorKind::Reason(description)
            if description.contains("but server selected STANDARD_RDP_SECURITY") =>
        {
            match mode {
                RdpSecurityMode::Nla => {
                    "The server selected Standard RDP Security, so it offers no Network Level \
                     Authentication. A Linux host running xrdp is the common case: set this \
                     connection's Security to TLS only, which xrdp does implement."
                }
                RdpSecurityMode::Tls => {
                    "The server selected Standard RDP Security, so it offers neither TLS nor NLA. \
                     On a Linux host running xrdp that is `security_layer=rdp` in `xrdp.ini`, \
                     which must be `negotiate` or `tls`."
                }
            }
        }
        _ => return base,
    };
    format!("{base}. {advice}")
}

/// Same flattening for an active-stage failure.
fn session_error(context: &str, err: &SessionError) -> String {
    format!(
        "{context}: {}",
        flatten(err.kind(), core::error::Error::source(err))
    )
}

/// Connector configuration.
///
/// The security flags come from the connection's [`RdpSecurityMode`], and at
/// most one of them is ever set. `enable_credssp` advertises
/// `HYBRID | HYBRID_EX` and `enable_tls` advertises `SSL`; asking for both
/// would offer `PROTOCOL_SSL` next to NLA and accept exactly the downgrade to
/// the legacy TLS security protocol that this module refuses by default
/// (`ironrdp-connector` 0.9.0, `Sequence::step`). Compare the two arms on
/// [`RdpSecurityMode`]; `KNOWN-LIMITS.md` carries what neither arm reaches.
///
/// `password` arrives already resolved (from the OS keychain, or inline for an
/// unsaved draft) so this module never has to know where secrets live.
fn build_config(input: &RdpOpenInput, password: &str) -> Config {
    Config {
        desktop_size: DesktopSize {
            width: input.width,
            height: input.height,
        },
        desktop_scale_factor: input.scale_factor,
        enable_tls: input.security == RdpSecurityMode::Tls,
        enable_credssp: input.security == RdpSecurityMode::Nla,
        credentials: Credentials::UsernamePassword {
            username: input.username.clone(),
            password: password.to_owned(),
        },
        domain: input.domain.clone(),
        client_build: 0,
        // Truncated to 15 characters by the connector.
        client_name: "Tervia".to_owned(),
        keyboard_type: KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        platform: MajorPlatformType::UNIX,
        hardware_id: None,
        // `None` makes the connector fill the X.224 Connection Request with
        // `NegoRequestData::cookie(username)`
        // (`ironrdp-connector` 0.9.0, `<ClientConnector as Sequence>::step`).
        // That cookie goes out on plain TCP inside `connect_begin`, i.e. before
        // TLS and therefore before the certificate check. Kept deliberately:
        // `mstsc` sends it and RD Connection Broker routes on it, so
        // suppressing it would be a real interop regression to buy a small
        // disclosure. See the note on `connect` about exactly what does and
        // does not cross the wire before the certificate is verified.
        request_data: None,
        // TLS-only has no CredSSP leg, so the saved password is only used if
        // the server is told to: this is what sets INFO_AUTOLOGON, which makes
        // the server log the session in from the credentials the Client Info
        // PDU carries. The password field is written either way
        // (`ironrdp-pdu` 0.8.0, `ClientInfo`), so declining the flag would buy
        // no confidentiality and cost a login screen the user has to type into.
        autologon: input.security == RdpSecurityMode::Tls,
        enable_audio_playback: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        // No bulk compression: it costs CPU on a link that is already carrying
        // a compressed bitmap codec, and a wire encoder for our own frame
        // batches is the lever that actually matters here.
        compression_type: None,
        enable_server_pointer: ENABLE_SERVER_POINTER,
        pointer_software_rendering: POINTER_SOFTWARE_RENDERING,
        multitransport_flags: None,
    }
}

/// Run the whole connect sequence and hand back a live session.
///
/// Ordering matters: `connect_begin` stops as soon as the connector wants the
/// security upgrade, i.e. before any TLS exists. The certificate check then
/// happens inside the TLS handshake, and only after it passes does
/// `connect_finalize` run CredSSP.
///
/// # What crosses the wire before the certificate is verified
///
/// Precisely one thing: the **username**, as the X.224 Connection Request
/// cookie, on plain TCP inside `connect_begin` (see `request_data` in
/// `build_config`). So a first-connect man-in-the-middle that the user then
/// rejects still learns the account name.
///
/// What does **not** cross: the password, and the NTLM exchange that would
/// expose a crackable NetNTLMv2 response. Both live inside `connect_finalize`,
/// which runs only after `verify_server_cert` has returned `Ok`. That is the
/// property the certificate check buys, and it is worth being exact about
/// rather than claiming "no credential of any kind", which is not true.
pub async fn connect(
    input: RdpOpenInput,
    password: Zeroizing<String>,
    sink: EventSink,
) -> Result<Arc<RdpSession>, String> {
    let host = input.host.trim().to_owned();
    if host.is_empty() {
        return Err("rdp: no host given".into());
    }
    if input.username.trim().is_empty() {
        return Err("rdp: no username given".into());
    }
    if input.width == 0 || input.height == 0 {
        return Err("rdp: desktop size must be non-zero".into());
    }
    let port = if input.port == 0 { 3389 } else { input.port };

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| format!("rdp: connect to {host}:{port} timed out"))?
        .map_err(|e| format!("rdp: tcp connect to {host}:{port} failed: {e}"))?;
    // Input latency is the whole product here; a 40 ms Nagle delay on a
    // single keystroke fastpath frame is not acceptable.
    if let Err(e) = tcp.set_nodelay(true) {
        log::warn!("rdp: could not disable Nagle on {host}:{port}: {e}");
    }
    if let Err(e) = set_keepalive(&tcp) {
        // Not fatal: the session works, it just will not notice a silently
        // dropped network until something tries to write.
        log::warn!("rdp: could not enable TCP keepalive on {host}:{port}: {e}");
    }
    let peer = tcp
        .peer_addr()
        .map_err(|e| format!("rdp: reading peer address failed: {e}"))?;
    let client_addr = tcp
        .local_addr()
        .map_err(|e| format!("rdp: reading local address failed: {e}"))?;

    // The input queue is created HERE, well before `tokio::spawn`, because the
    // CLIPRDR backend needs a handle on it and has to exist before
    // `ClientConnector::new`. Everything between here and the spawn is the
    // X.224 negotiation, the TLS upgrade, the certificate extraction and
    // `connect_finalize`; several of those legs `return Err` early, and each
    // drops sender and receiver together, which is inert because no task
    // exists yet. Nothing in that span reads or moves either half.
    let (input_tx, input_rx) = mpsc::channel::<SessionOp>(INPUT_QUEUE_DEPTH);
    let clipboard = Arc::new(ClipboardShared::new(input.clipboard));
    let mut framed = TokioFramed::new(tcp);
    let mut connector = ClientConnector::new(build_config(&input, &password), client_addr)
        // DRDYNVC carrying DISPLAYCONTROL, which is what makes `rdp_resize` work.
        // The callback fires when the server sends its capabilities and has
        // nothing to reply with; `ActiveStage::encode_resize` reads the
        // channel's readiness itself and returns `None` until then, so no
        // readiness flag is tracked on our side.
        .with_static_channel(
            DrdynvcClient::new()
                .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new()))),
        );
    if input.clipboard != RdpClipboardMode::Off {
        // `attach_static_channel` rather than a second `with_static_channel`:
        // that one takes `self` by value and would need a rebind dance around
        // the conditional. `Off` skips this entirely, so the server is never
        // told there is a clipboard at all.
        //
        // Inbound needs no new arm anywhere: `ActiveStage::process` routes SVC
        // data to the registered processor, which calls this backend's `on_*`
        // methods, and the existing `ResponseFrame` arm writes the answer back.
        connector.attach_static_channel(CliprdrClient::new(Box::new(TerviaCliprdrBackend::new(
            Arc::clone(&clipboard),
            input_tx.downgrade(),
        ))));
    }
    // Our copy is scrubbed on drop. The connector's `Config` still holds an
    // unscrubbed `String` - see KNOWN-LIMITS.md.
    drop(password);

    let should_upgrade = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        ironrdp_tokio::connect_begin(&mut framed, &mut connector),
    )
    .await
    .map_err(|_| format!("rdp: X.224 negotiation with {host}:{port} timed out"))?
    .map_err(|e| connect_error("rdp: security negotiation failed", input.security, &e))?;

    // Hand the raw TCP stream over.
    //
    // `into_inner_no_leftover()` would be the idiomatic call here, but it checks
    // for leftover bytes with a `debug_assert_eq!`
    // (`ironrdp-async` 0.9.0, `Framed::into_inner_no_leftover`), so a RELEASE
    // build silently discards anything still buffered and desyncs the TLS
    // record stream, which then surfaces as a random-looking handshake
    // failure. Check it ourselves and fail with something readable.
    // In practice this is unreachable: the connector guarantees the buffer is
    // drained at exactly this handoff point, which is the only place this may
    // be called.
    let (tcp, leftover) = framed.into_inner();
    if !leftover.is_empty() {
        return Err(format!(
            "rdp: the server sent {} unexpected byte(s) before the TLS upgrade; \
             refusing to continue rather than desync the TLS stream",
            leftover.len()
        ));
    }

    let (verifier, report, prompt_id, needs_confirm) = tls::build_verifier(
        input.expected_cert_fingerprint.clone(),
        sink.clone(),
        host.clone(),
    );
    // A first connect can park inside the verifier waiting on the dialog, so it
    // gets the confirmation window on top of the handshake budget. The timeout
    // cannot actually cut that park short - the verifier is synchronous, so
    // this future is not being polled while it blocks - but it still bounds a
    // server that stalls the handshake itself, and `CERT_CONFIRM_TIMEOUT`
    // bounds the park from the inside.
    let tls_budget = if needs_confirm {
        HANDSHAKE_TIMEOUT + tls::CERT_CONFIRM_TIMEOUT
    } else {
        HANDSHAKE_TIMEOUT
    };
    let upgraded_tls =
        match tokio::time::timeout(tls_budget, tls::upgrade(tcp, &host, verifier)).await {
            Err(_) => {
                tls::drop_pending_cert(&prompt_id);
                return Err(format!("rdp: TLS handshake with {host}:{port} timed out"));
            }
            Ok(Err(e)) => {
                tls::drop_pending_cert(&prompt_id);
                return Err(tls::upgrade_error(&report, e));
            }
            Ok(Ok(tls)) => tls,
        };
    // The verifier ran (or the handshake would have failed), so nothing is left
    // parked; this only matters for the paths above.
    tls::drop_pending_cert(&prompt_id);

    let negotiated = ironrdp_tls::negotiated(&upgraded_tls);
    log::info!(
        "rdp: TLS up to {host}:{port} version={:?} suite={:?}",
        negotiated.version,
        negotiated.cipher_suite
    );

    let leaf_der = upgraded_tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| "rdp: server presented no certificate".to_string())?
        .to_vec();
    // CredSSP binds to the server's SubjectPublicKey, not to the whole
    // certificate, so this is a separate extraction from the fingerprint. The
    // parse cannot fail here: the verifier already parsed the same DER and
    // refused the connection if it would not, specifically so a user is never
    // asked to confirm a certificate that is about to be rejected anyway.
    let server_public_key = {
        use x509_cert::der::Decode as _;
        let cert = x509_cert::Certificate::from_der(&leaf_der)
            .map_err(|e| format!("rdp: parsing the server certificate failed: {e}"))?;
        ironrdp_tls::extract_tls_server_public_key(&cert)
            .ok_or_else(|| {
                "rdp: the server certificate's subject public key is not byte-aligned".to_string()
            })?
            .to_vec()
    };
    let fingerprint = report
        .lock_or_recover()
        .seen
        .clone()
        .unwrap_or_else(|| tls::fingerprint_sha256(&leaf_der));

    // `mark_as_upgraded` is an `assert!` on the connector being in
    // `EnhancedSecurityUpgrade`
    // (`ironrdp-connector` 0.9.0, `ClientConnector::mark_security_upgrade_as_done`),
    // and with `panic = "abort"` in release an assert takes the whole app down
    // rather than failing one tab. `connect_begin` loops until that state is
    // reached and nothing since has stepped the connector, so this is
    // unreachable - it is here so a future reordering fails a connect instead
    // of the process.
    if !connector.should_perform_security_upgrade() {
        return Err(
            "rdp: the connector is not expecting a security upgrade; refusing to continue".into(),
        );
    }
    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed: TlsFramed = TokioFramed::new(upgraded_tls);

    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        ironrdp_tokio::connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut NoNetworkClient,
            host.as_str().into(),
            server_public_key,
            // No KerberosConfig: NTLM only. See NoNetworkClient.
            None,
        ),
    )
    .await
    .map_err(|_| format!("rdp: authentication with {host}:{port} timed out"))?
    .map_err(|e| connect_error("rdp: authentication failed", input.security, &e))?;

    // The server's size, not ours - it is free to disagree with what we asked
    // for. A zero in either axis has to be refused here: `DecodedImage::new`
    // would happily build an empty framebuffer, nothing would panic, and the
    // session would sit at `alive: true` forever delivering no frames while
    // `keyframe()` emitted a `rectCount == 0` header that the wire format tells
    // the frontend to treat as corrupt. Failing the connect says what happened.
    let (width, height) = (result.desktop_size.width, result.desktop_size.height);
    if width == 0 || height == 0 {
        return Err(format!(
            "rdp: {host}:{port} reported an unusable desktop size of {width}x{height}"
        ));
    }
    log::info!(
        "rdp: active on {host}:{port} desktop={width}x{height} share_id={} compression={:?}",
        result.share_id,
        result.compression_type
    );

    let shared = Arc::new(Shared {
        image: Mutex::new(DecodedImage::new(PixelFormat::RgbA32, width, height)),
        batcher: Mutex::new(FrameBatcher::new(width, height)),
        mirrors: Mutex::new(Vec::new()),
        dims: Mutex::new((width, height)),
        alive: AtomicBool::new(true),
        epoch: AtomicU64::new(0),
        painted: AtomicBool::new(false),
        clipboard,
    });

    let _ = sink.send(event_body(&RdpEvent::Connected {
        desktop_width: width,
        desktop_height: height,
        server_fingerprint: fingerprint.clone(),
    }));

    // The task owns the sender; whether it fires or merely drops on abort, the
    // receiver handed to `rdp_open` unblocks and the janitor evicts the id.
    let (exit_tx, exit_rx) = oneshot::channel::<()>();
    let task_shared = Arc::clone(&shared);
    let task_sink = sink.clone();
    let task = tokio::spawn(async move {
        let _exit_tx = exit_tx;
        run(result, framed, input_rx, task_shared, task_sink).await;
    });

    let created_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    Ok(Arc::new(RdpSession {
        input_tx,
        writing: tokio::sync::watch::channel(false).0,
        task: tokio::sync::Mutex::new(Some(task)),
        exit_signal: Mutex::new(Some(exit_rx)),
        shared,
        primary: sink,
        host,
        username: input.username,
        fingerprint,
        created_at_ms,
        domain: input.domain,
        peer,
        binding: std::sync::OnceLock::new(),
    }))
}

/// How the session task stopped.
enum Ending {
    /// The server or the client asked for it. No `error` event.
    Graceful(String),
    /// A transport or protocol fault. Reported as `error` then `disconnected`.
    Faulted(String),
}

/// Write one frame to the wire, bounded.
///
/// Not cancel-safe (`ironrdp-async` 0.9.0, `<Framed<S> as FramedWrite>::write_all`),
/// so a fired deadline leaves the stream mid-frame. That is safe only because the
/// caller ends the session on `Err` and never touches the stream again, which is
/// exactly why an expired deadline is returned as an error here rather than
/// hidden: it is the caller's only exit.
///
/// Generic over the trait rather than over `TlsFramed`, and the deadline is a
/// parameter rather than a read of `WRITE_TIMEOUT`, so a test can hand this a
/// writer that never finishes without waiting 30 seconds to prove it.
async fn write_frame<W: FramedWrite>(
    framed: &mut W,
    frame: &[u8],
    deadline: Duration,
) -> io::Result<()> {
    match tokio::time::timeout(deadline, framed.write_all(frame)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("did not finish in {}s", deadline.as_secs()),
        )),
    }
}

fn paste_event(
    event: Option<cliprdr::ClipEvent>,
    ticket: &mut Option<assistant::Frame>,
) -> (Option<assistant::Frame>, bool) {
    use cliprdr::ClipEvent;
    match event {
        Some(ClipEvent::Replaced) => {
            if let Some(frame) = ticket.take() {
                frame.withdraw(true);
            }
        }
        Some(ClipEvent::List(ok)) if ticket.as_ref().is_some_and(|f| !f.accepted()) => {
            if ok {
                *ticket = ticket.take().and_then(assistant::Frame::accept);
            } else if let Some(frame) = ticket.take() {
                frame.withdraw(false);
            }
        }
        Some(ClipEvent::Request(owner, format)) => {
            if format == ClipboardFormatId::CF_UNICODETEXT
                && ticket
                    .as_ref()
                    .is_some_and(|f| f.owner() == owner && f.accepted())
            {
                return (ticket.take(), true);
            }
            return (None, true);
        }
        _ => {}
    }
    (None, false)
}

fn clipboard_bytes(stage: &mut ActiveStage, message: ClipboardMessage) -> Option<Vec<u8>> {
    let client = stage.get_svc_processor_mut::<CliprdrClient>()?;
    let messages = match message {
        ClipboardMessage::SendInitiateCopy(formats) => client.initiate_copy(&formats),
        ClipboardMessage::SendInitiatePaste(format) => client.initiate_paste(format),
        ClipboardMessage::SendFormatData(data) => client.submit_format_data(data),
        ClipboardMessage::Error(e) => {
            log::warn!("rdp: clipboard backend error: {e}");
            return None;
        }
        _ => {
            log::warn!("rdp: ignoring out-of-scope clipboard message");
            return None;
        }
    }
    .inspect_err(|e| log::warn!("rdp: encoding a clipboard message failed: {e}"))
    .ok()?;
    stage
        .process_svc_processor_messages(messages)
        .inspect_err(|e| log::warn!("rdp: {}", session_error("sending a clipboard message", e)))
        .ok()
}

/// The active-stage loop.
///
/// Every `ActiveStageOutput` variant is handled. `ResponseFrame` **must** be
/// written back or the server stalls waiting for fastpath acknowledgements.
async fn run(
    result: ConnectionResult,
    mut framed: TlsFramed,
    mut input_rx: mpsc::Receiver<SessionOp>,
    shared: Arc<Shared>,
    sink: EventSink,
) {
    // Kept for the Deactivation-Reactivation rebuild below: the MCS channels
    // stay joined across a reactivation, so the ids do not change and
    // `ConnectionActivationSequence` (0.9) does not expose them anyway.
    let io_channel_id = result.io_channel_id;
    let user_channel_id = result.user_channel_id;
    let mut stage = ActiveStage::new(result);
    // One long-lived instance per session: it holds key/button state and
    // suppresses no-op transitions, so rebuilding it per command would resend
    // held modifiers and lose auto-repeat suppression.
    let mut keys = Database::new();
    let mut unicode = 0;

    let emit = |event: &RdpEvent| {
        let body = event_body(event);
        let _ = sink.send(body.clone());
        let mut mirrors = shared.mirrors.lock_or_recover();
        mirrors.retain(|mirror| mirror.send(body.clone()).is_ok());
    };

    enum Wake {
        Pdu(ironrdp_pdu::Action, BytesMut),
        Input(Vec<InputOp>),
        Assistant(assistant::Frame),
        Resize {
            width: u16,
            height: u16,
            scale_factor: u32,
        },
        Clipboard(cliprdr::Queued),
        Expired,
    }

    let mut ticket = None;
    let ending = 'session: loop {
        let wake = tokio::select! {
            _=assistant::Frame::expiry(&mut ticket)=>Wake::Expired,
            // read_pdu is documented cancel-safe: buffered bytes survive a drop.
            pdu = framed.read_pdu() => match pdu {
                Ok((action, payload)) => Wake::Pdu(action, payload),
                Err(e) => break 'session Ending::Faulted(format!("rdp: connection lost: {e}")),
            },
            op = input_rx.recv() => match op {
                Some(SessionOp::Input(ops)) => Wake::Input(ops),
                Some(SessionOp::Assistant(frame))=> Wake::Assistant(frame),
                Some(SessionOp::Resize { width, height, scale_factor }) => {
                    Wake::Resize { width, height, scale_factor }
                }
                Some(SessionOp::Clipboard(message)) => Wake::Clipboard(message),
                // Every sender is gone, i.e. the RdpSession was dropped.
                None => break 'session Ending::Graceful("client closed the session".to_owned()),
            },
        };

        let mut from_server = matches!(wake, Wake::Pdu(..));
        let mut action_frame = None;
        let mut outputs = match wake {
            Wake::Expired => {
                action_frame = ticket.take().and_then(assistant::Frame::on_timer);
                Vec::new()
            }
            Wake::Pdu(action, payload) => {
                let mut image = shared.image.lock_or_recover();
                match stage.process(&mut image, action, &payload) {
                    Ok(outputs) => outputs,
                    Err(e) => {
                        break 'session Ending::Faulted(session_error("rdp: protocol error", &e))
                    }
                }
            }
            Wake::Assistant(frame) => {
                action_frame = Some(frame);
                Vec::new()
            }
            Wake::Input(ops) => {
                // Keep the fastpath processor's idea of the cursor position in
                // step, so a pointer bitmap arriving later lands where the
                // mouse actually is.
                if let Some(pos) = ops.iter().rev().find_map(|op| match op {
                    InputOp::Op(Operation::MouseMove(pos)) => Some(*pos),
                    _ => None,
                }) {
                    stage.update_mouse_pos(pos.x, pos.y);
                }
                let events = apply_input(&mut keys, ops);
                gesture::track(&mut unicode, &events);
                if events.is_empty() {
                    // The batch changed no state (e.g. a move to the same
                    // pixel); nothing to send.
                    continue;
                }
                // One PDU per MAX_FASTPATH_EVENTS. Over that,
                // `process_fastpath_input` returns Err and this arm would end
                // the session - see MAX_FASTPATH_EVENTS for why that is
                // reachable from ordinary use.
                let mut image = shared.image.lock_or_recover();
                let mut collected = Vec::new();
                let mut failure = None;
                for chunk in events.chunks(MAX_FASTPATH_EVENTS) {
                    match stage.process_fastpath_input(&mut image, chunk) {
                        // Extended in chunk order, so the `ResponseFrame`s are
                        // written to the wire in the order the user typed them.
                        Ok(outputs) => collected.extend(outputs),
                        Err(e) => {
                            failure = Some(session_error("rdp: encoding input failed", &e));
                            break;
                        }
                    }
                }
                drop(image);
                if let Some(message) = failure {
                    break 'session Ending::Faulted(message);
                }
                collected
            }
            Wake::Resize {
                width,
                height,
                scale_factor,
            } => {
                // MS-RDPEDISP 2.2.2.2.1: 200..=8192 on both axes and an even
                // width. `adjust_display_size` is the upstream clamp for
                // exactly that.
                let (width, height) =
                    MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
                // The spec says to ignore a scale factor outside 100..=500, so
                // pass `None` rather than a value the server must discard.
                let scale = (100..=500).contains(&scale_factor).then_some(scale_factor);
                match stage.encode_resize(width, height, scale, None) {
                    Some(Ok(frame)) => vec![ActiveStageOutput::ResponseFrame(frame)],
                    Some(Err(e)) => {
                        break 'session Ending::Faulted(session_error(
                            "rdp: encoding a resize failed",
                            &e,
                        ))
                    }
                    // No Display Control channel (pre-2012 Windows, older xrdp)
                    // or it has not finished opening. Deliberately not fatal and
                    // deliberately not a reconnect: the session keeps its
                    // current size and the pane goes on letterboxing, which is
                    // what every RDP client did before MS-RDPEDISP.
                    None => {
                        log::debug!(
                            "rdp: dropped a resize to {width}x{height}; no display-control channel"
                        );
                        Vec::new()
                    }
                }
            }
            Wake::Clipboard(queued) => {
                let Some((message, transfer)) = shared.clipboard.commit(queued) else {
                    continue;
                };
                if let Some(bytes) = clipboard_bytes(&mut stage, message) {
                    if let Err(e) = write_frame(&mut framed, &bytes, WRITE_TIMEOUT).await {
                        break 'session Ending::Faulted(format!("rdp: write failed: {e}"));
                    }
                    transfer.sent();
                }
                continue;
            }
        };

        // Drain the single clipboard callback outside the image lock.
        let reply;
        if from_server {
            (action_frame, reply) = paste_event(shared.clipboard.take_event(), &mut ticket);
        } else {
            reply = false;
        }
        let mut needs_reply = reply;
        while let Some((write, effect)) = action_frame
            .take()
            .and_then(|frame| frame.commit(&shared.alive, gesture::held(&keys, unicode)))
        {
            needs_reply = false;
            use assistant::Effect;
            let message = match effect {
                Effect::Input(ops) => {
                    let encoded = gesture::encode(
                        &mut keys,
                        ops,
                        &mut stage,
                        &mut shared.image.lock_or_recover(),
                    );
                    let mut input = match encoded {
                        Ok(outputs) => outputs,
                        Err(message) => break 'session Ending::Faulted(message),
                    };
                    if let Err(e) = gesture::write(&mut framed, &mut input, WRITE_TIMEOUT).await {
                        break 'session Ending::Faulted(format!("rdp: write failed: {e}"));
                    }
                    outputs.extend(input);
                    None
                }
                Effect::Offer => Some(ClipboardMessage::SendInitiateCopy(vec![
                    ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                ])),
                Effect::Text(text) => {
                    let Some(data) =
                        cliprdr::text_to_format_data(&text, ClipboardFormatId::CF_UNICODETEXT)
                    else {
                        break 'session Ending::Faulted(
                            "rdp: could not encode clipboard text".into(),
                        );
                    };
                    Some(ClipboardMessage::SendFormatData(data))
                }
            };
            if let Some(message) = message {
                let Some(bytes) = clipboard_bytes(&mut stage, message) else {
                    break 'session Ending::Faulted(
                        "rdp: could not encode clipboard transfer".into(),
                    );
                };
                if let Err(e) = write_frame(&mut framed, &bytes, WRITE_TIMEOUT).await {
                    break 'session Ending::Faulted(format!("rdp: write failed: {e}"));
                }
            }
            ticket = write.sent();
            // An eager peer needs the data on the wire before the shortcut. Recheck
            // the unspent chord under the gate even here, without another read.
            if ticket.as_ref().is_some_and(assistant::Frame::shortcut_due) {
                action_frame = ticket.take();
            }
        }
        if needs_reply {
            let error = ClipboardMessage::SendFormatData(FormatDataResponse::new_error());
            if let Some(bytes) = clipboard_bytes(&mut stage, error) {
                if let Err(e) = write_frame(&mut framed, &bytes, WRITE_TIMEOUT).await {
                    break 'session Ending::Faulted(format!("rdp: write failed: {e}"));
                }
            }
        }

        // Outputs are drained OUTSIDE the select above, and that is load
        // bearing: `Framed::write_all` is NOT cancel-safe - it may have
        // partially written the buffer and a later call restarts from the
        // beginning
        // (`ironrdp-async` 0.9.0, `<Framed<S> as FramedWrite>::write_all`),
        // which would corrupt the stream. It must never sit in a losing
        // `select!` branch. Only `read_pdu` / `read_by_hint` / `read_exact` are
        // documented cancel-safe.
        // Do not move this write into the select.
        //
        // The write is now bounded, and that does not make it cancel-safe: it
        // still stays out of the select, and a fired deadline ends the session
        // because the stream is mid-frame.
        //
        // `ActiveStageOutput` is matched exhaustively on purpose: unlike the
        // error kinds it is not `#[non_exhaustive]`, so a version bump that adds
        // a variant should fail the build rather than silently drop it.
        for output in outputs {
            match output {
                // Must go back out or the server stops sending updates.
                ActiveStageOutput::ResponseFrame(frame) => {
                    if let Err(e) = write_frame(&mut framed, &frame, WRITE_TIMEOUT).await {
                        break 'session Ending::Faulted(format!("rdp: write failed: {e}"));
                    }
                }
                // One rect per update, and IronRDP has already unioned every
                // bitmap rect from the same PDU into its bounding box
                // (`ironrdp-session` 0.10.0, `Processor::process_bitmap_update`),
                // so a single update can cover much more than actually changed,
                // and the win here comes from coalescing across updates in
                // time, not from packing many rects into one batch. The batch
                // format stays multi-rect because it costs nothing and the
                // collapse rule still applies.
                ActiveStageOutput::GraphicsUpdate(rect) => {
                    // Drop the all-zero sentinel before converting: inclusive
                    // bounds would turn it into a phantom 1x1 update at the
                    // origin. See `frame::is_empty_sentinel`.
                    if frame::is_empty_sentinel(&rect) {
                        log::trace!("rdp: dropping empty graphics-update sentinel");
                        continue;
                    }
                    if from_server {
                        shared.painted.store(true, Ordering::Release);
                    }
                    let armed = {
                        let mut batcher = shared.batcher.lock_or_recover();
                        let was_empty = batcher.is_empty();
                        batcher.push(Rect::from_inclusive(&rect));
                        was_empty && !batcher.is_empty()
                    };
                    // Only on the empty -> non-empty edge, so a busy desktop
                    // costs one notification per pull cycle rather than one
                    // per PDU. Race-free in the direction that matters: the
                    // edge is evaluated under the same lock as the push, so a
                    // pull that drains in between re-arms on the next push.
                    if armed {
                        emit(&RdpEvent::FrameReady);
                    }
                }
                ActiveStageOutput::PointerDefault => emit(&RdpEvent::PointerDefault),
                ActiveStageOutput::PointerHidden => emit(&RdpEvent::PointerHidden),
                ActiveStageOutput::PointerPosition { x, y } => {
                    emit(&RdpEvent::PointerPosition { x, y });
                }
                // Unreachable with POINTER_SOFTWARE_RENDERING: the cursor is
                // composited into the framebuffer and arrives as a
                // GraphicsUpdate instead. Handing the bitmap to the frontend
                // for a hardware cursor is deferred.
                ActiveStageOutput::PointerBitmap(pointer) => {
                    log::trace!(
                        "rdp: ignoring pointer bitmap {}x{} (software rendering is on)",
                        pointer.width,
                        pointer.height
                    );
                }
                ActiveStageOutput::Terminate(reason) => {
                    break 'session Ending::Graceful(reason.description());
                }
                ActiveStageOutput::DeactivateAll(mut activation) => {
                    from_server = false;
                    shared.deactivate();
                    log::info!("rdp: DeactivateAll, re-running the activation sequence");
                    // Bounded, unlike every earlier version of this. The
                    // sequence starts in `CapabilitiesExchange`, whose
                    // `next_pdu_hint()` is `Some(&X224_HINT)`
                    // (`ironrdp-connector` 0.9.0, `ConnectionActivationSequence::next_pdu_hint`),
                    // so the first step awaits a read that a server which sent
                    // `ServerDeactivateAll` and then went quiet will never
                    // satisfy. Without a deadline that parks the task here
                    // forever: no PDU reads, no input drain, no `error`, no
                    // `disconnected`, and `rdp_list_sessions` still saying
                    // `alive: true` - a hang indistinguishable from an idle
                    // session, which is worse than a crash. Every other leg of
                    // the connection is bounded; this was the only hole.
                    let reactivated = match tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        reactivate(&mut framed, &mut activation),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            break 'session Ending::Faulted(format!(
                                "rdp: the server stopped responding during the \
                                 deactivation-reactivation sequence (no progress in {}s)",
                                HANDSHAKE_TIMEOUT.as_secs()
                            ))
                        }
                    };
                    let Reactivation {
                        width: new_width,
                        height: new_height,
                        share_id,
                        server_pointer,
                        software_pointer,
                    } = match reactivated {
                        Ok(values) => values,
                        Err(e) => break 'session Ending::Faulted(e),
                    };
                    // Framebuffer, dims and batcher, validated together.
                    if let Err(e) = apply_reactivation(&shared, new_width, new_height) {
                        break 'session Ending::Faulted(e);
                    }
                    stage.set_fastpath_processor(
                        fast_path::ProcessorBuilder {
                            io_channel_id,
                            user_channel_id,
                            share_id,
                            enable_server_pointer: server_pointer,
                            pointer_software_rendering: software_pointer,
                            // `compression_type: None` in build_config, so no
                            // decompressor was in use before either.
                            bulk_decompressor: None,
                        }
                        .build(),
                    );
                    stage.set_share_id(share_id);
                    stage.set_enable_server_pointer(server_pointer);
                    emit(&RdpEvent::Resize {
                        width: new_width,
                        height: new_height,
                    });
                    // Known and accepted: `ActiveStage::process` appends
                    // processor updates AFTER the x224 outputs, so a
                    // `GraphicsUpdate` carrying old-framebuffer coordinates can
                    // still be in `outputs` behind us and will land in the
                    // already-resized batcher. It gets clipped to the new
                    // framebuffer and the server repaints, so the worst case is
                    // a transient artifact rather than bad geometry.
                }
                // UDP sideband transport is out of scope; the server falls back
                // to the TCP connection when the client never establishes it.
                ActiveStageOutput::MultitransportRequest(pdu) => {
                    log::debug!(
                        "rdp: ignoring multitransport request id={} protocol={:?}",
                        pdu.request_id,
                        pdu.requested_protocol
                    );
                }
                // Informational network measurements. The x224 processor
                // answers RTT probes itself; nothing to do with these.
                ActiveStageOutput::AutoDetect(request) => {
                    log::debug!("rdp: autodetect result {request:?}");
                }
            }
        }
    };

    assistant::revoke_rdp(&shared.alive);
    let reason = match ending {
        Ending::Graceful(reason) => reason,
        Ending::Faulted(message) => {
            emit(&RdpEvent::Error {
                message: message.clone(),
            });
            message
        }
    };
    log::info!("rdp: session ended: {reason}");
    emit(&RdpEvent::Disconnected { reason });
}

/// Feed one input batch through the session's key/button state, expanding
/// `ReleaseAll` markers in place.
///
/// A batch is split into runs around each marker rather than applied wholesale,
/// so ordering survives: releasing everything and then pressing a key in the
/// same batch must not release the key that was just pressed.
fn apply_input(
    keys: &mut Database,
    ops: Vec<InputOp>,
) -> Vec<ironrdp_pdu::input::fast_path::FastPathInputEvent> {
    let mut out = Vec::with_capacity(ops.len());
    let mut run: Vec<Operation> = Vec::new();
    for item in ops {
        match item {
            InputOp::Op(op) => run.push(op),
            InputOp::ReleaseAll => {
                if !run.is_empty() {
                    out.extend(keys.apply(core::mem::take(&mut run)));
                }
                out.extend(keys.release_all());
            }
        }
    }
    if !run.is_empty() {
        out.extend(keys.apply(run));
    }
    out
}

/// What the server told us in the `Finalized` state of a reactivation.
///
/// The pointer flags are re-read rather than assumed unchanged: the server
/// renegotiates capabilities, so it may have changed its mind about them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reactivation {
    width: u16,
    height: u16,
    share_id: u32,
    server_pointer: bool,
    software_pointer: bool,
}

/// Drive a Deactivation-Reactivation sequence to completion.
///
/// Has no internal deadline on purpose - the caller wraps it in one, because
/// the natural budget is the same `HANDSHAKE_TIMEOUT` the rest of the
/// activation sequence gets and there is no reason for this to invent a second
/// one. Not busy-spinning either: `Finalized` and `Consumed` both make `step`
/// return `Err`, so the loop cannot run hot.
async fn reactivate(
    framed: &mut TlsFramed,
    activation: &mut ConnectionActivationSequence,
) -> Result<Reactivation, String> {
    let mut buf = WriteBuf::new();
    loop {
        if let ConnectionActivationState::Finalized {
            desktop_size,
            share_id,
            enable_server_pointer,
            pointer_software_rendering,
            ..
        } = activation.connection_activation_state()
        {
            return Ok(Reactivation {
                width: desktop_size.width,
                height: desktop_size.height,
                share_id,
                server_pointer: enable_server_pointer,
                software_pointer: pointer_software_rendering,
            });
        }
        ironrdp_tokio::single_sequence_step(framed, activation, &mut buf)
            .await
            .map_err(|e| format!("rdp: reactivation step failed: {e}"))?;
    }
}

/// Adopt a new desktop size after a reactivation: rebuild the framebuffer,
/// publish the new dims, and drop whatever the batcher had accumulated.
///
/// Split out from the `DeactivateAll` arm because it is the stateful half -
/// three pieces of shared state that have to move together - and because it is
/// the only part of the reactivation path testable without a live TLS stream.
/// The three `ActiveStage` calls that follow it in the arm are single
/// delegating setters with no logic of their own.
///
/// Rejects a zero axis for the same reason `connect` does: `DecodedImage::new`
/// would build an empty framebuffer and the session would look alive while
/// being incapable of ever producing a frame.
fn apply_reactivation(shared: &Shared, width: u16, height: u16) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Err(format!(
            "rdp: the server reactivated with an unusable desktop size of {width}x{height}"
        ));
    }
    {
        let mut image = shared.image.lock_or_recover();
        *image = DecodedImage::new(PixelFormat::RgbA32, width, height);
    }
    // Whatever had accumulated describes a framebuffer that no longer exists.
    // The new one is blank and the server repaints it, so the next deltas are
    // already correct - no point shipping a black keyframe first.
    shared.batcher.lock_or_recover().resize(width, height);
    *shared.dims.lock_or_recover() = (width, height);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::frame::RECT_LEN;
    use super::*;
    use ironrdp_connector::{ConnectorError, ConnectorErrorKind, NegotiationFailure};
    use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent};
    use ironrdp_pdu::nego::FailureCode;

    fn config_input(security: RdpSecurityMode) -> RdpOpenInput {
        RdpOpenInput {
            host: "win.example.com".into(),
            port: 3389,
            username: "admin".into(),
            domain: Some("CORP".into()),
            credential: super::super::RdpCredential::Keychain {
                service: "tervia-rdp".into(),
                account: "abc::password".into(),
            },
            width: 1280,
            height: 800,
            expected_cert_fingerprint: None,
            scale_factor: 0,
            clipboard: RdpClipboardMode::Both,
            security,
        }
    }

    /// The frontend reads these tags and fields by name, so the serialised
    /// shape is the contract. `rename_all_fields` is what turns
    /// `desktop_width` into `desktopWidth`; without it the frontend silently
    /// reads `undefined`.
    #[test]
    fn event_field_names_are_camel_case() {
        let json = |event: &RdpEvent| serde_json::to_string(event).expect("serialize");

        assert_eq!(
            json(&RdpEvent::Connected {
                desktop_width: 1280,
                desktop_height: 800,
                server_fingerprint: "AA:BB".into(),
            }),
            r#"{"type":"connected","desktopWidth":1280,"desktopHeight":800,"serverFingerprint":"AA:BB"}"#
        );
        assert_eq!(
            json(&RdpEvent::CertPrompt {
                prompt_id: "rdp-cert-1".into(),
                fingerprint: "AA:BB".into(),
                host: "win.example.com".into(),
                subject: "CN=WIN-HOST".into(),
                issuer: "CN=WIN-HOST".into(),
            }),
            r#"{"type":"certPrompt","promptId":"rdp-cert-1","fingerprint":"AA:BB","host":"win.example.com","subject":"CN=WIN-HOST","issuer":"CN=WIN-HOST"}"#
        );
        assert_eq!(
            json(&RdpEvent::Resize {
                width: 1920,
                height: 1080
            }),
            r#"{"type":"resize","width":1920,"height":1080}"#
        );
        assert_eq!(
            json(&RdpEvent::PointerDefault),
            r#"{"type":"pointerDefault"}"#
        );
        assert_eq!(
            json(&RdpEvent::PointerHidden),
            r#"{"type":"pointerHidden"}"#
        );
        assert_eq!(
            json(&RdpEvent::PointerPosition { x: 7, y: 9 }),
            r#"{"type":"pointerPosition","x":7,"y":9}"#
        );
        // The tag the frontend's pull loop switches on, and the whole payload:
        // pixels are collected with `rdp_take_frame`, never sent here.
        assert_eq!(json(&RdpEvent::FrameReady), r#"{"type":"frameReady"}"#);
        assert_eq!(
            json(&RdpEvent::Disconnected {
                reason: "user initiated disconnect".into()
            }),
            r#"{"type":"disconnected","reason":"user initiated disconnect"}"#
        );
        assert_eq!(
            json(&RdpEvent::Error {
                message: "rdp: write failed".into()
            }),
            r#"{"type":"error","message":"rdp: write failed"}"#
        );
    }

    /// NLA is not optional: falling back to the legacy graphical-login path
    /// would join every static channel before authentication.
    #[test]
    fn config_enforces_nla_and_software_pointer() {
        let config = build_config(&config_input(RdpSecurityMode::Nla), "secret");
        assert!(!config.enable_tls, "no legacy TLS-only downgrade");
        assert!(config.enable_credssp, "NLA required");
        assert!(
            !config.autologon,
            "NLA already authenticates; the Client Info PDU needs no logon hint"
        );
        assert!(
            config.enable_server_pointer,
            "pointer PDUs must be processed or there is no cursor at all"
        );
        assert!(
            config.pointer_software_rendering,
            "the cursor must be composited into the framebuffer"
        );
        assert!(config.compression_type.is_none());
        assert_eq!(config.domain.as_deref(), Some("CORP"));
        assert_eq!(config.desktop_size.width, 1280);
        assert_eq!(config.desktop_size.height, 800);
        // The resolved plaintext is what reaches CredSSP, never the reference.
        assert!(matches!(
            config.credentials,
            Credentials::UsernamePassword { ref password, .. } if password == "secret"
        ));
    }

    /// TLS only is the arm a Linux host without NLA can answer: `SSL` instead of
    /// `HYBRID | HYBRID_EX`, no CredSSP leg, and the logon hint that makes the
    /// server use the credentials the Client Info PDU carries.
    #[test]
    fn config_tls_only_offers_ssl_and_asks_for_the_logon() {
        let config = build_config(&config_input(RdpSecurityMode::Tls), "secret");

        assert!(config.enable_tls, "TLS only must offer PROTOCOL_SSL");
        assert!(!config.enable_credssp, "no NLA in this arm");
        assert!(
            config.autologon,
            "a saved credential the server never uses is a login screen"
        );
    }

    fn negotiation_failure(code: FailureCode) -> ConnectorError {
        ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(NegotiationFailure::from(code)),
        )
    }

    /// A server that falls back to Standard RDP Security answers with a
    /// successful confirm, so the connector reports it as a reason string
    /// rather than a failure code. This pins both that text and the arm split.
    #[test]
    fn standard_security_fallback_advice_follows_the_mode() {
        let err = ConnectorError::reason(
            "Initiation",
            "client advertised HYBRID | HYBRID_EX, but server selected STANDARD_RDP_SECURITY",
        );

        let nla = connect_error(
            "rdp: security negotiation failed",
            RdpSecurityMode::Nla,
            &err,
        );
        assert!(nla.contains("TLS only"), "got: {nla}");

        let tls = connect_error(
            "rdp: security negotiation failed",
            RdpSecurityMode::Tls,
            &err,
        );
        assert!(tls.contains("security_layer"), "got: {tls}");
    }

    /// The one advice sentence that is false in the other mode: a TLS-only
    /// connection meeting an NLA-only server is not "already requests CredSSP".
    #[test]
    fn hybrid_required_advice_follows_the_mode() {
        let err = negotiation_failure(FailureCode::HYBRID_REQUIRED_BY_SERVER);

        let tls = connect_error(
            "rdp: security negotiation failed",
            RdpSecurityMode::Tls,
            &err,
        );
        assert!(tls.contains("Set it to NLA"), "got: {tls}");
        assert!(!tls.contains("already requests CredSSP"), "got: {tls}");

        let nla = connect_error(
            "rdp: security negotiation failed",
            RdpSecurityMode::Nla,
            &err,
        );
        assert!(nla.contains("already requests CredSSP"), "got: {nla}");
    }

    /// An NLA rejection is the most common real failure, and IronRDP renders it
    /// as the single word "CredSSP" unless the source chain is walked. This
    /// pins the walking, not IronRDP's wording.
    #[test]
    fn error_flattening_recovers_a_hidden_cause() {
        #[derive(Debug)]
        struct Inner;
        impl core::fmt::Display for Inner {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("the user name or password is incorrect")
            }
        }
        impl core::error::Error for Inner {}

        #[derive(Debug)]
        struct Outer(Inner);
        impl core::fmt::Display for Outer {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                // Exactly what ConnectorErrorKind::Credssp does: drop the cause.
                f.write_str("CredSSP")
            }
        }
        impl core::error::Error for Outer {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let outer = Outer(Inner);
        assert_eq!(
            outer.to_string(),
            "CredSSP",
            "the lossy Display we work around"
        );
        assert_eq!(
            flatten(&outer, core::error::Error::source(&outer)),
            "CredSSP: the user name or password is incorrect"
        );
    }

    /// `n` distinct key presses. Distinct because `Database` suppresses no-op
    /// transitions, so repeating a scancode would emit nothing; distinct keys
    /// give exactly one fastpath event each. Codes 0..256 are plain and
    /// 256..512 carry the extended flag, which is the full width of the
    /// keyboard bit array.
    fn distinct_key_presses(n: usize) -> Vec<InputOp> {
        (0..n)
            .map(|i| {
                let extended = i >= 256;
                let code = u8::try_from(i % 256).expect("masked into range");
                InputOp::Op(Operation::KeyPressed(ironrdp_input::Scancode::from_u8(
                    extended, code,
                )))
            })
            .collect()
    }

    /// Chunk the way the `Wake::Input` arm does, so these tests exercise the
    /// same split the session task performs.
    fn chunks_of(events: &[FastPathInputEvent]) -> Vec<&[FastPathInputEvent]> {
        events.chunks(MAX_FASTPATH_EVENTS).collect()
    }

    /// A batch bigger than one PDU must split, not fail. Before chunking this
    /// was an `Ending::Faulted`, i.e. `error` + `disconnected` and the tab
    /// gone - not a dropped batch.
    #[test]
    fn oversized_input_batch_is_chunked_not_fatal() {
        let mut keys = Database::new();
        let events = apply_input(&mut keys, distinct_key_presses(300));
        assert_eq!(events.len(), 300, "one event per distinct key press");

        let chunks = chunks_of(&events);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), MAX_FASTPATH_EVENTS);
        assert_eq!(chunks[1].len(), 300 - MAX_FASTPATH_EVENTS);

        // Order must survive the split, or keystrokes arrive transposed.
        let rejoined: Vec<FastPathInputEvent> =
            chunks.iter().flat_map(|c| c.iter().cloned()).collect();
        assert_eq!(rejoined, events, "chunks cover the input exactly, in order");

        for (i, chunk) in chunks.iter().enumerate() {
            assert!(
                FastPathInput::new(chunk.to_vec()).is_ok(),
                "chunk {i} must be encodable"
            );
        }
    }

    /// The boundary. The `is_err` on 256 is the oracle for
    /// `MAX_FASTPATH_EVENTS` itself: if upstream ever moves the cap, this fails
    /// rather than the constant silently drifting out of step.
    #[test]
    fn chunk_boundary_is_255() {
        let mut keys = Database::new();
        let exact = apply_input(&mut keys, distinct_key_presses(MAX_FASTPATH_EVENTS));
        assert_eq!(exact.len(), 255);
        assert_eq!(chunks_of(&exact).len(), 1, "255 still fits one PDU");
        assert!(FastPathInput::new(exact.clone()).is_ok());

        let mut keys = Database::new();
        let over = apply_input(&mut keys, distinct_key_presses(MAX_FASTPATH_EVENTS + 1));
        assert_eq!(over.len(), 256);
        let chunks = chunks_of(&over);
        assert_eq!(chunks.len(), 2, "256 needs two");
        assert_eq!((chunks[0].len(), chunks[1].len()), (255, 1));
        assert!(
            FastPathInput::new(over).is_err(),
            "unchunked, 256 events are rejected - this is the bug the chunking fixes"
        );
    }

    /// `releaseAll` can blow the cap on its own, with no oversized batch from
    /// the caller: it releases everything currently held, and "everything" is
    /// bounded only by the 512-bit keyboard array.
    #[test]
    fn release_all_alone_can_exceed_the_cap() {
        let mut keys = Database::new();
        // Press 300 keys, chunked the way the session task would.
        let pressed = apply_input(&mut keys, distinct_key_presses(300));
        assert_eq!(pressed.len(), 300);

        // Now one single-item batch. This is the whole input from the caller.
        let released = apply_input(&mut keys, vec![InputOp::ReleaseAll]);
        assert_eq!(
            released.len(),
            300,
            "release_all emits one event per held key"
        );
        assert!(
            FastPathInput::new(released.clone()).is_err(),
            "a lone releaseAll would have killed the session"
        );

        let chunks = chunks_of(&released);
        assert_eq!(chunks.len(), 2);
        for chunk in &chunks {
            assert!(FastPathInput::new(chunk.to_vec()).is_ok());
        }
    }

    /// A framebuffer of `width` x `height` with a recognisable fill, wrapped in
    /// the shared state the session task and the command layer both touch.
    fn shared_fixture(width: u16, height: u16) -> Arc<Shared> {
        Arc::new(Shared {
            image: Mutex::new(DecodedImage::new(PixelFormat::RgbA32, width, height)),
            batcher: Mutex::new(FrameBatcher::new(width, height)),
            mirrors: Mutex::new(Vec::new()),
            dims: Mutex::new((width, height)),
            alive: AtomicBool::new(true),
            epoch: AtomicU64::new(0),
            painted: AtomicBool::new(false),
            clipboard: Arc::new(ClipboardShared::new(RdpClipboardMode::Both)),
        })
    }

    /// A session with no network behind it. Everything `RdpSession` needs is
    /// constructible, and there is no task. The receiver comes back with it
    /// rather than being dropped: dropping it closes the channel, after which
    /// every `send_input` reports `Closed` instead of exercising the queue.
    /// Enough to exercise `keyframe`, `add_mirror_sink`, `send_input`, `info`
    /// and `close`'s event, which are otherwise only reachable through a real
    /// connect.
    fn session_fixture(
        shared: Arc<Shared>,
        primary: EventSink,
    ) -> (Arc<RdpSession>, mpsc::Receiver<SessionOp>) {
        let (input_tx, input_rx) = mpsc::channel::<SessionOp>(INPUT_QUEUE_DEPTH);
        let session = Arc::new(RdpSession {
            input_tx,
            writing: tokio::sync::watch::channel(false).0,
            task: tokio::sync::Mutex::new(None),
            exit_signal: Mutex::new(None),
            shared,
            primary,
            host: "win.example.com".to_owned(),
            username: "admin".to_owned(),
            fingerprint: "AA:BB".to_owned(),
            created_at_ms: 1,
            domain: None,
            peer: "127.0.0.1:3389".parse().unwrap(),
            binding: std::sync::OnceLock::new(),
        });
        (session, input_rx)
    }

    /// Records what a sink received, in order, tagging each payload by kind so
    /// a test can prove pixels never travel on it.
    #[derive(Default)]
    struct Recorder {
        seen: Mutex<Vec<(&'static str, String, usize)>>,
    }

    fn recording(recorder: &Arc<Recorder>) -> EventSink {
        let recorder = Arc::clone(recorder);
        EventSink::new(move |body| {
            let entry = match body {
                InvokeResponseBody::Json(json) => ("json", json, 0),
                InvokeResponseBody::Raw(bytes) => ("raw", String::new(), bytes.len()),
            };
            recorder.seen.lock_or_recover().push(entry);
            Ok(())
        })
    }

    // The assistant fixtures install a chat in the process-wide gate.
    static CHAT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    #[tokio::test]
    async fn rdp_pause_retains_one_result_without_pixels_or_control() {
        use assistant::{Effect, Frame};
        use ironrdp_cliprdr::backend::CliprdrBackend;
        let _chat = CHAT.acquire().await.unwrap();
        for anthropic in [false, true] {
            for (name, stop, expected) in [
                ("rdp_click", "during", "Input may already have been sent"),
                ("rdp_key", "after append", "already appended"),
                ("rdp_click", "sent", "Input sent, effect not verified."),
                ("rdp_key", "sent", "Input sent, effect not verified."),
                ("rdp_paste", "sent", "Shift+Insert and text sent"),
                (
                    "rdp_paste",
                    "withdrawn",
                    "Shift+Insert sent. Remote clipboard replaced. Offer withdrawn.",
                ),
                ("rdp_paste", "held", "No keys sent."),
            ] {
                let shared = shared_fixture(64, 32);
                let (session, mut rx) = session_fixture(shared.clone(), recording(&Arc::default()));
                let binding = session.bind(0, 2).unwrap();
                let clip = &shared.clipboard;
                let mut backend =
                    TerviaCliprdrBackend::new(clip.clone(), session.input_tx.downgrade());
                backend.on_ready();
                let (frame, mut actions) = Frame::test_action(session, binding, name, anthropic);
                let pause = || assistant::manual_input(&shared.alive, || {});
                let commit = |f: Frame| f.commit(&shared.alive, false).unwrap();
                if stop == "held" {
                    assert!(frame.commit(&shared.alive, true).is_none());
                } else if name == "rdp_paste" {
                    let (offer, Effect::Offer) = commit(frame) else {
                        panic!()
                    };
                    let mut ticket = offer.sent();
                    backend.on_format_list_response(true);
                    paste_event(clip.take_event(), &mut ticket);
                    let mut next = ticket.unwrap();
                    next.test_expire();
                    let (chord, Effect::Input(_)) = commit(next.on_timer().unwrap()) else {
                        panic!()
                    };
                    let text = chord.sent().unwrap();
                    if stop == "withdrawn" {
                        text.withdraw(true);
                    } else {
                        let (reply, Effect::Text(_)) = commit(text) else {
                            panic!()
                        };
                        let repeat = reply.sent().unwrap();
                        pause();
                        assert!(repeat.commit(&shared.alive, false).is_none());
                    }
                } else {
                    let (write, Effect::Input(_)) = commit(frame) else {
                        panic!()
                    };
                    if stop == "during" {
                        pause();
                    }
                    assert!(write.sent().is_none());
                    if stop == "after append" {
                        Frame::test_append();
                    }
                }
                pause();
                let body = Frame::test_paused_request();
                let messages = body["messages"].as_array().unwrap();
                assert_eq!(
                    messages.len(),
                    if anthropic { 3 } else { 4 },
                    "{name} {stop}"
                );
                let call = &messages[messages.len() - 2];
                let result = &messages[messages.len() - 1];
                let status = if anthropic {
                    assert_eq!(call["content"][0]["id"], "call_1");
                    assert_eq!(result["content"][0]["tool_use_id"], "call_1");
                    &result["content"][0]["content"][0]["text"]
                } else {
                    assert_eq!(call["tool_calls"][0]["id"], "call_1");
                    assert_eq!(result["tool_call_id"], "call_1");
                    &result["content"]
                };
                let status = status.as_str().unwrap();
                assert!(status.contains(expected), "{name} {stop}: {status}");
                if !matches!(stop, "during" | "after append") {
                    assert!(status.contains("Observe the screen. Do not repeat."));
                }
                assert!(!body["messages"].to_string().contains(r#""type":"image"#));
                assert_eq!(body["tools"].as_array().unwrap().len(), 1);
                assert!(body["tools"].to_string().contains("rdp_screenshot"));
                assert!(rx.try_recv().is_err());
                let cards = actions();
                assert_eq!(cards.len(), if stop == "held" { 1 } else { 2 });
                assert_eq!(
                    cards.last().unwrap(),
                    if matches!(stop, "held" | "withdrawn") {
                        "notSent"
                    } else {
                        "sent"
                    }
                );
            }
        }
    }

    #[tokio::test]
    async fn rdp_termination_waits_only_for_committed_input() {
        use assistant::{Effect, Frame};
        use futures_util::poll;
        use ironrdp_cliprdr::backend::CliprdrBackend;
        use tokio::io::AsyncReadExt;
        let _chat = CHAT.acquire().await.unwrap();
        for (exit, close) in [(false, false), (true, false), (true, true)] {
            for stop in ["before", "peer", "up", "failure"] {
                let shared = shared_fixture(64, 32);
                let (session, _rx) = session_fixture(shared.clone(), recording(&Arc::default()));
                let binding = session.bind(0, 2).unwrap();
                let name = if stop == "peer" {
                    "rdp_paste"
                } else {
                    "rdp_drag"
                };
                TerviaCliprdrBackend::new(shared.clipboard.clone(), session.input_tx.downgrade())
                    .on_ready();
                let (frame, _actions) = Frame::test_action(session.clone(), binding, name, false);
                let reply = Frame::test_terminate(frame.owner(), exit, close);
                tokio::pin!(reply);
                if stop == "before" {
                    assert!(poll!(&mut reply).is_ready());
                    assert!(frame.commit(&shared.alive, false).is_none());
                    continue;
                }
                let (write, effect) = frame.commit(&shared.alive, false).unwrap();
                if stop == "peer" {
                    assert!(matches!(effect, Effect::Offer));
                    let ticket = write.sent().unwrap();
                    assert!(poll!(&mut reply).is_ready());
                    assert!(ticket.accept().is_none());
                    continue;
                }
                let Effect::Input(ops) = effect else { panic!() };
                let mut frames = gesture::tests::outputs(&mut Database::new(), ops);
                assert_eq!(frames.len(), 6);
                // Room for the initial move and button-down only.
                let (socket, mut peer) = tokio::io::duplex(16);
                let mut writer = TokioFramed::new(socket);
                let send = gesture::write(&mut writer, &mut frames, Duration::from_secs(2));
                tokio::pin!(send);
                assert!(poll!(&mut send).is_pending());
                let mut down = [0; 16];
                assert!(matches!(
                    poll!(std::pin::pin!(peer.read_exact(&mut down))),
                    std::task::Poll::Ready(Ok(16))
                ));
                assert_eq!(&down[9..], &[0x20, 0, 0x90, 0, 0, 0, 0]);
                assert!(poll!(&mut reply).is_pending(), "released before button-up");
                assert!(Frame::test_revoked() && session.writing());
                if stop == "failure" {
                    drop(peer);
                    assert!(send.await.is_err());
                    drop(write);
                } else {
                    let mut rest = [0; 5 * 9];
                    tokio::time::timeout(Duration::from_secs(3), async {
                        tokio::try_join!(send, peer.read_exact(&mut rest)).unwrap();
                    })
                    .await
                    .unwrap();
                    assert_eq!(&rest[38..], &[0x20, 0, 0x10, 1, 0, 1, 0]);
                    assert!(poll!(&mut reply).is_pending());
                    assert!(write.sent().is_none());
                }
                assert!(poll!(&mut reply).is_ready());
            }
        }
    }

    #[tokio::test]
    async fn rdp_paste_one_shortcut_repeated_reads_and_revocation() {
        let _chat = CHAT.acquire().await.unwrap();
        use assistant::Effect;
        use ironrdp_cliprdr::backend::CliprdrBackend;
        use ironrdp_cliprdr::pdu::FormatDataRequest;
        for stop in [
            "before offer",
            "offer",
            "before ok",
            "reject",
            "replace",
            "list timeout",
            "before prefetch",
            "during prefetch",
            "after prefetch",
            "early chord",
            "early repeat",
            "early held",
            "early replace",
            "chord",
            "after chord",
            "before reply",
            "text timeout",
            "text",
            "repeat",
            "consume",
            "end",
        ] {
            let shared = shared_fixture(64, 32);
            let (session, mut rx) = session_fixture(shared.clone(), recording(&Arc::default()));
            let binding = session.bind(0, 2).unwrap();
            let clip = &shared.clipboard;
            let mut backend = TerviaCliprdrBackend::new(clip.clone(), session.input_tx.downgrade());
            backend.on_ready();
            let (frame, mut actions) =
                assistant::Frame::test_action(session.clone(), binding, "rdp_paste", false);
            let owner = frame.owner();
            let pause = || assistant::manual_input(&shared.alive, || {});
            let commit = |f: assistant::Frame| f.commit(&shared.alive, false);
            let request =
                |b: &mut TerviaCliprdrBackend, ticket: &mut Option<assistant::Frame>, format| {
                    b.on_format_data_request(FormatDataRequest { format });
                    let (action, reply) = paste_event(clip.take_event(), ticket);
                    assert!(reply);
                    action.and_then(commit)
                };
            if stop == "before offer" {
                pause();
                assert!(commit(frame).is_none());
                continue;
            }
            let (list, Effect::Offer) = commit(frame).unwrap() else {
                panic!()
            };
            assert!(session.writing());
            if stop == "offer" {
                pause();
            }
            let mut ticket = list.sent();
            assert!(!session.writing() && !clip.can_paste(owner));
            let unicode = ClipboardFormatId::CF_UNICODETEXT;
            assert!(request(&mut backend, &mut ticket, unicode).is_none());
            if stop == "before ok" {
                pause();
            }
            if stop == "replace" {
                backend.on_remote_copy(&[]);
                assert!(paste_event(clip.take_event(), &mut ticket).0.is_none());
            }
            if stop == "list timeout" {
                ticket.as_mut().unwrap().test_expire();
            }
            backend.on_format_list_response(stop != "reject");
            let (chord, reply) = paste_event(clip.take_event(), &mut ticket);
            assert!(!reply && clip.can_paste(owner));
            assert!(
                chord.is_none(),
                "OK must allow an eager request before Shift+Insert"
            );
            if matches!(
                stop,
                "offer" | "before ok" | "replace" | "reject" | "list timeout"
            ) {
                assert!(ticket.is_none());
                assert_eq!(actions(), ["committed", "notSent"]);
                continue;
            }
            assert!(!session.writing());
            assert!(request(&mut backend, &mut ticket, ClipboardFormatId::CF_TEXT).is_none());
            if stop == "early replace" {
                backend.on_remote_copy(&[]);
                assert!(paste_event(clip.take_event(), &mut ticket).0.is_none());
                assert!(ticket.is_none());
                assert_eq!(actions(), ["committed", "notSent"]);
                continue;
            }
            let early = stop.starts_with("early") || stop.ends_with("prefetch");
            let chord = if early {
                if stop == "before prefetch" {
                    pause();
                }
                let Some((write, Effect::Text(text))) = request(&mut backend, &mut ticket, unicode)
                else {
                    assert_eq!(stop, "before prefetch");
                    assert_eq!(actions(), ["committed", "notSent"]);
                    continue;
                };
                assert_eq!(&*text, "one\ntwo\n");
                if stop == "during prefetch" {
                    pause();
                }
                let next = write.sent();
                if stop == "after prefetch" {
                    pause();
                }
                if next.as_ref().is_some_and(assistant::Frame::shortcut_due) {
                    next.and_then(|frame| frame.commit(&shared.alive, stop == "early held"))
                } else {
                    None
                }
            } else {
                let mut next = ticket.take().unwrap();
                next.test_expire();
                next.on_timer().and_then(commit)
            };
            let Some((write, Effect::Input(ops))) = chord else {
                assert!(matches!(
                    stop,
                    "during prefetch" | "after prefetch" | "early held"
                ));
                assert_eq!(actions(), ["committed", "uncertain"]);
                continue;
            };
            let mut keys = Database::new();
            let input = FastPathInput::new(apply_input(&mut keys, ops)).unwrap();
            assert_eq!(
                &ironrdp_core::encode_vec(&input).unwrap()[2..],
                &[0, 0x2a, 2, 0x52, 3, 0x52, 1, 0x2a]
            );
            assert!(!gesture::held(&keys, 0));
            if matches!(stop, "chord" | "early chord") {
                pause();
            }
            ticket = write.sent();
            if early {
                if stop == "early repeat" {
                    assistant::Frame::test_advance(false);
                    let (write, Effect::Text(text)) =
                        request(&mut backend, &mut ticket, unicode).unwrap()
                    else {
                        panic!()
                    };
                    assert_eq!(&*text, "one\ntwo\n");
                    ticket = write.sent();
                    assistant::Frame::test_advance(true);
                }
                assert!(request(&mut backend, &mut ticket, unicode).is_none());
                assert_eq!(actions(), ["committed", "sent"]);
                continue;
            }
            assert!(request(&mut backend, &mut ticket, ClipboardFormatId::CF_TEXT).is_none());
            if stop == "after chord" {
                backend.on_remote_copy(&[]);
                assert!(paste_event(clip.take_event(), &mut ticket).0.is_none());
            }
            backend.on_format_data_request(FormatDataRequest { format: unicode });
            if stop == "before reply" {
                pause();
            }
            if stop == "text timeout" {
                ticket.as_mut().unwrap().test_expire();
            }
            if stop == "end" {
                session.revoke();
            }
            let (action, reply) = paste_event(clip.take_event(), &mut ticket);
            assert!(reply && rx.try_recv().is_err());
            let Some((write, Effect::Text(text))) = action.and_then(commit) else {
                if stop == "end" {
                    assert!(!clip.held(owner));
                } else {
                    assert!(matches!(
                        stop,
                        "chord" | "after chord" | "before reply" | "text timeout"
                    ));
                    assert_eq!(actions(), ["committed", "notSent"]);
                }
                continue;
            };
            assert_eq!(&*text, "one\ntwo\n");
            if stop == "text" {
                pause();
            }
            ticket = write.sent();
            if stop != "text" {
                assistant::Frame::test_advance(false);
                let (repeat, Effect::Text(again)) =
                    request(&mut backend, &mut ticket, unicode).unwrap()
                else {
                    panic!()
                };
                assert_eq!(text, again);
                if stop == "repeat" {
                    pause();
                } else {
                    assistant::Frame::test_advance(true);
                }
                ticket = repeat.sent();
            }
            assert!(request(&mut backend, &mut ticket, unicode).is_none());
            assert_eq!(actions(), ["committed", "sent"]);
            assert!(!session.writing());
        }
    }

    #[test]
    fn rdp_binding_is_private_to_the_live_pane() {
        let (session, _rx) = session_fixture(shared_fixture(64, 32), recording(&Arc::default()));
        let token = session.bind(1, 2).unwrap();
        assert!(session.bind(1, 2).is_none());
        assert!(session.matches(1, 2, token));
        assert!(!session.matches(2, 2, token));
        assert!(!session.matches(1, 3, token));
        assert!(!session.matches(1, 2, Uuid::new_v4()));
        let target = session.target(2).unwrap();
        assert!(target.label().contains("loopback"));
        assert!(target.label().contains("AA:BB"));
        assert_eq!(serde_json::to_value(target).unwrap()["kind"], "rdp");
        assert!(!serde_json::to_string(&session.info(1))
            .unwrap()
            .contains(&token.to_string()));
        session.revoke();
        assert!(!session.matches(1, 2, token));
    }

    #[test]
    fn rdp_epoch_requires_new_paint_without_draining_updates() {
        let shared = shared_fixture(64, 32);
        let (session, _rx) = session_fixture(shared.clone(), recording(&Arc::default()));
        let before = session.epoch();
        assert!(session.capture(before).is_err());
        shared.painted.store(true, Ordering::Release);
        shared.batcher.lock_or_recover().push(Rect {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
        });
        let shot = session.capture(before).unwrap();
        assert_eq!((shot.width, shot.height), (64, 32));
        assert!(!shared.batcher.lock_or_recover().is_empty());
        for (w, h) in [(64, 32), (128, 32), (64, 32)] {
            shared.deactivate();
            apply_reactivation(&shared, w, h).unwrap();
            assert!(session.capture(session.epoch()).is_err());
            shared.painted.store(true, Ordering::Release);
            assert!(session.capture(before).is_err());
            assert!(session.capture(session.epoch()).is_ok());
        }
    }

    /// The stateful half of a reactivation: framebuffer, dims and batcher have
    /// to move together, and stale rects describing the old framebuffer must go.
    #[test]
    fn reactivation_rebuilds_the_framebuffer_and_clears_stale_rects() {
        let shared = shared_fixture(1280, 800);
        // A rect that only makes sense at the old size.
        shared.batcher.lock_or_recover().push(Rect {
            x: 1000,
            y: 700,
            w: 200,
            h: 80,
        });
        assert!(!shared.batcher.lock_or_recover().is_empty());

        apply_reactivation(&shared, 640, 480).expect("valid size");

        assert_eq!(*shared.dims.lock_or_recover(), (640, 480), "dims published");
        {
            let image = shared.image.lock_or_recover();
            assert_eq!((image.width(), image.height()), (640, 480));
            assert_eq!(
                image.data().len(),
                640 * 480 * 4,
                "the framebuffer was rebuilt, not resized in place"
            );
        }

        // The new batcher really is at the new size: the old rect is gone, and
        // one valid only at the old size is now clipped away entirely.
        let mut batcher = shared.batcher.lock_or_recover();
        assert!(
            batcher.is_empty(),
            "rects describing the old framebuffer are dropped, not carried over"
        );
        batcher.push(Rect {
            x: 1000,
            y: 700,
            w: 200,
            h: 80,
        });
        assert!(
            batcher.is_empty(),
            "out-of-bounds rects are dropped at the new size"
        );
    }

    /// A server that reactivates to a zero axis has to fail the session, for the
    /// same reason `connect` refuses one: nothing panics, but the session would
    /// sit at `alive: true` forever and never produce a frame.
    #[test]
    fn reactivation_refuses_an_unusable_size() {
        let shared = shared_fixture(1280, 800);

        for (w, h) in [(0, 480), (640, 0), (0, 0)] {
            let err = apply_reactivation(&shared, w, h).expect_err("a zero axis must be refused");
            assert!(err.contains("unusable desktop size"), "got: {err}");
        }
        // And it left the old state untouched rather than half-applying.
        assert_eq!(*shared.dims.lock_or_recover(), (1280, 800));
        assert_eq!(shared.image.lock_or_recover().width(), 1280);
    }

    /// A fresh mirror needs the size, and nothing else: the picture comes from
    /// `rdp_snapshot`, which the mirror calls itself.
    #[test]
    fn mirror_sink_is_primed_with_connected() {
        let shared = shared_fixture(8, 4);
        let (session, _input_rx) = session_fixture(shared, EventSink::new(|_| Ok(())));

        let recorder = Arc::new(Recorder::default());
        assert!(
            session.add_mirror_sink(recording(&recorder)),
            "a live session reports alive"
        );

        let seen = recorder.seen.lock_or_recover().clone();
        assert_eq!(seen.len(), 1, "connected, and no pixels behind it");
        assert_eq!(seen[0].0, "json", "nothing raw travels on the channel");
        assert!(seen[0].1.contains(r#""type":"connected""#));
        assert!(seen[0].1.contains(r#""desktopWidth":8"#));
        assert!(seen[0].1.contains(r#""desktopHeight":4"#));
        assert!(seen[0].1.contains(r#""serverFingerprint":"AA:BB""#));
    }

    /// The priming `Channel::send` must not run under the `mirrors` lock: the
    /// session task takes that same lock for every event it emits, so a send
    /// held under it parks the task behind an IPC enqueue.
    #[test]
    fn priming_a_mirror_does_not_hold_the_mirrors_lock() {
        let shared = shared_fixture(4, 4);
        // Cloned before `shared` moves into the fixture.
        let probe = Arc::clone(&shared);
        let (session, _input_rx) = session_fixture(shared, EventSink::new(|_| Ok(())));

        let was_free = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&was_free);
        // `try_lock`, not `lock`: a regression must fail this test rather than
        // deadlock the whole suite on a non-reentrant mutex.
        session.add_mirror_sink(EventSink::new(move |_| {
            observed.store(probe.mirrors.try_lock().is_ok(), Ordering::Release);
            Ok(())
        }));

        assert!(
            was_free.load(Ordering::Acquire),
            "`connected` was sent while the mirrors lock was held"
        );
    }

    /// Backpressure, not loss. A full queue takes none of the batch, so the
    /// caller still holds every event: that is what keeps a `keyUp` or a
    /// `ReleaseAll` from vanishing between the pane and the session task.
    #[test]
    fn input_queue_rejects_rather_than_dropping_when_full() {
        let shared = shared_fixture(4, 4);
        let (session, mut input_rx) = session_fixture(shared, EventSink::new(|_| Ok(())));

        for i in 0..INPUT_QUEUE_DEPTH {
            assert!(
                session
                    .send_input(distinct_key_presses(1))
                    .expect("the task is still there"),
                "batch {i} fits a queue {INPUT_QUEUE_DEPTH} deep"
            );
        }
        assert!(
            !session
                .send_input(distinct_key_presses(1))
                .expect("a full queue is not a closed one"),
            "past the depth the batch is refused, not queued"
        );

        input_rx.try_recv().expect("the task drains one batch");
        assert!(
            session
                .send_input(distinct_key_presses(1))
                .expect("still open"),
            "one drained batch is one batch of room"
        );

        drop(input_rx);
        assert!(
            session.send_input(distinct_key_presses(1)).is_err(),
            "a gone task is an error, not a refusal"
        );
    }

    #[tokio::test]
    async fn rdp_full_queue() {
        let (session, mut rx) = session_fixture(shared_fixture(4, 4), EventSink::new(|_| Ok(())));
        for _ in 0..INPUT_QUEUE_DEPTH {
            assert!(session.send_input(vec![InputOp::ReleaseAll]).unwrap());
        }
        let short = Duration::from_millis(5);
        assert!(matches!(
            session.reserve_input(short).await,
            Err(assistant::Error::Busy)
        ));
        let reserve = session.reserve_input(Duration::from_secs(1));
        tokio::pin!(reserve);
        assert!(tokio::time::timeout(short, &mut reserve).await.is_err());
        rx.recv().await.unwrap();
        reserve
            .await
            .unwrap()
            .send(SessionOp::Input(distinct_key_presses(1)));
        for _ in 1..INPUT_QUEUE_DEPTH {
            assert!(
                matches!(rx.try_recv(), Ok(SessionOp::Input(ops)) if matches!(ops.as_slice(), [InputOp::ReleaseAll]))
            );
        }
        assert!(
            matches!(rx.try_recv(), Ok(SessionOp::Input(ops)) if matches!(ops.as_slice(), [InputOp::Op(_)]))
        );
        assert!(rx.try_recv().is_err());
        drop(rx);
        assert!(matches!(
            session.reserve_input(Duration::from_secs(1)).await,
            Err(assistant::Error::Disconnected)
        ));
    }

    /// The pull contract: a pull returns exactly what accumulated since the
    /// last one, and the next returns nothing until the server dirties
    /// something again.
    #[test]
    fn take_frame_drains_the_batcher() {
        let shared = shared_fixture(8, 4);
        let (session, _input_rx) = session_fixture(Arc::clone(&shared), EventSink::new(|_| Ok(())));

        assert!(
            session.take_frame().is_empty(),
            "nothing dirty, nothing to pull"
        );

        shared.batcher.lock_or_recover().push(Rect {
            x: 0,
            y: 0,
            w: 4,
            h: 2,
        });
        let first = session.take_frame();
        assert_eq!(&first[0..4], &frame::FRAME_MAGIC);
        assert_eq!(first[5], 0, "an accumulated batch is a delta");
        assert_eq!(
            u16::from_le_bytes([first[6], first[7]]),
            1,
            "one rect in, one rect out"
        );
        assert_eq!(
            u16::from_le_bytes([first[8], first[9]]),
            8,
            "the header names the framebuffer, not the rect"
        );
        assert_eq!(
            first.len(),
            HEADER_LEN + RECT_LEN + 4 * 2 * 4,
            "header + one rect + its pixels"
        );

        assert!(
            session.take_frame().is_empty(),
            "the batcher was drained, so a second pull yields nothing"
        );
    }

    /// `rdp_snapshot`'s whole contract: one full-framebuffer rect, whatever the
    /// batcher holds. The live test covers this too, but only with a server.
    #[test]
    fn keyframe_is_one_full_framebuffer_rect() {
        let shared = shared_fixture(8, 4);
        let (session, _input_rx) = session_fixture(Arc::clone(&shared), EventSink::new(|_| Ok(())));

        let bytes = session.keyframe();
        assert_eq!(&bytes[0..4], &frame::FRAME_MAGIC);
        assert_eq!(bytes[5], 1, "a snapshot is a keyframe");
        assert_eq!(
            u16::from_le_bytes([bytes[6], bytes[7]]),
            1,
            "exactly one rect"
        );
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 8);
        assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), 4);
        assert_eq!(
            bytes.len(),
            HEADER_LEN + RECT_LEN + 8 * 4 * 4,
            "header + one rect + every pixel"
        );

        // A keyframe does not consume the batcher: a pull right after one still
        // returns the rects that accumulated.
        shared.batcher.lock_or_recover().push(Rect {
            x: 0,
            y: 0,
            w: 4,
            h: 2,
        });
        assert!(!session.take_frame().is_empty());
    }

    /// The bound exists because each extra sink costs a full copy of every
    /// batch. Oldest out.
    #[test]
    fn mirror_sinks_are_bounded() {
        let shared = shared_fixture(4, 4);
        let (session, _input_rx) = session_fixture(Arc::clone(&shared), EventSink::new(|_| Ok(())));

        for _ in 0..MAX_MIRROR_SINKS + 3 {
            session.add_mirror_sink(EventSink::new(|_| Ok(())));
        }
        assert_eq!(
            shared.mirrors.lock_or_recover().len(),
            MAX_MIRROR_SINKS,
            "the list never grows past the bound"
        );
    }

    /// `add_mirror_sink` reports liveness, which is how an attaching consumer
    /// learns it just attached to a corpse.
    #[test]
    fn mirror_sink_reports_a_dead_session() {
        let shared = shared_fixture(4, 4);
        shared.alive.store(false, Ordering::Release);
        let (session, _input_rx) = session_fixture(shared, EventSink::new(|_| Ok(())));
        assert!(!session.add_mirror_sink(EventSink::new(|_| Ok(()))));
    }

    /// `close` aborts the task, so `run`'s tail never emits. The event has to
    /// come from `close` itself or a locally-closed session would end silently -
    /// and mirrors have no other way to find out.
    #[test]
    fn close_emits_disconnected_to_primary_and_mirrors() {
        let shared = shared_fixture(4, 4);
        let primary = Arc::new(Recorder::default());
        let (session, _input_rx) = session_fixture(Arc::clone(&shared), recording(&primary));

        let mirror = Arc::new(Recorder::default());
        session.add_mirror_sink(recording(&mirror));
        // Drop the priming events so only the close is left.
        mirror.seen.lock_or_recover().clear();
        primary.seen.lock_or_recover().clear();

        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(Arc::clone(&session).close());

        for (who, recorder) in [("primary", &primary), ("mirror", &mirror)] {
            let seen = recorder.seen.lock_or_recover().clone();
            assert_eq!(seen.len(), 1, "{who} got exactly one event");
            assert_eq!(seen[0].0, "json");
            assert!(
                seen[0].1.contains(r#""type":"disconnected""#),
                "{who} got: {}",
                seen[0].1
            );
        }
        assert!(
            !shared.alive.load(Ordering::Acquire),
            "and the session is marked dead"
        );
    }

    #[tokio::test]
    async fn rdp_revoke_order_close_waits_for_committed_release() {
        for finished in [false, true] {
            let shared = shared_fixture(4, 4);
            let recorder = Arc::new(Recorder::default());
            let (session, _rx) = session_fixture(shared.clone(), recording(&recorder));
            session.set_writing(true);
            if finished {
                session.set_writing(false);
            }
            let close = session.clone().close();
            tokio::pin!(close);
            if !finished {
                tokio::select! {
                    biased;
                    () = &mut close => panic!("aborted a committed gesture"),
                    _ = tokio::task::yield_now() => {}
                }
                assert!(!shared.alive.load(Ordering::Acquire));
                assert!(recorder.seen.lock_or_recover().is_empty());
                session.set_writing(false);
            }
            tokio::time::timeout(Duration::from_secs(1), close)
                .await
                .unwrap();
            assert_eq!(recorder.seen.lock_or_recover().len(), 1);
        }
    }

    /// A kind whose Display already embeds its cause must not print it twice.
    #[test]
    fn error_flattening_does_not_duplicate() {
        #[derive(Debug)]
        struct Cause;
        impl core::fmt::Display for Cause {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("server requires CredSSP")
            }
        }
        impl core::error::Error for Cause {}

        struct Head;
        impl core::fmt::Display for Head {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("negotiation failure: server requires CredSSP")
            }
        }

        assert_eq!(
            flatten(&Head, Some(&Cause)),
            "negotiation failure: server requires CredSSP"
        );
    }

    /// A `FramedWrite` that accepts a write and never finishes it: a peer that
    /// stopped reading, where the socket buffer is full and `write_all` would park
    /// the session task there for as long as the peer stays quiet.
    pub(super) struct StalledWriter;

    impl FramedWrite for StalledWriter {
        type WriteAllFut<'write> = core::future::Pending<io::Result<()>>;

        fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> Self::WriteAllFut<'a> {
            core::future::pending()
        }
    }

    /// A `FramedWrite` that completes at once and records how many bytes reached
    /// it.
    #[derive(Default)]
    struct RecordingWriter(usize);

    impl FramedWrite for RecordingWriter {
        type WriteAllFut<'write> = core::future::Ready<io::Result<()>>;

        fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> Self::WriteAllFut<'a> {
            self.0 += buf.len();
            core::future::ready(Ok(()))
        }
    }

    /// A write that cannot finish must end as an error within its deadline: the
    /// caller's only safe response to a spent write is to end the session, since
    /// the stream is mid-frame. Parking instead is the reported freeze - the task
    /// that writes is the task that drains input, so every keystroke waits behind
    /// it while `alive` still reads `true`.
    ///
    /// The outer `timeout` is the harness, not the assertion: with the deadline
    /// removed from `write_frame` this call never returns, and a test that hangs
    /// reports nothing, so the guard turns it into a named failure.
    #[test]
    fn a_stalled_write_is_bounded_rather_than_parked() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(async {
                let mut writer = StalledWriter;
                let outcome = tokio::time::timeout(
                    Duration::from_secs(5),
                    write_frame(&mut writer, b"one input PDU", Duration::from_millis(20)),
                )
                .await;
                let Ok(stalled) = outcome else {
                    panic!("a stalled write parked the task rather than ending");
                };
                let Err(error) = stalled else {
                    panic!("a write that cannot finish must not report success");
                };
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert!(
                    error.to_string().contains("did not finish"),
                    "the message names the deadline rather than the peer: {error}"
                );
            });
    }

    /// The other half of a deadline: a write that finishes is passed through with
    /// its bytes. A deadline that failed ordinary writes would end the session on
    /// the first keystroke.
    #[test]
    fn a_completed_write_is_not_cut_short() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(async {
                let mut writer = RecordingWriter::default();
                let frame = b"one input PDU";
                write_frame(&mut writer, frame, Duration::from_millis(20))
                    .await
                    .expect("a completed write is not an error");
                assert_eq!(writer.0, frame.len(), "the whole frame reached the stream");
            });
    }
}

/// Live tests against a real RDP server. Network, real credentials, real
/// certificate - so every one is `#[ignore]`d and reads its inputs from the
/// environment; `cargo test` stays hermetic.
///
/// ```text
/// TERVIA_RDP_HOST      required
/// TERVIA_RDP_USERNAME  required
/// TERVIA_RDP_PASSWORD  required
/// TERVIA_RDP_PORT      default 3389
/// TERVIA_RDP_DOMAIN    optional
/// TERVIA_RDP_FP        optional. Set  => exercises the pinned path.
///                                Unset => exercises the first-connect prompt,
///                                which the harness auto-confirms.
/// TERVIA_RDP_WIDTH     default 1280
/// TERVIA_RDP_HEIGHT    default 800
/// TERVIA_RDP_SECURITY  default nla. `tls` => the TLS-only negotiation.
/// ```
///
/// Run with `cargo test --release rdp_live -- --ignored --nocapture`.
///
/// Kept here rather than in `src-tauri/tests/` because an integration test only
/// sees the crate's public API, and `session::connect` is deliberately private;
/// the SSH module's live tests (`ssh::session::chain_tests`) sit in the same
/// place for the same reason.
#[cfg(test)]
mod rdp_live {
    use super::*;
    use crate::modules::rdp::frame;
    use std::sync::atomic::AtomicUsize;

    fn env_opt(key: &str) -> Option<String> {
        std::env::var(key).ok().filter(|v| !v.is_empty())
    }

    /// Input plus the resolved plaintext. These tests call `session::connect`
    /// directly, below the keychain lookup that `rdp_open` does, so they pass
    /// the password in the way the dialog's Test button would.
    fn live_input(
        tag: &str,
        fingerprint: Option<String>,
    ) -> Option<(RdpOpenInput, Zeroizing<String>)> {
        let (Some(host), Some(username), Some(password)) = (
            env_opt("TERVIA_RDP_HOST"),
            env_opt("TERVIA_RDP_USERNAME"),
            env_opt("TERVIA_RDP_PASSWORD"),
        ) else {
            eprintln!(
                "[{tag}] skipped: set TERVIA_RDP_HOST + TERVIA_RDP_USERNAME + TERVIA_RDP_PASSWORD"
            );
            return None;
        };
        let input = RdpOpenInput {
            host,
            port: env_opt("TERVIA_RDP_PORT")
                .and_then(|v| v.parse().ok())
                .unwrap_or(3389),
            username,
            domain: env_opt("TERVIA_RDP_DOMAIN"),
            credential: super::super::RdpCredential::Inline {
                password: password.clone(),
            },
            width: env_opt("TERVIA_RDP_WIDTH")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1280),
            height: env_opt("TERVIA_RDP_HEIGHT")
                .and_then(|v| v.parse().ok())
                .unwrap_or(800),
            expected_cert_fingerprint: fingerprint,
            scale_factor: 0,
            clipboard: RdpClipboardMode::Both,
            security: match env_opt("TERVIA_RDP_SECURITY").as_deref() {
                Some("tls") => RdpSecurityMode::Tls,
                _ => RdpSecurityMode::Nla,
            },
        };
        Some((input, Zeroizing::new(password)))
    }

    fn live_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("live test runtime")
    }

    /// What the harness saw on the session channel.
    #[derive(Default)]
    struct Observed {
        /// `frameReady` notifications. Pixels are pulled, not pushed, so this
        /// counts wake-ups rather than batches.
        notifications: AtomicUsize,
        /// Raw payloads. MUST stay zero: no pixel may travel on the channel.
        raw_payloads: AtomicUsize,
        events: Mutex<Vec<String>>,
    }

    /// A channel that records everything and auto-confirms a `certPrompt`, so
    /// the first-connect path can run unattended.
    fn recording_sink(observed: Arc<Observed>) -> EventSink {
        EventSink::new(move |body| {
            match body {
                InvokeResponseBody::Raw(bytes) => {
                    observed.raw_payloads.fetch_add(1, Ordering::Relaxed);
                    eprintln!("[rdp_live] UNEXPECTED raw payload of {} bytes", bytes.len());
                }
                InvokeResponseBody::Json(json) => {
                    // One per pull cycle on a busy desktop, so counted rather
                    // than logged.
                    if json.contains(r#""type":"frameReady""#) {
                        observed.notifications.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    eprintln!("[rdp_live] event {json}");
                    observed.events.lock_or_recover().push(json.clone());
                    // Stand in for the confirmation dialog.
                    if let Some(prompt_id) = prompt_id_of(&json) {
                        eprintln!("[rdp_live] auto-confirming cert prompt {prompt_id}");
                        if let Some(tx) = tls::take_pending_cert(&prompt_id) {
                            let _ = tx.send(true);
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// Pull `promptId` out of a `certPrompt` event without pulling in a JSON
    /// value type just for the tests.
    fn prompt_id_of(json: &str) -> Option<String> {
        if !json.contains(r#""type":"certPrompt""#) {
            return None;
        }
        let rest = json.split(r#""promptId":""#).nth(1)?;
        Some(rest.split('"').next()?.to_owned())
    }

    /// The happy path: connect, reach the active stage, receive real dirty-rect
    /// batches, send input, and shut down.
    #[test]
    #[ignore]
    fn connects_and_streams_frames() {
        let Some((input, password)) = live_input("rdp_live", env_opt("TERVIA_RDP_FP")) else {
            return;
        };
        let host = input.host.clone();
        let observed = Arc::new(Observed::default());
        let sink = recording_sink(Arc::clone(&observed));

        live_runtime().block_on(async move {
            let session = connect(input, password, sink)
                .await
                .expect("connect failed");
            let (width, height) = session.dims();
            assert!(
                width > 0 && height > 0,
                "the server reported a desktop size"
            );
            let info = session.info(1);
            assert_eq!(info.host, host);
            assert!(info.alive, "the session must be live right after connect");
            assert_eq!(
                info.server_fingerprint.len(),
                32 * 3 - 1,
                "a SHA-256 fingerprint is 32 colon-separated hex pairs"
            );
            eprintln!("[rdp_live] {width}x{height} fp={}", info.server_fingerprint);

            // A snapshot is available immediately, before any update arrives.
            let keyframe = session.keyframe();
            check_keyframe(&keyframe, width, height);

            // Nudge the desktop so it has something to repaint, then wait for
            // the server to actually send it.
            assert!(
                session
                    .send_input(vec![
                        InputOp::Op(Operation::MouseMove(ironrdp_input::MousePosition {
                            x: width / 2,
                            y: height / 2,
                        })),
                        InputOp::Op(Operation::KeyPressed(ironrdp_input::Scancode::from_u16(
                            0x001D,
                        ))),
                        InputOp::ReleaseAll,
                    ])
                    .expect("queueing input failed"),
                "a fresh session has queue room"
            );

            // Pull on a ~60 Hz tick for a 20s window. These numbers are the
            // evidence the frame-encoding question is closed on: what the
            // transport actually costs, not what a compressor might save.
            let mut first_frame: Option<Vec<u8>> = None;
            let (mut total_bytes, mut batches, mut max_batch_len) = (0usize, 0usize, 0usize);
            let (mut peak_second, mut window_bytes) = (0usize, 0usize);
            let started = tokio::time::Instant::now();
            let mut window_at = started + Duration::from_secs(1);
            let deadline = started + Duration::from_secs(20);
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(16)).await;
                let bytes = session.take_frame();
                if !bytes.is_empty() {
                    batches += 1;
                    total_bytes += bytes.len();
                    window_bytes += bytes.len();
                    max_batch_len = max_batch_len.max(bytes.len());
                    if first_frame.is_none() {
                        first_frame = Some(bytes);
                    }
                }
                let now = tokio::time::Instant::now();
                if now >= window_at {
                    peak_second = peak_second.max(window_bytes);
                    window_bytes = 0;
                    window_at = now + Duration::from_secs(1);
                }
            }
            peak_second = peak_second.max(window_bytes);

            assert!(batches > 0, "no frame batch arrived within 20s");
            eprintln!(
                "[rdp_live] {batches} batch(es), {total_bytes} bytes total, \
                 largest {max_batch_len} bytes, peak {peak_second} bytes/s"
            );
            eprintln!(
                "[rdp_live] {} frameReady notification(s), {} raw channel payload(s)",
                observed.notifications.load(Ordering::Relaxed),
                observed.raw_payloads.load(Ordering::Relaxed)
            );
            assert_eq!(
                observed.raw_payloads.load(Ordering::Relaxed),
                0,
                "pixels must never travel on the session channel"
            );

            let batch = first_frame.expect("a batch was recorded");
            check_batch_header(&batch, width, height);

            let events = observed.events.lock_or_recover().clone();
            assert!(
                events.iter().any(|e| e.contains(r#""type":"connected""#)),
                "a connected event must be emitted"
            );

            session.close().await;
            eprintln!("[rdp_live] OK");
        });
    }

    /// The security core: a pinned fingerprint that does not match must abort
    /// the TLS handshake, so `connect_finalize` - and therefore CredSSP, and
    /// therefore the credential - never runs.
    #[test]
    #[ignore]
    fn mismatched_fingerprint_aborts_before_credentials() {
        let bogus = "00:".repeat(31) + "00";
        let Some((input, password)) = live_input("rdp_live_mismatch", Some(bogus.clone())) else {
            return;
        };
        let observed = Arc::new(Observed::default());
        let sink = recording_sink(Arc::clone(&observed));

        live_runtime().block_on(async move {
            let Err(error) = connect(input, password, sink).await else {
                panic!("a mismatched pin must fail the connect");
            };
            eprintln!("[rdp_live_mismatch] {error}");
            assert!(
                error.contains("certificate mismatch"),
                "the error must name the mismatch, got: {error}"
            );
            assert!(
                error.contains(&bogus),
                "the error must quote the expected fingerprint so it can be compared"
            );
            let events = observed.events.lock_or_recover().clone();
            assert!(
                !events.iter().any(|e| e.contains(r#""type":"connected""#)),
                "nothing may report a successful connect"
            );
            assert!(
                !events.iter().any(|e| e.contains(r#""type":"certPrompt""#)),
                "a pinned connect must never fall back to prompting"
            );
        });
    }

    fn check_keyframe(bytes: &[u8], width: u16, height: u16) {
        check_batch_header(bytes, width, height);
        assert_eq!(bytes[5], 1, "a snapshot is a keyframe");
        assert_eq!(
            u16::from_le_bytes([bytes[6], bytes[7]]),
            1,
            "a keyframe carries exactly one rect"
        );
        assert_eq!(
            &bytes[frame::HEADER_LEN..frame::HEADER_LEN + frame::RECT_LEN],
            &[
                0,
                0,
                0,
                0,
                width.to_le_bytes()[0],
                width.to_le_bytes()[1],
                height.to_le_bytes()[0],
                height.to_le_bytes()[1],
            ],
            "the keyframe rect covers the whole framebuffer"
        );
    }

    fn check_batch_header(bytes: &[u8], width: u16, height: u16) {
        assert!(bytes.len() > frame::HEADER_LEN, "a batch has a full header");
        assert_eq!(&bytes[0..4], &frame::FRAME_MAGIC);
        assert_eq!(bytes[4], frame::FRAME_VERSION);
        assert!(bytes[5] <= 1, "kind is delta or keyframe");
        let rects = usize::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        assert!(rects > 0, "a shipped batch always has at least one rect");
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), width);
        assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), height);
        let payload_len = usize::try_from(u32::from_le_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15],
        ]))
        .expect("payload length fits usize");
        assert_eq!(
            bytes.len(),
            frame::HEADER_LEN + rects * frame::RECT_LEN + payload_len,
            "the header must account for every byte"
        );

        // Every rect must be in bounds and its rows must add up.
        let mut expected = 0usize;
        for i in 0..rects {
            let at = frame::HEADER_LEN + i * frame::RECT_LEN;
            let read = |off: usize| u16::from_le_bytes([bytes[at + off], bytes[at + off + 1]]);
            let (x, y, w, h) = (read(0), read(2), read(4), read(6));
            assert!(w > 0 && h > 0, "rect {i} has a real extent");
            assert!(
                u32::from(x) + u32::from(w) <= u32::from(width),
                "rect {i} fits horizontally"
            );
            assert!(
                u32::from(y) + u32::from(h) <= u32::from(height),
                "rect {i} fits vertically"
            );
            expected += usize::from(w) * usize::from(h) * 4;
        }
        assert_eq!(expected, payload_len, "rect table and payload agree");
    }
}
