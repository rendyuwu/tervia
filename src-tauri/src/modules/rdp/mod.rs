//! RDP client sessions.
//!
//! Mirrors the SSH module's shape - a shared tokio runtime, an id-keyed state
//! map, one IPC `Channel` per session, exit-signal janitor eviction, and mirror
//! sinks via `rdp_attach` - so the frontend plumbs an RDP tab the same way it
//! plumbs an SSH one.
//!
//! # What travels on the session channel
//!
//! JSON control events ([`RdpEvent`]) and nothing else. Pixels are PULLED:
//! the session emits a tiny `frameReady` and the consumer collects the
//! encoded batch with [`rdp_take_frame`], whose docs explain why the channel
//! is the wrong place for a framebuffer. The binary layout is documented in
//! [`frame`].
//!
//! # Certificate trust
//!
//! SHA-256 fingerprint pinning over the leaf certificate, checked *inside* the
//! TLS handshake, so a rejection happens before CredSSP sends the password or
//! runs the NTLM exchange. The username does go out earlier, as the X.224
//! Connection Request cookie on plain TCP - see [`tls`] and
//! `session::build_config`. With the connection's Security set to TLS only
//! there is no CredSSP leg at all, so the transfer is different in one
//! respect: the check still runs before the Client Info PDU, which is what
//! carries the password there. First connect prompts the user; later connects
//! pass the recorded fingerprint back as `expectedCertFingerprint` and a
//! mismatch aborts. See [`tls`] for the full policy, including why the pin is
//! keyed to the saved connection rather than to `host:port`.
//!
//! # Clipboard
//!
//! Text and images both ways over CLIPRDR, in [`cliprdr`]. The transfer is
//! triggered on pane focus EDGES rather than on every clipboard change, and
//! the direction is a per-connection setting ([`RdpClipboardMode`]) whose
//! `Off` value does not register the channel at all. Files are deliberately
//! out: the client advertises no file capability, so the server never asks.
//!
//! # Not implemented
//!
//! Audio, device redirection, RD Gateway, KDC proxy, `.rdp` import and
//! multi-monitor are deliberate omissions. Transport is direct TCP only;
//! tunnelling through SSH needs no change here, it just dials a different
//! address.
//!
//! EGFX/H.264 is NOT one of those, and is listed apart from them because the
//! difference is actionable. It is blocked on the pinned connector, which never
//! advertises the early-capability bit that makes a server open the graphics
//! channel and offers no seam to set it (`ironrdp-connector` 0.9.0, `Config`).
//! Bumping the ironrdp pins does not lift it. `KNOWN-LIMITS.md` carries the
//! state and the trigger.

mod cliprdr;
mod frame;
mod session;
mod tls;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

use ironrdp_input::{MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use serde::{Deserialize, Serialize};
use tauri::ipc::{Channel, InvokeResponseBody, Response};
use tokio::runtime::Runtime;

use crate::modules::{assistant, secrets};
use uuid::Uuid;

pub use session::RdpEvent;
pub(crate) use session::{RdpSession, WRITE_TIMEOUT};

/// The per-session IPC channel. Typed as `InvokeResponseBody` rather than
/// `RdpEvent` because the same channel carries raw frame batches; see the
/// module docs.
pub(crate) type EventSink = Channel<InvokeResponseBody>;

/// Serialise one event for the sink. Falling back to a synthetic `error`
/// payload keeps the channel typed even if a field somehow fails to serialise -
/// which, with only strings and integers in [`RdpEvent`], it cannot. The
/// fallback goes through `serde_json` too, so a quote in the error text cannot
/// produce a payload the frontend fails to parse.
pub(crate) fn event_body(event: &RdpEvent) -> InvokeResponseBody {
    match serde_json::to_string(event) {
        Ok(json) => InvokeResponseBody::Json(json),
        Err(e) => InvokeResponseBody::Json(
            serde_json::to_string(&RdpEvent::Error {
                message: format!("rdp: could not serialise event: {e}"),
            })
            .unwrap_or_else(|_| {
                r#"{"type":"error","message":"rdp: could not serialise event"}"#.to_owned()
            }),
        ),
    }
}

/// Dedicated runtime for RDP sessions.
///
/// Separate from `ssh_runtime()` on purpose: bitmap decode and frame encoding
/// run synchronously on the session task, so an RDP session is CPU-bound in a
/// way an SSH pump never is. Sharing a pool would let a busy desktop add
/// latency to every keystroke in every SSH tab.
pub(crate) fn rdp_runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("tervia-rdp")
            .build()
            .expect("init rdp tokio runtime")
    })
}

/// Simultaneous sessions. Each holds a whole framebuffer (33 MB at 4K) plus,
/// while a snapshot is being encoded, a second buffer of the same order, and
/// each adds a task to a 2-worker runtime.
const MAX_RDP_SESSIONS: usize = 8;

/// `Err` once `live` sessions are already open.
fn capacity_check(live: usize) -> Result<(), String> {
    if live >= MAX_RDP_SESSIONS {
        return Err(format!(
            "rdp: too many sessions open ({MAX_RDP_SESSIONS}); close one before opening another"
        ));
    }
    Ok(())
}

pub struct RdpState {
    pub(crate) sessions: Arc<tokio::sync::RwLock<HashMap<u32, Arc<RdpSession>>>>,
    next_id: AtomicU32,
}

impl Default for RdpState {
    fn default() -> Self {
        Self {
            sessions: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            next_id: AtomicU32::new(1),
        }
    }
}

/// How `rdp_open` gets at the password.
///
/// Internally tagged, so a caller must pick exactly one: serde rejects a
/// payload with neither arm and cannot accept both.
///
/// The default and only path for a *saved* connection is [`Self::Keychain`]: JS
/// sends a reference, the host process reads the plaintext itself and hands it
/// straight into the CredSSP exchange. The password is never returned to, nor
/// passed in from, the webview.
///
/// The SSH module now mirrors this: `resolveSshAuth`
/// (`src/modules/vault/resolve.ts`) returns keychain references too, and
/// `ssh_open` dereferences them in the host process, so no saved SSH secret
/// transits the webview either. The one plaintext arm on each side is the
/// connection dialog's Test button, which has nothing saved to reference yet.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RdpCredential {
    /// Read the password out of the OS keychain in the host process.
    /// `service` / `account` are the same pair `secrets_get` takes, so there is
    /// one keychain key format and not two: `service` is `tervia-rdp` and
    /// `account` is whatever the frontend composes (`<hostId>::password` or
    /// `<identityId>::password`, matching `vaultAccount` in
    /// `src/modules/vault/types.ts`). The backend stays
    /// agnostic about how the account string is built, exactly as
    /// `secrets_get` does.
    Keychain { service: String, account: String },
    /// Plaintext straight from the caller.
    ///
    /// This exists for ONE case: the connection dialog's Test button, where the
    /// user has just typed a password that has not been saved to the keychain
    /// yet, so there is no reference to send. Never use it for a saved
    /// connection - that would put the secret back in the webview and defeat
    /// the whole point of [`Self::Keychain`].
    Inline { password: String },
}

// Hand-written so a stray `log::debug!("{input:?}")` - or anything else that
// formats the input, now or later - cannot print the password.
impl core::fmt::Debug for RdpCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Keychain { service, account } => f
                .debug_struct("Keychain")
                .field("service", service)
                .field("account", account)
                .finish(),
            Self::Inline { .. } => f
                .debug_struct("Inline")
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpOpenInput {
    pub host: String,
    /// 0 is treated as the default, 3389.
    #[serde(default = "default_rdp_port")]
    pub port: u16,
    pub username: String,
    /// NetBIOS or DNS domain. Absent for a local account; a UPN
    /// (`user@domain`) can also go in `username` with this left unset.
    pub domain: Option<String>,
    /// Where the password comes from. See [`RdpCredential`].
    pub credential: RdpCredential,
    pub width: u16,
    pub height: u16,
    /// SHA-256 fingerprint of the server's leaf certificate as recorded by a
    /// previous successful connect. When set, the TLS handshake fails fast if
    /// the server presents anything else - before CredSSP sends a credential.
    /// `None` on first connect, which prompts the user instead.
    pub expected_cert_fingerprint: Option<String>,
    /// DPI percentage (`devicePixelRatio * 100`) for the initial desktop.
    /// `0` - the default - means "unset", which is what this connector sent
    /// before fit mode existed: the connector only derives a non-zero
    /// `device_scale_factor` for values in 100..=500
    /// (`ironrdp-connector` 0.9.0, `create_gcc_blocks`).
    #[serde(default)]
    pub scale_factor: u32,
    /// Which directions the clipboard bridge carries. Absent means
    /// [`RdpClipboardMode::Both`], so no stored connection needs migrating.
    #[serde(default)]
    pub clipboard: RdpClipboardMode,
    /// Which security protocol to offer. Absent means [`RdpSecurityMode::Nla`],
    /// so no stored connection needs migrating.
    #[serde(default)]
    pub security: RdpSecurityMode,
}

/// Which directions the clipboard bridge carries.
///
/// [`Self::Off`] skips registering the CLIPRDR channel entirely, so the server
/// is never told there is a clipboard at all - as opposed to being told there
/// is one that then refuses every transfer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RdpClipboardMode {
    #[default]
    Both,
    HostToRemote,
    RemoteToHost,
    Off,
}

impl RdpClipboardMode {
    /// Is the host clipboard advertised to, and served to, the remote?
    pub(crate) fn host_to_remote(self) -> bool {
        matches!(self, Self::Both | Self::HostToRemote)
    }

    /// Is the remote's clipboard pulled onto the host's?
    pub(crate) fn remote_to_host(self) -> bool {
        matches!(self, Self::Both | Self::RemoteToHost)
    }
}

/// Which security protocol the connect offers.
///
/// [`Self::Nla`] is the default and what a saved connection normally carries:
/// CredSSP authenticates before the session is up, so no static channel is
/// ever joined for a client the server has not authenticated, and the password
/// is only sent after the server has answered with the pinned certificate.
///
/// [`Self::Tls`] is the explicit per-connection opt-in for a server that has no
/// NLA at all - a Linux host running xrdp, whose own mask is TLS plus the
/// classic RDP security this client does not implement. It runs the legacy
/// graphical-login path: the session is established first and the server
/// authenticates the credentials the Client Info PDU carries inside that TLS
/// session (`ironrdp-pdu` 0.8.0, `ClientInfo`). `build_config` sets the logon
/// hint that makes the server use them, so the whole static channel set is
/// joined on behalf of a client the server has not authenticated yet.
/// `KNOWN-LIMITS.md` carries the trade.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RdpSecurityMode {
    #[default]
    Nla,
    Tls,
}

fn default_rdp_port() -> u16 {
    3389
}

/// Metadata for one live session, returned by `rdp_list_sessions`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpSessionInfo {
    pub id: u32,
    pub host: String,
    pub username: String,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub server_fingerprint: String,
    pub alive: bool,
    pub created_at_ms: u64,
}

/// One input event from the frontend.
///
/// Deliberately close to the DOM events that produce them: `button` is
/// `MouseEvent.button`, `scancode` is a PC/AT set-1 scancode with the `0xE0`
/// prefix folded into the high byte (so `0xE04B` is the extended left arrow) -
/// which is what `KeyboardEvent.code` maps to via a static table on the
/// frontend, not something derivable from `key`.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RdpInputEvent {
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseDown {
        button: u8,
    },
    MouseUp {
        button: u8,
    },
    /// One wheel notch. `delta` is in RDP rotation units; 120 is one detent, and
    /// the sign follows RDP (positive scrolls up / left), not the DOM.
    Wheel {
        #[serde(default)]
        vertical: bool,
        delta: i16,
    },
    KeyDown {
        scancode: u16,
    },
    KeyUp {
        scancode: u16,
    },
    /// A character with no scancode - dead keys, IME output, anything a
    /// keyboard-layout table cannot express.
    UnicodeDown {
        ch: char,
    },
    UnicodeUp {
        ch: char,
    },
    /// Release every held key and button. Sent on window blur so a modifier
    /// held while focus left does not stick down on the server, which is
    /// otherwise a guaranteed bug (and the reason `Database` state has to live
    /// for the whole session).
    ReleaseAll,
}

/// One item on the wire to the session task.
///
/// `ReleaseAll` cannot be expressed as an [`Operation`]: only the task's
/// long-lived `Database` knows what is currently held. It therefore travels as
/// a marker and is expanded there, in place, so a batch that interleaves it
/// with ordinary events keeps its order.
pub(crate) enum InputOp {
    Op(Operation),
    ReleaseAll,
}

/// One item on the wire to the session task.
///
/// A resize rides the same queue as input rather than a channel of its own:
/// the session task is the only thing that may touch `ActiveStage`, and one
/// queue means a resize cannot overtake the keystroke that preceded it.
pub(crate) enum SessionOp {
    Input(Vec<InputOp>),
    Assistant(assistant::Frame),
    /// Ask the server for a new desktop size. `scale_factor` is a DPI
    /// percentage; see [`rdp_resize`].
    Resize {
        width: u16,
        height: u16,
        scale_factor: u32,
    },
    /// One CLIPRDR message to hand to the session's `CliprdrClient`. Rides
    /// this queue for the same reason a resize does, and so costs the
    /// `select!` no extra arm.
    Clipboard(cliprdr::Queued),
}

impl RdpInputEvent {
    /// Translate to a task-side input item. `None` for an event that cannot be
    /// expressed (an unknown mouse button), which is dropped rather than
    /// failing the whole batch.
    fn into_input_op(self) -> Option<InputOp> {
        Some(InputOp::Op(match self {
            Self::MouseMove { x, y } => Operation::MouseMove(MousePosition { x, y }),
            Self::MouseDown { button } => {
                Operation::MouseButtonPressed(MouseButton::from_web_button(button)?)
            }
            Self::MouseUp { button } => {
                Operation::MouseButtonReleased(MouseButton::from_web_button(button)?)
            }
            Self::Wheel { vertical, delta } => Operation::WheelRotations(WheelRotations {
                is_vertical: vertical,
                rotation_units: delta,
            }),
            Self::KeyDown { scancode } => Operation::KeyPressed(Scancode::from_u16(scancode)),
            Self::KeyUp { scancode } => Operation::KeyReleased(Scancode::from_u16(scancode)),
            Self::UnicodeDown { ch } => Operation::UnicodeKeyPressed(ch),
            Self::UnicodeUp { ch } => Operation::UnicodeKeyReleased(ch),
            Self::ReleaseAll => return Some(InputOp::ReleaseAll),
        }))
    }
}

/// Resolve the input's credential to a plaintext password.
///
/// The plaintext exists only as a `Zeroizing<String>`, scrubbed on drop, from
/// here until it reaches the CredSSP exchange; it is never serialised, logged
/// or handed back to JS.
fn resolve_password(
    app: &tauri::AppHandle,
    secrets: &secrets::SecretsState,
    credential: &RdpCredential,
) -> Result<zeroize::Zeroizing<String>, String> {
    match credential {
        RdpCredential::Keychain { service, account } => {
            match secrets::read_secret(app, secrets, service, account)? {
                Some(password) if !password.is_empty() => Ok(password),
                // Distinguish "nothing stored" from "stored empty": both leave
                // the user unable to connect, and the fix - re-enter and save
                // the password - is the same, so one message covers it.
                _ => Err(format!(
                    "rdp: no password stored for this connection (keychain {service} / {account}). \
                     Edit the connection and re-enter it."
                )),
            }
        }
        RdpCredential::Inline { password } => Ok(zeroize::Zeroizing::new(password.clone())),
    }
}

#[derive(Serialize)]
pub struct Opened {
    id: u32,
    binding: Option<Uuid>,
}

#[tauri::command]
pub async fn rdp_open(
    webview: tauri::Webview,
    leaf_id: Option<u64>,
    app: tauri::AppHandle,
    state: tauri::State<'_, RdpState>,
    secrets: tauri::State<'_, secrets::SecretsState>,
    input: RdpOpenInput,
    on_event: EventSink,
) -> Result<Opened, String> {
    let claim = leaf_id
        .filter(|leaf| {
            (1..=9_007_199_254_740_991).contains(leaf)
                && matches!(input.credential, RdpCredential::Keychain { .. })
        })
        .and_then(|leaf| assistant::document(&webview).map(|doc| (doc, leaf)));
    // Refuse before the keychain read and the handshake, so a caller past the
    // ceiling is told immediately rather than after up to 45 s of connecting.
    capacity_check(state.sessions.read().await.len())?;
    // Read the keychain on this side of the spawn: `tauri::State` is borrowed
    // from the command invocation and cannot cross into the RDP runtime, and
    // resolving here keeps the plaintext's life as short as possible.
    let password = resolve_password(&app, &secrets, &input.credential)?;
    let rt = rdp_runtime();
    let session = rt
        .spawn(session::connect(input, password, on_event))
        .await
        .map_err(|e| format!("rdp task join failed: {e}"))?
        .map_err(|e| {
            log::error!("rdp_open failed: {e}");
            e
        })?;
    let binding = claim
        .filter(|(doc, _)| assistant::document(&webview) == Some(*doc))
        .and_then(|(doc, leaf)| session.bind(doc, leaf));
    let id = state.next_id.fetch_add(1, Ordering::Relaxed);
    // The authoritative check, held across check and insert: two concurrent
    // opens can both clear the pre-check above, and only this guard serialises
    // them.
    let mut sessions = state.sessions.write().await;
    if let Err(message) = capacity_check(sessions.len()) {
        drop(sessions);
        // Emits `disconnected`, aborts the task and drops the TLS stream.
        session.close().await;
        return Err(message);
    }
    // Take the exit receiver before the Arc reaches the map, so the janitor
    // cannot race another caller for the slot. It fires both when the session
    // task ends on its own and when `rdp_close` aborts it (the sender is
    // dropped mid-future), so every teardown path wakes it; it no-ops on an
    // already-removed id. After the capacity check, because a rejected session
    // never reaches the map and so needs no janitor.
    let exit_signal = session.take_exit_signal();
    let map = Arc::clone(&state.sessions);
    sessions.insert(id, session);
    drop(sessions);
    if let Some(rx) = exit_signal {
        rt.spawn(async move {
            let _ = rx.await;
            map.write().await.remove(&id);
            log::info!("rdp session id={id} evicted after task exit");
        });
    }
    log::info!("rdp opened id={id}");
    Ok(Opened { id, binding })
}

/// Queue a batch of input events. Batched rather than one command per event
/// because a single mouse drag produces dozens of moves per second and each IPC
/// round trip is far more expensive than the fastpath frame it produces.
///
/// **The batch size is unbounded from the caller's side.** There is a hard
/// 255-event ceiling on a single RDP fastpath PDU, but the caller does not need
/// to know the number or do the arithmetic: the session task splits the events
/// a batch produces into PDU-sized runs, in order (see `MAX_FASTPATH_EVENTS` in
/// `session.rs`). Send whatever accumulated in the frame - a 1000 Hz pointer
/// stream, a pasted line arriving as keystrokes, a `releaseAll` releasing
/// everything at once - and do not pre-chunk on the frontend. The count that
/// matters is the one the events *expand into*, which only the backend can see:
/// one `releaseAll` can become hundreds of events on its own.
///
/// `false` means the session task has fallen behind and the batch was **not**
/// taken - none of it, so the caller still holds every event and must keep the
/// batch and retry it. Dropping it instead strands a modifier down on the
/// server, because a discarded `keyUp` or `releaseAll` never reaches the
/// keyboard state machine. `Err` means the session is gone.
#[tauri::command]
pub async fn rdp_input(
    state: tauri::State<'_, RdpState>,
    id: u32,
    events: Vec<RdpInputEvent>,
) -> Result<bool, String> {
    if events.is_empty() {
        return Ok(true);
    }
    let session = lookup(&state, id, "rdp_input").await?;
    let ops: Vec<InputOp> = events
        .into_iter()
        .filter_map(RdpInputEvent::into_input_op)
        .collect();
    session.send_input(ops)
}

/// Ask the server to resize the desktop to `width` x `height` over the Display
/// Control channel (MS-RDPEDISP). `scale_factor` is a DPI percentage
/// (`devicePixelRatio * 100`); the spec ignores anything outside 100..=500, so
/// `100` is the "no scaling" value.
///
/// Resolves as soon as the request is queued, and the requested size is NOT
/// authoritative: the server answers with a Deactivate All and reactivates at a
/// size of its own choosing, which arrives as the ordinary `resize` event. A
/// server with no Display Control channel keeps its current size silently and
/// the consumer goes on letterboxing - the request is dropped, never escalated
/// to a reconnect.
///
/// Dimensions are clamped and the width made even by the session task, so a
/// caller may send the raw pane size.
#[tauri::command]
pub async fn rdp_resize(
    state: tauri::State<'_, RdpState>,
    id: u32,
    width: u16,
    height: u16,
    scale_factor: u32,
) -> Result<(), String> {
    let session = lookup(&state, id, "rdp_resize").await?;
    session.request_resize(width, height, scale_factor).await
}

#[tauri::command]
pub async fn rdp_close(state: tauri::State<'_, RdpState>, id: u32) -> Result<(), String> {
    let session = {
        let mut sessions = state.sessions.write().await;
        if let Some(session) = sessions.get(&id) {
            session.revoke();
        }
        sessions.remove(&id)
    };
    if let Some(session) = session {
        session.close().await;
        log::info!("rdp closed id={id}");
    } else {
        log::debug!("rdp_close: unknown id={id}");
    }
    Ok(())
}

#[tauri::command]
pub async fn rdp_list_sessions(
    state: tauri::State<'_, RdpState>,
) -> Result<Vec<RdpSessionInfo>, String> {
    let sessions = state.sessions.read().await;
    Ok(sessions
        .iter()
        .map(|(id, session)| session.info(*id))
        .collect())
}

/// Attach an extra event sink to a live session, so a second consumer (the
/// remote-access bridge, a detached window) mirrors it and drives input through
/// `rdp_input`.
///
/// Unlike SSH there is no byte stream to replay, so the new sink gets a
/// `connected` event and then takes its first picture from [`rdp_snapshot`],
/// repainting from `rdp_snapshot` again on each `frameReady`. It does NOT
/// share the primary's batcher - two consumers draining one batcher would
/// steal each other's rects. Returns `alive`.
#[tauri::command]
pub async fn rdp_attach(
    state: tauri::State<'_, RdpState>,
    id: u32,
    on_event: EventSink,
) -> Result<bool, String> {
    let session = lookup(&state, id, "rdp_attach").await?;
    Ok(session.add_mirror_sink(on_event))
}

/// The current framebuffer as one keyframe batch, in the same wire format
/// [`rdp_take_frame`] uses. Returned as a raw `Response`, so the pixels never
/// touch JSON.
///
/// This is the RESYNC and FIRST-PICTURE path: a consumer that has no
/// framebuffer yet, or whose deltas were lost, cannot reconstruct one from
/// deltas, and on an idle desktop the server sends nothing to reconstruct it
/// from.
///
/// The encode runs on the RDP runtime's blocking pool, never here: it takes
/// the `image` lock, which the session task holds for the whole of a RemoteFX
/// decode, and a Tauri worker parked on that stalls every other command.
#[tauri::command]
pub async fn rdp_snapshot(state: tauri::State<'_, RdpState>, id: u32) -> Result<Response, String> {
    let session = lookup(&state, id, "rdp_snapshot").await?;
    let bytes = rdp_runtime()
        .spawn_blocking(move || session.keyframe())
        .await
        .map_err(|e| format!("rdp: encoding a snapshot failed: {e}"))?;
    Ok(Response::new(bytes))
}

/// Drain whatever the session batcher has accumulated, as one batch in the
/// wire format [`frame`] documents. Empty when nothing is pending.
///
/// This is the whole frame transport. Pixels do NOT travel on the session
/// `Channel`: a raw channel payload under 1024 bytes is `serde_json`'d and
/// `eval`'d as a `new Uint8Array([...]).buffer` literal - which is the COMMON
/// idle case, a blinking caret being about 128 bytes - and one at or above
/// that threshold is parked in Tauri's process-global `ChannelDataIpcQueue`
/// until a JS `invoke(fetch)` collects it, so a fetch that errors or races a
/// navigation leaks a whole framebuffer for the life of the process and a slow
/// consumer accumulates frames there where nothing on this side can see or
/// bound them: the threshold (`tauri` 2.11.5, `MAX_RAW_DIRECT_EXECUTE_THRESHOLD`),
/// the eval path (`tauri` 2.11.5, `JavaScriptChannelId::channel_on`) and the
/// collector (`tauri` 2.11.5, `fetch`). A command `Response` has no such queue.
///
/// Backpressure falls out of it: the consumer pulls when it is ready, and
/// until then the batcher coalesces. One batch is capped at one framebuffer by
/// the batcher's collapse rule, so a consumer that stops pulling costs exactly
/// one framebuffer of host memory and no IPC at all.
///
/// Drained on the RDP runtime's blocking pool, never here, for the same reason
/// [`rdp_snapshot`] is: it takes the `image` lock, which the session task holds
/// across a whole RemoteFX decode.
#[tauri::command]
pub async fn rdp_take_frame(
    state: tauri::State<'_, RdpState>,
    id: u32,
) -> Result<Response, String> {
    let session = lookup(&state, id, "rdp_take_frame").await?;
    let bytes = rdp_runtime()
        .spawn_blocking(move || session.take_frame())
        .await
        .map_err(|e| format!("rdp: draining the frame batcher failed: {e}"))?;
    Ok(Response::new(bytes))
}

/// Answer a first-connect `certPrompt`. `accept = true` lets the paused TLS
/// handshake proceed (and the caller pins the fingerprint on success);
/// `accept = false` aborts the connect before any credential is sent. `Err`
/// when the prompt already timed out or was answered.
#[tauri::command]
pub fn rdp_confirm_cert(prompt_id: String, accept: bool) -> Result<(), String> {
    match tls::take_pending_cert(&prompt_id) {
        Some(tx) => {
            // The verifier may already have given up waiting; ignore.
            let _ = tx.send(accept);
            Ok(())
        }
        None => Err("rdp: unknown or already-answered certificate prompt".into()),
    }
}

/// Sync the clipboard across a pane focus edge.
///
/// `true` on focus-in advertises the host clipboard to the remote, so a paste
/// made inside the session finds it; `false` on blur pulls whatever the remote
/// last advertised onto the host clipboard. Both are no-ops when the saved
/// direction excludes them, and the whole command is a no-op when the mode is
/// `Off`, which never registered the channel.
///
/// Runs on the RDP runtime's blocking pool, never here: an advertise is a
/// synchronous arboard round trip to whichever process owns the selection, and
/// a Tauri worker parked on a slow owner stalls every other command.
#[tauri::command]
pub async fn rdp_clipboard_focus(
    state: tauri::State<'_, RdpState>,
    id: u32,
    focused: bool,
) -> Result<(), String> {
    let at = cliprdr::stamp();
    let session = lookup(&state, id, "rdp_clipboard_focus").await?;
    rdp_runtime()
        .spawn_blocking(move || session.clipboard_focus(at, focused))
        .await
        .map_err(|e| format!("rdp: clipboard task failed: {e}"))
}

async fn lookup(
    state: &tauri::State<'_, RdpState>,
    id: u32,
    who: &str,
) -> Result<Arc<RdpSession>, String> {
    state
        .sessions
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            log::warn!("{who}: unknown id={id}");
            "no session".to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> RdpInputEvent {
        serde_json::from_str(json).expect("deserialize")
    }

    /// The ceiling exists because each session pins a whole framebuffer and a
    /// task on a 2-worker runtime. Refusal, not eviction: an open session
    /// belongs to a user who is looking at it.
    #[test]
    fn session_cap_refuses_past_the_ceiling() {
        capacity_check(MAX_RDP_SESSIONS - 1).expect("one slot left is still a slot");
        let err = capacity_check(MAX_RDP_SESSIONS).expect_err("a full map refuses");
        assert!(err.contains("too many sessions open"), "got: {err}");
    }

    /// The frontend writes these by hand, so the tags and field names are the
    /// contract.
    #[test]
    fn input_events_deserialize_from_camel_case() {
        assert!(matches!(
            parse(r#"{"kind":"mouseMove","x":10,"y":20}"#),
            RdpInputEvent::MouseMove { x: 10, y: 20 }
        ));
        assert!(matches!(
            parse(r#"{"kind":"mouseDown","button":0}"#),
            RdpInputEvent::MouseDown { button: 0 }
        ));
        assert!(matches!(
            parse(r#"{"kind":"wheel","vertical":true,"delta":-120}"#),
            RdpInputEvent::Wheel {
                vertical: true,
                delta: -120
            }
        ));
        assert!(matches!(
            parse(r#"{"kind":"keyDown","scancode":57419}"#),
            RdpInputEvent::KeyDown { scancode: 0xE04B }
        ));
        assert!(matches!(
            parse(r#"{"kind":"unicodeDown","ch":"e"}"#),
            RdpInputEvent::UnicodeDown { ch: 'e' }
        ));
        assert!(matches!(
            parse(r#"{"kind":"releaseAll"}"#),
            RdpInputEvent::ReleaseAll
        ));
    }

    /// `MouseEvent.button` numbering, straight through.
    #[test]
    fn mouse_buttons_follow_the_dom() {
        let mapped = |button: u8| {
            matches!(
                RdpInputEvent::MouseDown { button }.into_input_op(),
                Some(InputOp::Op(Operation::MouseButtonPressed(_)))
            )
        };
        for button in 0..=4u8 {
            assert!(mapped(button), "button {button} maps");
        }
        assert!(
            RdpInputEvent::MouseDown { button: 5 }
                .into_input_op()
                .is_none(),
            "an unknown button is dropped, not an error"
        );
    }

    /// An extended scancode must keep its 0xE0 flag through the round trip, or
    /// arrow keys and the right-hand modifiers arrive as their numpad twins.
    #[test]
    fn extended_scancodes_survive() {
        let Some(InputOp::Op(Operation::KeyPressed(scancode))) =
            (RdpInputEvent::KeyDown { scancode: 0xE04B }).into_input_op()
        else {
            panic!("expected a key press");
        };
        assert_eq!(scancode.as_u16(), 0xE04B);
        assert_eq!(scancode.as_u8(), (true, 0x4B));

        let Some(InputOp::Op(Operation::KeyPressed(plain))) =
            (RdpInputEvent::KeyDown { scancode: 0x001C }).into_input_op()
        else {
            panic!("expected a key press");
        };
        assert_eq!(plain.as_u16(), 0x001C);
        assert_eq!(plain.as_u8(), (false, 0x1C));
    }

    /// A batch keeps its order, drops only what it cannot express, and passes
    /// the `releaseAll` marker through for the task to expand in place.
    #[test]
    fn batches_preserve_order() {
        let ops: Vec<InputOp> = vec![
            RdpInputEvent::MouseMove { x: 1, y: 2 },
            RdpInputEvent::MouseDown { button: 99 },
            RdpInputEvent::KeyDown { scancode: 0x1C },
            RdpInputEvent::ReleaseAll,
            RdpInputEvent::KeyUp { scancode: 0x1C },
        ]
        .into_iter()
        .filter_map(RdpInputEvent::into_input_op)
        .collect();

        assert_eq!(ops.len(), 4, "only the bogus button is dropped");
        assert!(matches!(ops[0], InputOp::Op(Operation::MouseMove(_))));
        assert!(matches!(ops[1], InputOp::Op(Operation::KeyPressed(_))));
        assert!(matches!(ops[2], InputOp::ReleaseAll));
        assert!(matches!(ops[3], InputOp::Op(Operation::KeyReleased(_))));
    }

    #[test]
    fn open_input_defaults_the_port() {
        let input: RdpOpenInput = serde_json::from_str(
            r#"{"host":"win.example.com","username":"admin",
                "credential":{"kind":"keychain","service":"tervia-rdp","account":"c1::password"},
                "width":1280,"height":800}"#,
        )
        .expect("deserialize");
        assert_eq!(input.port, 3389);
        assert!(input.domain.is_none());
        assert!(input.expected_cert_fingerprint.is_none());
    }

    /// The saved-connection path: JS sends a reference, never a secret.
    #[test]
    fn credential_reference_deserializes() {
        let credential: RdpCredential = serde_json::from_str(
            r#"{"kind":"keychain","service":"tervia-rdp","account":"c1::password"}"#,
        )
        .expect("deserialize");
        let RdpCredential::Keychain { service, account } = credential else {
            panic!("expected a keychain reference");
        };
        assert_eq!(service, "tervia-rdp");
        // Same `<id>::<field>` shape `vaultAccount` builds in
        // `src/modules/vault/types.ts`, so there is one keychain key format
        // across SSH and RDP.
        assert_eq!(account, "c1::password");
    }

    /// The escape hatch, for the dialog's Test button only.
    #[test]
    fn inline_credential_deserializes() {
        let credential: RdpCredential =
            serde_json::from_str(r#"{"kind":"inline","password":"draft"}"#).expect("deserialize");
        assert!(matches!(credential, RdpCredential::Inline { .. }));
    }

    /// A caller must pick exactly one arm. An internally-tagged enum makes
    /// "neither" and "both" unrepresentable rather than something the backend
    /// has to police at runtime.
    #[test]
    fn credential_requires_exactly_one_form() {
        assert!(
            serde_json::from_str::<RdpCredential>(r#"{"password":"p"}"#).is_err(),
            "an untagged payload is rejected"
        );
        assert!(
            serde_json::from_str::<RdpCredential>(r#"{"kind":"keychain"}"#).is_err(),
            "a keychain reference without service/account is rejected"
        );
        assert!(
            serde_json::from_str::<RdpCredential>(
                r#"{"kind":"inline","password":"p","service":"s","account":"a"}"#
            )
            .is_ok(),
            "extra keys are ignored, but the tag still selects exactly one arm"
        );
        // Missing entirely is rejected at the RdpOpenInput level.
        assert!(
            serde_json::from_str::<RdpOpenInput>(
                r#"{"host":"h","username":"u","width":1,"height":1}"#
            )
            .is_err(),
            "a connect with no credential at all is rejected"
        );
    }

    /// A stray `{input:?}` must never print the password. `RdpOpenInput`
    /// derives Debug, so this is one careless log line away from being real.
    #[test]
    fn debug_never_leaks_the_password() {
        let inline = format!(
            "{:?}",
            RdpCredential::Inline {
                password: "hunter2-correct-horse".into()
            }
        );
        assert!(!inline.contains("hunter2"), "got: {inline}");
        assert!(inline.contains("<redacted>"));

        let input = RdpOpenInput {
            host: "win.example.com".into(),
            port: 3389,
            username: "admin".into(),
            domain: None,
            credential: RdpCredential::Inline {
                password: "hunter2-correct-horse".into(),
            },
            width: 1280,
            height: 800,
            expected_cert_fingerprint: None,
            scale_factor: 0,
            clipboard: RdpClipboardMode::Both,
            security: RdpSecurityMode::Nla,
        };
        let rendered = format!("{input:?}");
        assert!(!rendered.contains("hunter2"), "got: {rendered}");

        // A reference carries no secret, so it prints in full - that is the
        // point of preferring it.
        let reference = format!(
            "{:?}",
            RdpCredential::Keychain {
                service: "tervia-rdp".into(),
                account: "c1::password".into(),
            }
        );
        assert!(reference.contains("tervia-rdp"));
        assert!(reference.contains("c1::password"));
    }

    #[test]
    fn event_body_is_json() {
        let body = event_body(&RdpEvent::Resize {
            width: 640,
            height: 480,
        });
        match body {
            InvokeResponseBody::Json(json) => {
                assert_eq!(json, r#"{"type":"resize","width":640,"height":480}"#);
            }
            InvokeResponseBody::Raw(_) => panic!("events must go as JSON, frames as raw"),
        }
    }
}
