//! The CLIPRDR (MS-RDPECLIP) backend: the host clipboard, bridged to the
//! remote's.
//!
//! Text and images, both ways. Files are deliberately out of scope, and that
//! is enforced by capability rather than by a runtime refusal: the client
//! advertises `USE_LONG_FORMAT_NAMES` alone, so the server never asks for a
//! file transfer and the four file / lock callbacks below are unreachable.
//!
//! # Where the work happens
//!
//! Every arboard call is a synchronous round trip to whichever process owns
//! the selection, and every DIB conversion is CPU work over a buffer that can
//! reach [`MAX_CLIPBOARD_BYTES`]. Neither may run on the session task, which
//! also decodes bitmaps and writes frames. OS work goes to the RDP runtime's
//! blocking pool. Assistant offers never access either clipboard. That pool
//! is disjoint from the runtime's two worker threads, so a blocking call made
//! from a task on that runtime cannot starve it.
//!
//! # Why the backend holds a `WeakSender`
//!
//! The backend is owned by `CliprdrClient`, owned by `ActiveStage`, owned by
//! `run` - the very task that drains the receiver. A strong `Sender` parked
//! there would mean `input_rx.recv()` could never return `None`, and `None` is
//! exactly how `run` learns the `RdpSession` was dropped. `WeakSender::upgrade`
//! returns `None` once the last strong sender is gone, which keeps that branch
//! live.
//!
//! `ClipboardMessageProxy` is not implemented: that trait is shaped for
//! upstream's winit event loops and buys nothing over the `SessionOp` queue
//! that already exists. `CliprdrBackendFactory` is not implemented either - the
//! Deactivation-Reactivation path mutates `stage` in place and never rebuilds
//! `ActiveStage`, so the SVC set and this backend survive a reactivation.
//!
//! Every failure here is logged and swallowed. A clipboard error must never end
//! the session.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp_cliprdr_format::bitmap::{dib_to_png, dibv5_to_png, png_to_cf_dib, png_to_cf_dibv5};
use ironrdp_core::IntoOwned as _;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::modules::clipboard;
use crate::modules::lockext::LockExt as _;

use super::{RdpClipboardMode, SessionOp};

/// Largest clipboard payload accepted in either direction.
///
/// A hostile server controls the length of a `FormatDataResponse`, so this
/// bounds the allocation before any decoder sees it; it also bounds what a
/// decode can expand to, since a `CF_DIB` is uncompressed and its dimensions
/// fall out of its length. `ironrdp-cliprdr-format` rejects malformed and
/// oversized bitmaps itself (`ironrdp-cliprdr-format` 0.2.0, `BitmapError`);
/// this is the cap on our side of that.
///
/// A 4K 32-bpp screenshot is 3840 * 2160 * 4 = 31.6 MiB, so the largest
/// legitimate copy anybody actually makes still fits.
const MAX_CLIPBOARD_BYTES: usize = 32 * 1024 * 1024;

/// Advertised when the host clipboard holds text.
///
/// BOTH, not just the Unicode one: a server that accepts only `CF_TEXT` would
/// otherwise never be offered anything, and both are served from the same
/// single read in [`host_format_data`].
const TEXT_FORMATS: [ClipboardFormatId; 2] = [
    ClipboardFormatId::CF_UNICODETEXT,
    ClipboardFormatId::CF_TEXT,
];

/// Advertised when the host clipboard holds an image and no text.
///
/// `CF_DIBV5` first because `png_to_cf_dibv5` writes the 124-byte
/// `BITMAPV5HEADER`, so an alpha channel survives the trip instead of being
/// dropped.
const IMAGE_FORMATS: [ClipboardFormatId; 2] =
    [ClipboardFormatId::CF_DIBV5, ClipboardFormatId::CF_DIB];

/// Formats we will ask the remote for, best first.
///
/// Text outranks images because a copy offering both is normally a text copy
/// with a rendered fallback.
const PASTE_PREFERENCE: [ClipboardFormatId; 5] = [
    ClipboardFormatId::CF_UNICODETEXT,
    ClipboardFormatId::CF_TEXT,
    ClipboardFormatId::CF_OEMTEXT,
    ClipboardFormatId::CF_DIBV5,
    ClipboardFormatId::CF_DIB,
];

/// Focus commands stamp before looking up the session. Only this session's
/// transitions move its cutoff, even though all sessions share the clock.
pub(crate) fn stamp() -> u64 {
    static CLOCK: AtomicU64 = AtomicU64::new(1);
    CLOCK.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug)]
pub(crate) struct ClipboardShared {
    pub(crate) mode: RdpClipboardMode,
    state: Mutex<State>,
}

// IronRDP processes one CLIPRDR PDU per call. Drain it before the next read.
#[derive(Debug)]
pub(super) enum ClipEvent {
    List(bool),
    Replaced,
    Request(Uuid, ClipboardFormatId),
}

#[derive(Debug, Default)]
struct State {
    event: Option<ClipEvent>,
    ready: bool,
    initializing: bool,
    last_list: u64,
    outstanding: u64,
    pending_formats: Option<&'static [ClipboardFormatId]>,
    require_acceptance: bool,
    handback: Option<&'static [ClipboardFormatId]>,
    owner: Option<Uuid>,
    minimum: u64,
    active: usize,
    advertised: &'static [ClipboardFormatId],
    advertised_at: u64,
    best_remote: Option<ClipboardFormatId>,
    remote_at: u64,
    pending_paste: Option<ClipboardFormatId>,
    discard: bool,
}

impl State {
    fn list_sent(&mut self) {
        self.last_list = stamp();
        self.pending_formats = None;
        self.initializing = false;
        self.outstanding = self.outstanding.saturating_add(1);
        self.handback = None;
    }

    fn publish(&mut self, formats: &'static [ClipboardFormatId]) {
        // A second focus with the same formats must not invalidate a queued reply.
        if self.advertised != formats {
            self.advertised = formats;
            self.advertised_at = stamp();
        }
    }

    fn accepts(&self, at: u64) -> bool {
        self.owner.is_none() && at >= self.minimum
    }

    fn serves(&self, at: u64, format: ClipboardFormatId) -> bool {
        self.accepts(at) && at >= self.advertised_at && self.advertised.contains(&format)
    }

    fn pull(&self, at: u64) -> Option<ClipboardFormatId> {
        if !self.accepts(at) || at < self.remote_at || self.discard || self.pending_paste.is_some()
        {
            return None;
        }
        self.best_remote
    }

    fn remote_copy(&mut self, at: u64, best: Option<ClipboardFormatId>) {
        self.remote_at = at;
        self.best_remote = best;
        // Replies carry no format or request ID. A new list cannot retire a sent pull.
        self.discard |= self.pending_paste.take().is_some();
    }

    fn transition(&mut self, owner: Option<Uuid>) {
        self.owner = owner;
        self.minimum = stamp();
        self.pending_formats = None;
        self.handback = None;
        self.advertised = &[];
        self.remote_copy(self.minimum, None);
    }
}

pub(crate) struct Queued {
    at: u64,
    op: Op,
}

enum Op {
    Initialize(&'static [ClipboardFormatId]),
    Advertise(&'static [ClipboardFormatId]),
    Pull(ClipboardFormatId),
    Reply(ClipboardFormatId, OwnedFormatDataResponse),
}

impl Queued {
    // Blocking pool only: neither initialization nor a peer's request can be retried on Full.
    fn send_required(self, ops: &mpsc::Sender<SessionOp>) {
        if ops.blocking_send(SessionOp::Clipboard(self)).is_err() {
            log::warn!("rdp: the session ended before a clipboard reply could be sent");
        }
    }
}

/// Counts an OS call or a frame through write completion without holding the mutex.
pub(crate) struct Transfer<'a> {
    shared: &'a ClipboardShared,
    publish: Publish,
}

enum Publish {
    None,
    Initialize,
    Formats(&'static [ClipboardFormatId]),
    Pull(ClipboardFormatId),
}

impl Transfer<'_> {
    pub(crate) fn sent(self) {
        let mut state = self.shared.state.lock_or_recover();
        match self.publish {
            Publish::Initialize => state.list_sent(),
            Publish::Formats(formats) => {
                state.list_sent();
                state.pending_formats = Some(formats);
                if !state.require_acceptance {
                    state.publish(formats);
                } else {
                    // A crossing request has no list ID. See KNOWN-LIMITS.md.
                    if state.outstanding == 1 {
                        state.handback = Some(formats);
                    }
                    log::debug!("rdp: local clipboard sharing awaits remote acceptance");
                }
            }
            Publish::Pull(format) => state.pending_paste = Some(format),
            Publish::None => {}
        }
    }
}

impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        self.shared.state.lock_or_recover().active -= 1;
    }
}

impl ClipboardShared {
    pub(crate) fn new(mode: RdpClipboardMode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    pub(crate) fn can_paste(&self, chat: Uuid) -> bool {
        let state = self.state.lock_or_recover();
        self.mode.host_to_remote()
            && state.owner == Some(chat)
            && state.ready
            && !state.initializing
            && state.outstanding == 0
    }

    pub(crate) fn offer_sent(&self) {
        let mut state = self.state.lock_or_recover();
        state.list_sent();
        state.require_acceptance = true;
    }

    pub(super) fn take_event(&self) -> Option<ClipEvent> {
        self.state.lock_or_recover().event.take()
    }

    pub(crate) fn hold(&self, chat: Uuid) -> bool {
        let mut state = self.state.lock_or_recover();
        if state.active != 0 || state.owner.is_some() {
            return false;
        }
        state.transition(Some(chat));
        true
    }

    pub(crate) fn release(&self, chat: Uuid) {
        let mut state = self.state.lock_or_recover();
        if state.owner == Some(chat) {
            state.transition(None);
        }
    }

    pub(crate) fn held(&self, chat: Uuid) -> bool {
        self.state.lock_or_recover().owner == Some(chat)
    }

    fn start(&self, state: &mut State, publish: Publish) -> Transfer<'_> {
        state.active += 1;
        Transfer {
            shared: self,
            publish,
        }
    }

    fn read(&self, at: u64, format: Option<ClipboardFormatId>) -> Option<Transfer<'_>> {
        let mut state = self.state.lock_or_recover();
        let allowed = match format {
            Some(id) => state.serves(at, id),
            None => state.accepts(at),
        };
        (self.mode.host_to_remote() && allowed).then(|| self.start(&mut state, Publish::None))
    }

    fn write(&self, at: u64) -> Option<Transfer<'_>> {
        let mut state = self.state.lock_or_recover();
        (self.mode.remote_to_host() && state.accepts(at) && at >= state.remote_at)
            .then(|| self.start(&mut state, Publish::None))
    }

    fn take_paste(&self, at: u64) -> Option<ClipboardFormatId> {
        let mut state = self.state.lock_or_recover();
        if std::mem::take(&mut state.discard) || !state.accepts(at) {
            return None;
        }
        state.pending_paste.take()
    }

    fn formats(&self, at: u64) -> Option<&'static [ClipboardFormatId]> {
        let _read = self.read(at, None)?;
        Some(host_clipboard_state().unwrap_or(&[]))
    }

    fn initialize(&self, at: u64, ops: &mpsc::Sender<SessionOp>) {
        // After a hold, only a fresh focus-in can resume outbound sharing.
        let formats = if self.state.lock_or_recover().minimum == 0 {
            self.formats(at).unwrap_or(&[])
        } else {
            &[]
        };
        Queued {
            at,
            op: Op::Initialize(formats),
        }
        .send_required(ops);
    }

    pub(crate) fn focus(&self, stamp: u64, focused: bool, ops: &mpsc::Sender<SessionOp>) {
        let op = if focused {
            self.formats(stamp).map(Op::Advertise)
        } else if self.mode.remote_to_host() {
            self.state.lock_or_recover().pull(stamp).map(Op::Pull)
        } else {
            None
        };
        if let Some(op) = op {
            let queued = Queued { at: stamp, op };
            if let Err(e) = ops.try_send(SessionOp::Clipboard(queued)) {
                log::warn!("rdp: could not queue a clipboard focus change: {e}");
            }
        }
    }

    pub(crate) fn commit(&self, queued: Queued) -> Option<(ClipboardMessage, Transfer<'_>)> {
        let Queued { at, op } = queued;
        let mut state = self.state.lock_or_recover();
        let (message, publish) = match op {
            // A focus list can answer Monitor Ready before its worker runs. A later
            // Monitor Ready still needs a list even on a channel already in Ready.
            Op::Initialize(_) if state.ready && at < state.last_list => return None,
            Op::Initialize(_) if state.minimum != 0 => (
                ClipboardMessage::SendInitiateCopy(Vec::new()),
                Publish::Initialize,
            ),
            // Window and pane focus can both advertise the same copy.
            Op::Advertise(formats)
                if !state.initializing && state.pending_formats == Some(formats) =>
            {
                return None
            }
            Op::Initialize(formats) | Op::Advertise(formats) => {
                if !state.accepts(at) || (!formats.is_empty() && !self.mode.host_to_remote()) {
                    return None;
                }
                let list = formats.iter().copied().map(ClipboardFormat::new).collect();
                (
                    ClipboardMessage::SendInitiateCopy(list),
                    Publish::Formats(formats),
                )
            }
            Op::Pull(format) => {
                if !self.mode.remote_to_host() || state.pull(at) != Some(format) {
                    return None;
                }
                (
                    ClipboardMessage::SendInitiatePaste(format),
                    Publish::Pull(format),
                )
            }
            Op::Reply(format, data) => {
                let response = if self.mode.host_to_remote() && state.serves(at, format) {
                    data
                } else {
                    FormatDataResponse::new_error().into_owned()
                };
                (ClipboardMessage::SendFormatData(response), Publish::None)
            }
        };
        Some((message, self.start(&mut state, publish)))
    }
}

// ---------------------------------------------------------------------------
// Conversions. Pure, and therefore the part worth unit-testing.
// ---------------------------------------------------------------------------

/// LF to CRLF, which is what every Windows clipboard format expects.
///
/// Two passes on purpose: a single `replace('\n', "\r\n")` would turn text that
/// already carries CRLF into CRCRLF.
fn to_crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// CRLF back to LF, so pasting into a host editor does not litter it with `^M`.
fn to_lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// The best format we are willing to paste out of what the remote offered, or
/// `None` when it offered nothing we handle.
fn best_paste_format(offered: &[ClipboardFormat]) -> Option<ClipboardFormatId> {
    PASTE_PREFERENCE
        .into_iter()
        .find(|wanted| offered.iter().any(|format| format.id() == *wanted))
}

/// Host text, encoded for `format`. `None` for a format that is not text.
pub(super) fn text_to_format_data(
    text: &str,
    format: ClipboardFormatId,
) -> Option<OwnedFormatDataResponse> {
    let text = to_crlf(text);
    // `new_unicode_string` encodes UTF-16LE and appends the two-byte NUL
    // itself; `new_string` appends the one-byte one.
    let response = match format {
        ClipboardFormatId::CF_UNICODETEXT => FormatDataResponse::new_unicode_string(&text),
        ClipboardFormatId::CF_TEXT => FormatDataResponse::new_string(&text),
        _ => return None,
    };
    Some(response.into_owned())
}

/// Remote bytes in `format`, decoded to host text.
fn format_data_to_text(data: &[u8], format: ClipboardFormatId) -> Result<String, String> {
    let response = FormatDataResponse::new_data(data);
    // Both decoders stop at the NUL terminator.
    let decoded = match format {
        ClipboardFormatId::CF_UNICODETEXT => response.to_unicode_string(),
        ClipboardFormatId::CF_TEXT | ClipboardFormatId::CF_OEMTEXT => response.to_string(),
        _ => return Err(format!("{format:?} is not a text format")),
    };
    decoded
        .map(|text| to_lf(&text))
        .map_err(|e| format!("decoding remote clipboard text failed: {e}"))
}

/// A host PNG, re-encoded as the DIB flavour `format` names.
fn png_to_format_data(png: &[u8], format: ClipboardFormatId) -> Result<Vec<u8>, String> {
    match format {
        ClipboardFormatId::CF_DIBV5 => png_to_cf_dibv5(png),
        ClipboardFormatId::CF_DIB => png_to_cf_dib(png),
        _ => return Err(format!("{format:?} is not a bitmap format")),
    }
    .map_err(|e| format!("converting the host image to a DIB failed: {e:?}"))
}

/// Remote DIB bytes, decoded to a PNG the host clipboard can take.
fn format_data_to_png(data: &[u8], format: ClipboardFormatId) -> Result<Vec<u8>, String> {
    match format {
        ClipboardFormatId::CF_DIBV5 => dibv5_to_png(data),
        ClipboardFormatId::CF_DIB => dib_to_png(data),
        _ => return Err(format!("{format:?} is not a bitmap format")),
    }
    .map_err(|e| format!("converting the remote DIB to an image failed: {e:?}"))
}

// ---------------------------------------------------------------------------
// The two blocking halves
// ---------------------------------------------------------------------------

/// Read the host clipboard and encode it for `format`.
///
/// BLOCKING - call from a blocking thread. Read fresh rather than reusing what
/// the last advertise saw: there is nothing to invalidate, and a format that
/// vanished in between is exactly what an error response is for.
fn host_format_data(format: ClipboardFormatId) -> Result<OwnedFormatDataResponse, String> {
    match format {
        ClipboardFormatId::CF_UNICODETEXT | ClipboardFormatId::CF_TEXT => {
            let text = clipboard::read_text()?;
            if text.len() > MAX_CLIPBOARD_BYTES {
                return Err(format!("host clipboard text is {} bytes", text.len()));
            }
            text_to_format_data(&text, format)
                .ok_or_else(|| format!("{format:?} is not a text format"))
        }
        ClipboardFormatId::CF_DIBV5 | ClipboardFormatId::CF_DIB => {
            let png = clipboard::read_image_png()?;
            let dib = png_to_format_data(&png, format)?;
            if dib.len() > MAX_CLIPBOARD_BYTES {
                return Err(format!("host clipboard image is {} bytes", dib.len()));
            }
            Ok(FormatDataResponse::new_data(dib).into_owned())
        }
        _ => Err(format!("{format:?} is not a format we serve")),
    }
}

/// Decode remote clipboard bytes and put them on the host clipboard.
///
/// BLOCKING - call from a blocking thread.
fn write_host_clipboard(
    shared: &ClipboardShared,
    at: u64,
    format: ClipboardFormatId,
    data: &[u8],
) -> Result<(), String> {
    match format {
        ClipboardFormatId::CF_UNICODETEXT
        | ClipboardFormatId::CF_TEXT
        | ClipboardFormatId::CF_OEMTEXT => {
            let text = format_data_to_text(data, format)?;
            let Some(_write) = shared.write(at) else {
                return Ok(());
            };
            clipboard::write_text(&text)
        }
        ClipboardFormatId::CF_DIBV5 | ClipboardFormatId::CF_DIB => {
            let png = format_data_to_png(data, format)?;
            let Some(_write) = shared.write(at) else {
                return Ok(());
            };
            clipboard::write_image_png(&png)
        }
        _ => Err(format!("{format:?} is not a format we accept")),
    }
}

/// What the host clipboard currently holds, as the formats to advertise.
///
/// BLOCKING - call from a blocking thread.
///
/// Text is read first so a focus edge does not ship a multi-megabyte image
/// every time; a clipboard carrying both is rare enough that preferring the
/// text is also the right answer.
///
/// No size check here: an advertise puts no content bytes on the wire at all,
/// and [`host_format_data`] caps the serve that would follow.
fn host_clipboard_state() -> Option<&'static [ClipboardFormatId]> {
    match clipboard::read_text() {
        Ok(text) if !text.is_empty() => return Some(&TEXT_FORMATS),
        Ok(_) => {}
        Err(e) => log::trace!("rdp: no text on the host clipboard: {e}"),
    }
    match clipboard::read_image_png() {
        Ok(_) => Some(&IMAGE_FORMATS),
        Err(e) => {
            log::trace!("rdp: no image on the host clipboard: {e}");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// The backend
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct TerviaCliprdrBackend {
    shared: Arc<ClipboardShared>,
    ops: mpsc::WeakSender<SessionOp>,
}

// `CliprdrBackend` is declared `AsAny + Debug + Send` and there is no blanket
// `AsAny` impl, so the derive above is not enough on its own.
ironrdp_core::impl_as_any!(TerviaCliprdrBackend);

impl TerviaCliprdrBackend {
    pub(crate) fn new(shared: Arc<ClipboardShared>, ops: mpsc::WeakSender<SessionOp>) -> Self {
        Self { shared, ops }
    }
}

impl CliprdrBackend for TerviaCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        // Empty on purpose. This string only ends up in the Temporary
        // Directory PDU, which names where the server should drop clipboard
        // FILE transfers - and no file capability is advertised, so it is
        // never used and nothing is created on disk either way. The PDU is
        // sent regardless and zero-fills its 520-byte buffer, doing no I/O
        // with the name (`ironrdp-cliprdr` 0.6.0, `ClientTemporaryDirectory::new`).
        ""
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        // Long format names and nothing else. Leaving STREAM_FILECLIP_ENABLED,
        // FILECLIP_NO_FILE_PATHS, CAN_LOCK_CLIPDATA and
        // HUGE_FILE_SUPPORT_ENABLED off is what makes the file and lock
        // callbacks below unreachable.
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        self.shared.state.lock_or_recover().ready = true;
        log::debug!("rdp: the clipboard channel is ready");
    }

    fn on_format_list_response(&mut self, ok: bool) {
        let mut state = self.shared.state.lock_or_recover();
        if state.outstanding == 0 {
            return;
        }
        state.outstanding -= 1;
        if state.outstanding == 0 {
            state.pending_formats = None;
        }
        if let Some(formats) = state.handback.take() {
            if ok {
                state.publish(formats);
                state.require_acceptance = false;
            }
        }
        state.event = Some(ClipEvent::List(ok));
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        capabilities: ClipboardGeneralCapabilityFlags,
    ) {
        // Nothing to adjust: we asked for one flag and use no capability that
        // depends on the server's answer.
        log::debug!("rdp: server clipboard capabilities {capabilities:?}");
    }

    fn on_request_format_list(&mut self) {
        // Even an empty list is required to leave CLIPRDR Initialization.
        let at = stamp();
        {
            let mut state = self.shared.state.lock_or_recover();
            state.initializing = true;
            state.handback = None;
            state.event = Some(ClipEvent::Replaced);
        }
        let Some(ops) = self.ops.upgrade() else {
            return;
        };
        let shared = Arc::clone(&self.shared);
        super::rdp_runtime().spawn_blocking(move || shared.initialize(at, &ops));
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let at = stamp();
        let mut state = self.shared.state.lock_or_recover();
        state.event = Some(ClipEvent::Replaced);
        state.handback = None;
        state.pending_formats = None;
        if self.shared.mode.remote_to_host() && state.accepts(at) {
            state.remote_copy(at, best_paste_format(available_formats));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let at = stamp();
        let format = request.format;
        {
            let mut state = self.shared.state.lock_or_recover();
            if !state.ready {
                log::debug!("rdp: skipping clipboard request before initialization");
                return;
            }
            if let Some(owner) = state.owner {
                state.event = Some(ClipEvent::Request(owner, format));
                return;
            }
        }
        let Some(ops) = self.ops.upgrade() else {
            log::warn!("rdp: dropping a clipboard format-data request; the session is gone");
            return;
        };
        let shared = Arc::clone(&self.shared);
        super::rdp_runtime().spawn_blocking(move || {
            let response = if let Some(_read) = shared.read(at, Some(format)) {
                host_format_data(format).unwrap_or_else(|e| {
                    log::debug!("rdp: could not serve clipboard format {format:?}: {e}");
                    FormatDataResponse::new_error().into_owned()
                })
            } else {
                FormatDataResponse::new_error().into_owned()
            };
            // Drop the OS transfer before waiting for capacity. Commit checks again.
            Queued {
                at,
                op: Op::Reply(format, response),
            }
            .send_required(&ops);
        });
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let at = stamp();
        let Some(format) = self.shared.take_paste(at) else {
            log::debug!("rdp: ignoring clipboard data we did not ask for");
            return;
        };
        if response.is_error() {
            log::debug!("rdp: the server has no clipboard data in {format:?}");
            return;
        }
        let data = response.data();
        if data.len() > MAX_CLIPBOARD_BYTES {
            log::warn!(
                "rdp: refusing a {}-byte clipboard payload (cap is {MAX_CLIPBOARD_BYTES})",
                data.len()
            );
            return;
        }
        let data = data.to_vec();
        // The decode goes to the blocking pool too, not just the arboard write:
        // a 32 MiB DIB-to-PNG encode on the session task stalls the graphics
        // path exactly as an arboard call would.
        let shared = Arc::clone(&self.shared);
        super::rdp_runtime().spawn_blocking(move || {
            if let Err(e) = write_host_clipboard(&shared, at, format, &data) {
                log::warn!("rdp: putting the remote clipboard on the host failed: {e}");
            }
        });
    }

    // The four below are unreachable while the file and lock capabilities stay
    // unadvertised. Warned about rather than silently ignored, so a future
    // capability change is visible instead of mysterious.

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        log::warn!(
            "rdp: ignoring an out-of-scope clipboard file-contents request for stream {}",
            request.stream_id
        );
    }

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        log::warn!(
            "rdp: ignoring an out-of-scope clipboard file-contents response for stream {}",
            response.stream_id()
        );
    }

    fn on_lock(&mut self, data_id: LockDataId) {
        log::warn!("rdp: ignoring an out-of-scope clipboard lock {data_id:?}");
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        log::warn!("rdp: ignoring an out-of-scope clipboard unlock {data_id:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crlf_conversion_is_idempotent_and_reversible() {
        assert_eq!(to_crlf("a\nb"), "a\r\nb");
        // The two-pass shape is the whole point: one pass would produce
        // "a\r\r\nb" here.
        assert_eq!(to_crlf("a\r\nb"), "a\r\nb");
        assert_eq!(to_crlf(to_crlf("a\nb").as_str()), "a\r\nb");
        assert_eq!(to_lf("a\r\nb"), "a\nb");
        assert_eq!(
            to_lf(&to_crlf("line one\nline two\n")),
            "line one\nline two\n"
        );
    }

    #[test]
    fn unicode_text_round_trips_through_the_wire_encoding() {
        let encoded = text_to_format_data("line one\nline two", ClipboardFormatId::CF_UNICODETEXT)
            .expect("CF_UNICODETEXT is a text format");
        let bytes = encoded.data();
        // UTF-16LE plus the two-byte NUL the format requires. A missing
        // terminator is accepted by some servers and silently truncates on
        // others, which is the bug this pins.
        assert_eq!(&bytes[bytes.len() - 2..], &[0x00, 0x00]);
        let utf16: Vec<u16> = bytes[..bytes.len() - 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        assert_eq!(String::from_utf16_lossy(&utf16), "line one\r\nline two");

        let decoded = format_data_to_text(bytes, ClipboardFormatId::CF_UNICODETEXT)
            .expect("the bytes we just encoded decode");
        assert_eq!(decoded, "line one\nline two");
    }

    #[test]
    fn ansi_text_round_trips_and_carries_one_terminator() {
        let encoded = text_to_format_data("a\nb", ClipboardFormatId::CF_TEXT)
            .expect("CF_TEXT is a text format");
        assert_eq!(encoded.data(), b"a\r\nb\0");
        assert_eq!(
            format_data_to_text(encoded.data(), ClipboardFormatId::CF_TEXT).unwrap(),
            "a\nb"
        );
    }

    #[test]
    fn non_text_formats_are_refused_rather_than_mis_encoded() {
        assert!(text_to_format_data("a", ClipboardFormatId::CF_DIB).is_none());
        assert!(format_data_to_text(b"\0", ClipboardFormatId::CF_DIB).is_err());
    }

    #[test]
    fn paste_preference_puts_text_above_images() {
        let offered = |ids: &[ClipboardFormatId]| -> Vec<ClipboardFormat> {
            ids.iter().copied().map(ClipboardFormat::new).collect()
        };
        assert_eq!(
            best_paste_format(&offered(&[
                ClipboardFormatId::CF_DIB,
                ClipboardFormatId::CF_TEXT,
                ClipboardFormatId::CF_UNICODETEXT,
            ])),
            Some(ClipboardFormatId::CF_UNICODETEXT)
        );
        assert_eq!(
            best_paste_format(&offered(&[
                ClipboardFormatId::CF_DIB,
                ClipboardFormatId::CF_TEXT
            ])),
            Some(ClipboardFormatId::CF_TEXT)
        );
        assert_eq!(
            best_paste_format(&offered(&[
                ClipboardFormatId::CF_DIB,
                ClipboardFormatId::CF_DIBV5
            ])),
            Some(ClipboardFormatId::CF_DIBV5)
        );
        // Nothing we handle: a metafile and a palette.
        assert_eq!(
            best_paste_format(&offered(&[
                ClipboardFormatId::CF_METAFILEPICT,
                ClipboardFormatId::CF_PALETTE
            ])),
            None
        );
        assert_eq!(best_paste_format(&[]), None);
    }

    /// The invariant that makes the channel usable at all.
    ///
    /// A CLIPRDR client only leaves `Initialization` once the server answers a
    /// Format List it sent, and `initiate_copy` is the only thing that sends
    /// one. So an advertise with nothing to advertise still has to reach the
    /// queue - otherwise the channel never becomes `Ready`, `initiate_paste`
    /// fails `require_ready`, and the remote-to-host direction is dead with no
    /// error anywhere to say why.
    ///
    /// `RemoteToHost` keeps this hermetic: `host_to_remote()` is false, so
    /// nothing here touches arboard or a real display.
    #[test]
    fn an_empty_clipboard_still_advertises() {
        let shared = ClipboardShared::new(RdpClipboardMode::RemoteToHost);
        let (tx, mut rx) = mpsc::channel::<SessionOp>(4);

        shared.initialize(stamp(), &tx);
        let (message, _) = shared.commit(next(&mut rx)).unwrap();
        assert!(matches!(message, ClipboardMessage::SendInitiateCopy(list) if list.is_empty()));
    }

    fn next(rx: &mut mpsc::Receiver<SessionOp>) -> Queued {
        let Ok(SessionOp::Clipboard(queued)) = rx.try_recv() else {
            panic!("missing clipboard operation");
        };
        queued
    }

    fn offer() -> Queued {
        Queued {
            at: stamp(),
            op: Op::Advertise(&TEXT_FORMATS),
        }
    }

    #[test]
    fn rdp_paste_stale_initialize_does_not_replace_a_new_list() {
        let shared = Arc::new(ClipboardShared::new(RdpClipboardMode::Both));
        let (tx, mut rx) = mpsc::channel(1);
        let mut backend = TerviaCliprdrBackend::new(shared.clone(), tx.downgrade());
        let at = stamp();
        let stale = || Queued {
            at,
            op: Op::Initialize(&[]),
        };
        shared.commit(offer()).unwrap().1.sent();
        backend.on_ready();
        backend.on_format_list_response(true);
        let id = Uuid::new_v4();
        assert!(shared.hold(id));
        shared.offer_sent();
        assert!(shared.commit(stale()).is_none());
        backend.on_format_list_response(true);
        assert!(shared.commit(stale()).is_none());
        assert!(shared.can_paste(id));
        backend.on_request_format_list();
        assert!(!shared.can_paste(id));
        assert!(matches!(shared.take_event(), Some(ClipEvent::Replaced)));
        let Some(SessionOp::Clipboard(fresh)) = rx.blocking_recv() else {
            panic!()
        };
        let (message, transfer) = shared.commit(fresh).unwrap();
        assert!(matches!(message, ClipboardMessage::SendInitiateCopy(list) if list.is_empty()));
        transfer.sent();
        assert!(!shared.can_paste(id));
        backend.on_format_list_response(false);
        assert!(shared.can_paste(id));
    }

    #[test]
    fn rdp_clipboard_hold_duplicate_focus_keeps_one_list_and_live_replies() {
        for chat in ["none", "no paste", "paste"] {
            let shared = Arc::new(ClipboardShared::new(RdpClipboardMode::Both));
            let (tx, _) = mpsc::channel(1);
            let mut backend = TerviaCliprdrBackend::new(shared.clone(), tx.downgrade());
            backend.on_ready();
            let id = Uuid::new_v4();
            if chat != "none" {
                assert!(shared.hold(id));
                if chat == "paste" {
                    shared.offer_sent();
                    backend.on_format_list_response(true);
                }
                shared.release(id);
            }
            let format = TEXT_FORMATS[0];
            shared.commit(offer()).unwrap().1.sent();
            let before = stamp();
            assert!(shared.commit(offer()).is_none());
            backend.on_format_list_response(true);
            assert_eq!(shared.read(before, Some(format)).is_some(), chat != "paste");
            let at = stamp();
            let data = text_to_format_data("copy", format).unwrap();
            let reply = Queued {
                at,
                op: Op::Reply(format, data),
            };
            shared.commit(offer()).unwrap().1.sent();
            assert!(shared.read(at, Some(format)).is_some());
            assert!(
                matches!(shared.commit(reply).unwrap().0, ClipboardMessage::SendFormatData(d) if !d.is_error())
            );
            backend.on_format_list_response(true);
            assert!(shared.hold(id));
            assert!(shared.can_paste(id));
        }
    }

    #[test]
    fn rdp_clipboard_hold_after_paste_requires_an_unambiguous_fresh_ok() {
        use RdpClipboardMode::*;
        for mode in [Both, HostToRemote] {
            for invalidate in ["reject", "old reply", "replace", "hold", "remote copy"] {
                let shared = Arc::new(ClipboardShared::new(mode));
                let (tx, mut rx) = mpsc::channel(1);
                let mut backend = TerviaCliprdrBackend::new(shared.clone(), tx.downgrade());
                let id = Uuid::new_v4();
                assert!(shared.hold(id));
                assert!(!shared.can_paste(id));
                shared.initialize(stamp(), &tx);
                shared.commit(next(&mut rx)).unwrap().1.sent();
                backend.on_ready();
                assert!(!shared.can_paste(id));
                backend.on_format_list_response(true);
                assert!(shared.can_paste(id));
                shared.offer_sent();
                assert!(!shared.can_paste(id));
                shared.release(id);
                if invalidate != "old reply" {
                    backend.on_format_list_response(true);
                }
                let send = || shared.commit(offer()).unwrap().1.sent();
                send();
                let format = Some(TEXT_FORMATS[0]);
                assert!(shared.read(stamp(), format).is_none());
                match invalidate {
                    "replace" => shared
                        .commit(Queued {
                            at: stamp(),
                            op: Op::Advertise(&IMAGE_FORMATS),
                        })
                        .unwrap()
                        .1
                        .sent(),
                    "hold" => {
                        assert!(shared.hold(id));
                        shared.release(id);
                    }
                    "remote copy" => backend.on_remote_copy(&[]),
                    _ => {}
                }
                backend.on_format_list_response(invalidate != "reject");
                backend.on_format_list_response(true);
                assert!(shared.read(stamp(), format).is_none());
                send();
                let crossed = stamp();
                backend.on_format_list_response(true);
                assert!(shared.read(crossed, format).is_none());
                assert!(shared.read(stamp(), format).is_some());
            }
        }
    }

    #[test]
    fn rdp_paste_callbacks_route_once_even_across_end() {
        use RdpClipboardMode::*;
        for mode in [Both, HostToRemote, RemoteToHost, Off] {
            let shared = Arc::new(ClipboardShared::new(mode));
            let (tx, mut rx) = mpsc::channel(1);
            let mut backend = TerviaCliprdrBackend::new(shared.clone(), tx.downgrade());
            let owner = Uuid::new_v4();
            assert!(shared.hold(owner));
            let format = TEXT_FORMATS[0];
            backend.on_format_data_request(FormatDataRequest { format });
            assert!(shared.take_event().is_none());
            backend.on_ready();
            backend.on_format_list_response(true);
            assert!(shared.take_event().is_none());
            assert_eq!(shared.can_paste(owner), mode.host_to_remote());
            backend.on_remote_copy(&[]);
            assert!(matches!(shared.take_event(), Some(ClipEvent::Replaced)));
            backend.on_format_data_request(FormatDataRequest { format });
            shared.release(owner);
            assert!(
                matches!(shared.take_event(),Some(ClipEvent::Request(id,f)) if id==owner && f==format)
            );
            assert!(shared.take_event().is_none() && rx.try_recv().is_err());
        }
    }

    #[test]
    fn rdp_clipboard_hold_busy_or_stale_in_both_orders() {
        let shared = ClipboardShared::new(RdpClipboardMode::Both);
        let other = ClipboardShared::new(RdpClipboardMode::Both);
        let chat = Uuid::new_v4();
        let before = stamp();
        let stale = offer();
        let (_, wire) = shared.commit(offer()).unwrap();
        assert!(!shared.hold(chat));
        assert!(shared.read(stamp(), Some(TEXT_FORMATS[0])).is_none());
        wire.sent();
        let read = shared.read(stamp(), Some(TEXT_FORMATS[0])).unwrap();
        assert!(!shared.hold(chat));
        let write = shared.write(before).unwrap();
        drop(read);
        assert!(!shared.hold(chat));
        drop(write);
        assert!(shared.hold(chat));
        let during = stamp();
        let stranger = Uuid::new_v4();
        assert!(!shared.hold(stranger));
        shared.release(stranger);
        assert!(shared.held(chat));
        assert!(other.read(before, None).is_some());
        assert!(shared.read(during, None).is_none());
        assert!(shared.write(during).is_none());
        assert!(shared.commit(offer()).is_none());
        let (tx, mut rx) = mpsc::channel(1);
        shared.initialize(during, &tx);
        shared.release(chat);
        let (message, _) = shared.commit(next(&mut rx)).unwrap();
        assert!(matches!(message, ClipboardMessage::SendInitiateCopy(list) if list.is_empty()));
        for at in [before, during] {
            shared.focus(at, true, &tx);
            assert!(shared.read(at, None).is_none());
            assert!(shared.write(at).is_none());
        }
        assert!(rx.try_recv().is_err());
        assert!(shared.commit(stale).is_none());
        assert!(shared.read(stamp(), Some(TEXT_FORMATS[0])).is_none());
        drop(shared.commit(offer()).unwrap()); // Encoding failed.
        assert!(shared.read(stamp(), Some(TEXT_FORMATS[0])).is_none());
        shared.commit(offer()).unwrap().1.sent();
        assert!(shared.read(stamp(), Some(TEXT_FORMATS[0])).is_some());
        assert!(shared.read(stamp(), Some(IMAGE_FORMATS[0])).is_none());
    }

    #[test]
    fn rdp_clipboard_hold_full_replaces_each_stale_success_with_one_error() {
        let shared = ClipboardShared::new(RdpClipboardMode::Both);
        shared.commit(offer()).unwrap().1.sent();
        let (tx, mut rx) = mpsc::channel(1);
        let format = TEXT_FORMATS[0];
        let success = || Queued {
            at: stamp(),
            op: Op::Reply(format, text_to_format_data("test", format).unwrap()),
        };
        assert!(tx.try_send(SessionOp::Clipboard(success())).is_ok());
        let Err(mpsc::error::TrySendError::Full(SessionOp::Clipboard(waiting))) =
            tx.try_send(SessionOp::Clipboard(success()))
        else {
            panic!("second reply should find the queue full");
        };
        let runtime = super::super::rdp_runtime();
        let worker = runtime.spawn_blocking(move || waiting.send_required(&tx));
        let chat = Uuid::new_v4();
        assert!(shared.hold(chat));
        let (message, _) = shared.commit(next(&mut rx)).unwrap();
        assert!(matches!(message, ClipboardMessage::SendFormatData(data) if data.is_error()));
        runtime.block_on(worker).unwrap();
        shared.release(chat);
        shared.commit(offer()).unwrap().1.sent();
        let (message, _) = shared.commit(next(&mut rx)).unwrap();
        assert!(matches!(message, ClipboardMessage::SendFormatData(data) if data.is_error()));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rdp_clipboard_hold_discards_late_reply_across_lists_and_reopen() {
        let shared = Arc::new(ClipboardShared::new(RdpClipboardMode::Both));
        let (tx, mut rx) = mpsc::channel(2);
        let mut backend = TerviaCliprdrBackend::new(shared.clone(), tx.downgrade());
        let list = [ClipboardFormat::new(TEXT_FORMATS[0])];
        backend.on_remote_copy(&list);
        shared.focus(stamp(), false, &tx);
        drop(shared.commit(next(&mut rx)).unwrap()); // No request sent.
        shared.focus(stamp(), false, &tx);
        shared.focus(stamp(), false, &tx);
        shared.commit(next(&mut rx)).unwrap().1.sent();
        assert!(shared.commit(next(&mut rx)).is_none());
        backend.on_remote_copy(&list);
        let chat = Uuid::new_v4();
        assert!(shared.hold(chat));
        backend.on_remote_copy(&list);
        shared.release(chat);
        let next_chat = Uuid::new_v4();
        assert!(shared.hold(next_chat));
        shared.release(next_chat);
        backend.on_remote_copy(&list);
        shared.focus(stamp(), false, &tx);
        assert!(rx.try_recv().is_err());
        assert!(shared.state.lock_or_recover().discard);
        backend.on_format_data_response(FormatDataResponse::new_string("late"));
        shared.focus(stamp(), false, &tx);
        let stale = next(&mut rx);
        assert!(shared.hold(chat));
        backend.on_remote_copy(&list);
        shared.release(chat);
        assert!(shared.commit(stale).is_none());
        shared.focus(stamp(), false, &tx);
        assert!(rx.try_recv().is_err());
        backend.on_remote_copy(&list);
        shared.focus(stamp(), false, &tx);
        shared.commit(next(&mut rx)).unwrap().1.sent();
        assert_eq!(shared.take_paste(stamp()), Some(TEXT_FORMATS[0]));
        shared.focus(stamp(), false, &tx);
        shared.commit(next(&mut rx)).unwrap().1.sent();
        assert!(shared.hold(chat));
        backend.on_format_data_response(FormatDataResponse::new_error());
        shared.release(chat);
        backend.on_remote_copy(&list);
        shared.focus(stamp(), false, &tx);
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn rdp_clipboard_hold_respects_directions_after_release() {
        use RdpClipboardMode::*;
        for mode in [Both, HostToRemote, RemoteToHost, Off] {
            let shared = Arc::new(ClipboardShared::new(mode));
            let (tx, mut rx) = mpsc::channel(1);
            let mut backend = TerviaCliprdrBackend::new(shared.clone(), tx.downgrade());
            let chat = Uuid::new_v4();
            assert!(shared.hold(chat));
            let old = stamp();
            shared.release(chat);
            let outbound = matches!(mode, Both | HostToRemote);
            let inbound = matches!(mode, Both | RemoteToHost);
            assert_eq!(shared.read(stamp(), None).is_some(), outbound);
            assert_eq!(shared.commit(offer()).is_some(), outbound);
            assert_eq!(shared.write(stamp()).is_some(), inbound);
            backend.on_remote_copy(&[ClipboardFormat::new(TEXT_FORMATS[0])]);
            shared.focus(old, false, &tx);
            assert!(rx.try_recv().is_err());
            shared.focus(stamp(), false, &tx);
            assert_eq!(rx.try_recv().is_ok(), inbound);
        }
    }

    /// A 2x1 RGBA PNG whose second pixel is half-transparent.
    fn translucent_png() -> Vec<u8> {
        let mut image = image::RgbaImage::new(2, 1);
        image.put_pixel(0, 0, image::Rgba([0x11, 0x22, 0x33, 0xFF]));
        image.put_pixel(1, 0, image::Rgba([0x44, 0x55, 0x66, 0x80]));
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(image)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .expect("encoding a 2x1 PNG");
        png
    }

    #[test]
    fn dibv5_round_trip_keeps_the_alpha_channel() {
        let png = translucent_png();
        let dib = png_to_format_data(&png, ClipboardFormatId::CF_DIBV5).expect("PNG to CF_DIBV5");
        let back = format_data_to_png(&dib, ClipboardFormatId::CF_DIBV5).expect("CF_DIBV5 to PNG");
        let decoded = image::load_from_memory_with_format(&back, image::ImageFormat::Png)
            .expect("the round trip produced a PNG")
            .to_rgba8();
        assert_eq!(decoded.dimensions(), (2, 1));
        assert_eq!(decoded.get_pixel(0, 0).0, [0x11, 0x22, 0x33, 0xFF]);
        // The whole reason CF_DIBV5 is advertised ahead of CF_DIB: the
        // BITMAPV5HEADER carries the alpha mask, so this byte survives.
        assert_eq!(decoded.get_pixel(1, 0).0, [0x44, 0x55, 0x66, 0x80]);
    }

    #[test]
    fn dib_round_trip_keeps_the_colour_channels() {
        let png = translucent_png();
        let dib = png_to_format_data(&png, ClipboardFormatId::CF_DIB).expect("PNG to CF_DIB");
        let back = format_data_to_png(&dib, ClipboardFormatId::CF_DIB).expect("CF_DIB to PNG");
        let decoded = image::load_from_memory_with_format(&back, image::ImageFormat::Png)
            .expect("the round trip produced a PNG")
            .to_rgba8();
        assert_eq!(decoded.dimensions(), (2, 1));
        assert_eq!(decoded.get_pixel(0, 0).0[..3], [0x11, 0x22, 0x33]);
        assert_eq!(decoded.get_pixel(1, 0).0[..3], [0x44, 0x55, 0x66]);
    }

    #[test]
    fn a_truncated_dib_is_an_error_rather_than_a_panic() {
        assert!(format_data_to_png(&[0u8; 4], ClipboardFormatId::CF_DIB).is_err());
        assert!(format_data_to_png(&[], ClipboardFormatId::CF_DIBV5).is_err());
    }
}
