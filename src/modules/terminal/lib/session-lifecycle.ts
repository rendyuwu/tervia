/**
 * Imperative terminal-session lifecycle: construction (`ensureSession`), DOM
 * attach/detach (`attachSession`/`detachSession`), and disposal
 * (`disposeSession`), plus the small leaf-targeted helpers (`writeToLeaf`,
 * `findLeafIdFromPoint`). Operates on the module-level `sessions` Map from
 * `sessionState` and is framework-agnostic (no React), so the
 * `useTerminalSession` hook stays a thin binding layer over these functions.
 */

import { assistant } from "@/modules/assistant/assistantRuntime";
import { writeClipboardText } from "@/lib/clipboard";
import { buildContentFontFamily } from "@/lib/fonts";
import { usePreferencesStore } from "@/modules/settings/preferences";
import { resolveTerminalPreset } from "@/modules/settings/terminalPalette";
import { buildTerminalTheme, resolveTerminalBackground } from "@/styles/terminalTheme";
import { isHostKeyMismatchError } from "@/modules/ssh/bridge";
import { openUrl } from "@tauri-apps/plugin-opener";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import {
  registerClipboardHandler,
  registerCwdHandler,
  registerProgressHandler,
  registerPromptTracker,
  registerTerviaOpenHandler,
  registerTerviaSpawnTabHandler,
} from "./osc-handlers";
import { createAiCliDetector } from "./aiCliDetector";
import type { AiCliKind } from "./aiCliStatus";
import { sessions, type Callbacks, type Session } from "./sessionState";
import { useTerminalTitles } from "./terminalTitles";
import { useAiCliStatuses } from "./aiCliStatusStore";
import {
  BACKWARD_KILL_WORD,
  SHIFT_ENTER,
  MIN_PTY_DIM,
  WINDOWS_PTY,
  isDebugPty,
  readTerminalViewport,
  effectiveTerminalFontSize,
  wallpaperActive,
  describeError,
  isCtrlBackspace,
  isShiftEnter,
} from "./session-helpers";
import {
  armNoDataWatchdog,
  armAltExitRepaintWatchdog,
  flushPendingInput,
  openPtyForSession,
  refitSession,
  retryPty,
  syncPtySize,
  writePtyError,
} from "./pty-lifecycle";
import {
  canRetrySsh,
  emitSshStatus,
  parkSshConnectFailure,
  retrySsh,
  scheduleSshReconnect,
  writeSshBanner,
} from "./ssh-session";
import { classifySshConnectFailure, decideSshConnectFailure } from "./ssh-exit-decision";
import { loadWebglRenderer, syncRendererForWallpaper } from "./webgl";

/**
 * Synthesize the OSC 133 command lifecycle for shells that emit no pre-exec
 * marker (Windows pwsh sends only A/B/D - no C). Tracks printable keystrokes
 * and flips `commandRunning` on a non-empty Enter-submit; OSC 133;D (or the
 * next prompt) clears it. Gated by `sawShellIntegration` so a shell with no
 * integration at all (cmd.exe) never gets stuck "running". ESC-prefixed
 * payloads (arrow/function keys, bracketed paste) and alt-screen submits are
 * ignored - a TUI is reported as running via the buffer type instead.
 */
function trackCommandInput(session: Session, data: string): void {
  if (!session.sawShellIntegration) return;
  if (data.length === 0 || data.charCodeAt(0) === 0x1b) return;
  const isAlt = session.term.buffer.active.type === "alternate";
  for (const ch of data) {
    const code = ch.charCodeAt(0);
    if (ch === "\r" || ch === "\n") {
      if (session.pendingCommandInput && !isAlt) session.commandRunning = true;
      session.pendingCommandInput = false;
    } else if (ch === "\x03") {
      // Ctrl+C: the input line was abandoned.
      session.pendingCommandInput = false;
    } else if (code >= 0x20 && code !== 0x7f) {
      session.pendingCommandInput = true;
    }
  }
}

// Live-refresh every terminal's rgba background when the "App opacity" slider
// moves (`appOpacity.ts` dispatches `tervia:canvas-opacity`). rAF-throttled so a
// fast drag re-themes at most once per frame, and the renderer only toggles
// when crossing the glass on/off edge (not during a 0..1 drag). Keeps the
// terminal in sync with the CSS surfaces without a write/IPC per pixel.
// Guard against duplicate registration. This is a module-level singleton, but
// a dev HMR re-eval (or any re-import) would otherwise stack a second listener
// that keeps another closure over the `sessions` Map alive. The flag makes the
// bind idempotent.
const opacityWin =
  typeof window !== "undefined"
    ? (window as Window & { __terviaCanvasOpacityBound?: boolean })
    : null;
if (opacityWin && !opacityWin.__terviaCanvasOpacityBound) {
  opacityWin.__terviaCanvasOpacityBound = true;
  let scheduled = false;
  window.addEventListener("tervia:canvas-opacity", () => {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      // Only the canvas background alpha changes during an opacity drag; the
      // ANSI + terminal palette is identical. Resolve the terminal background
      // ONCE per frame and patch each session's theme.background, instead of
      // calling buildTerminalTheme() per session (which forces ~20
      // getComputedStyle probe reads each). The full rebuild still runs on real
      // palette changes (ensureSession + the React re-theme effect in
      // TerminalPane). Reads the terminal-owned `--tervia-term-bg`, so a custom
      // terminal theme keeps its own background under glass.
      const globalBackground = resolveTerminalBackground();
      for (const s of sessions.values()) {
        syncRendererForWallpaper(s);
        // A pane with a per-leaf theme override keeps its own palette's
        // background; everything else shares the single global resolve.
        const background = s.terminalThemeOverride
          ? resolveTerminalBackground(s.terminalThemeOverride)
          : globalBackground;
        s.term.options.theme = { ...s.term.options.theme, background };
        s.term.refresh(0, s.term.rows - 1);
      }
    });
  });
}

// Refit panes when their cell width can change with no container resize,
// which the ResizeObserver in `attachSession` cannot see:
//  - devicePixelRatio changed (window moved to a monitor with another scale, OS
//    scale changed). Every pane. xterm re-measures its cells from its OWN
//    matchMedia listener; listener order across media queries is not ours to
//    rely on, so the fit waits a frame. The query matches only the current
//    ratio, so it is re-armed on every change.
//  - the document became visible again. Only panes whose refit `canFit`
//    skipped while hidden (a renderer swap on GPU context loss during lock or
//    minimize), which `refitSession` marks by zeroing lastW/lastH; nothing
//    else refits such a pane when its size did not change (a lock screen). The
//    rest stay with the ResizeObserver: a Windows restore walks the client area
//    through ~40-400px (see AppSidebar), and refitting here mid-ramp would send
//    the shell a SIGWINCH at that transitional width, which the observer's
//    debounced PTY push absorbs.
// `refitSession` skips hidden tabs (0px) and no-ops on an unchanged grid.
const refitWin =
  typeof window !== "undefined" ? (window as Window & { __terviaRefitBound?: boolean }) : null;
if (refitWin && !refitWin.__terviaRefitBound) {
  refitWin.__terviaRefitBound = true;
  const watchDpr = () => {
    window.matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`).addEventListener(
      "change",
      () => {
        watchDpr();
        requestAnimationFrame(() => {
          for (const s of sessions.values()) refitSession(s);
        });
      },
      { once: true },
    );
  };
  watchDpr();
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible") return;
    for (const s of sessions.values()) if (s.lastW === 0) refitSession(s);
  });
}

export function ensureSession(
  leafId: number,
  initialCwd?: string,
  hostId?: string,
  savedPtyId?: string,
  terminalThemeId?: string,
  savedActiveTool?: AiCliKind,
): Session {
  const existing = sessions.get(leafId);
  if (existing) return existing;

  const prefs = usePreferencesStore.getState();
  const webglEnabled = prefs.terminalWebglEnabled;
  const fontSize = effectiveTerminalFontSize(prefs.terminalFontSize, prefs.contentZoom);
  // Per-leaf theme override (Pane header -> "Terminal theme"). Resolved here so
  // the very first xterm paint already uses it instead of flashing the global
  // palette for a frame.
  const terminalThemeOverride = resolveTerminalPreset(terminalThemeId);

  const term = new Terminal({
    fontFamily: buildContentFontFamily(prefs.fontFamily),
    fontSize,
    lineHeight: 1.05,
    theme: buildTerminalTheme(terminalThemeOverride),
    cursorBlink: true,
    cursorStyle: "bar",
    cursorInactiveStyle: "outline",
    // User-configurable history cap (Settings -> General). Each line is ~cols x
    // ~16 B, so a lower value keeps the per-leaf footprint small. Live changes
    // are pushed onto open terminals from useTerminalSession.
    scrollback: prefs.terminalScrollback,
    allowProposedApi: true,
    // Required so the WebGL renderer honours an rgba `theme.background` and
    // lets the Theme tab's wallpaper bleed through the terminal canvas.
    allowTransparency: true,
    // On macOS, Option+drag forces a normal selection inside a mouse-reporting
    // app (tmux, vim, htop), like Shift+drag on Linux and Windows.
    // TerminalPane's select-to-copy then copies it. xterm no longer treats
    // Option+drag as column selection on macOS.
    macOptionClickForcesSelection: true,
    // ConPTY resize semantics for local Windows shells - see `WINDOWS_PTY`.
    // An SSH leaf's pty is on the remote host, so it keeps xterm's Unix
    // default; xterm normalizes the undefined back to that default.
    windowsPty: hostId ? undefined : WINDOWS_PTY,
  });

  const fitAddon = new FitAddon();
  term.loadAddon(fitAddon);
  const searchAddon = new SearchAddon();
  term.loadAddon(searchAddon);
  term.loadAddon(new WebLinksAddon((_e, uri) => openUrl(uri).catch(console.error)));

  const session: Session = {
    leafId,
    term,
    fitAddon,
    searchAddon,
    pty: null,
    cleanups: [],
    callbacks: {},
    observer: null,
    fitTimer: null,
    ptyTimer: null,
    lastSentCols: 0,
    lastSentRows: 0,
    lastW: 0,
    lastH: 0,
    lastCwd: null,
    lastDetectedUrl: null,
    pendingExit: null,
    webglEnabled,
    webglAddon: null,
    // Pessimistic until the mounting pane reports otherwise (it does so before
    // `attachSession` runs), so a restored-but-hidden tab never briefly grabs a
    // WebGL context on the way up.
    visible: false,
    webglLossReloads: 0,
    ready: Promise.resolve(),
    disposed: false,
    initialCwd,
    hostId,
    terminalThemeOverride,
    savedPtyId,
    ptyOpening: false,
    lastPtyError: null,
    ptySpawnedAt: null,
    ptySpawnEpoch: 0,
    noDataTimer: null,
    firstByteEpoch: 0,
    blankRepaintEpoch: 0,
    sshUrlForwards: null,
    sshStatus: { kind: "idle" },
    sshRoute: null,
    sshUserClose: false,
    sshReconnectAttempts: 0,
    sshReconnectTimer: null,
    aiCliDetector: null,
    aiCliStatus: null,
    placeholderShown: false,
    imeJustEnded: false,
    commandRunning: false,
    sawShellIntegration: false,
    pendingCommandInput: false,
    pendingInput: [],
    osc52Muted: false,
  };
  sessions.set(leafId, session);

  term.attachCustomKeyEventHandler((event) => {
    // IME composition: let the browser/IME handle it. Otherwise Ctrl+Backspace
    // mid-composition injects \x17 and corrupts both IME and screen state.
    if (event.isComposing || event.keyCode === 229) return true;
    const pty = session.pty;
    if (!pty) {
      // No live shell. Enter retries open after a prior failure (local PTY
      // or SSH after auto-reconnect exhaustion).
      const enterToRetry =
        !session.ptyOpening &&
        event.type === "keydown" &&
        event.key === "Enter" &&
        !event.ctrlKey &&
        !event.altKey &&
        !event.metaKey &&
        !event.shiftKey;
      if (session.lastPtyError !== null && enterToRetry) {
        event.preventDefault();
        event.stopPropagation();
        void retryPty(session);
        return false;
      }
      if (session.hostId && enterToRetry && canRetrySsh(session.sshStatus)) {
        event.preventDefault();
        event.stopPropagation();
        void retrySsh(session);
        return false;
      }
      return true;
    }
    if (isCtrlBackspace(event)) {
      event.preventDefault();
      event.stopPropagation();
      pty.write(BACKWARD_KILL_WORD);
      return false;
    }
    if (isShiftEnter(event)) {
      event.preventDefault();
      event.stopPropagation();
      pty.write(SHIFT_ENTER);
      return false;
    }
    return true;
  });

  // AI CLI detector. `readBuffer` provides the viewport; `isAltScreen` auto-clears on TUI exit.
  const detector = createAiCliDetector({
    onStatus: (status) => {
      session.aiCliStatus = status;
      // Live, attach-independent mirror for the Workspaces panel (stays fresh
      // even while this workspace is hidden, when `callbacks` is cleared).
      useAiCliStatuses.getState().setStatus(leafId, status);
      session.callbacks.onAiCliStatus?.(status);
    },
    readBuffer: () => readTerminalViewport(term),
    isAltScreen: () => term.buffer.active.type === "alternate",
    readCursorLine: () => {
      try {
        const buf = term.buffer.active;
        const line = buf.getLine(buf.baseY + buf.cursorY);
        return line ? line.translateToString(true) : "";
      } catch {
        return "";
      }
    },
    // Restore path: resume classifying a still-running agent after reattach.
    initialTool: savedActiveTool,
  });
  session.aiCliDetector = detector;
  session.cleanups.push(() => detector.dispose());

  // Mirror the program-set terminal title (OSC 0/2) into a small store the
  // Workspaces panel reads, so a running agent's title (Claude Code, Codex, …)
  // shows next to the folder name. Lives for the term's life; the entry is
  // dropped in `disposeSession`.
  const titleSub = term.onTitleChange((title) => {
    // Feed the RAW title (glyph intact) to the detector first - it reads the
    // leading spinner glyph as a working signal. setTitle then strips that glyph
    // for the Workspaces-panel label.
    session.aiCliDetector?.pushTitle(title);
    useTerminalTitles.getState().setTitle(leafId, title);
  });
  session.cleanups.push(() => titleSub.dispose());

  // Repair the pane when a foreground program LEAVES the alternate screen
  // (CSI ?1049l): xterm restores the cursor but not the normal buffer's scroll
  // region, and no pane-pixel-size change means the ResizeObserver never
  // repaints. `armAltExitRepaintWatchdog` resets the region and repaints; when
  // an AI CLI owns the pane (Claude Code leaving its fullscreen renderer via
  // `/tui default`) it also nudges a resize so the relaunched renderer redraws.
  // Gated on `sawAltScreenBuffer` so only the alt->normal exit edge fires -
  // launching a TUI (normal->alt) is left untouched.
  let sawAltScreenBuffer = false;
  const bufferSub = term.buffer.onBufferChange(() => {
    let isAlt = false;
    try {
      isAlt = term.buffer.active.type === "alternate";
    } catch {
      return;
    }
    if (isAlt) {
      sawAltScreenBuffer = true;
      return;
    }
    if (!sawAltScreenBuffer) return;
    sawAltScreenBuffer = false;
    armAltExitRepaintWatchdog(session);
  });
  session.cleanups.push(() => bufferSub.dispose());

  // Route through session.pty so respawn doesn't rebind. Capture the
  // disposable and release it in `disposeSession` (via cleanups) so the
  // closure over `session` isn't retained between dispose and GC - matches
  // the prompt/cwd/osc handlers pushed below.
  const onDataDisposable = term.onData((data) => {
    // IME composition output (Vietnamese, CJK, …) can arrive decomposed (NFD:
    // base letter + a separate combining mark). xterm renders a multi-codepoint
    // cell through the WebGL "combined glyph" path (canvas fillText + bounding-
    // box scan, with no DOM fallback), which can drop or mis-stack the mark.
    // Normalizing to NFC collapses it onto the robust single-glyph path. The
    // `compositionend` listener in `attachSession` opens `imeJustEnded` for one
    // macrotask, which is exactly when xterm flushes the composed text (it emits
    // it from its own `setTimeout(0)`), so every chunk of that composition is
    // normalized. Pasted text and ordinary keystrokes never fire `compositionend`
    // - and can't interleave into that macrotask - so they reach the shell
    // byte-for-byte unchanged (incl. macOS NFD filenames pasted from Finder).
    const out = session.imeJustEnded ? data.normalize("NFC") : data;
    session.aiCliDetector?.pushInput(out);
    trackCommandInput(session, out);
    if (session.pty) {
      session.pty.write(out);
    } else {
      // No live PTY handle yet. This fires for xterm's auto-replies to device
      // queries the shell streams during startup - notably the DSR
      // cursor-position report answering `ESC[6n`, which PSReadLine (and other
      // line editors) block on before drawing the prompt. The daemon can
      // deliver that query before `invoke("pty_open")` resolves and assigns
      // `session.pty`; dropping the reply hangs the shell and leaves a blank
      // pane. Buffer it and flush via `flushPendingInput` once the PTY is live.
      session.pendingInput.push(out);
    }
  });
  session.cleanups.push(() => onDataDisposable.dispose());

  // PTY opens lazily after the first fit so the shell starts at the real terminal size.
  session.ready = (async () => {
    await document.fonts.ready;
    if (session.disposed) return;

    const prompt = registerPromptTracker(term, {
      onPromptStart: () => {
        // New shell prompt: shell integration is live, and any running
        // command / active AI CLI has finished.
        session.sawShellIntegration = true;
        session.commandRunning = false;
        session.pendingCommandInput = false;
        session.aiCliDetector?.notifyShellPrompt();
      },
      onCommandStart: () => {
        // OSC 133;C (bash/zsh/fish pre-exec). Authoritative command-start.
        session.sawShellIntegration = true;
        session.commandRunning = true;
      },
      onCommandEnd: () => {
        // OSC 133;D. Command finished - back to idle at the prompt.
        session.sawShellIntegration = true;
        session.commandRunning = false;
        session.pendingCommandInput = false;
      },
    });
    session.cleanups.push(prompt.dispose);
    session.cleanups.push(
      registerCwdHandler(term, (cwd) => {
        session.lastCwd = cwd;
        session.callbacks.onCwd?.(cwd);
      }),
      registerTerviaOpenHandler(term, (input) => {
        session.callbacks.onTerviaOpen?.(input);
      }),
      registerTerviaSpawnTabHandler(term, (input) => {
        session.callbacks.onTerviaSpawnTab?.(input);
      }),
      // OSC 9;4 progress (Claude Code emits `9;4;3` busy / `9;4;0` done). The
      // detector treats this as its most reliable per-turn busy/idle oracle -
      // it survives the subagent case where the on-screen footer looks idle.
      registerProgressHandler(term, (state, progress) => {
        session.aiCliDetector?.pushProgress(state, progress);
      }),
      // OSC 52: a program's own copy (tmux copy-mode, neovim, vim-oscyank)
      // lands on the host clipboard. Written by the host process because the
      // sequence comes off the PTY stream, with no user gesture behind it.
      // Skipped while a reattach replays old scrollback (`osc52Muted`).
      registerClipboardHandler(term, (text) => {
        if (!session.osc52Muted) void writeClipboardText(text);
      }),
    );
  })();

  return session;
}

/**
 * Mark a terminal's finished ("done") AI-CLI badge as attended-to (the user
 * focused it), so the held "done" decays back to idle. No-op when the leaf has
 * no session or no active agent.
 */
export function acknowledgeAiCli(leafId: number): void {
  sessions.get(leafId)?.aiCliDetector?.acknowledge();
}

/** Write raw bytes to a leaf's PTY without React state. Returns false if no live PTY. */
export function writeToLeaf(leafId: number, data: string): boolean {
  const s = sessions.get(leafId);
  if (!s || !s.pty) return false;
  s.pty.write(data);
  s.term.focus();
  return true;
}

/** Hit-test at a CSS-pixel point and return the enclosing terminal leaf id, or null. */
export function findLeafIdFromPoint(x: number, y: number): number | null {
  const el = document.elementFromPoint(x, y);
  if (!el) return null;
  const host = (el as Element).closest<HTMLElement>("[data-terminal-leaf-id]");
  if (!host) return null;
  const raw = host.dataset.terminalLeafId;
  if (!raw) return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

export function attachSession(
  leafId: number,
  container: HTMLDivElement,
  callbacks: Callbacks,
): void {
  const s = sessions.get(leafId);
  if (!s || s.disposed) return;
  s.callbacks = callbacks;

  const firstAttach = !s.term.element;
  if (firstAttach) {
    s.term.open(container);
    // `term.textarea` exists only after `open()`. Open an NFC window for IME
    // output (see the `onData` handler). xterm flushes the composed text from
    // its own `setTimeout(0)` after `compositionend`, so a single `setTimeout(0)`
    // backstop - the sole clearer - keeps the window open for exactly that one
    // macrotask: every chunk of the composition is normalized, while a later
    // real keystroke (a separate task) can't be caught. The guard avoids
    // mutating a session disposed within that macrotask.
    const textarea = s.term.textarea;
    if (textarea) {
      const onCompositionEnd = () => {
        s.imeJustEnded = true;
        setTimeout(() => {
          if (!s.disposed) s.imeJustEnded = false;
        }, 0);
      };
      textarea.addEventListener("compositionend", onCompositionEnd);
      s.cleanups.push(() => textarea.removeEventListener("compositionend", onCompositionEnd));
    }
  } else if (s.term.element && s.term.element.parentNode !== container) {
    container.appendChild(s.term.element);
  }

  // Load the renderer before fitting: the cell width depends on it, and a
  // DOM-renderer fit followed by a WebGL load leaves the grid narrower than the
  // pane. Both happen before the PTY opens, so the shell and the
  // `lastSentCols/Rows` seed below use the final size. `refitSession` skips a
  // minimized window's 0px container (e.g. workspace restore) instead of fitting
  // to a degenerate size - the ResizeObserver fits once the real size lands.
  if (firstAttach && !s.webglAddon && s.webglEnabled && !wallpaperActive()) {
    loadWebglRenderer(s);
  }
  refitSession(s);

  if (!s.pty && !s.ptyOpening && !s.sshReconnectTimer) {
    s.ptyOpening = true;
    s.lastPtyError = null;
    // Same floor as openPtyForSession so post-spawn syncPtySize no-ops on first attach.
    s.lastSentCols = Math.max(MIN_PTY_DIM, s.term.cols);
    s.lastSentRows = Math.max(MIN_PTY_DIM, s.term.rows);
    // Immediate visual feedback so the user doesn't see a blank pane while
    // ConPTY initializes and the shell loads its profile. SSH leaves get
    // their own "[tervia] connecting to …" banner from `openSshForSession`,
    // so skip the placeholder there. Cleared by `onData` on the first byte.
    if (firstAttach && !s.hostId && !s.placeholderShown) {
      s.placeholderShown = true;
      s.term.write("\x1b[2m[tervia] starting shell…\x1b[0m");
    }
    const debug = isDebugPty();
    const tAttach = performance.now();
    if (debug) {
      console.info(
        `[tervia-pty] attach leaf=${leafId} cols=${s.term.cols} rows=${s.term.rows} containerWxH=${container.clientWidth}x${container.clientHeight} firstAttach=${firstAttach} ssh=${s.hostId ?? "-"}`,
      );
    }
    const myPromise = openPtyForSession(s, s.initialCwd);
    // Capture spawn epoch. Stuck-recovery may retry and bump it; guards below drop stale spawns.
    const myEpoch = s.ptySpawnEpoch;
    myPromise
      .then((pty) => {
        if (debug) {
          console.info(
            `[tervia-pty] spawn ok leaf=${leafId} ptyId=${pty?.id ?? "none"} after ${Math.round(performance.now() - tAttach)}ms disposed=${s.disposed} stale=${myEpoch !== s.ptySpawnEpoch}`,
          );
        }
        if (s.disposed || myEpoch !== s.ptySpawnEpoch) {
          void pty?.close().catch(() => {});
          return;
        }
        s.ptyOpening = false;
        if (!pty) return;
        s.pty = pty;
        // Flush any terminal replies (e.g. the DSR cursor-position report the
        // shell is blocking on) that xterm produced before the PTY went live.
        flushPendingInput(s);
        s.ptySpawnedAt = Date.now();
        syncPtySize(s);
        armNoDataWatchdog(s, s.ptySpawnEpoch);
        // Stamp the daemon UUID onto the leaf so the workspace serializer
        // picks it up on the next save. Empty `sessionId` means the
        // in-process backend ran the spawn (non-restorable); the leaf's
        // `ptyId` stays undefined and serialize.ts skips persistence.
        if (pty.sessionId) s.callbacks.onPtyId?.(pty.sessionId);
      })
      .catch((e) => {
        if (s.disposed || myEpoch !== s.ptySpawnEpoch) return;
        s.ptyOpening = false;
        if (s.sshUserClose) return;
        const msg = describeError(e);
        console.error("openPty failed:", e);
        // SSH leaves use the backoff scheduler. Local PTY uses Enter-to-retry.
        if (s.hostId) {
          if (isHostKeyMismatchError(e)) {
            // Fingerprint mismatch can't auto-recover. Park in error so the user can fix the saved fingerprint.
            s.sshReconnectAttempts = 0;
            writeSshBanner(s, `\r\n\x1b[31m[tervia] ${msg}\x1b[0m\r\n`);
            emitSshStatus(s, { kind: "error", message: msg, canRetry: true });
            return;
          }
          // Not every connect failure is a dropped connection. One that
          // the frontend established on its own - the saved host has nothing to
          // authenticate with, its jump chain is broken, the user declined the
          // server's key - cannot come out differently on the next attempt, so
          // it parks with one banner instead of walking 1s + 3s + 7s of
          // identical failures. Only the transport category keeps the ladder.
          const decision = decideSshConnectFailure(classifySshConnectFailure(e, msg));
          if (decision.action === "park") {
            parkSshConnectFailure(s, decision.message);
            return;
          }
          writeSshBanner(s, `\r\n\x1b[31m[tervia] ssh connect failed: ${msg}\x1b[0m\r\n`);
          scheduleSshReconnect(s, msg);
          return;
        }
        s.lastPtyError = msg;
        writePtyError(s, msg);
      });
  } else if (s.pty) {
    syncPtySize(s);
  }

  s.observer?.disconnect();
  s.observer = null;
  if (s.fitTimer) {
    clearTimeout(s.fitTimer);
    s.fitTimer = null;
  }
  if (s.ptyTimer) {
    clearTimeout(s.ptyTimer);
    s.ptyTimer = null;
  }

  // Two-stage debounce:
  //  - FIT every frame; local, no IPC.
  //  - PTY_RESIZE (SIGWINCH) throttled:
  //      Bare prompt: 90ms trailing so prompts don't strobe.
  //      Full-screen program: leading + 40ms trailing so it starts redrawing
  //      on frame 1 and finishes at the final size.
  const FIT_DEBOUNCE_MS = 8;
  const PTY_RESIZE_DEBOUNCE_NORMAL_MS = 90;
  const PTY_RESIZE_DEBOUNCE_FULLSCREEN_MS = 40;
  // Min gap between leading-edge WINCH emits. Caps the SIGWINCH rate during drag.
  const PTY_RESIZE_LEADING_THROTTLE_MS = 80;

  const flushPtyResize = () => {
    s.ptyTimer = null;
    syncPtySize(s);
  };

  let lastLeadingWinchAt = 0;
  // "A program is painting whole frames here", which is what should pick the
  // fast SIGWINCH path - not the alternate screen alone. Claude Code and Codex
  // render INLINE on the normal buffer (the whole reason
  // `maybeNudgeOnRendererSwitch` exists), so an alt-screen-only test drops
  // exactly the CLIs people resize under the 90ms blind window meant for a bare
  // shell prompt: xterm reflows their frame and they only hear about it once the
  // drag has stopped.
  const isFullScreenApp = () => {
    if (s.aiCliStatus) return true;
    try {
      return s.term.buffer.active.type === "alternate";
    } catch {
      return false;
    }
  };

  s.observer = new ResizeObserver(() => {
    if (s.fitTimer) clearTimeout(s.fitTimer);
    s.fitTimer = setTimeout(() => {
      s.fitTimer = null;
      const w = container.clientWidth;
      const h = container.clientHeight;
      // Skip the fit while the window is minimized/hidden or the container has
      // collapsed to ~0px (Windows reports a 0px container on minimize). Fitting
      // then reflows the scrollback to xterm's 2x1 floor and the rewrap back on
      // restore is lossy -> garbled text. Return BEFORE caching lastW/lastH so the
      // last good size survives and the post-restore tick re-fits (or no-ops).
      if (document.visibilityState !== "visible" || w < MIN_PTY_DIM || h < MIN_PTY_DIM) return;
      if (w === s.lastW && h === s.lastH) return;
      s.lastW = w;
      s.lastH = h;
      s.fitAddon.fit();
      const fullScreen = isFullScreenApp();
      // Leading-edge SIGWINCH so a full-screen program redraws on frame 1. Throttled.
      if (fullScreen) {
        const now = performance.now();
        if (now - lastLeadingWinchAt >= PTY_RESIZE_LEADING_THROTTLE_MS) {
          lastLeadingWinchAt = now;
          syncPtySize(s);
        }
      }
      const debounceMs = fullScreen
        ? PTY_RESIZE_DEBOUNCE_FULLSCREEN_MS
        : PTY_RESIZE_DEBOUNCE_NORMAL_MS;
      if (s.ptyTimer) clearTimeout(s.ptyTimer);
      s.ptyTimer = setTimeout(flushPtyResize, debounceMs);
    }, FIT_DEBOUNCE_MS);
  });
  s.observer.observe(container);

  // Re-sync App state after re-attach. Prior detach cleared callbacks.
  if (s.lastCwd !== null) callbacks.onCwd?.(s.lastCwd);
  if (s.lastDetectedUrl !== null) callbacks.onDetectedLocalUrl?.(s.lastDetectedUrl);
  callbacks.onSearchReady?.(s.searchAddon);
  if (s.hostId) {
    // Re-emit status so pill/dot redraw after split or workspace-switch reattach.
    callbacks.onSshStatus?.(s.sshStatus);
  }
  // Same for AI CLI status. Replay even null so the App-level Map clears
  // when a tool exited while detached.
  callbacks.onAiCliStatus?.(s.aiCliStatus);
  if (s.pendingExit !== null) {
    const code = s.pendingExit;
    s.pendingExit = null;
    callbacks.onExit?.(code);
  }
}

export function detachSession(leafId: number): void {
  if (assistant.owns(leafId)) void assistant.suspend();
  const s = sessions.get(leafId);
  if (!s) return;
  s.observer?.disconnect();
  s.observer = null;
  if (s.fitTimer) {
    clearTimeout(s.fitTimer);
    s.fitTimer = null;
  }
  if (s.ptyTimer) {
    clearTimeout(s.ptyTimer);
    s.ptyTimer = null;
  }
  s.callbacks = {};
}

export function disposeSession(leafId: number): void {
  if (assistant.owns(leafId)) void assistant.close();
  const s = sessions.get(leafId);
  if (!s) return;
  s.disposed = true;
  s.sshUserClose = true;
  if (s.sshReconnectTimer) {
    clearTimeout(s.sshReconnectTimer);
    s.sshReconnectTimer = null;
  }
  s.cleanups.forEach((fn) => fn());
  s.observer?.disconnect();
  if (s.fitTimer) clearTimeout(s.fitTimer);
  if (s.ptyTimer) clearTimeout(s.ptyTimer);
  if (s.noDataTimer) clearTimeout(s.noDataTimer);
  s.sshUrlForwards?.release();
  s.pty?.close();
  s.term.dispose();
  sessions.delete(leafId);
  useTerminalTitles.getState().clearTitle(leafId);
  useAiCliStatuses.getState().clearStatus(leafId);
}
