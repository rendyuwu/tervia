import { useEffect, useLayoutEffect, useRef, type ReactNode } from "react";
import { useStore } from "zustand";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { ClipboardMinus, Eye, Paperclip, X } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { IPC_EVENTS } from "@/lib/ipc";
import { IS_LINUX } from "@/lib/platform";
import { cn } from "@/lib/utils";
import { useFloatStore } from "@/modules/panes/floatStore";
import type { Chat, Mode } from "./bridge";
import {
  displayText,
  formatProvider,
  formatTarget,
  modeNames,
  pasteFiles,
  webKitPaste,
} from "./composer";
import { Conversation } from "./Conversation";
import { assistantTitle, canCompose, inFlight } from "./lifecycle";
import { RulesDialog } from "./RulesDialog";
import { assistant } from "./assistantRuntime";

const { store } = assistant;
const clipboardNotice = "Local clipboard sharing paused until End chat";

function Setup() {
  const rdp = useStore(store, (s) => s.rdp);
  const config = useStore(store, (s) => s.config);
  const busy = useStore(store, (s) => s.busy);
  const eligible = useStore(store, (s) => s.eligible);
  if (!config)
    return busy ? null : (
      <Button size="xs" onClick={() => void assistant.show()}>
        Reload setup
      </Button>
    );
  const initialize = config.state === "setup" || config.state === "locked";
  return (
    <div className="min-h-0 space-y-3 overflow-y-auto p-2 select-text">
      {rdp ? (
        <p>
          Use a model that accepts images. You approve screen sharing in a native window before the
          first screenshot.
        </p>
      ) : (
        <p>
          Connect a provider to investigate the selected SSH terminal. No local commands or typing
          into the terminal.
        </p>
      )}
      {config.provider && (
        <p>
          {formatProvider(config.provider)}
          <br />
          {displayText(config.provider.baseUrl)}
        </p>
      )}
      <p>
        Encrypted backups include the provider and API key. With Sync and the switch for private key
        bodies and the SSH assistant provider on, other devices can receive or replace this setup.
        Forget removes it there too. Permissions stay local.
      </p>
      {config.state === "locked" && (
        <p role="alert">Policy locked. Reset may remove saved restrictions.</p>
      )}
      {rdp && (
        <p>
          If enabled, local clipboard sharing pauses in both directions from Start chat until End
          chat, even when the chat is paused or hidden. If your settings allow it, AI paste replaces
          the remote clipboard with text that remote programs can read. It never reads or changes
          your local clipboard. Anything already sent or cached remotely can still appear in
          screenshots. After the remote accepts normal sharing again, even a delayed Paste can fetch
          your local clipboard.
        </p>
      )}
      {config.state === "ready" && (
        <Button size="sm" disabled={!eligible || !!busy} onClick={() => void assistant.open()}>
          {rdp ? "Start RDP chat" : "Start SSH chat"}
        </Button>
      )}
      {!eligible && <p>Select a connected {rdp ? "RDP pane" : "SSH terminal"} in this window.</p>}
      <div className="flex flex-wrap gap-1">
        <Button
          size="xs"
          variant="outline"
          disabled={!!busy}
          onClick={() => void assistant.configure(initialize ? "initialize" : "save")}
        >
          {config.state === "locked"
            ? "Review reset"
            : initialize
              ? "Initialize"
              : "Set up provider"}
        </Button>
        {config.provider && (
          <Button
            size="xs"
            variant="destructive"
            disabled={!!busy}
            onClick={() => void assistant.configure("forget")}
          >
            Forget provider
          </Button>
        )}
      </div>
      <p>
        Enter credentials only in the native setup window. List models contacts the chosen endpoint
        with authentication. You can enter a model manually. Effort can increase latency and cost.
      </p>
      <p>
        Send may share messages, history, instructions, tools,{" "}
        {rdp ? "results and screenshots" : "commands, paths, IDs, results and reviewed attachments"}
        . The provider may retain or reuse them beyond revocation and charge for cache writes. Cache
        hits and savings are not guaranteed.
      </p>
      <p>
        Sharing lasts across messages. A compromised window could spend and{" "}
        {rdp ? "share screenshots and control the desktop in YOLO" : "execute allowed commands"}{" "}
        even after long inactivity. There is no task time or cost cap.
      </p>
    </div>
  );
}
function Composer({ chat }: { chat: Chat }) {
  const rdp = chat.target.kind === "rdp";
  const text = useStore(store, (s) => s.text);
  const images = useStore(store, (s) => s.images);
  const include = useStore(store, (s) => s.includeTerminal);
  const ready = useStore(store, canCompose);
  const busy = useStore(store, (s) => !!s.busy || !!s.chat?.pendingMode);
  const area = useRef<HTMLTextAreaElement>(null);
  return (
    <div
      data-assistant-composer=""
      className="bg-background flex min-w-0 shrink-0 flex-col gap-1 border-t p-1.5"
    >
      <div className="flex flex-wrap items-center gap-1">
        <label>
          Mode{" "}
          <select
            className="bg-background focus-visible:ring-ring h-6 rounded border px-1 focus-visible:ring-2"
            aria-label="Mode"
            value={chat.mode}
            disabled={busy}
            onChange={(e) => {
              const select = e.currentTarget;
              void assistant.change({ mode: select.value as Mode }).then(() => {
                if (select.isConnected && document.activeElement === document.body)
                  area.current?.focus();
              });
            }}
          >
            {Object.entries(modeNames)
              .filter(([id]) => !rdp || id !== "auto")
              .map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
          </select>
        </label>
        {!rdp && <RulesDialog chat={chat} disabled={busy} />}
      </div>
      {!rdp && !!images.length && (
        <div className="flex gap-1 overflow-x-auto">
          {images.map((image, i) => (
            <div key={image.id} className="flex shrink-0 items-center gap-1 rounded border">
              <img
                src={`data:image/png;base64,${image.thumbnailPng64}`}
                alt={`Attachment ${i + 1}`}
                className="size-12 object-contain"
              />
              <Button
                variant="ghost"
                size="icon-xs"
                disabled={!ready}
                aria-label={`Remove image ${i + 1}`}
                onClick={() => void assistant.images({ remove: { id: image.id } })}
              >
                <X />
              </Button>
            </div>
          ))}
        </div>
      )}
      <Textarea
        ref={area}
        aria-label={rdp ? "Message for RDP assistant" : "Message for SSH assistant"}
        rows={2}
        spellCheck={false}
        autoComplete="off"
        placeholder={rdp ? "Ask about this desktop" : "Message or paste/drop PNG or JPEG"}
        className="max-h-24 min-h-10 rounded-md p-1.5 text-xs md:text-xs"
        value={text}
        readOnly={!ready}
        onChange={(e) => assistant.edit({ text: e.target.value })}
        onPaste={(e) => {
          if (rdp) return;
          const files = Array.from(e.clipboardData.files);
          const plain = e.clipboardData.getData("text/plain");
          if (!files.length && plain) return;
          const input = e.currentTarget;
          if (
            IS_LINUX &&
            ready &&
            !files.length &&
            !e.clipboardData.types.length &&
            e.isTrusted &&
            document.activeElement === input
          ) {
            void assistant.images((signal) => webKitPaste(input, signal));
            if (document.activeElement === input) e.preventDefault();
            return;
          }
          e.preventDefault();
          if (plain && ready) {
            input.setRangeText(plain, input.selectionStart, input.selectionEnd, "end");
            assistant.edit({ text: input.value });
          }
          void assistant.images((signal) => pasteFiles(files, signal));
        }}
      />
      <div className="flex flex-wrap items-center gap-1">
        {!rdp && (
          <>
            <Button
              size="icon-xs"
              variant="outline"
              aria-label="Attach PNG or JPEG images"
              title="Attach PNG or JPEG images"
              disabled={!ready}
              onClick={() => void assistant.images("pick")}
            >
              <Paperclip />
            </Button>
            <label className="flex min-h-6 cursor-pointer items-center gap-1">
              <input
                type="checkbox"
                checked={include}
                disabled={!ready}
                onChange={(e) => assistant.edit({ includeTerminal: e.target.checked })}
              />
              Include terminal
            </label>
          </>
        )}
        <Button
          className="ml-auto"
          size="xs"
          disabled={!ready || !text.trim()}
          onClick={() => {
            area.current?.focus();
            void assistant.send();
          }}
        >
          Send
        </Button>
      </div>
      {!rdp && (include || images.length > 0) && (
        <p>
          Add a message. Review before Send. Images repeat within this task. Terminal excerpt only
          on tool request.
        </p>
      )}
    </div>
  );
}

function Controls() {
  const chat = useStore(store, (s) => s.chat);
  const task = useStore(store, (s) => s.task);
  const pending = useStore(store, inFlight);
  const visible = useStore(store, (s) => s.visible && !s.collapsed);
  const suspended = useStore(store, (s) => s.suspended);
  const eligible = useStore(store, (s) => s.eligible);
  const busy = useStore(store, (s) => s.busy);
  const recovery = useStore(store, (s) => s.recovery);
  const job = useStore(store, (s) => s.job ?? s.recovery?.job);
  const pendingJob = useStore(store, (s) => !!s.pendingJobId);
  const target = chat?.target ?? recovery?.target;
  const rdp = chat?.target.kind === "rdp";
  const high = chat?.mode === "yolo" || chat?.pendingMode === "yolo";
  if (!target) return null;
  return (
    <>
      {high && (
        <Button size="xs" variant="destructive" onClick={() => void assistant.exit()}>
          Exit YOLO
        </Button>
      )}
      {(pendingJob || job?.state === "running") && (
        <Button
          size="xs"
          variant="destructive"
          disabled={job?.stop === "requested"}
          onClick={() => void assistant.stop()}
        >
          Stop job
        </Button>
      )}
      <span className="min-w-24 flex-1 truncate" title={formatTarget(target)}>
        {formatTarget(target)}
      </span>
      <span role="status" className={cn(high && "text-destructive font-semibold")}>
        {chat
          ? `${modeNames[chat.mode]}${high ? " · High risk" : ""} · ${suspended ? "Suspended" : (task?.phase ?? "Idle")} · Sharing ${chat.sharing ? "on" : "off"}`
          : "Previous chat"}
      </span>
      {chat?.mode === "auto" && (
        <Button size="xs" variant="outline" onClick={() => void assistant.exit()}>
          Exit Auto
        </Button>
      )}
      {chat && visible && suspended && eligible && (
        <Button
          size="xs"
          variant="outline"
          disabled={!!busy}
          onClick={() => void assistant.resume()}
        >
          Resume view
        </Button>
      )}
      {chat && pending && task && (
        <>
          {task.phase === "paused" ? (
            <Button
              size="xs"
              disabled={suspended || !eligible || !!busy}
              onClick={() => void assistant.task("continue")}
            >
              Continue
            </Button>
          ) : (
            <Button
              size="xs"
              disabled={!!busy}
              variant="outline"
              onClick={() => void assistant.task("pause")}
            >
              Pause
            </Button>
          )}
          {!rdp && (
            <Button size="xs" variant="outline" onClick={() => void assistant.task("cancel")}>
              Cancel
            </Button>
          )}
        </>
      )}
      {chat && (chat.sharing || pending) && (
        <Button
          size="xs"
          variant={rdp ? "destructive" : "outline"}
          onClick={() => void assistant.endSharing()}
        >
          {rdp ? "Stop" : "End sharing"}
        </Button>
      )}
      {job && (
        <Button
          size="xs"
          variant="outline"
          onClick={() => void assistant.read()}
          title={`Refresh job ${job.jobId}`}
        >
          {recovery && job.state === "running" ? "Check job status" : `Job: ${job.state}`}
          {job.stop === "requested"
            ? " · Stop requested, not confirmed"
            : job.stop !== "none"
              ? ` · Stop ${job.stop}`
              : ""}
        </Button>
      )}
    </>
  );
}

function Disposal() {
  const target = useStore(store, (s) => s.guardTarget);
  return (
    <AlertDialog
      open={!!target}
      onOpenChange={(open) => {
        if (!open) void assistant.decide(false);
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            Close {target?.kind === "rdp" ? "RDP" : "SSH"} assistant?
          </AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {target && formatTarget(target)}: closing discards this chat and ends sharing.{" "}
            {target?.kind === "rdp"
              ? "The clipboard returns to its configured directions."
              : "Tervia will try to stop its remote job first. The command or its children may keep running. Check the host."}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction onClick={() => void assistant.decide(true)}>
            Stop and close
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function RdpSharingBadge({ leafId }: { leafId: number }) {
  const sharing = useStore(store, ({ chat }) =>
    chat?.target.kind === "rdp" && chat.target.leafId === leafId ? chat.sharing : null,
  );
  const yolo = useStore(
    store,
    ({ chat }) => chat?.target.leafId === leafId && chat.mode === "yolo",
  );
  const paused = useStore(store, (s) => s.chat?.target.leafId === leafId && s.clipboardPaused);
  if (sharing === null) return null;
  const label = "AI can see this desktop";
  return (
    <>
      {sharing && (
        <span
          role="status"
          aria-label={label}
          title={label}
          className="bg-primary text-primary-foreground flex shrink-0 items-center gap-1 rounded px-1 text-xs font-medium"
        >
          <Eye size={14} aria-hidden />
          <span className="@max-[22rem]:hidden">{label}</span>
          <span className="hidden @max-[22rem]:inline">AI</span>
        </span>
      )}
      {yolo && (
        <strong
          role="status"
          aria-label="YOLO: actions run without prompts"
          title="YOLO: actions run without prompts"
          className="border-destructive text-foreground shrink-0 rounded border px-1 text-xs"
        >
          YOLO
        </strong>
      )}
      {paused && (
        <span
          role="status"
          title={clipboardNotice}
          aria-label={clipboardNotice}
          className="text-foreground flex shrink-0 items-center gap-1 text-xs"
        >
          <ClipboardMinus size={14} aria-hidden />
          <span className="@max-[38rem]:hidden">{clipboardNotice}</span>
          <span className="@max-[25rem]:hidden @min-[38rem]:hidden">Paused</span>
        </span>
      )}
    </>
  );
}

export function AssistantStatus({ leafId, rdp = false }: { leafId: number | null; rdp?: boolean }) {
  const title = useStore(store, assistantTitle);
  const floating = useFloatStore((s) => leafId !== null && s.floating.has(leafId));
  const reservingFit = useStore(store, (s) => s.reservingFit);
  const visible = useStore(store, (s) => s.visible);
  const chat = useStore(store, (s) => s.chat);
  const recovery = useStore(store, (s) => s.recovery);
  const error = useStore(store, (s) => s.error);
  const compact = useStore(store, (s) => s.compact);
  const suspended = useStore(store, (s) => s.suspended);
  const eligible = useStore(store, (s) => s.eligible);
  const disposing = useStore(store, (s) => s.disposing);
  useLayoutEffect(() => {
    void assistant.navigate(floating ? null : leafId, rdp);
  }, [leafId, floating, rdp]);
  useEffect(() => {
    void assistant.refresh();
    const hidden = () => {
      if (document.hidden) void assistant.suspend();
    };
    document.addEventListener("visibilitychange", hidden);
    let disposed = false;
    const unlisten = listen<{ previousGeneration: string | null }>(
      IPC_EVENTS.ASSISTANT_PROVIDER_CHANGED,
      ({ payload }) => {
        if (!disposed) void assistant.providerChanged(payload.previousGeneration);
      },
    ).catch(() => {
      if (!disposed)
        store.setState({ error: "Could not watch for provider changes. Reload this window." });
    });
    const win = getCurrentWindow();
    const check = async () => {
      const chat = store.getState().chat;
      if (!chat) return;
      try {
        if (
          ((await win.isMinimized()) || !(await win.isVisible())) &&
          !disposed &&
          store.getState().chat?.chatId === chat.chatId
        )
          void assistant.suspend();
      } catch {
        if (!disposed && store.getState().chat?.chatId === chat.chatId) void assistant.suspend();
      }
    };
    window.addEventListener("resize", check);
    window.addEventListener("blur", check);
    return () => {
      disposed = true;
      void unlisten.then((remove) => remove?.());
      document.removeEventListener("visibilitychange", hidden);
      window.removeEventListener("resize", check);
      window.removeEventListener("blur", check);
      void assistant.close();
    };
  }, []);
  const placeholder = !chat && !visible && !recovery && !eligible && !disposing && !error;
  if (placeholder && !reservingFit) return null;
  return (
    <div
      data-assistant=""
      inert={placeholder}
      className={cn(
        "bg-card flex max-h-[52%] shrink-0 flex-col border-t text-xs [overflow-wrap:anywhere]",
        placeholder && "invisible",
      )}
    >
      <div className="flex shrink-0 flex-wrap items-center gap-1 px-2 py-1">
        <Button
          size="xs"
          variant="outline"
          aria-expanded={visible}
          onClick={() => (visible ? assistant.hide() : void assistant.show())}
        >
          {visible ? "Hide assistant" : title}
        </Button>
        <Controls />
        {disposing && <span role="status">Stopping and closing…</span>}
      </div>
      {error && !visible && (
        <p role="alert" className="px-2">
          {error}
        </p>
      )}
      {visible && chat && compact && !suspended && eligible && (
        <div className="min-h-0 overflow-y-auto">
          <Composer chat={chat} />
        </div>
      )}
      <Disposal />
    </div>
  );
}

export function AssistantPanel({
  controls,
  collapsed,
}: {
  controls: ReactNode;
  collapsed: boolean;
}) {
  const chat = useStore(store, (s) => s.chat);
  const title = useStore(store, assistantTitle);
  const rdp = chat?.target.kind === "rdp";
  const clipboardPaused = useStore(store, (s) => s.clipboardPaused);
  const provider = useStore(store, (s) => s.config?.provider);
  const error = useStore(store, (s) => s.error);
  const busy = useStore(store, (s) => s.busy);
  const suspended = useStore(store, (s) => s.suspended);
  const eligible = useStore(store, (s) => s.eligible);
  const compact = useStore(store, (s) => s.compact);
  const panel = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    store.setState({ collapsed });
    if (collapsed) {
      void assistant.suspend();
      return;
    }
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      const compact = width < 280 || height < 380;
      if (compact === store.getState().compact) return;
      const previous = document.activeElement;
      const selection =
        previous instanceof HTMLTextAreaElement && previous.closest("[data-assistant-composer]")
          ? [previous.selectionStart, previous.selectionEnd]
          : null;
      store.setState({ compact });
      if (selection)
        queueMicrotask(() => {
          if (document.activeElement !== document.body) return;
          const next = document.querySelector<HTMLTextAreaElement>(
            "[data-assistant-composer] textarea",
          );
          next?.focus();
          next?.setSelectionRange(selection[0], selection[1]);
        });
    });
    observer.observe(panel.current!);
    return () => observer.disconnect();
  }, [collapsed]);
  return (
    <aside
      ref={panel}
      data-assistant=""
      aria-label={title}
      className="bg-background tervia-glass-panel flex h-full min-h-0 flex-col overflow-hidden rounded-md border text-xs [overflow-wrap:anywhere]"
    >
      <div className="flex h-8 shrink-0 items-center gap-1 px-2">
        {controls}
        <strong className="min-w-0 flex-1 truncate">{title}</strong>
        <Button
          size="icon-xs"
          variant="ghost"
          aria-label={`Hide ${title}`}
          onClick={assistant.hide}
        >
          <X />
        </Button>
      </div>
      {!collapsed && (
        <>
          {error && (
            <p role="alert" className="text-destructive max-h-20 overflow-y-auto px-2 select-text">
              {error}
            </p>
          )}
          {busy && (
            <p role="status" className="px-2">
              {busy}…
            </p>
          )}
          {!chat ? (
            <Setup />
          ) : (
            <>
              <div className="max-h-[28%] shrink-0 overflow-y-auto border-y px-2 py-1">
                <div className="flex flex-wrap items-center gap-1">
                  <details className="min-w-0 flex-1 select-text">
                    <summary className="cursor-pointer truncate" title={formatTarget(chat.target)}>
                      {modeNames[chat.mode]} · {formatTarget(chat.target)}
                    </summary>
                    {formatTarget(chat.target)} · {rdp ? "Desktop" : "Terminal"}{" "}
                    {chat.target.leafId}
                    <br />
                    {displayText(chat.target.fingerprint)}
                    {provider && (
                      <p>
                        {formatProvider(provider)} · {displayText(provider.baseUrl)}
                      </p>
                    )}
                    {rdp ? (
                      <p>
                        Stop ends sharing and cancels unsent input. It cannot undo committed input.
                        End chat discards the draft and history and restores clipboard settings.
                      </p>
                    ) : (
                      <p>
                        Sharing {chat.sharing ? "on" : "off"} · Saved mode: {modeNames[chat.base]}.
                        End chat discards the draft and history. Stop can fail. Hide keeps the chat
                        and running job.
                      </p>
                    )}
                  </details>
                  <Button size="xs" variant="outline" onClick={() => void assistant.endChat()}>
                    End chat
                  </Button>
                </div>
                {clipboardPaused && <p>{clipboardNotice}</p>}
                {chat.mode === "yolo" && (
                  <strong className="text-destructive">
                    {rdp
                      ? "YOLO: actions run without prompts. Pause and Stop do not exit YOLO."
                      : "YOLO: full account authority across messages. No command prompts."}
                  </strong>
                )}
                {chat.pendingMode && (
                  <p role="status">Review {modeNames[chat.pendingMode]} in the native window.</p>
                )}
                {suspended && (
                  <p role="status">
                    {eligible
                      ? "Resume view, then Continue to restart paused work."
                      : rdp
                        ? "Return to the original RDP pane to resume."
                        : "Return to the original SSH terminal to resume."}
                  </p>
                )}
              </div>
              {eligible && !suspended && (
                <>
                  <Conversation target={chat.target} />
                  {!compact && <Composer chat={chat} />}
                </>
              )}
            </>
          )}
        </>
      )}
    </aside>
  );
}
