import type { AssistantError, Drop, Provider, Target, Task } from "./bridge";

export const modeNames = { read: "Read", ask: "Ask", auto: "Auto", yolo: "YOLO" };

export const messages: Record<AssistantError["code"], string> = {
  invalid: "Invalid input. Check the fields and try again.",
  forbidden: "This action is not permitted here.",
  unconfigured: "Set up a provider first.",
  secret: "The provider credential is unavailable. Check setup.",
  policy: "Permission policy unavailable. Check setup before continuing.",
  stale: "The chat or its permissions changed. Check the current state before trying again.",
  busy: "Another action is in progress.",
  denied: "Permission denied.",
  disconnected: "Disconnected. Start a new chat after reconnecting.",
  capacity: "Not enough capacity. Check active jobs or reduce image sizes.",
  exec: "Remote execution failed. Check the host before repeating any action.",
  unknownJob: "Job unavailable. Check the original host.",
  provider:
    "Provider request failed. Check the model, requested effort and image support in setup. Nothing was retried.",
  providerAuth:
    "Provider authentication failed. Check the API key or access in setup. Nothing was retried.",
  protocol: "Incomplete or invalid provider response. Check for possible remote effects.",
  limit: "The content does not fit. Reduce the message or attachments.",
  cancelled: "Cancelled. A dispatched job may still be running.",
};

export function errorMessage(error: unknown, invalid = messages.invalid): string {
  if (
    typeof error === "object" &&
    error &&
    "code" in error &&
    typeof error.code === "string" &&
    Object.hasOwn(messages, error.code)
  )
    return error.code === "invalid" ? invalid : messages[error.code as AssistantError["code"]];
  return "Assistant unavailable. Check the original host before repeating any action.";
}

export function displayText(text: string): string {
  return text.replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}
export function formatTarget(t: Target) {
  return displayText(`${t.user}@${t.host}:${t.port}`);
}
export function formatProvider(p: Provider) {
  return displayText(
    `${p.protocol === "openai" ? "OpenAI" : "Anthropic"} compatible · ${p.model} · Requested effort: ${p.effort ?? "Provider default"}`,
  );
}
export function usageLabel(usage: Task["usage"]) {
  if (!usage) return "Usage unknown";
  return `Input ${usage.input ?? "unknown"} (cache read ${usage.cacheRead ?? "unknown"}, written ${usage.cacheWrite ?? "unknown"}) · Output ${usage.output ?? "unknown"}`;
}
export function parseSlots(value: string) {
  return value === "" ? [] : value.split(" ").map((slot) => slot.split("|"));
}
export function hitComposer(
  point: Pick<Drop, "x" | "y">,
  dpr: number,
  at: (x: number, y: number) => { closest(selector: string): unknown } | null,
) {
  return !!at(point.x / dpr, point.y / dpr)?.closest("[data-assistant-composer]");
}

// Count both the source and its base64 IPC copy before starting a reader.
export function pasteSizeFits(sizes: number[]) {
  return (
    sizes.length > 0 &&
    sizes.every((size) => size > 0) &&
    sizes.reduce((sum, size) => sum + size + 4 * Math.ceil(size / 3), 0) <= 512 * 1024 ** 2
  );
}

// WebKitGTK exposes image-only paste as an empty clipboard, then this local blob on beforeinput.
export function webKitImage(html: string, origin: string) {
  const match = /^<img src="blob:([^"]+)\/([\da-f-]{36})">$/.exec(html);
  return match && match[1] === origin ? `blob:${origin}/${match[2]}` : null;
}

export async function webKitPaste(input: HTMLTextAreaElement, signal: AbortSignal) {
  const target = document.createElement("div");
  target.contentEditable = "true";
  target.className = "pointer-events-none sr-only";
  target.setAttribute("aria-label", "Paste image");
  target.tabIndex = -1;
  input.after(target);
  const url = await new Promise<string | null>((resolve) => {
    const finish = (event?: InputEvent) => {
      event?.preventDefault();
      clearTimeout(timer);
      signal.removeEventListener("abort", cancel);
      target.removeEventListener("beforeinput", finish);
      const focused = document.activeElement === target;
      target.remove();
      if (focused) input.focus({ preventScroll: true });
      const html =
        focused && event?.isTrusted && event.inputType === "insertFromPaste"
          ? event.dataTransfer?.getData("text/html")
          : null;
      resolve(html ? webKitImage(html, location.origin) : null);
    };
    const cancel = () => finish();
    // Restore the caret even when WebKit has nothing to insert.
    const timer = setTimeout(cancel, 0);
    signal.addEventListener("abort", cancel, { once: true });
    target.addEventListener("beforeinput", finish);
    target.focus({ preventScroll: true });
  });
  if (!url) throw { code: "invalid" };
  try {
    const response = await fetch(url, { signal });
    if (!pasteSizeFits([Number(response.headers.get("content-length"))]))
      throw { code: "capacity" };
    return await pasteFiles([await response.blob()], signal);
  } catch (error) {
    if (error instanceof Error) throw { code: "invalid" };
    throw error;
  } finally {
    URL.revokeObjectURL(url);
  }
}

export async function pasteFiles(files: Blob[], signal: AbortSignal) {
  if (!files.length) throw { code: "invalid" };
  if (files.some((file) => !["image/png", "image/jpeg"].includes(file.type)))
    throw { code: "invalid" };
  if (!pasteSizeFits(files.map((file) => file.size))) throw { code: "capacity" };
  const base64: string[] = [];
  for (const file of files) {
    signal.throwIfAborted();
    const reader = new FileReader();
    const cancel = () => reader.abort();
    signal.addEventListener("abort", cancel);
    try {
      base64.push(
        await new Promise<string>((resolve, reject) => {
          reader.onload = () => {
            const url = reader.result;
            if (typeof url === "string" && url.includes(","))
              resolve(url.slice(url.indexOf(",") + 1));
            else reject({ code: "invalid" });
          };
          reader.onerror = reader.onabort = () => reject({ code: "invalid" });
          reader.readAsDataURL(file);
        }),
      );
    } finally {
      signal.removeEventListener("abort", cancel);
    }
  }
  return { paste: { base64 } };
}
