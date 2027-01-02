import type { Call, Job, RdpAction } from "./bridge";

export type Card =
  | { user: string }
  | { text: string }
  | { suggest: string }
  | { call: Call }
  | { job: Job }
  | { rdpAction: RdpAction };
export type History = { history: Card[]; bytes: number; trimmed: number };
const encoder = new TextEncoder();
const size = (card: Card) => encoder.encode(JSON.stringify(card)).length + 1;
const limit = 512 * 1024;

export function discardPartial({ history, bytes }: History) {
  let end = history.length;
  while (end > 0 && "text" in history[end - 1]) bytes -= size(history[--end]);
  return { history: history.slice(0, end), bytes };
}

// Keep recent complete cards. Split long answers so one generation cannot evict itself.
export function append(state: History, card: Card): History {
  const history = state.history.slice();
  let { bytes, trimmed } = state;
  const last = history.at(-1);
  if ("text" in card && last && "text" in last && last.text.length < 8192) {
    history.pop();
    bytes -= size(last);
    card = { text: last.text + card.text };
  }
  if ("job" in card || "call" in card) {
    const index = history.findIndex((c) =>
      "job" in card
        ? "job" in c && c.job.jobId === card.job.jobId
        : "call" in card && "call" in c && c.call.callId === card.call.callId,
    );
    if (index >= 0) bytes -= size(history.splice(index, 1)[0]);
  }
  // A write can settle after the next message. Keep it under the original objective.
  const action = "rdpAction" in card ? card.rdpAction : null;
  const index = action
    ? history.findIndex((c) => "rdpAction" in c && c.rdpAction.id === action.id)
    : -1;
  const add = (c: Card) => {
    const n = size(c);
    if (n >= limit) {
      trimmed++;
      return;
    }
    if (index < 0) history.push(c);
    else bytes -= size(history.splice(index, 1, c)[0]);
    bytes += n;
  };
  if ("text" in card) {
    for (let start = 0; start < card.text.length;) {
      let end = start + 8192;
      if (/[\uD800-\uDBFF]/.test(card.text[end - 1] ?? "")) end--;
      add({ text: card.text.slice(start, end) });
      start = end;
    }
  } else add(card);
  let first = 0;
  while (bytes >= limit) bytes -= size(history[first++]);
  return { history: first ? history.slice(first) : history, bytes, trimmed: trimmed + first };
}
