import assert from "node:assert/strict";
import { setDirtySink } from "@/lib/dirtySink";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AssistantPanel, AssistantStatus } from "@/modules/assistant/AssistantPanel";
import { assistant as runtime } from "@/modules/assistant/assistantRuntime";
import type {
  AssistantApi,
  Binding,
  Chat,
  Config,
  Event,
  Job,
  Task,
} from "@/modules/assistant/bridge";
import { createAssistant } from "@/modules/assistant/lifecycle";
import { scrollConversation } from "@/modules/assistant/Conversation";

const binding: Binding = { leafId: 7, shellId: 8, sessionId: 9, binding: "original" };
const target = { host: "test.invalid", user: "test", port: 22, fingerprint: "test", leafId: 7 };
const chat: Chat = {
  target,
  chatId: "a",
  revision: 1,
  base: "ask",
  mode: "ask",
  view: "active",
  pendingMode: null,
  nextSend: 1,
  rules: [],
  sharing: false,
};
const config: Config = {
  generation: "one",
  state: "ready",
  provider: {
    protocol: "openai",
    baseUrl: "https://test.invalid/v1",
    auth: "key",
    model: "Test/Exact",
    effort: "high",
  },
};
const task: Task = { phase: "stream", usage: null, omitted: 0, reason: "" };
const stream = { head: "out", tail: "", truncated: false };
const job: Job = {
  jobId: "own",
  state: "running",
  version: 1,
  cwd: "/",
  stdout: stream,
  stderr: stream,
  stop: "none",
  exitCode: null,
  signal: null,
  withheld: false,
};
let listener: (e: Event) => void = () => assert.fail("missing channel");
let seq = 0;
function emit(data: Event["data"], patch: Partial<Event> = {}) {
  listener({ chatId: "a", revision: 1, seq: ++seq, taskId: "first", data, ...patch });
}
let live: Binding | undefined = binding;
const sent: Parameters<AssistantApi["send"]>[0][] = [];
const actions: string[] = [];
const api: AssistantApi = {
  async config() {
    return config;
  },
  async configure(input) {
    assert.deepEqual(input, {
      action: "save",
      provider: config.provider,
      expectedGeneration: "one",
    });
    return {
      ...config,
      generation: "two",
      provider: { ...config.provider!, protocol: "anthropic", effort: null },
    };
  },
  async open(input, receive) {
    assert.deepEqual(input, { ...binding, generation: "one" });
    listener = receive;
    return chat;
  },
  async mode(input) {
    return { ...chat, mode: input.mode };
  },
  async rules(input) {
    return { ...chat, rules: input.rules };
  },
  async images() {
    return [
      { id: "b", thumbnailPng64: "preview" },
      { id: "a", thumbnailPng64: "preview" },
    ];
  },
  async view(input) {
    actions.push(input.action);
    return {
      ...chat,
      revision: input.revision + 1,
      view: input.action === "suspend" ? "suspended" : "active",
    };
  },
  async task(input) {
    actions.push(input.action);
  },
  async send(input) {
    sent.push(input);
  },
  async exit() {
    actions.push("exit");
  },
  async endSharing() {
    actions.push("end");
  },
  async close() {
    actions.push("close");
  },
  async status() {
    return null;
  },
  async job(input) {
    actions.push(input.action);
    assert.equal(input.jobId, "own");
    return { ...job, version: 2, stop: "requested" };
  },
};
const assistant = createAssistant(
  api,
  () => live,
  () => true,
);
const state = assistant.store.getState;
assistant.navigate(7);
await assistant.show();
assert.equal(sent.length, 0);
await assistant.open();
assistant.edit({ text: "explain", includeTerminal: true });
await assistant.images("pick");
assistant.edit({ text: " " });
await assistant.send();
assert.equal(sent.length, 0, "images accompany a nonempty objective");
assistant.edit({ text: "explain" });
await Promise.all([assistant.send(), assistant.send()]);
assert.deepEqual(sent, [
  {
    chatId: "a",
    revision: 1,
    sendSeq: 1,
    text: "explain",
    includeTerminal: true,
    imageIds: ["b", "a"],
  },
]);
assert.deepEqual(state().images, []);
assert.equal(state().includeTerminal, false);
emit({ task });
emit({ text: "visible" });
const history = state().history;
emit({ text: "stale" }, { revision: 0 });
emit({ text: "foreign" }, { chatId: "b" });
emit({ text: "duplicate" }, { seq: 1 });
emit({ text: "foreign task" }, { taskId: "other" });
assert.equal(state().history, history);
emit({ suggest: "printf hello" });
assert.equal(state().text, "", "suggestions never become user intent");
const call = {
  callId: "latest",
  ordinal: 32,
  jobId: "own",
  command: "/usr/bin/df -Pk /",
  cwd: "/",
  decision: "rule" as const,
  ruleIds: ["rule"],
  reason: "Allowed",
};
emit({ call });
for (let n = 0; n < 300; n++) emit({ text: "x".repeat(16384) });
const beforeReplay = state().history;
emit({ call: { ...call, ordinal: 1, callId: "stale" } });
assert.equal(state().history, beforeReplay, "eviction does not reset ordinal");
assert.ok(Buffer.byteLength(JSON.stringify(state().history)) <= 512 * 1024);
assert.ok(state().trimmed > 0);
emit({ job });
emit({ job: { ...job, version: 0, state: "exited" } });
assert.equal(state().job?.state, "running");
assistant.edit({ text: "keep this" });
await assistant.navigate(8);
assert.equal(state().chat?.view, "suspended");
await assistant.navigate(7);
assert.deepEqual(actions, ["suspend"], "return never resumes");
await assistant.resume();
emit({ task: { ...task, phase: "paused" } }, { revision: 3 });
await assistant.send();
assert.equal(sent.length, 1, "paused is not idle");
assert.equal(state().text, "keep this");
await Promise.all([assistant.task("continue"), assistant.task("continue")]);
await assistant.exit();
await assistant.stop();
assert.deepEqual(actions, ["suspend", "resume", "continue", "exit", "stop"]);
const changes: unknown[] = [];
setDirtySink((dirty) => changes.push(...dirty));
await assistant.configure("save");
assert.deepEqual(changes, [{ kind: "assistant", id: "provider" }]);
setDirtySink(null);
assert.equal(state().config?.generation, "two");
assert.equal(state().chat, null);
assert.equal(state().text, "");
emit({ state: chat });
assert.equal(state().chat, null, "old channel cannot resurrect a profile");
const late = createAssistant(
  {
    ...api,
    async open() {
      live = undefined;
      return chat;
    },
  },
  () => live,
  () => true,
);
late.navigate(7);
await late.show();
await late.open();
assert.equal(late.store.getState().chat, null);
assert.equal(actions.at(-1), "close", "a late successful open releases the orphan");
const recovered = createAssistant(
  {
    ...api,
    async status() {
      return { ...chat, job };
    },
  },
  () => undefined,
  () => false,
);
await recovered.refresh();
assert.equal(recovered.store.getState().chat, null);
assert.ok(
  !JSON.stringify(recovered.store.getState()).includes('"out"'),
  "recovery retains metadata only",
);
await recovered.stop();
assert.equal(actions.at(-1), "stop");
await recovered.refresh();
assert.equal(recovered.store.getState().recovery?.job.stop, "requested", "retain newer Stop");
live = binding;
let stoppedAt = 0;
const guarded = createAssistant(
  {
    ...api,
    async status() {
      return { ...chat, revision: 4, job };
    },
    async job(input) {
      stoppedAt = input.revision;
      return api.job(input);
    },
  },
  () => live,
  () => true,
);
await guarded.navigate(7);
await guarded.show();
await guarded.open();
let closed = false;
guarded.guard([8], () => {
  closed = true;
});
assert.ok(closed, "unrelated close is synchronous");
closed = false;
guarded.guard([8, 7], () => {
  closed = true;
});
assert.ok(!closed);
await guarded.decide(false);
assert.ok(!closed && guarded.store.getState().chat);
guarded.guard(null, () => {
  actions.push("dispose");
});
await guarded.decide(true);
assert.equal(stoppedAt, 4, "Stop uses the authoritative post-revocation status revision");
assert.deepEqual(
  actions.slice(-4),
  ["end", "stop", "close", "dispose"],
  "revoke, recover even a short job, Stop before disposal",
);
let foreignStopped = false;
const foreign = createAssistant(
  {
    ...api,
    async status() {
      return { ...chat, chatId: "not-the-owner", job };
    },
    async job() {
      foreignStopped = true;
      return job;
    },
  },
  () => binding,
  () => true,
);
await foreign.navigate(7);
await foreign.show();
await foreign.open();
foreign.guard([7], () => {});
await foreign.decide(true);
assert.equal(foreignStopped, false, "disposal cannot stop an unrelated status job");
let pasted = false;
const paste = createAssistant(
  {
    ...api,
    async mode() {
      throw { code: "invalid" };
    },
    async images() {
      pasted = true;
      return [];
    },
  },
  () => binding,
  () => true,
);
await paste.navigate(7);
await paste.show();
await paste.open();
await paste.change({ mode: "auto" });
assert.match(paste.store.getState().error ?? "", /Auto needs an effective Allow/);
assert.equal(paste.store.getState().chat?.mode, "ask");
const preparing = paste.images(async (signal) => {
  await new Promise<void>((resolve) =>
    signal.addEventListener("abort", () => resolve(), { once: true }),
  );
  return { paste: { base64: ["YQ=="] } };
});
await paste.close();
await preparing;
assert.equal(pasted, false, "closing during paste must not submit bytes or attach to another chat");
let focus = false;
let release!: () => void;
const delayed = new Promise<void>((resolve) => {
  release = resolve;
});
const original = createAssistant(
  {
    ...api,
    async images() {
      await delayed;
      return [{ id: "old", thumbnailPng64: "old" }];
    },
  },
  () => live,
  () => focus,
);
await original.navigate(7);
await original.show();
await original.open();
original.edit({ text: "keep" });
await original.send();
assert.equal(sent.length, 1, "no Send without focus");
focus = true;
await original.change({ mode: "auto" });
assert.equal(original.store.getState().text, "keep");
const delayedImages = original.images("pick");
live = { ...binding, binding: "replacement" };
await original.navigate(7);
release();
await delayedImages;
assert.equal(original.store.getState().chat, null);
assert.deepEqual(original.store.getState().images, []);
live = binding;
const repeated = createAssistant(
  api,
  () => live,
  () => focus,
);
await repeated.navigate(7);
await repeated.show();
await repeated.open();
repeated.edit({ text: "step 1" });
await repeated.send();
emit({ state: { ...chat, mode: "yolo", sharing: true, nextSend: 2 } });
emit({ task });
emit({ task: { ...task, phase: "done" } });
repeated.edit({ text: "step 2" });
await repeated.send();
assert.deepEqual(sent.at(-1), {
  chatId: "a",
  revision: 1,
  sendSeq: 2,
  text: "step 2",
  includeTerminal: false,
  imageIds: [],
});
const viewport = { scrollTop: 40, scrollHeight: 500 };
const position = { follow: false, taskId: repeated.store.getState().taskId };
const layout = () => scrollConversation(viewport, position, repeated.store.getState().taskId);
layout();
assert.equal(viewport.scrollTop, 40, "keep the reader's position until Send is admitted");
emit({ task }, { taskId: "second" });
layout();
assert.equal(viewport.scrollTop, 500, "show the new user message");
emit({ text: "reply" }, { taskId: "second" });
viewport.scrollHeight = 600;
layout();
assert.equal(viewport.scrollTop, 600, "follow the reply");
position.follow = false;
viewport.scrollTop = 20;
emit({ text: " continued" }, { taskId: "second" });
layout();
assert.equal(viewport.scrollTop, 20, "do not follow after scrolling up during the reply");
emit({ text: "late" }, { taskId: "first" });
emit(
  { task: { ...task, phase: "done", reason: "Requested effort rejected" } },
  { taskId: "second" },
);
assert.equal(repeated.store.getState().task?.reason, "Requested effort rejected");
assert.equal(repeated.store.getState().chat?.mode, "yolo");
assert.equal(sent.length, 3, "no silent fallback");
assert.ok(!JSON.stringify(repeated.store.getState().history).includes("late"));
repeated.hide();
await repeated.resume();
assert.equal(repeated.store.getState().suspended, true, "hidden chat cannot resume");
await repeated.close();
const race = createAssistant(
  {
    ...api,
    async mode() {
      emit({ state: { ...chat, revision: 3, mode: "ask" } }, { revision: 3 });
      return { ...chat, revision: 2, mode: "yolo" };
    },
  },
  () => live,
  () => true,
);
await race.navigate(7);
await race.show();
await race.open();
await race.change({ mode: "yolo" });
assert.equal(race.store.getState().chat?.mode, "ask", "older mode reply cannot undo Exit");
emit({ state: { ...chat, revision: 4, nextSend: 2 } }, { revision: 4 });
race.edit({ text: "race" });
await race.send();
emit({ task }, { revision: 4 });
emit({ text: "partial" }, { revision: 4 });
emit({ state: { ...chat, revision: 5, nextSend: 3 } }, { revision: 5 });
emit({ task: { ...task, phase: "paused" } }, { revision: 5 });
assert.ok(
  !JSON.stringify(race.store.getState().history).includes("partial"),
  "discard partial generation on pause",
);
emit({ task: { ...task, phase: "cancelled" } }, { revision: 5 });
await race.task("continue");
assert.notEqual(actions.at(-1), "continue");
await race.close();
const overtaken = createAssistant(
  {
    ...api,
    async mode() {
      return { ...chat, nextSend: 2, revision: 4, mode: "read", base: "read" };
    },
    async status() {
      return { ...chat, revision: 5, job };
    },
  },
  () => binding,
  () => true,
);
await overtaken.navigate(7);
await overtaken.show();
await overtaken.open();
overtaken.edit({ text: "reserved" });
await overtaken.send();
await overtaken.change({ mode: "read" });
emit({ task: { ...task, phase: "cancelled" } }, { revision: 3 });
assert.equal(
  overtaken.store.getState().sending,
  false,
  "terminal event overtaken by a later mode reply settles the reservation",
);
assert.equal(overtaken.store.getState().task?.phase, "cancelled");
assert.equal(overtaken.store.getState().chat?.mode, "read");
await overtaken.endSharing();
assert.equal(
  overtaken.store.getState().job?.jobId,
  "own",
  "recover an unpublished job after End sharing",
);
await overtaken.close();
const exited: Job = { ...job, version: 3, state: "exited", exitCode: 0 };
async function startedDock(overrides: Partial<AssistantApi>) {
  const dock = createAssistant(
    { ...api, ...overrides },
    () => binding,
    () => true,
  );
  await dock.navigate(7);
  await dock.show();
  await dock.open();
  dock.edit({ text: "test" });
  await dock.send();
  emit({ task });
  return dock;
}
const earlyActions: string[] = [];
let currentJob: Job | null = null;
const early = await startedDock({
  async status() {
    earlyActions.push("status");
    return { ...chat, revision: 2, job: currentJob };
  },
  async job(input) {
    earlyActions.push(`${input.action}:${input.chatId}:${input.revision}:${input.jobId}`);
    return (currentJob = { ...job, version: 2, stop: "requested" });
  },
  async endSharing() {
    earlyActions.push("end");
  },
  async close() {
    earlyActions.push("close");
  },
});
const earlyState = early.store.getState;
emit({ job: { ...exited, jobId: "previous", stop: "unconfirmed" } });
emit({ call });
emit({ task: { ...task, phase: "wait" } });
assert.equal(earlyState().job, null, "the previous Stop state must not describe the new command");
assert.equal(earlyState().pendingJobId, "own");
await early.endChat();
assert.deepEqual(earlyState().guardTarget, target, "End chat guards even before job progress");
await early.decide(false);
assert.deepEqual(earlyActions, [], "Cancel leaves the command alone");
currentJob = { ...job, version: 0, withheld: true };
await early.stop();
assert.deepEqual(
  earlyActions,
  ["status", "stop:a:2:own"],
  "use committed metadata before the progress event",
);
assert.equal(earlyState().job?.stop, "requested");
await early.endChat();
assert.deepEqual(earlyState().guardTarget, target);
await early.decide(false);
assert.ok(earlyState().chat && !earlyState().guardTarget);
assert.deepEqual(earlyActions, ["status", "stop:a:2:own"]);
await early.endChat();
await early.decide(true);
assert.deepEqual(
  earlyActions.slice(2),
  ["end", "status", "close", "status"],
  "do not repeat a requested Stop",
);
assert.equal(earlyState().chat, null);
assert.equal(earlyState().recovery?.job.stop, "requested");
await early.open();
assert.equal(earlyState().chat, null, "cannot start over a live job");
assert.match(earlyState().error ?? "", /previous job.*running/);
early.hide();
const checks = earlyActions.length;
await early.show();
assert.deepEqual(earlyActions.slice(checks), ["status"], "show rechecks a detached job");
currentJob = { ...exited, stop: "unconfirmed" };
await early.open();
assert.ok(earlyState().chat, "Start checks detached settlement without a manual job read");
assert.equal(earlyState().recovery, null);
currentJob = null;
await early.endChat();
assert.equal(earlyState().guardTarget, null, "idle End chat needs no prompt");
assert.equal(earlyState().chat, null);
currentJob = { ...job, version: 0 };
await early.refresh();
const beforeStop = earlyActions.length;
await early.stop();
assert.deepEqual(
  earlyActions.slice(beforeStop),
  ["stop:a:2:own", "status"],
  "recheck after detached Stop",
);
assert.equal(earlyState().recovery?.job.stop, "requested");
for (const committed of [true, false]) {
  const order: string[] = [];
  let revoked = false;
  const opening = await startedDock({
    async task(input) {
      order.push(input.action);
      revoked = true;
      emit({ state: { ...chat, revision: 2 } }, { revision: 2 });
      emit({ task: { ...task, phase: "cancelled" } }, { revision: 2 });
    },
    async status() {
      return {
        ...chat,
        revision: revoked ? 2 : 1,
        job: revoked && committed ? job : { ...exited, jobId: "previous" },
      };
    },
    async job(input) {
      order.push(`${input.action}:${input.chatId}:${input.revision}:${input.jobId}`);
      return { ...job, version: 2, stop: "requested" };
    },
  });
  emit({ call });
  await opening.stop();
  assert.deepEqual(order, committed ? ["cancel", "stop:a:2:own"] : ["cancel"]);
  assert.equal(
    opening.store.getState().pendingJobId,
    null,
    "do not leave a phantom Stop after channel cancellation",
  );
  assert.equal(opening.store.getState().job?.jobId, committed ? "own" : undefined);
}
const turn = () => new Promise<void>((resolve) => setImmediate(resolve));
function settleTask(phase: "paused" | "cancelled") {
  emit({ state: { ...chat, revision: 2, nextSend: 2 } }, { revision: 2 });
  emit({ task: { ...task, phase } }, { revision: 2 });
}
{
  let releaseStatus!: () => void;
  const pending = new Promise<void>((resolve) => {
    releaseStatus = resolve;
  });
  const cancellations: string[] = [];
  const dock = await startedDock({
    async status() {
      await pending;
      return { ...chat, revision: 2, job: null };
    },
    async task(input) {
      cancellations.push(input.taskId);
    },
  });
  emit({ call });
  settleTask("cancelled");
  dock.edit({ text: "next" });
  await dock.send();
  emit({ task: { ...task, phase: "review" } }, { revision: 2, taskId: "second" });
  assert.equal(dock.store.getState().taskId, "second");
  const stop = dock.stop();
  releaseStatus();
  await stop;
  assert.deepEqual(
    cancellations,
    [],
    "an outstanding status lookup cannot transfer Stop to task 2",
  );
  assert.equal(dock.store.getState().pendingJobId, null);
}
for (const first of ["stop", "event", "read", "withheld"] as const) {
  const emptyStream = { ...stream, head: "" };
  const withheld = {
    ...exited,
    stdout: emptyStream,
    stderr: emptyStream,
    cwd: null,
    withheld: true,
  };
  const dock = await startedDock({
    async status() {
      return { ...chat, job: { ...job, version: 0, withheld: true } };
    },
    async job(input) {
      if (input.action === "read") return first === "withheld" ? withheld : exited;
      if (first === "event") emit({ job: exited });
      return withheld;
    },
  });
  emit({ call });
  await dock.stop();
  assert.equal(dock.store.getState().job?.state, "exited");
  const results = () => dock.store.getState().history.filter((card) => "job" in card);
  if (first !== "event") assert.deepEqual(results(), [], "Stop only returns metadata");
  if (first === "stop") emit({ job: exited });
  if (first === "stop" || first === "event") assert.deepEqual(results(), [{ job: exited }]);
  await dock.read();
  assert.deepEqual(
    results(),
    [{ job: first === "withheld" ? withheld : exited }],
    `${first}: control metadata cannot hide a full result at the same version`,
  );
}
for (const action of ["endSharing", "exit", "pause"] as const) {
  for (const eventFirst of [true, false]) {
    const lookups: (() => void)[] = [];
    const dock = await startedDock({
      async status() {
        await new Promise<void>((resolve) => lookups.push(resolve));
        return { ...chat, revision: 2, job: null };
      },
    });
    emit({ call });
    const end = action === "pause" ? dock.task("pause") : dock[action]();
    if (!eventFirst) await turn();
    settleTask(action === "pause" ? "paused" : "cancelled");
    await turn();
    for (const resolve of lookups) {
      resolve();
      await turn();
    }
    await end;
    assert.equal(dock.store.getState().pendingJobId, null, `${action} retires the revoked call`);
  }
}
for (const reverse of [false, true]) {
  const lookups: (() => void)[] = [];
  const calls: string[] = [];
  const dock = await startedDock({
    async task(input) {
      calls.push(`${input.action}:${input.taskId}`);
    },
    async status() {
      if (!calls.length) return { ...chat, job: null };
      await new Promise<void>((resolve) => lookups.push(resolve));
      return { ...chat, revision: 2, job: { ...job, version: 0, withheld: true } };
    },
    async job(input) {
      calls.push(`${input.action}:${input.revision}:${input.jobId}`);
      return { ...job, version: 2, stop: "requested" };
    },
  });
  emit({ call });
  const stop = dock.stop();
  await turn();
  assert.equal(lookups.length, 1, "Cancel reply starts a check for a concurrent commit");
  settleTask("cancelled");
  for (const resolve of reverse ? lookups.reverse() : lookups) {
    resolve();
    await turn();
  }
  await stop;
  assert.deepEqual(calls, ["cancel:first", "stop:2:own"], "Stop survives a competing status");
  assert.equal(dock.store.getState().job?.stop, "requested");
  assert.equal(dock.store.getState().error, null);
}
let resolveStop!: (value: Job) => void;
const delayedStop = new Promise<Job>((resolve) => {
  resolveStop = resolve;
});
const previous = await startedDock({
  async job() {
    return delayedStop;
  },
});
emit({ call });
emit({ job });
const lateStop = previous.stop();
emit({ job: exited });
emit({ call: { ...call, jobId: "next", callId: "other", ordinal: 33 } });
resolveStop({ ...job, version: 2, stop: "requested" });
await lateStop;
assert.equal(previous.store.getState().job, null);
assert.equal(previous.store.getState().pendingJobId, "next");
const foreignActions: string[] = [];
const stale = await startedDock({
  async status() {
    return { ...chat, chatId: "foreign", job };
  },
  async task(input) {
    foreignActions.push(input.action);
  },
  async job(input) {
    foreignActions.push(input.action);
    return job;
  },
});
emit({ call });
await stale.stop();
assert.deepEqual(foreignActions, []);
assert.ok(stale.store.getState().error, "a foreign or unavailable status cannot pass for a Stop");
const stopping: string[] = [];
const closing = await startedDock({
  async endSharing() {
    stopping.push("end");
    emit({ state: { ...chat, revision: 3 } }, { revision: 3 });
    emit({ task: { ...task, phase: "cancelled" } }, { revision: 3 });
  },
  async status() {
    const closed = stopping.includes("close");
    return {
      ...chat,
      revision: closed ? 1 : 3,
      job: closed ? { ...exited, stop: "unconfirmed" } : job,
    };
  },
  async job(input) {
    assert.deepEqual(input, { chatId: "a", revision: 3, jobId: "own", action: "stop" });
    stopping.push(input.action);
    return { ...job, version: 2, stop: "requested" };
  },
  async close() {
    stopping.push("close");
  },
});
emit({ call });
await closing.endChat();
await closing.decide(true);
assert.deepEqual(stopping, ["end", "stop", "close"]);
assert.equal(
  closing.store.getState().recovery?.job.stop,
  "unconfirmed",
  "detached status uses the original control revision",
);
const lateStatus = createAssistant(
  {
    ...api,
    async status() {
      const snapshot = { chatId: chat.chatId, target, revision: 2, job };
      emit({ state: { ...chat, revision: 2 } }, { revision: 2 });
      emit({ task: { ...task, phase: "cancelled" } }, { revision: 2 });
      emit({ job: exited }, { revision: 2, taskId: null });
      return snapshot;
    },
    async job() {
      return exited;
    },
  },
  () => binding,
  () => true,
);
await lateStatus.navigate(7);
await lateStatus.show();
await lateStatus.open();
lateStatus.edit({ text: "test" });
await lateStatus.send();
emit({ task });
emit({ call });
emit({ job });
const ended = await lateStatus.endSharing();
const afterEnd = lateStatus.store.getState;
assert.equal(afterEnd().job?.state, "exited", "late status must not restore Stop job");
assert.equal(ended?.job?.version, 3, "disposal sees the latest job version");
await lateStatus.read();
assert.equal(afterEnd().job?.version, 3);
assert.deepEqual(
  afterEnd().history.filter((card) => "job" in card),
  [{ job: exited }],
);
for (const sawRunning of [true, false]) {
  const dock = createAssistant(
    api,
    () => binding,
    () => true,
  );
  const current = dock.store.getState;
  await dock.navigate(7);
  await dock.show();
  await dock.open();
  dock.edit({ text: "test" });
  await dock.send();
  emit({ state: { ...chat, revision: 2 } }, { revision: 2 });
  emit({ task }, { revision: 2 });
  emit({ call }, { revision: 2 });
  if (sawRunning) emit({ job }, { revision: 2 });
  await dock.navigate(8);
  assert.equal(current().chat?.revision, 3);
  emit({ job: { ...exited, jobId: "foreign" } }, { revision: 2 });
  emit({ job: exited }, { revision: 2, taskId: null });
  emit({ job }, { revision: 2 });
  emit({ state: { ...chat, revision: 3, view: "suspended" } }, { revision: 3 });
  emit({ task: { ...task, phase: "paused" } }, { revision: 3 });
  await dock.navigate(7);
  await dock.resume();
  assert.equal(current().chat?.revision, 4);
  assert.equal(current().task?.phase, "paused");
  assert.equal(current().job?.state, "exited", "suspend reply overtook the job result");
  assert.deepEqual(
    current().history.filter((card) => "job" in card),
    [{ job: exited }],
  );
  await dock.close();
}
const jobAfterCancel = createAssistant(
  api,
  () => binding,
  () => true,
);
await jobAfterCancel.navigate(7);
await jobAfterCancel.show();
await jobAfterCancel.open();
jobAfterCancel.edit({ text: "test" });
await jobAfterCancel.send();
emit({ task });
emit({ call });
emit({ state: { ...chat, revision: 2, nextSend: 2 } }, { revision: 2, taskId: null });
emit({ task: { ...task, phase: "cancelled" } }, { revision: 2 });
emit({ job: { ...job, jobId: "foreign" } }, { revision: 2, taskId: null });
assert.equal(jobAfterCancel.store.getState().job, null);
emit({ job }, { revision: 2, taskId: null });
assert.equal(
  jobAfterCancel.store.getState().job?.jobId,
  "own",
  "an original committed job remains stoppable after Cancel",
);
await jobAfterCancel.close();
const policyLoss = createAssistant(
  {
    ...api,
    async mode() {
      throw { code: "policy" };
    },
  },
  () => binding,
  () => true,
);
await policyLoss.navigate(7);
await policyLoss.show();
await policyLoss.open();
policyLoss.edit({ text: "private" });
await policyLoss.change({ mode: "auto" });
assert.equal(
  policyLoss.store.getState().chat,
  null,
  "policy failure in command reply revokes the draft too",
);
assert.equal(policyLoss.store.getState().text, "");
const minimized = createAssistant(
  {
    ...api,
    async view() {
      emit({ state: { ...chat, revision: 2, view: "suspended" } }, { revision: 2 });
      throw { code: "stale" };
    },
    async status() {
      return { ...chat, revision: 2, job: null };
    },
  },
  () => binding,
  () => true,
);
await minimized.navigate(7);
await minimized.show();
await minimized.open();
minimized.edit({ text: "keep on minimize" });
await minimized.suspend();
assert.equal(
  minimized.store.getState().chat?.view,
  "suspended",
  "native suspend wins a simultaneous window event",
);
assert.equal(minimized.store.getState().text, "keep on minimize");
await minimized.close();
const revoked = createAssistant(
  api,
  () => live,
  () => true,
);
await revoked.navigate(7);
await revoked.show();
await revoked.open();
revoked.edit({ text: "unsent" });
await revoked.images("pick");
emit({ error: { code: "disconnected" } }, { revision: 2, taskId: null });
assert.equal(
  revoked.store.getState().chat,
  null,
  "revocation clears the old view even when newer than its last state event",
);
assert.deepEqual(revoked.store.getState().images, []);
const replacement = { ...config, generation: "two" };
let saved = config;
const changed = await startedDock({
  config: async () => saved,
  status: async () => ({ ...chat, job }),
});
const afterChange = changed.store.getState;
changed.edit({ text: "draft" });
const sends = sent.length;
setDirtySink((dirty) => changes.push(...dirty));
saved = replacement;
await changed.providerChanged("one");
emit({ text: "late stream" });
assert.equal(afterChange().chat, null);
assert.deepEqual(afterChange().history, []);
assert.equal(afterChange().text, "");
assert.match(afterChange().error!, /provider changed/i);
assert.equal(afterChange().config?.generation, "two");
assert.equal(afterChange().recovery?.job.jobId, job.jobId);
await changed.stop();
assert.equal(actions.at(-1), "stop");
assert.equal(sent.length, sends);
assert.equal(changes.length, 1, "no echo on remote apply");
const forgotten = { ...config, state: "disabled" as const, generation: null, provider: null };
const setup = createAssistant(
  { ...api, configure: async () => forgotten },
  () => binding,
  () => true,
);
await setup.show();
await setup.configure("forget");
await setup.configure("initialize");
assert.deepEqual(changes.slice(1), [{ kind: "assistant", id: "provider" }]);
setDirtySink(null);
for (const step of ["open", "images", "configure", "send"] as const) {
  let activeConfig: Config = config;
  const dock = createAssistant(
    { ...api, config: async () => activeConfig },
    () => binding,
    () => true,
  );
  await dock.navigate(7);
  await dock.show();
  if (step !== "open" && step !== "configure") await dock.open();
  await dock.providerChanged("older");
  assert.equal(dock.store.getState().config, config);
  dock.edit({ text: "review" });
  const reply =
    step === "open"
      ? dock.open()
      : step === "images"
        ? dock.images("pick")
        : step === "send"
          ? dock.send()
          : dock.configure("save");
  activeConfig = forgotten;
  await dock.providerChanged("one");
  await reply;
  const result = dock.store.getState();
  assert.equal(result.config, forgotten, step);
  assert.equal(result.chat, null, step);
  assert.deepEqual(result.images, [], step);
  assert.equal(result.busy, null);
}
// A replacement can overtake delivery of the native Save reply for its previous generation.
let newest = config;
const overtakenSave = createAssistant(
  { ...api, config: async () => newest },
  () => binding,
  () => true,
);
await overtakenSave.show();
const inTransit = overtakenSave.configure("save");
newest = { ...config, generation: "three" };
await overtakenSave.providerChanged("two");
await inTransit;
assert.equal(overtakenSave.store.getState().config, newest, "ignore the superseded Save reply");
// React's server renderer reads Zustand's initial snapshot, not the live store.
const snapshot = runtime.store.getInitialState();
const panel = () =>
  renderToStaticMarkup(createElement(AssistantPanel, { collapsed: false, controls: null }));
const status = () => renderToStaticMarkup(createElement(AssistantStatus, { leafId: 7 }));
Object.assign(snapshot, { config, visible: true, eligible: true });
assert.match(panel(), /Test\/Exact.*high/);
assert.doesNotMatch(panel(), /type="password"/);
Object.assign(snapshot, {
  chat: { ...chat, mode: "yolo", sharing: true },
  task: { ...task, phase: "paused", reason: "Provider rejected reasoning effort." },
  job,
  history: [
    { call },
    {
      job: {
        ...job,
        state: "exited",
        exitCode: 3,
        stderr: { ...stream, head: "<script>bad</script>" },
      },
    },
    { suggest: "printf hello" },
  ],
});
const markup = panel();
for (const mode of ["read", "ask", "auto", "yolo"]) assert.ok(markup.includes(`value="${mode}"`));
assert.ok(markup.indexOf('aria-label="Mode"') < markup.indexOf("<textarea"));
for (const label of [
  "Manage permission rules",
  "Exit 3",
  "stdout",
  "stderr",
  "&lt;script&gt;bad&lt;/script&gt;",
  "not executed",
  "Provider rejected reasoning effort.",
])
  assert.ok(markup.includes(label), label);
assert.doesNotMatch(markup, /<script>/);
for (const label of ["Exit YOLO", "Stop job", "Continue", "Cancel", "End sharing"])
  assert.ok(status().includes(label), label);
Object.assign(snapshot, { job: null, pendingJobId: "own", task: { ...task, phase: "wait" } });
assert.match(status(), /Stop job/, "Stop is visible before a job progress event");
assert.doesNotMatch(panel(), /not running jobs/);
Object.assign(snapshot, {
  pendingJobId: null,
  chat: null,
  recovery: { ...chat, job: { ...job, stop: "requested" } },
});
assert.match(status(), /Stop requested, not confirmed/);
assert.doesNotMatch(panel(), /disabled=""[^>]*>Start SSH chat/);
Object.assign(snapshot, { chat, recovery: null });
snapshot.compact = true;
assert.doesNotMatch(panel(), /<textarea/);
assert.match(status(), /<textarea/);
snapshot.suspended = true;
assert.doesNotMatch(panel() + status(), /<textarea|printf hello|bad&lt;/);
console.log(
  "Assistant: reservation, bounded streams, checkpoint, profile, recovery, disposal and static React controls passed",
);
