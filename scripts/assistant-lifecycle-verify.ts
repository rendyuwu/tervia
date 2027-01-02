import assert from "node:assert/strict";
import { setDirtySink } from "@/lib/dirtySink";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  AssistantPanel,
  AssistantStatus,
  RdpSharingBadge,
} from "@/modules/assistant/AssistantPanel";
import { assistant as runtime } from "@/modules/assistant/assistantRuntime";
import type {
  AssistantApi,
  SshBinding,
  Chat,
  Config,
  Event,
  RdpAction,
  Job,
  Task,
} from "@/modules/assistant/bridge";
import { createAssistant } from "@/modules/assistant/lifecycle";
import { scrollConversation } from "@/modules/assistant/Conversation";

const binding: SshBinding = { leafId: 7, shellId: 8, sessionId: 9, binding: "original" };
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
let live: SshBinding | undefined = binding;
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
const gesture: RdpAction = {
  id: "gesture",
  ordinal: 2,
  mode: "ask",
  summary: "Double left click (12, 34)",
  status: "committed",
};
emit({ rdpAction: gesture });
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
const desktop = { ...chat, target: { ...target, port: 3389, kind: "rdp" as const } };
const rdpBinding = { kind: "rdp" as const, leafId: 7, sessionId: 9, binding: "desk" };
const rdpApi: AssistantApi = {
  ...api,
  async open(input, receive) {
    assert.deepEqual(input, { ...rdpBinding, generation: "one" });
    listener = receive;
    return desktop;
  },
  async mode(input) {
    return { ...desktop, mode: input.mode };
  },
  async view(input) {
    assert.deepEqual(input, {
      ...rdpBinding,
      chatId: desktop.chatId,
      revision: input.revision,
      action: input.action,
    });
    return { ...(await api.view(input)), target: desktop.target };
  },
};
const screen = createAssistant(
  rdpApi,
  () => binding,
  () => true,
  () => true,
);
const screenState = screen.store.getState;
await screen.navigate(7, true);
assert.equal(screenState().eligible, false, "an SSH shell cannot make an RDP pane eligible");
for (const eventFirst of [true, false]) {
  const attempt = screen.rdpAttempt(7);
  const event = () => attempt.connected();
  const reply = () => attempt.opened({ id: 9, binding: "desk" }, true);
  (eventFirst ? event : reply)();
  assert.equal(screenState().eligible, false);
  (eventFirst ? reply : event)();
  assert.equal(screenState().eligible, true);
  attempt.dispose();
  assert.equal(screenState().eligible, false);
}
const dead = screen.rdpAttempt(7);
dead.connected();
dead.dispose();
dead.opened({ id: 9, binding: "desk" }, true);
assert.equal(screenState().eligible, false, "disconnect before reply");
const unbound = screen.rdpAttempt(7);
unbound.opened({ id: 9, binding: null }, true);
unbound.connected();
assert.equal(screenState().eligible, false);
const connect = (dock: typeof screen, clipboard = true) => {
  const attempt = dock.rdpAttempt(7);
  attempt.connected();
  attempt.opened({ id: 9, binding: "desk" }, clipboard);
  return attempt;
};
for (const leaves of [[7], null]) {
  const scope = leaves ? "pane close" : "window quit";
  const order: string[] = [];
  let reply!: () => void;
  const hold = (name: string) => () => {
    order.push(name);
    return new Promise<void>((resolve) => {
      reply = resolve;
    });
  };
  const dock = createAssistant(
    { ...rdpApi, endSharing: hold("end"), close: hold("close") },
    () => undefined,
    () => true,
  );
  connect(dock);
  await dock.navigate(7, true);
  await dock.show();
  await dock.open();
  dock.guard(leaves, () => order.push("dispose"));
  emit({ rdpAction: gesture });
  const decision = dock.decide(true);
  // A settlement event cannot substitute for the reply, and quit need not wait for the event.
  if (leaves) emit({ rdpAction: { ...gesture, status: "sent" } });
  await turn();
  assert.deepEqual(order, ["end"], `${scope} waits for End sharing`);
  reply();
  await turn();
  assert.deepEqual(order, ["end", "close"], `${scope} waits for Close`);
  reply();
  await decision;
  if (!leaves) emit({ rdpAction: { ...gesture, status: "uncertain" } });
  assert.deepEqual(order, ["end", "close", "dispose"], scope);
}
for (const switchAt of ["after close", "during close", "before disconnect"]) {
  const dock = createAssistant(
    rdpApi,
    (leafId) => (leafId === 8 ? { ...binding, leafId } : undefined),
    () => true,
  );
  const state = dock.store.getState;
  connect(dock);
  await dock.navigate(7, true);
  await dock.show();
  await dock.open();
  if (switchAt === "before disconnect") await dock.navigate(8);
  emit({ error: { code: "disconnected" } }, { revision: 2, taskId: null });
  if (switchAt === "during close") await dock.navigate(8);
  await turn();
  assert.equal(state().chat, null, switchAt);
  if (switchAt === "after close") {
    assert.match(state().error!, /Disconnected/, "keep the warning on RDP setup");
    await dock.navigate(8);
  }
  assert.ok(state().eligible, "connected SSH setup");
  assert.equal(state().error, null, `no RDP disconnect on SSH when switching ${switchAt}`);
}
const old = connect(screen);
await screen.show();
const opening = screen.open();
assert.equal(screen.holdsClipboard(7, 9), true, "focus may overtake the Open reply");
const winning = connect(screen);
await opening;
assert.equal(screenState().chat, null, "reconnect during open closes the orphan");
assert.equal(actions.at(-1), "close");
await screen.open();
old.dispose();
assert.equal(screenState().chat, desktop, "old cleanup cannot retire the winner");
assert.equal(screenState().clipboardPaused, true);
await screen.change({ mode: "auto" });
assert.equal(screenState().chat?.mode, "ask");
await screen.change({ mode: "read" });
assert.equal(screenState().chat?.mode, "read", "use the existing per-chat mode field");
await screen.images("pick");
emit({ drop: { offer: "stale", x: 0, y: 0 } });
assert.deepEqual(screenState().images, []);
screen.edit({ text: "describe", includeTerminal: true });
await screen.send();
assert.deepEqual(sent.at(-1), {
  chatId: "a",
  revision: 1,
  sendSeq: 1,
  text: "describe",
  imageIds: [],
  includeTerminal: false,
});
emit({ task: { ...task, phase: "review" } });
await screen.endSharing();
assert.equal(actions.at(-1), "end", "Stop does not need a job or sharing grant");
emit({ state: { ...desktop, sharing: true } });
assert.equal(screenState().chat?.sharing, true);
emit({ state: { ...desktop, sharing: false } }, { seq: seq - 1 });
assert.equal(screenState().chat?.sharing, true, "old state cannot hide the badge");
await screen.navigate(null);
emit({ state: { ...desktop, sharing: true } });
assert.equal(screenState().chat?.sharing, false, "late grant cannot undo suspension");
assert.equal(screenState().clipboardPaused, true);
assert.equal(screen.holdsClipboard(7, 9), true, "the clipboard stays paused through suspension");
assert.equal(screen.holdsClipboard(8, 9), false);
assert.equal(screen.holdsClipboard(7, 10), false);
await screen.navigate(7, true);
await screen.resume();
assert.equal(screenState().suspended, false);
emit({ error: { code: "provider" } }, { revision: 3 });
assert.match(screenState().error!, /Provider request failed/);
await screen.navigate(8);
assert.ok(screenState().error, "a suspended RDP chat still owns its banner");
winning.dispose();
assert.equal(screenState().error, null, "no RDP provider banner on the SSH setup");
assert.equal(screenState().chat, null, "background disconnect closes the bound chat");
assert.equal(screenState().clipboardPaused, false);
assert.equal(screen.holdsClipboard(7, 9), false);
for (const early of [true, false]) {
  const dock = createAssistant(
    {
      ...rdpApi,
      async open(input, receive) {
        const opened = await rdpApi.open(input, receive);
        if (early) suspend();
        return opened;
      },
    },
    () => undefined,
    () => true,
  );
  const suspend = () =>
    emit({ state: { ...desktop, revision: 2, view: "suspended" } }, { revision: 2 });
  connect(dock, false);
  await dock.navigate(7, true);
  await dock.show();
  await dock.open();
  if (!early) suspend();
  assert.equal(dock.store.getState().clipboardPaused, false, "Clipboard: Off");
  assert.equal(dock.store.getState().suspended, true);
  const resuming = dock.resume();
  const leaving = dock.navigate(null);
  const returning = dock.navigate(7, true);
  await Promise.all([resuming, leaving, returning]);
  assert.equal(dock.store.getState().suspended, true, "leaving and returning invalidates Resume");
  await dock.close();
}
let foreground = true;
const hidden = createAssistant(
  rdpApi,
  () => undefined,
  () => foreground,
);
connect(hidden);
await hidden.navigate(7, true);
await hidden.show();
const pendingOpen = hidden.open();
foreground = false;
await pendingOpen;
assert.equal(hidden.store.getState().chat, null, "leave no chat after a minimized Open");
let closeFails = true;
const failedClose = createAssistant(
  {
    ...rdpApi,
    async close() {
      if (closeFails) throw { code: "busy" };
    },
  },
  () => undefined,
  () => true,
);
connect(failedClose);
await failedClose.navigate(7, true);
await failedClose.show();
await failedClose.open();
emit({ state: { ...desktop, sharing: true } });
await failedClose.endChat();
assert.equal(
  failedClose.store.getState().chat?.sharing,
  true,
  "never hide sharing after a failed close",
);

closeFails = false;
const ending = failedClose.endChat();
assert.ok(failedClose.holdsClipboard(7, 9));
await ending;
assert.equal(failedClose.holdsClipboard(7, 9), false);

// The review can be over the desktop. A passive crossing must not even enter the RDP queue.
let mainFocused = true;
let rejectContinue = false;
const mouse = createAssistant(
  {
    ...rdpApi,
    async task(input) {
      if (input.action === "continue" && rejectContinue) throw { code: "stale" };
      return rdpApi.task(input);
    },
  },
  () => undefined,
  () => mainFocused,
);
connect(mouse);
await mouse.navigate(7, true);
await mouse.show();
await mouse.open();
const hover = (x: number, y = 597) => mouse.allowHover(7, 9, x, y);
const review = () => emit({ task: { ...task, phase: "review" } });
assert.ok(hover(123), "normal hover without a review");
mouse.edit({ text: "view" });
const starting = mouse.send();
assert.equal(hover(745), false, "Send precedes its review event");
await starting;
assert.equal(hover(760), false, "a fast Send reply does not end review");
review();
assert.ok(mouse.allowHover(8, 9, 760, 597));
assert.ok(mouse.allowHover(7, 10, 760, 597));
assert.equal(hover(760), false, "share review");
mainFocused = false;
emit({ state: { ...desktop, sharing: true } });
emit({ task });
assert.equal(hover(760), false, "the approval can overtake window focus");
mainFocused = true;
assert.equal(hover(760), false, "stationary pointer on return");
assert.equal(hover(767, 590), false, "small movement over the old button");
assert.ok(hover(780), "deliberate motion takes over without a timer or click");
assert.ok(hover(781));
review();
assert.equal(hover(500), false, "crossing to the action review");
mainFocused = false;
assert.equal(hover(600), false);
mainFocused = true;
assert.equal(hover(856), false, "focus can overtake the action decision");
emit({ task: { ...task, phase: "wait" } });
assert.equal(hover(856), false);
assert.ok(hover(860, 620));
review();
emit({ task: { ...task, phase: "wait" } });
assert.equal(hover(820), false, "approval before the first exposed move");
mouse.manualInput(7, 9, "mouseDown");
assert.equal(actions.at(-1), "pause", "a press takes over immediately");
assert.ok(hover(821), "a deliberate pane press clears the jitter guard");
emit({ task: { ...task, phase: "paused" } });
rejectContinue = true;
await mouse.task("continue");
assert.ok(hover(822), "a rejected Continue cannot leave hover disabled");
rejectContinue = false;
await mouse.task("continue");
assert.equal(hover(750), false, "Continue reply before review event");
review();
assert.equal(hover(760), false, "Continue review");
mouse.manualInput(7, 9, "wheel");
assert.equal(actions.at(-1), "pause", "wheel during review still requests takeover");
await mouse.endSharing();
assert.equal(actions.at(-1), "end");
emit({ task: { ...task, phase: "cancelled" } });
const elevation = mouse.change({ mode: "yolo" });
assert.equal(hover(615), false, "opening the YOLO review");
emit({ state: { ...desktop, pendingMode: "yolo" } });
assert.equal(hover(760), false);
await elevation;
assert.equal(hover(760), false, "YOLO reply before exposed pane motion");
assert.ok(hover(800));
await mouse.exit();
assert.equal(actions.at(-1), "exit");
emit({ state: { ...desktop, sharing: true } });
mouse.edit({ text: "still sharing" });
const followUp = mouse.send();
emit({ task: { ...task, phase: "review" } }, { taskId: "next" });
assert.ok(hover(660), "the initial checkpoint of a shared Send has no native review");
await followUp;
emit({ task }, { taskId: "next" });
assert.ok(hover(661));
emit({ task: { ...task, phase: "paused" } }, { taskId: "next" });
const resuming = mouse.task("continue");
emit({ task: { ...task, phase: "review" } }, { taskId: "next" });
await resuming;
assert.equal(hover(730), false, "Continue event before reply");
emit({ task }, { taskId: "next" });
assert.equal(hover(730), false);
assert.ok(hover(738), "eight CSS pixels of motion are deliberate");
await mouse.close();
assert.ok(hover(760));

const capture: RdpAction = {
  id: "shot",
  ordinal: 1,
  mode: "read",
  summary: "Screenshot after 30 seconds",
  status: "captured",
};
const typed: RdpAction = {
  id: "typing",
  ordinal: 5,
  mode: "yolo",
  summary: "Type 300 characters. Characters may arrive incorrectly.",
  status: "committed",
};
const offer: RdpAction = {
  id: "paste",
  ordinal: 3,
  mode: "ask",
  summary: "Paste 30 characters, 2 line breaks",
  status: "committed",
};
const pasteSent: RdpAction = {
  ...offer,
  status: "sent",
  summary: "Paste: Shift+Insert and text sent. Check the field. 30 characters, 2 line breaks.",
};
const pendingPaste = { ...offer, id: "withdrawn", ordinal: 4 };
const withdrawn: RdpAction = {
  ...pendingPaste,
  status: "notSent",
  summary:
    "Paste: Shift+Insert sent. The remote did not request the text within 5 seconds. Offer withdrawn. Check the field for unexpected content.",
};
const pauses: Parameters<AssistantApi["task"]>[0][] = [];
const control = createAssistant(
  {
    ...rdpApi,
    async task(input) {
      pauses.push(input);
    },
    async mode(input) {
      return { ...desktop, revision: input.revision + 1, mode: input.mode };
    },
    async rules() {
      return assert.fail("no SSH rules on RDP");
    },
    async exit() {
      emit({ state: { ...desktop, revision: 5 } }, { revision: 5 });
    },
  },
  () => undefined,
  () => true,
);
const controlState = control.store.getState;
connect(control);
await control.navigate(7, true);
await control.show();
await control.open();
await control.change({ rules: [] });
assert.equal(controlState().error, null, "the rules command was not called");
control.edit({ text: "test" });
await control.send();
emit({ task });
emit({ rdpAction: capture });
emit({ rdpAction: gesture });
const cards = () =>
  controlState().history.flatMap((card) => ("rdpAction" in card ? [card.rdpAction] : []));
assert.deepEqual(cards(), [capture, gesture]);
emit({ rdpAction: offer });
emit({ rdpAction: pasteSent });
emit({ rdpAction: pendingPaste });
await control.change({ mode: "read" });
emit({ rdpAction: { ...gesture, status: "sent" } });
emit({ rdpAction: withdrawn });
emit({ rdpAction: pendingPaste }, { seq: seq - 1 });
assert.deepEqual(
  cards(),
  [capture, { ...gesture, status: "sent" }, pasteSent, withdrawn],
  "a mode reply can overtake dispatch",
);
assert.equal(controlState().chat?.mode, "read");
emit({ task: { ...task, phase: "cancelled" } }, { revision: 2 });
const elevate = control.change({ mode: "yolo" });
emit({ state: { ...desktop, revision: 3, mode: "read", pendingMode: "yolo" } }, { revision: 3 });
assert.equal(controlState().chat?.mode, "read");
await control.exit();
await elevate;
assert.equal(controlState().chat?.mode, "ask", "a late YOLO reply cannot undo Exit");
await control.change({ mode: "yolo" });
emit({ state: { ...desktop, revision: 6, mode: "yolo", sharing: true } }, { revision: 6 });
assert.equal(controlState().chat?.mode, "yolo");
control.edit({ text: "type" });
await control.send();
emit({ task }, { revision: 6, taskId: "type" });
emit({ rdpAction: typed }, { revision: 6, taskId: "type" });
control.manualInput(8, 9, "mouseMove");
control.manualInput(7, 10, "keyDown");
control.manualInput(7, 9, "releaseAll");
assert.equal(pauses.length, 0);
control.manualInput(7, 9, "mouseMove");
control.manualInput(7, 9, "mouseDown");
await Promise.resolve();
control.manualInput(7, 9, "keyDown");
assert.deepEqual(pauses.at(0), { chatId: "a", revision: 6, taskId: "type", action: "pause" });
emit({ state: { ...desktop, revision: 7, mode: "yolo" } }, { revision: 7 });
emit({ task: { ...task, phase: "paused" } }, { revision: 7, taskId: "type" });
control.manualInput(7, 9, "wheel");
assert.equal(pauses.length, 1);
await control.task("continue");
assert.equal(pauses.at(-1)?.action, "continue");
emit({ task: { ...task, phase: "review" } }, { revision: 7, taskId: "type" });
control.manualInput(7, 9, "unicodeDown");
assert.equal(pauses.length, 3, "pause again after Continue");
assert.equal(pauses.at(-1)?.action, "pause");
await control.endSharing();
emit({ task: { ...task, phase: "cancelled" } }, { revision: 7, taskId: "type" });
const partial = { ...typed, status: "uncertain" as const };
emit({ rdpAction: partial }, { revision: 7, taskId: null, chatId: "other" });
assert.deepEqual(cards().at(-1), typed);
control.edit({ text: "next" });
await control.send();
emit({ task }, { revision: 7, taskId: "second" });
emit({ rdpAction: partial }, { revision: 7, taskId: "second" });
emit({ rdpAction: typed }, { revision: 7, seq: seq - 1 });
assert.deepEqual(cards(), [capture, { ...gesture, status: "sent" }, pasteSent, withdrawn, partial]);
assert.deepEqual(
  controlState().history.at(-1),
  { user: "next" },
  "settle in place, not under the new task",
);
assert.equal(controlState().chat?.sharing, false);
assert.equal(controlState().chat?.mode, "yolo", "Stop does not exit YOLO");
assert.equal(controlState().bytes, Buffer.byteLength(JSON.stringify(controlState().history)) - 1);
const shortcut = {
  ...gesture,
  id: "keys",
  summary:
    "Ctrl+W\nSent as the US key position. Another remote keyboard layout can read it as a different letter.",
};
emit({ rdpAction: shortcut }, { revision: 7, taskId: "second" });
emit({ state: { ...desktop, revision: 8 } }, { revision: 8 });
emit({ rdpAction: { ...shortcut, status: "sent" } }, { revision: 7, taskId: null });
assert.equal(
  cards().at(-1)?.status,
  "sent",
  "a write can settle after its task and revision retire",
);
assert.equal(controlState().chat?.mode, "ask");
emit({ state: { ...desktop, revision: 7, mode: "yolo", sharing: true } }, { revision: 7 });
assert.equal(controlState().chat?.sharing, false);
for (let i = 0; i < 70; i++)
  emit({ rdpAction: { ...capture, id: String(i), summary: "x".repeat(8192) } }, { revision: 8 });
assert.ok(controlState().trimmed > 0 && controlState().bytes < 512 * 1024);
await control.close();
emit({ rdpAction: partial }, { revision: 7, taskId: null });
assert.deepEqual(cards(), []);
await control.open();
assert.equal(controlState().chat?.mode, "ask");
emit({ error: { code: "provider" } }, { taskId: null });
await control.endChat();
assert.ok(controlState().error, "the provider banner is still relevant on the same transport");
await control.navigate(8);
assert.equal(
  controlState().error,
  null,
  "closing before navigation also clears the cross-transport banner",
);

const exiting = createAssistant(
  {
    ...rdpApi,
    async exit() {
      await turn();
      throw { code: "stale" };
    },
  },
  () => undefined,
  () => true,
);
connect(exiting);
await exiting.navigate(7, true);
await exiting.show();
await exiting.open();
emit({ state: { ...desktop, mode: "yolo" } });
const leavingMode = exiting.exit();
await exiting.close();
await leavingMode;
assert.equal(
  exiting.store.getState().error,
  null,
  "a late Exit failure belongs to the closed chat",
);

const failedSsh = await startedDock({});
emit({ error: { code: "provider" } });
await failedSsh.close();
await failedSsh.navigate(7, true);
assert.equal(failedSsh.store.getState().error, null, "no SSH provider banner on RDP setup");

// React's server renderer reads Zustand's initial snapshot, not the live store.
const snapshot = runtime.store.getInitialState();
const fitDock = createAssistant(
  rdpApi,
  () => undefined,
  () => true,
);
const fitStrip = () => {
  Object.assign(snapshot, fitDock.store.getState());
  return renderToStaticMarkup(createElement(AssistantStatus, { leafId: 7, rdp: true }));
};
await fitDock.navigate(7, true);
const fixed = fitDock.rdpAttempt(7);
assert.equal(fitStrip(), "", "fixed desktop needs no early strip");
for (const eventFirst of [true, false]) {
  const attempt = fitDock.rdpAttempt(7);
  attempt.reserveFit();
  fixed.dispose();
  const reserved = fitStrip();
  assert.match(reserved, /RDP assistant/, "reserve the actual strip before measuring Fit to pane");
  assert.match(reserved, /inert=""/, "no focusable control while connecting");
  assert.match(reserved, /invisible/, "reserve space without offering an unbound assistant");
  await fitDock.navigate(null, true);
  assert.equal(fitStrip(), "", "no reservation behind a float");
  await fitDock.navigate(7, true);
  const reply = () => attempt.opened({ id: 9, binding: "desk" }, true);
  if (eventFirst) attempt.connected();
  else reply();
  assert.equal(fitDock.store.getState().eligible, false);
  assert.equal(fitStrip(), reserved, "neither half of the handshake changes layout");
  if (eventFirst) reply();
  else attempt.connected();
  assert.equal(
    fitStrip(),
    reserved.replace(' inert=""', "").replace(" invisible", ""),
    "binding reveals the same strip without changing its layout",
  );
  attempt.dispose();
  assert.equal(fitStrip(), "");
}
const cancelledFit = fitDock.rdpAttempt(7);
cancelledFit.reserveFit();
cancelledFit.dispose();
cancelledFit.connected();
cancelledFit.opened({ id: 9, binding: "late" }, true);
assert.equal(fitStrip(), "", "cancelled attempts cannot reclaim strip space");
const noBinding = fitDock.rdpAttempt(7);
noBinding.reserveFit();
noBinding.connected();
noBinding.opened({ id: 9, binding: null }, true);
assert.equal(fitStrip(), "", "no strip without a binding");
noBinding.dispose();
Object.assign(snapshot, runtime.store.getState());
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
Object.assign(snapshot, { ...screenState(), rdp: true, eligible: true, visible: true });
assert.match(panel(), /clipboard sharing pauses in both directions.*until End chat/is);
assert.match(panel(), /AI paste replaces the remote clipboard.*remote programs can read/is);
assert.match(
  panel(),
  /remote accepts normal sharing.*delayed Paste.*local clipboard.*Start RDP chat/is,
);
Object.assign(snapshot, { chat: desktop, task: { ...task, phase: "review" } });
assert.match(panel(), /Message for RDP assistant/);
assert.doesNotMatch(panel() + status(), /SSH|Include terminal|PNG|Auto|permission rules/);
for (const mode of ["read", "ask", "yolo"]) assert.ok(panel().includes(`value="${mode}"`));
assert.match(panel(), /aria-label="Mode".*<textarea/s);
assert.match(panel(), /Ask.*each action/s);
assert.match(status(), />Stop</, "Stop from native review without a job");
const badges = (leafId: number) => renderToStaticMarkup(createElement(RdpSharingBadge, { leafId }));
assert.equal(badges(7), "");
snapshot.clipboardPaused = true;
assert.match(badges(7), /aria-label="Local clipboard sharing paused until End chat"/);
assert.match(panel(), /Local clipboard sharing paused until End chat/);
assert.doesNotMatch(badges(7), /AI can see/);
snapshot.chat = { ...desktop, sharing: true };
assert.match(badges(7), /aria-label="AI can see this desktop"/);
assert.equal(badges(8), "");
snapshot.chat = { ...desktop, pendingMode: "yolo" };
assert.match(status(), /Exit YOLO/);
assert.doesNotMatch(badges(7), /YOLO/);
snapshot.chat = { ...desktop, mode: "yolo" };
assert.match(badges(7), /aria-label="YOLO/);
assert.doesNotMatch(badges(7), /AI can see/);
assert.match(panel(), /without.*prompt/i);
snapshot.chat = { ...desktop, mode: "yolo", sharing: true };
assert.match(badges(7), /AI can see/);
assert.match(badges(7), /YOLO/);
assert.equal(badges(8), "");
snapshot.history = [
  capture,
  shortcut,
  { ...gesture, summary: "<script>\u202e", status: "sent" as const },
  partial,
  pasteSent,
  withdrawn,
].map((rdpAction) => ({ rdpAction }));
assert.match(panel(), /Screenshot after 30 seconds/);
assert.match(panel(), /Ctrl[+]W\nSent as the US key position/);
assert.match(panel(), /&lt;script&gt;\\u202e/);
assert.match(panel(), /uncertain.*Type 300 characters.*Characters may arrive incorrectly/s);
assert.match(panel(), /#3 · Ask · <strong>Sent · effect not confirmed/);
assert.ok(panel().includes(pasteSent.summary));
assert.match(panel(), /#4 · Ask · <strong>Text not sent/);
assert.ok(panel().includes(withdrawn.summary));
assert.doesNotMatch(panel(), /<script>|replay/i);
snapshot.chat = { ...chat, sharing: true };
assert.equal(badges(7), "");
console.log(
  "Assistant: reservation, bounded streams, checkpoint, profile, recovery, disposal and static React controls passed",
);
