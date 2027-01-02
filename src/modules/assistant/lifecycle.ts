import { createStore } from "zustand/vanilla";
import { markDirty } from "@/lib/dirtySink";
import type { RdpInputEvent, RdpSession } from "@/modules/rdp/bridge";
import type {
  AssistantApi,
  Binding,
  Chat,
  Config,
  Configure,
  Drop,
  Event,
  ImageAction,
  Job,
  Mode,
  Preview,
  RdpBinding,
  Rule,
  Scope,
  SshBinding,
  Status,
  Task,
} from "./bridge";
import { errorMessage, messages } from "./composer";
import { append, discardPartial, type History } from "./history";

type Draft = { text: string; includeTerminal: boolean };
type Metadata = Pick<Job, "jobId" | "state" | "version" | "stop" | "exitCode" | "signal">;
type Recovery = Scope & { target: Chat["target"]; job: Metadata };
type State = Draft &
  History & {
    visible: boolean;
    config: Config | null;
    chat: Chat | null;
    recovery: Recovery | null;
    guardTarget: Chat["target"] | null;
    disposing: boolean;
    compact: boolean;
    collapsed: boolean;
    job: Metadata | null;
    pendingJobId: string | null;
    task: Task | null;
    taskId: string | null;
    images: Preview[];
    error: string | null;
    busy: string | null;
    sending: boolean;
    suspended: boolean;
    eligible: boolean;
    reservingFit: boolean;
    rdp: boolean;
    clipboardPaused: boolean;
  };
const empty = {
  chat: null,
  clipboardPaused: false,
  task: null,
  taskId: null,
  job: null,
  pendingJobId: null,
  text: "",
  includeTerminal: false,
  images: [],
  history: [],
  bytes: 0,
  trimmed: 0,
  sending: false,
  suspended: false,
  busy: null,
};
function scope({ chatId, revision }: Scope) {
  return { chatId, revision };
}
function metadata({ jobId, state, version, stop, exitCode, signal }: Job): Metadata {
  return { jobId, state, version, stop, exitCode, signal };
}
function recovery(status: Status | null): Recovery | null {
  return status?.job
    ? { ...scope(status), target: status.target, job: metadata(status.job) }
    : null;
}
export function assistantTitle(s: State) {
  return (s.chat ? s.chat.target.kind === "rdp" : s.rdp) ? "RDP assistant" : "SSH assistant";
}
export function inFlight(s: State) {
  return s.sending || (!!s.task && s.task.phase !== "done" && s.task.phase !== "cancelled");
}
export function canCompose(s: State) {
  return (
    !!s.chat &&
    s.visible &&
    !s.collapsed &&
    s.eligible &&
    !s.suspended &&
    s.chat.view === "active" &&
    !s.chat.pendingMode &&
    !s.busy &&
    !s.disposing &&
    !s.guardTarget &&
    !inFlight(s)
  );
}

export function createAssistant(
  api: AssistantApi,
  sshBinding: (leaf: number) => SshBinding | undefined,
  focused: () => boolean,
  overComposer: (drop: Drop) => boolean = () => false,
) {
  const store = createStore<State>(() => ({
    ...empty,
    config: null,
    recovery: null,
    visible: false,
    error: null,
    eligible: false,
    reservingFit: false,
    rdp: false,
    guardTarget: null,
    disposing: false,
    compact: false,
    collapsed: false,
  }));
  const { getState: get, setState: set } = store;
  let active: number | null = null;
  let owner: Binding | undefined;
  let epoch = 0,
    seq = -1,
    ordinal = 0;
  let reading: AbortController | undefined;
  let reserved: (Draft & { revision: number }) | undefined;
  let pauseRequested: string | null = null;
  let reviewingTask = false;
  let hover: "returning" | { x: number; y: number } | null = null;
  let channelRevision = 0;
  let statusRequest = 0;
  type Pane = { claim?: RdpBinding; clipboard: boolean; reservingFit?: boolean };
  const panes = new Map<number, Pane>();
  const selected = (rdp = get().rdp) =>
    active === null ? undefined : rdp ? panes.get(active)?.claim : sshBinding(active);
  const current = () => {
    if (!owner) return false;
    if (owner.kind === "rdp") return panes.get(owner.leafId)?.claim === owner;
    const live = sshBinding(owner.leafId);
    return (
      live?.binding === owner.binding &&
      live.sessionId === owner.sessionId &&
      live.shellId === owner.shellId &&
      live.leafId === owner.leafId
    );
  };
  const eligible = (rdp = get().rdp) =>
    owner
      ? owner.leafId === active && (owner.kind === "rdp") === rdp && current()
      : !!selected(rdp);
  const selection = (rdp = get().rdp) => ({
    eligible: eligible(rdp),
    reservingFit: rdp && active !== null && !!panes.get(active)?.reservingFit,
  });
  function rdpAttempt(leafId: number) {
    const pane: Pane = { clipboard: false };
    let connected = false;
    let reply: Pick<RdpSession, "id" | "binding"> | undefined;
    const changed = () => {
      if (owner?.kind === "rdp" && owner.leafId === leafId && !current()) void close();
      else if (active === leafId && get().rdp) set(selection());
    };
    panes.set(leafId, pane);
    changed();
    const publish = () => {
      if (!connected || !reply?.binding || panes.get(leafId) !== pane || pane.claim) return;
      pane.reservingFit = false;
      pane.claim = { kind: "rdp", leafId, sessionId: reply.id, binding: reply.binding };
      changed();
    };
    const dispose = () => {
      if (panes.get(leafId) !== pane) return;
      panes.delete(leafId);
      changed();
    };
    return {
      reserveFit() {
        if (panes.get(leafId) !== pane) return;
        pane.reservingFit = true;
        changed();
      },
      connected() {
        connected = true;
        publish();
      },
      opened(session: Pick<RdpSession, "id" | "binding">, clipboard: boolean) {
        if (!session.binding) return dispose();
        reply = session;
        pane.clipboard = clipboard;
        publish();
      },
      dispose,
    };
  }
  const fail = (error: unknown, invalid?: string) => set({ error: errorMessage(error, invalid) });
  function setupError(rdp: boolean) {
    const s = get();
    const fromRdp = s.chat ? s.chat.target.kind === "rdp" : s.rdp;
    if (fromRdp === rdp) return s.error;
    return s.error === messages.disconnected ||
      s.error === messages.provider ||
      s.error === messages.providerAuth
      ? null
      : s.error;
  }
  const reset = () => {
    epoch++;
    statusRequest++;
    seq = -1;
    ordinal = 0;
    pauseRequested = null;
    reviewingTask = false;
    hover = null;
    reserved = undefined;
    owner = undefined;
    reading?.abort();
    set({ ...empty, ...selection(), error: setupError(get().rdp) });
  };
  async function refresh(revoked = false) {
    const expected = get().pendingJobId;
    // Cancel and its checkpoint can both check the same call. Neither supersedes the other.
    const ticket = expected ? statusRequest : ++statusRequest;
    try {
      let status = await api.status();
      if (ticket !== statusRequest) return;
      const { chat, recovery: prior, job, pendingJobId, disposing } = get();
      if (expected && expected !== pendingJobId && expected !== job?.jobId) return;
      const owner = chat ?? prior;
      if (
        status &&
        owner &&
        (chat || disposing) &&
        (status.chatId !== owner.chatId || (chat && status.revision < chat.revision))
      )
        return;
      // After close, Rust returns the original control revision, not the last live view revision.
      if (disposing && !chat && prior && status?.job?.jobId !== prior.job.jobId) return;
      if (expected && status?.job?.jobId !== expected) {
        if (!status || status.job?.state === "running") return;
        if (revoked && pendingJobId === expected) set({ pendingJobId: null });
        return { ...status, job: null };
      }
      // A job can settle while status is in flight without changing the chat revision.
      const latest = job ?? prior?.job;
      if (
        status?.job &&
        status.chatId === owner?.chatId &&
        status.job.jobId === latest?.jobId &&
        status.job.version < latest.version
      )
        status = { ...status, job: { ...status.job, ...latest } };
      if (!chat) set({ recovery: recovery(status) });
      else if (status?.job) set({ job: metadata(status.job), pendingJobId: null });
      return status;
    } catch (error) {
      if (ticket === statusRequest) fail(error);
    }
  }
  async function close() {
    const { chat, job } = get();
    // Keep the pane indicators and Stop until Rust confirms the chat is gone.
    if (chat?.target.kind === "rdp" && current()) {
      if (get().busy === "Closing chat") return;
      const token = epoch;
      set({ busy: "Closing chat" });
      try {
        await api.close(chat.chatId);
        if (token === epoch) reset();
      } catch (error) {
        if (token === epoch) set({ busy: null, error: errorMessage(error) });
      }
      return;
    }
    if (chat && job?.state === "running")
      set({ recovery: { ...scope(chat), target: chat.target, job } });
    reset();
    if (!chat) return;
    try {
      await api.close(chat.chatId);
    } catch (error) {
      fail(error);
    }
    await refresh();
  }
  async function run(
    name: string,
    action: (valid: () => boolean) => Promise<void>,
    invalid?: string,
  ) {
    if (get().busy || get().disposing) return;
    const token = epoch;
    const valid = () => epoch === token;
    set({ busy: name, error: null });
    try {
      await action(valid);
    } catch (error) {
      if (!valid()) return;
      fail(error, invalid);
      if (
        typeof error === "object" &&
        error &&
        "code" in error &&
        (error.code === "policy" || error.code === "disconnected")
      ) {
        if (error.code === "policy") set({ config: null });
        await close();
      }
    } finally {
      if (valid() && get().busy === name) set({ busy: null });
    }
  }
  async function show() {
    set({ visible: true, eligible: eligible() });
    if (get().chat) return;
    await run("Loading setup", async (valid) => {
      const config = await api.config();
      if (!valid()) return;
      set({ config });
      if (get().recovery?.job.state === "running") await refresh();
    });
  }
  async function providerChanged(previousGeneration: string | null) {
    const { config, chat, job, busy } = get();
    // A notice can overtake a setup reply, but cannot replace a newer bound chat.
    if (config?.generation && config.generation !== previousGeneration && (owner || !busy)) return;
    // Rust has already revoked the chat. Keep Stop available while reloading its control.
    if (chat && job?.state === "running")
      set({ recovery: { ...scope(chat), target: chat.target, job } });
    reset();
    const token = epoch;
    set({
      config: null,
      busy: "Loading setup",
      error: "Assistant provider changed. Review setup before starting a new chat.",
    });
    const control = refresh();
    try {
      const current = await api.config();
      if (epoch === token) set({ config: current });
    } catch (error) {
      if (epoch === token) fail(error);
    } finally {
      if (epoch === token) set({ busy: null });
    }
    await control;
  }
  async function configure(action: Configure["action"]) {
    const { config, chat, busy } = get();
    if (!config || busy || get().disposing) return;
    if (chat) await close();
    if (get().config !== config || get().chat) return;
    await run("Review setup", async (valid) => {
      const result = await api.configure({
        expectedGeneration: config.generation,
        action,
        provider: action === "save" ? config.provider : null,
      });
      if (!valid()) return;
      if (action !== "initialize") markDirty([{ kind: "assistant", id: "provider" }]);
      set({ config: result });
    });
  }
  async function open() {
    const { config, chat, busy } = get();
    const binding = selected();
    const onScreen = () =>
      get().visible && !get().collapsed && (binding?.kind !== "rdp" || focused());
    if (
      !binding ||
      chat ||
      busy ||
      !onScreen() ||
      get().disposing ||
      config?.state !== "ready" ||
      !config.generation
    )
      return;
    owner = binding;
    const generation = config.generation;
    await run("Opening chat", async (valid) => {
      try {
        // A closed chat has no event channel. Recheck its job on Start, not on a timer.
        if (get().recovery?.job.state === "running") {
          const status = await refresh();
          if (!valid()) return;
          if (
            status === undefined ||
            status?.job?.state === "running" ||
            !eligible() ||
            !onScreen()
          ) {
            owner = undefined;
            if (status?.job?.state === "running")
              set({
                error:
                  "The previous job is still running. Wait for it to finish before starting another chat.",
              });
            return;
          }
        }
        // Native suspension or revocation can overtake the Open reply.
        let early: Event | undefined;
        const result = await api.open({ ...binding, generation }, (event) => {
          if (!valid()) return;
          if (get().chat) receive(event);
          else if ("state" in event.data || "error" in event.data) early = event;
        });
        if (
          !valid() ||
          !eligible() ||
          !onScreen() ||
          result.target.kind !== binding.kind ||
          result.target.leafId !== binding.leafId
        ) {
          if (valid()) reset();
          await api.close(result.chatId);
          return;
        }
        statusRequest++;
        channelRevision = result.revision;
        set({
          chat: result,
          recovery: null,
          suspended: result.view !== "active",
          clipboardPaused: binding.kind === "rdp" && !!panes.get(binding.leafId)?.clipboard,
        });
        if (early) receive(early);
      } catch (error) {
        if (valid()) owner = undefined;
        throw error;
      }
    });
  }
  function update(chat: Chat) {
    const old = get().chat;
    if (
      !old ||
      old.chatId !== chat.chatId ||
      old.target.kind !== chat.target.kind ||
      old.target.leafId !== chat.target.leafId ||
      old.revision > chat.revision ||
      old.nextSend > chat.nextSend
    )
      return;
    if (chat.view === "control") {
      void close();
      return;
    }
    if (chat.target.kind === "rdp" && chat.pendingMode === "yolo") hover = "returning";
    set({ chat, suspended: get().suspended || chat.view !== "active" });
  }
  let viewEpoch = 0;
  async function suspend() {
    viewEpoch++;
    const { chat, suspended } = get();
    if (!chat && owner) {
      reset();
      return;
    }
    if (!chat || !owner || suspended) return;
    set({ suspended: true });
    reading?.abort();
    const token = epoch;
    try {
      const result = await api.view({ ...scope(chat), ...owner, action: "suspend" });
      if (epoch === token && current()) update(result);
    } catch (error) {
      if (epoch !== token) return;
      const status = await refresh();
      if (epoch !== token || (status?.chatId === chat.chatId && get().chat?.view === "suspended"))
        return;
      fail(error);
      await close();
    }
  }
  async function navigate(leaf: number | null, rdp = false) {
    active = leaf;
    set({ rdp, ...selection(rdp), error: get().chat ? get().error : setupError(rdp) });
    if (!owner) return;
    if (!current() || (!get().chat && !eligible())) await close();
    else if (!eligible()) await suspend();
  }
  async function resume() {
    const { chat, suspended } = get();
    if (
      !chat ||
      !suspended ||
      !eligible() ||
      !owner ||
      !focused() ||
      !get().visible ||
      get().collapsed
    )
      return;
    const binding = owner;
    const token = viewEpoch;
    await run("Restoring view", async (valid) => {
      const result = await api.view({ ...scope(chat), ...binding, action: "resume" });
      if (!valid() || !current()) return;
      update(result);
      if (get().chat !== result || result.view !== "active") return;
      set({ suspended: false });
      if (
        token !== viewEpoch ||
        !eligible() ||
        !get().visible ||
        get().collapsed ||
        (binding.kind === "rdp" && !focused())
      )
        await suspend();
    });
  }
  function hide() {
    set({ visible: false });
    void suspend();
  }
  function recordJob(job: Job) {
    const s = get();
    const prior = s.history.find((c) => "job" in c && c.job.jobId === job.jobId);
    if (prior && "job" in prior && prior.job.version >= job.version) return;
    if (s.job?.jobId === job.jobId && s.job.version > job.version) return;
    const current = s.pendingJobId ?? (s.job?.state === "running" ? s.job.jobId : null);
    if (current && current !== job.jobId) return;
    set({ ...append(s, { job }), job: metadata(job), pendingJobId: null });
  }
  function receive(event: Event) {
    const s = get(),
      { data, taskId } = event;
    if (!s.chat || event.chatId !== s.chat.chatId || event.seq <= seq) return;
    // A write can settle under another task or after a mode reply. It grants no authority.
    if ("rdpAction" in data) {
      if (s.chat.target.kind !== "rdp") return;
      seq = event.seq;
      set(append(s, data));
      return;
    }
    if (event.revision < channelRevision) return;
    seq = event.seq;
    channelRevision = event.revision;
    // A command reply can overtake ordered checkpoint events, but cannot restore older authority.
    const settlement =
      "task" in data &&
      ["paused", "done", "cancelled"].includes(data.task.phase) &&
      event.revision >= (reserved?.revision ?? 0);
    const knownJob =
      "job" in data && (data.job.jobId === s.job?.jobId || data.job.jobId === s.pendingJobId);
    if (event.revision < s.chat.revision && !settlement && !knownJob) return;
    if ("state" in data) {
      update(data.state);
      return;
    }
    if ("error" in data && (data.error.code === "disconnected" || data.error.code === "policy")) {
      fail(data.error);
      if (data.error.code === "policy") set({ config: null });
      void close();
      return;
    }
    if (event.revision > s.chat.revision) return;
    if ("drop" in data) {
      if (s.chat.target.kind !== "rdp" && overComposer(data.drop))
        void images({ drop: { offer: data.drop.offer } });
      return;
    }
    if ("error" in data) {
      if (!taskId || taskId === s.taskId || reserved) fail(data.error);
      return;
    }
    if (knownJob) {
      recordJob(data.job);
      return;
    }
    if (!taskId) return;
    if ("task" in data && reserved && taskId !== s.taskId) {
      const draft = reserved;
      // Rust starts every Send in review, but an existing screen grant skips the window.
      reviewingTask =
        s.chat.target.kind === "rdp" && data.task.phase === "review" && !s.chat.sharing;
      if (reviewingTask) hover = "returning";
      reserved = undefined;
      ordinal = 0;
      // Rust rejects Send over a live job. An admitted task cannot inherit a pending call.
      set({
        ...append(s, { user: draft.text }),
        taskId,
        task: data.task,
        sending: false,
        pendingJobId: null,
      });
      return;
    }
    if (taskId !== s.taskId || !inFlight(s) || reserved) return;
    if ("task" in data) {
      reviewingTask = s.chat.target.kind === "rdp" && data.task.phase === "review";
      if (reviewingTask) hover = "returning";
      if (data.task.phase === "paused") pauseRequested = null;
      const interrupted =
        s.task?.phase === "stream" &&
        (data.task.phase === "paused" || data.task.phase === "cancelled");
      set({ task: data.task, ...(interrupted ? discardPartial(s) : {}) });
      if (settlement && s.pendingJobId && !s.disposing) void refresh(true);
    } else if ("job" in data) recordJob(data.job);
    else if ("call" in data) {
      if (data.call.ordinal < ordinal) return;
      ordinal = data.call.ordinal;
      const id = data.call.jobId;
      // The authorized call precedes commitment. Only status or a job event proves it ran.
      if (id && id !== s.job?.jobId && id !== s.pendingJobId) {
        if (!s.disposing) statusRequest++;
        set({ ...append(s, data), pendingJobId: id, job: null });
      } else set(append(s, data));
    } else if (!s.suspended && s.task?.phase !== "paused") set(append(s, data));
  }
  function edit(draft: Partial<Draft>) {
    set(draft);
  }
  async function images(source: ImageAction | ((signal: AbortSignal) => Promise<ImageAction>)) {
    const s = get(),
      chat = s.chat;
    if (chat?.target.kind === "rdp") return;
    if (!chat || !canCompose(s) || !eligible()) {
      fail({ code: "busy" });
      return;
    }
    await run(
      "Preparing images",
      async (valid) => {
        const controller = new AbortController();
        reading = controller;
        try {
          const action = typeof source === "function" ? await source(controller.signal) : source;
          if (!valid() || !eligible() || get().suspended || get().chat?.revision !== chat.revision)
            return;
          const result = await api.images({ ...scope(chat), action });
          if (!valid()) return;
          if (get().chat?.revision !== chat.revision) {
            fail({ code: "stale" });
            await close();
            return;
          }
          set({ images: result });
        } finally {
          if (reading === controller) reading = undefined;
        }
      },
      "Could not attach the image. Use a static PNG or JPEG, or try the attachment button.",
    );
  }
  async function send() {
    const s = get(),
      chat = s.chat;
    if (!chat || !canCompose(s) || !eligible() || !focused() || !s.text.trim()) return;
    const rdp = chat.target.kind === "rdp";
    const draft = { text: s.text, includeTerminal: !rdp && s.includeTerminal };
    reserved = { ...draft, revision: chat.revision };
    set({ sending: true });
    await run("Sending", async (valid) => {
      try {
        await api.send({
          ...scope(chat),
          sendSeq: chat.nextSend,
          ...draft,
          imageIds: rdp ? [] : s.images.map((i) => i.id),
        });
        if (valid()) set({ text: "", includeTerminal: false, images: [] });
      } catch (error) {
        if (valid() && reserved) {
          reserved = undefined;
          set({ sending: false });
        }
        throw error;
      }
    });
  }
  function ownsRdp(leafId: number, sessionId: number) {
    return owner?.kind === "rdp" && owner.leafId === leafId && owner.sessionId === sessionId;
  }
  function allowHover(leafId: number, sessionId: number, x: number, y: number) {
    if (!ownsRdp(leafId, sessionId)) return true;
    const s = get();
    if (
      (s.sending && !s.chat?.sharing) ||
      reviewingTask ||
      s.chat?.pendingMode === "yolo" ||
      s.busy === "Review permissions" ||
      !focused()
    ) {
      hover = "returning";
      return false;
    }
    // Ignore the exposed button position and up to 7 CSS px of drift, not a timed input blackout.
    if (hover === "returning") hover = { x, y };
    if (hover && Math.max(Math.abs(x - hover.x), Math.abs(y - hover.y)) < 8) return false;
    hover = null;
    return true;
  }
  function manualInput(leafId: number, sessionId: number, kind: RdpInputEvent["kind"]) {
    if (kind === "releaseAll" || !ownsRdp(leafId, sessionId)) return;
    hover = null;
    const s = get();
    if (
      !s.chat ||
      !s.taskId ||
      pauseRequested === s.taskId ||
      !inFlight(s) ||
      s.sending ||
      s.task?.phase === "paused"
    )
      return;
    pauseRequested = s.taskId;
    // Rust also pauses at manual input admission, even if this races a revision or the queue is full.
    void api.task({ ...scope(s.chat), taskId: s.taskId, action: "pause" }).catch(() => {});
  }
  async function task(action: "pause" | "continue" | "cancel") {
    const s = get(),
      { chat, taskId } = s;
    if (!chat || !taskId || !inFlight(s) || reserved || s.disposing) return;
    if (
      action === "continue" &&
      (!eligible() || !focused() || s.suspended || s.task?.phase !== "paused")
    )
      return;
    const input = { ...scope(chat), taskId, action };
    if (action === "cancel") {
      try {
        await api.task(input);
      } catch (error) {
        fail(error);
        return refresh();
      }
    } else
      await run(action === "pause" ? "Pausing" : "Review Continue", async (valid) => {
        // Continue can return before its review phase reaches the channel.
        const resuming = action === "continue" && chat.target.kind === "rdp";
        if (resuming) reviewingTask = true;
        try {
          await api.task(input);
        } catch (error) {
          if (valid() && resuming && get().task === s.task) reviewingTask = false;
          throw error;
        }
      });
    if (
      action !== "continue" &&
      get().chat?.chatId === chat.chatId &&
      (!s.pendingJobId || get().pendingJobId === s.pendingJobId)
    )
      return refresh(action === "cancel");
  }
  async function change(value: { mode: Mode } | { rules: Rule[] }) {
    const { chat, suspended } = get();
    if (!chat || !eligible() || suspended) return;
    if (chat.target.kind === "rdp" && ("rules" in value || value.mode === "auto")) return;
    await run(
      "Review permissions",
      async (valid) => {
        if (chat.target.kind === "rdp" && "mode" in value && value.mode === "yolo")
          hover = "returning";
        const result =
          "mode" in value
            ? await api.mode({ ...scope(chat), ...value })
            : await api.rules({ ...scope(chat), ...value });
        if (valid()) update(result);
      },
      chat.target.kind === "rdp"
        ? "Could not change the mode for this desktop."
        : "mode" in value && value.mode === "auto"
          ? "Auto needs an effective Allow. Check Manage permission rules for blocks and Ask exceptions."
          : "Invalid permissions. Check the rule paths, arguments and expansion limits.",
    );
  }
  async function exit() {
    const chat = get().chat;
    if (chat) {
      await api.exit(chat.chatId).catch((error) => {
        if (get().chat?.chatId === chat.chatId) fail(error);
      });
      if (get().chat?.chatId === chat.chatId) await refresh();
    }
  }
  async function endSharing() {
    const chat = get().chat;
    if (chat)
      await api.endSharing(chat.chatId).catch((error) => {
        if (get().chat?.chatId === chat.chatId) fail(error);
      });
    if (chat && get().chat?.chatId !== chat.chatId) return;
    return refresh();
  }
  async function stop() {
    const { pendingJobId, chat, taskId } = get();
    if (!pendingJobId) return jobAction("stop");
    const status = await refresh();
    if (get().chat?.chatId !== chat?.chatId) return;
    if (status?.job?.jobId === pendingJobId) return jobAction("stop", status);
    if (get().pendingJobId === pendingJobId) {
      if (!status || get().taskId !== taskId) return fail({ code: "unknownJob" });
      // Stop may win the race with channel creation. Cancel the permit, then check for a commit.
      const final = await task("cancel");
      if (get().chat?.chatId !== chat?.chatId) return;
      if (final?.job?.jobId === pendingJobId) return jobAction("stop", final);
      if (get().pendingJobId === pendingJobId) fail({ code: "unknownJob" });
    }
    if (get().job?.jobId === pendingJobId) return jobAction("stop");
  }
  async function jobAction(action: "stop" | "read", status?: Status | null) {
    const s = get();
    const chat = status ?? s.chat ?? s.recovery,
      job = status?.job ?? s.job ?? s.recovery?.job;
    if (
      !chat ||
      !job ||
      (action === "stop" && (job.state !== "running" || job.stop === "requested"))
    )
      return;
    try {
      const result = await api.job({ ...scope(chat), jobId: job.jobId, action });
      if (result.jobId !== job.jobId) return;
      const latest = get();
      if (latest.chat?.chatId === chat.chatId && latest.job?.jobId === result.jobId) {
        // Stop returns control metadata only, even when the command has already exited.
        if (action === "read" && latest.chat.revision === chat.revision) recordJob(result);
        else if (latest.job.version < result.version) set({ job: metadata(result) });
      } else if (
        latest.recovery?.chatId === chat.chatId &&
        latest.recovery.job.jobId === result.jobId &&
        latest.recovery.job.version < result.version
      )
        set({ recovery: { ...latest.recovery, job: metadata(result) } });
      if (action === "stop" && latest.recovery?.job.jobId === result.jobId) await refresh();
    } catch (error) {
      fail(error);
      await refresh();
    }
  }
  let pending: (() => void) | undefined;
  function owns(leafId: number) {
    return owner?.leafId === leafId;
  }
  function guard(leaves: number[] | null, dispose: () => void) {
    const s = get();
    if (pending || s.disposing) return;
    const chat = s.chat ?? (s.recovery?.job.state === "running" ? s.recovery : null);
    if (!chat || (leaves && !leaves.includes(chat.target.leafId))) {
      dispose();
      return;
    }
    pending = dispose;
    set({ guardTarget: chat.target });
  }
  function endChat() {
    const s = get();
    if (s.disposing || s.guardTarget || !s.chat) return;
    if (!s.pendingJobId && s.job?.state !== "running" && !inFlight(s)) return close();
    guard(null, () => {});
  }
  async function decide(confirm: boolean) {
    const dispose = pending;
    if (!dispose) return;
    pending = undefined;
    set({ guardTarget: null, disposing: confirm });
    if (!confirm) return;
    try {
      // Revoke dispatch first. A short command may not have published its ID yet.
      const status = await endSharing();
      if ((status?.job ?? get().job ?? get().recovery?.job)?.state === "running")
        await jobAction("stop", status?.job ? status : null);
      await close();
      dispose();
    } finally {
      set({ disposing: false });
    }
  }
  return {
    store,
    show,
    hide,
    open,
    close,
    configure,
    providerChanged,
    refresh,
    navigate,
    rdpAttempt,
    manualInput,
    allowHover,
    holdsClipboard: ownsRdp,
    suspend,
    resume,
    edit,
    images,
    send,
    task,
    change,
    exit,
    endSharing,
    stop,
    endChat,
    read: () => jobAction("read"),
    owns,
    guard,
    decide,
  };
}
