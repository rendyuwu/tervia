import { Channel, invoke } from "@tauri-apps/api/core";

type Claim = { sessionId: number; leafId: number; binding: string };
export type SshBinding = Claim & { kind?: never; shellId: number };
export type RdpBinding = Claim & { kind: "rdp" };
export type Binding = SshBinding | RdpBinding;
export type Scope = { chatId: string; revision: number };
export type Provider = {
  protocol: "openai" | "anthropic";
  baseUrl: string;
  model: string;
  auth: "key" | "localNone";
  effort: null | "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max";
};
export type Config = {
  provider: Provider | null;
  generation: string | null;
  state: "setup" | "disabled" | "ready" | "locked";
};
export type Rule = {
  id: string;
  effect: "block" | "askAuto" | "allowAuto";
  program: string;
  args: string[][];
  cwd: string;
};
type RdpMode = "read" | "ask" | "yolo";
export type Mode = RdpMode | "auto";
export type RdpAction = {
  id: string;
  ordinal: number;
  mode: RdpMode;
  summary: string;
  status: "captured" | "committed" | "sent" | "notSent" | "uncertain";
};
export type Target = {
  kind?: "rdp";
  host: string;
  port: number;
  user: string;
  fingerprint: string;
  leafId: number;
};
export type Chat = Scope & {
  target: Target;
  base: "read" | "ask";
  mode: Mode;
  rules: Rule[];
  view: "active" | "suspended" | "control";
  nextSend: number;
  sharing: boolean;
  pendingMode: Mode | null;
};
export type Stream = { head: string; tail: string; truncated: boolean };
export type Job = {
  jobId: string;
  version: number;
  state: "running" | "exited" | "signalled" | "failed" | "unknown";
  stdout: Stream;
  stderr: Stream;
  exitCode: number | null;
  signal: string | null;
  cwd: string | null;
  stop: "none" | "requested" | "confirmed" | "unconfirmed";
  withheld: boolean;
};
export type Call = {
  callId: string;
  ordinal: number;
  jobId: string | null;
  command: string;
  cwd: string | null;
  decision: "pending" | "once" | "rule" | "yolo" | "denied";
  ruleIds: string[];
  reason: string;
};
export type Task = {
  phase: "review" | "stream" | "wait" | "paused" | "done" | "cancelled";
  reason: string;
  usage: {
    input: number | null;
    output: number | null;
    cacheRead: number | null;
    cacheWrite: number | null;
  } | null;
  omitted: number;
};
export type AssistantError = {
  code:
    | "invalid"
    | "forbidden"
    | "unconfigured"
    | "secret"
    | "policy"
    | "stale"
    | "busy"
    | "denied"
    | "disconnected"
    | "capacity"
    | "exec"
    | "unknownJob"
    | "provider"
    | "providerAuth"
    | "protocol"
    | "limit"
    | "cancelled";
};
export type Drop = { offer: string; x: number; y: number };
export type Event = Scope & {
  seq: number;
  taskId: string | null;
  data:
    | { state: Chat }
    | { text: string }
    | { job: Job }
    | { suggest: string }
    | { error: AssistantError }
    | { call: Call }
    | { rdpAction: RdpAction }
    | { task: Task }
    | { drop: Drop };
};
export type ImageAction =
  | "pick"
  | { paste: { base64: string[] } }
  | { drop: { offer: string } }
  | { remove: { id: string } };
export type Preview = { id: string; thumbnailPng64: string };
export type Status = Scope & { target: Target; job: Job | null };
export type Configure = {
  expectedGeneration: string | null;
  action: "initialize" | "save" | "forget";
  provider: Provider | null;
};

export const bridge = {
  config: () => invoke<Config>("assistant_config", { input: {} }),
  configure: (input: Configure) => invoke<Config>("assistant_configure", { input }),
  open: (input: Binding & { generation: string }, receive: (event: Event) => void) =>
    invoke<Chat>("assistant_open", { input, onEvent: new Channel<Event>(receive) }),
  view: (input: Scope & Binding & { action: "suspend" | "resume" }) =>
    invoke<Chat>("assistant_view", { input }),
  mode: (input: Scope & { mode: Mode }) => invoke<Chat>("assistant_mode", { input }),
  rules: (input: Scope & { rules: Rule[] }) => invoke<Chat>("assistant_rules", { input }),
  exit: (chatId: string) => invoke<void>("assistant_exit", { input: { chatId } }),
  images: (input: Scope & { action: ImageAction }) =>
    invoke<Preview[]>("assistant_images", { input }),
  send: (
    input: Scope & { sendSeq: number; text: string; includeTerminal: boolean; imageIds: string[] },
  ) => invoke<void>("assistant_send", { input }),
  task: (input: Scope & { taskId: string; action: "pause" | "continue" | "cancel" }) =>
    invoke<void>("assistant_task", { input }),
  endSharing: (chatId: string) => invoke<void>("assistant_end_sharing", { input: { chatId } }),
  job: (input: Scope & { jobId: string; action: "read" | "stop" }) =>
    invoke<Job>("assistant_job", { input }),
  close: (chatId: string) => invoke<void>("assistant_close", { input: { chatId } }),
  status: () => invoke<Status | null>("assistant_status", { input: {} }),
};
export type AssistantApi = typeof bridge;
