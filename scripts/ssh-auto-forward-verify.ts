import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { mock } from "node:test";
import { HOSTS_KEY, HOSTS_STORE_PATH, type SshHost } from "@/modules/hosts/types";
import type { SshForwardHandle } from "@/modules/ssh/bridge";
import type { Session } from "@/modules/terminal/lib/sessionState";
import { sshLocalForwardLabel } from "@/modules/terminal/lib/sshUrlForwards";
import { stripComments } from "./lib/source";

// Drive the real Tauri Channel handlers and terminal lifecycle with fake IPC and DOM.
const leafId = 1;
const host: SshHost = {
  id: "fixture",
  host: "fixture.invalid",
  name: "Fixture",
  protocol: "ssh",
  port: 22,
  lastFingerprint: "fixture-fingerprint",
  credential: {
    kind: "inline",
    hostId: "fixture",
    user: "fixture",
    authMode: "agent",
    hasPassword: false,
    hasPrivateKey: false,
    hasKeyPassphrase: false,
  },
};
const callbacks = new Map<number, (payload: unknown) => void>();
const channels: { id: number; index: number }[] = [];
type Open = {
  id: number;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  resolve: (handle: SshForwardHandle) => void;
  reject: (error: unknown) => void;
};
const opens: Open[] = [];
const closed: { id: number; boundPort: number; generation: number }[] = [];
const bytes: string[] = [];
const replay: string[] = [];
let nextCallback = 0;
let sessionId = 0;
let holdShell = false;
let shellOpen: { finish: () => void; reject: (error: unknown) => void } | undefined;

const send = (message: unknown, channel = channels.at(-1)!) =>
  callbacks.get(channel.id)!({ index: channel.index++, message });
const data = (url: string, channel?: (typeof channels)[number]) =>
  send({ type: "data", data: Buffer.from(`${url}\r\n`).toString("base64") }, channel);
const signal = () => send({ type: "signal", name: "TERM", coreDumped: false });

async function invoke(cmd: string, args: Record<string, unknown> = {}): Promise<unknown> {
  switch (cmd) {
    case "plugin:path|resolve_directory":
      return "/test";
    case "fs_read_file": {
      if (args.path !== `/test/${HOSTS_STORE_PATH}`) throw new Error("No such file or directory");
      const content = JSON.stringify({ [HOSTS_KEY]: [host] });
      return { kind: "text", content, size: content.length };
    }
    case "plugin:event|listen":
      return ++nextCallback;
    case "plugin:event|emit":
    case "plugin:event|unlisten":
    case "fs_write_file":
    case "ssh_close":
    case "ssh_shell_resize":
    case "ssh_shell_close":
      return;
    case "secrets_get_all":
      return (args.accounts as unknown[]).map(() => null);
    case "ssh_open":
      return { id: ++sessionId, fingerprint: host.lastFingerprint };
    case "ssh_shell_open": {
      const id = channels.length + 1;
      channels.push({ id: (args.onEvent as { id: number }).id, index: 0 });
      const reply = { shellId: id, binding: `shell-${id}` };
      if (!holdShell) return reply;
      return new Promise<typeof reply>((resolve, reject) => {
        shellOpen = { finish: () => resolve(reply), reject };
      });
    }
    case "ssh_forward_open":
      return new Promise<SshForwardHandle>((resolve, reject) => {
        opens.push({ ...(args as Omit<Open, "resolve" | "reject">), resolve, reject });
      });
    case "ssh_forward_close":
      closed.push(args as (typeof closed)[number]);
      return true;
    default:
      throw new Error(`unexpected IPC ${cmd}`);
  }
}

Object.assign(globalThis, {
  window: {
    __terviaRefitBound: true,
    __terviaCanvasOpacityBound: true,
    __TAURI_INTERNALS__: {
      metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main" } },
      invoke,
      transformCallback: (cb: (payload: unknown) => void) => {
        callbacks.set(++nextCallback, cb);
        return nextCallback;
      },
      unregisterCallback: (id: number) => callbacks.delete(id),
    },
  },
  ResizeObserver: class {
    observe() {}
    disconnect() {}
  },
  localStorage: { getItem: () => "0" },
});

// xterm's Node entry exposes its constructor through CommonJS.
const require = createRequire(import.meta.url);
const { attachSession, detachSession, disposeSession } =
  require("../src/modules/terminal/lib/session-lifecycle") as typeof import("../src/modules/terminal/lib/session-lifecycle");
const { disconnectSsh, retrySsh } =
  require("../src/modules/terminal/lib/ssh-session") as typeof import("../src/modules/terminal/lib/ssh-session");
const { sessions } =
  require("../src/modules/terminal/lib/sessionState") as typeof import("../src/modules/terminal/lib/sessionState");
const { sshForwardUrls } =
  require("../src/modules/terminal/lib/sshForwardUrls") as typeof import("../src/modules/terminal/lib/sshForwardUrls");
const s = {
  leafId,
  hostId: host.id,
  disposed: false,
  sshUserClose: false,
  sshUrlForwards: null,
  ptySpawnEpoch: 0,
  sshReconnectAttempts: 0,
  term: {
    cols: 55,
    rows: 24,
    options: {},
    element: {},
    reset() {},
    dispose() {},
    write(chunk: string | Uint8Array, done?: () => void) {
      bytes.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString());
      done?.();
    },
  },
  pendingInput: [],
  cleanups: [],
  lastCwd: null,
  lastDetectedUrl: null,
  pendingExit: null,
  noDataTimer: null,
  sshReconnectTimer: null,
  firstByteEpoch: 0,
} as unknown as Session;
const container = { appendChild() {} } as unknown as HTMLDivElement;
const attach = () =>
  attachSession(leafId, container, { onDetectedLocalUrl: (url) => replay.push(url) });
const tick = () => new Promise<void>((resolve) => setImmediate(resolve));
const live = () => sshForwardUrls.getState().urls.get(leafId);
const status = () => s.sshStatus;
const printed = "http://localhost:18181/proof.txt?mode=fixture#sample";
const local = "http://127.0.0.1:39001/proof.txt?mode=fixture#sample";
const older = "http://localhost:18183/old";
const newer = "http://localhost:18184/new";
const failed = "http://localhost:18182/failure";
const resolve = async (open: Open, boundPort: number, generation: number) => {
  open.resolve({ boundPort, generation });
  await tick();
};
const opening = async () => {
  holdShell = true;
  const previous = channels.length;
  const settled = retrySsh(s);
  await tick();
  assert.equal(channels.length, previous + 1, "retry reaches the held shell open");
  assert.ok(shellOpen);
  return { settled, ...shellOpen };
};

mock.timers.enable({ apis: ["setTimeout"] });
sessions.set(leafId, s);
try {
  attach();
  await tick();
  assert.equal(s.sshStatus.kind, "connected");
  assert.deepEqual(s.sshBinding, { sessionId: 1, shellId: 1, leafId, binding: "shell-1" });
  assert.ok(!("binding" in s.sshStatus));
  bytes.length = 0;
  data(printed);
  data(printed);
  assert.equal(opens.length, 1, "repeat output shares one pending bind");
  const { id, localPort, remoteHost, remotePort } = opens[0];
  assert.deepEqual([id, localPort, remoteHost, remotePort], [1, 0, "127.0.0.1", 18181]);
  assert.equal(live(), undefined, "no browser URL before a local bind");
  await resolve(opens[0], 39001, 1);
  assert.equal(live()?.url, local);
  assert.equal(
    sshLocalForwardLabel(local),
    `Open local forward ${local} in your browser (remote service not verified)`,
  );
  assert.deepEqual(
    bytes,
    [`${printed}\r\n`, `${printed}\r\n`],
    "success writes only incoming bytes",
  );

  const firstAction = live();
  detachSession(leafId);
  attach();
  assert.equal(live(), firstAction, "a live reattach preserves action identity");
  detachSession(leafId);
  data("http://localhost:18181/detached");
  await tick();
  attach();
  assert.equal(live()?.url, "http://127.0.0.1:39001/detached");
  assert.deepEqual(replay, [], "reattach never replays the unrewritten SSH URL");
  assert.equal(opens.length, 1, "another path on the same port shares the listener");

  bytes.length = 0;
  data(failed);
  data(failed);
  assert.equal(opens.length, 2);
  opens[1].reject("fixture bind failure");
  await tick();
  assert.deepEqual(bytes, [`${failed}\r\n`, `${failed}\r\n`], "failure writes only incoming bytes");
  data(failed);
  assert.equal(opens.length, 3, "the identical failed bind retries");
  const oldChannel = channels.at(-1)!;
  signal();
  assert.equal(live(), undefined, "park clears the action synchronously");
  assert.equal(s.pty, null);

  const reconnect = await opening();
  data(older);
  data(printed);
  assert.equal(opens.length, 3, "no bind until this shell claim is live");
  reconnect.finish();
  await reconnect.settled;
  assert.deepEqual(
    opens.slice(3).map((o) => o.remotePort),
    [18181],
    "bind the latest one-shot announcement before shell open returned",
  );
  await resolve(opens[3], 39001, 3);
  const secondAction = live();
  assert.equal(secondAction?.url, local);
  assert.notEqual(secondAction, firstAction, "a reused port gets a fresh action identity");
  data(newer, oldChannel);
  await resolve(opens[2], 39002, 2);
  assert.equal(opens.length, 4, "stale channel cannot bind");
  assert.equal(live(), secondAction, "late close cannot clear the newer publication");
  assert.deepEqual(closed, [
    { id: 1, boundPort: 39001, generation: 1 },
    { id: 1, boundPort: 39002, generation: 2 },
  ]);

  data(older);
  data(newer);
  await resolve(opens[5], 39004, 5);
  assert.equal(live()?.url, "http://127.0.0.1:39004/new");
  await resolve(opens[4], 39003, 4);
  assert.equal(live()?.url, "http://127.0.0.1:39004/new", "late earlier bind cannot win");
  data(printed);
  await tick();
  assert.equal(live()?.url, local);
  data("http://localhost:18186/pending");
  data(printed);
  await resolve(opens[6], 39006, 6);
  assert.equal(live()?.url, local, "repeating the published URL supersedes a pending announcement");

  signal();
  const canceled = await opening();
  const signaledCount = channels.length;
  data(printed);
  signal();
  mock.timers.tick(1_000);
  await tick();
  assert.equal(channels.length, signaledCount, "a signal must not schedule a replacement");
  canceled.finish();
  await canceled.settled;
  assert.equal(s.pty, null, "a cancelled opening must not install a dead PTY");
  assert.equal(s.sshBinding, undefined);
  assert.equal(s.sshStatus.kind, "disconnected");
  assert.equal(live(), undefined);
  assert.equal(opens.length, 7, "a shell that exited during opening does not bind its queued URL");

  const rejected = await opening();
  data(printed);
  const reportError = console.error;
  console.error = (...args: unknown[]) => {
    if (args[1] !== "fixture shell open failure") reportError(...args);
  };
  try {
    rejected.reject("fixture shell open failure");
    await rejected.settled;
  } finally {
    console.error = reportError;
  }
  assert.equal(s.sshUrlForwards, null, "a failed shell open releases its URL state");
  assert.equal(opens.length, 7, "failed shells cannot bind their queued URL");

  const dropped = await opening();
  const droppedChannel = channels.at(-1)!;
  const shellCount = channels.length;
  const bindCount = opens.length;
  data(printed);
  send({ type: "disconnected" });
  assert.equal(status().kind, "reconnecting");
  detachSession(leafId);
  attach();
  mock.timers.tick(999);
  await tick();
  assert.equal(channels.length, shellCount, "reattach must not bypass the pending backoff");
  mock.timers.tick(1);
  await tick();
  assert.equal(
    channels.length,
    shellCount + 1,
    "one replacement starts at the deadline with the dead reply still held",
  );
  assert.equal(opens.length, bindCount, "the replacement does not inherit the dropped URL");
  assert.equal(live(), undefined);
  data(printed);
  assert.ok(shellOpen);
  shellOpen.finish();
  await tick();
  assert.equal(opens.length, bindCount + 1, "the replacement rediscovers the identical URL");
  assert.equal(opens[bindCount].id, sessionId, "only the replacement claims the new bind");
  await resolve(opens[bindCount], 39007, 7);
  const replacement = { pty: s.pty, status: status(), action: live(), binding: s.sshBinding };
  assert.ok(replacement.binding);
  assert.equal(replacement.status.kind, "connected");
  assert.equal(replacement.action?.url, local.replace("39001", "39007"));
  data(newer, droppedChannel);
  dropped.finish();
  await dropped.settled;
  mock.timers.tick(10_000);
  await tick();
  assert.equal(s.pty, replacement.pty);
  assert.equal(s.sshBinding, replacement.binding);
  assert.equal(s.sshStatus, replacement.status);
  assert.equal(live(), replacement.action);
  assert.equal(opens.length, bindCount + 1, "no bind for the dead claim after its reply");
  assert.equal(
    channels.length,
    shellCount + 1,
    "the late reply cannot schedule a second replacement",
  );

  // A rejected reply before the deadline must not count the same transport loss twice.
  signal();
  const replyRejected = await opening();
  const retryCount = channels.length;
  data(printed);
  send({ type: "disconnected" });
  replyRejected.reject("fixture shell ended before its open reply");
  await replyRejected.settled;
  mock.timers.tick(1_000);
  await tick();
  assert.equal(channels.length, retryCount + 1, "rejection must not consume the first retry");
  assert.equal(opens.length, bindCount + 1);
  assert.ok(shellOpen);
  shellOpen.finish();
  await tick();
  assert.equal(status().kind, "connected");

  // User close and disposal both cancel an otherwise eligible retry.
  await disconnectSsh(leafId);
  for (const cancel of [disconnectSsh, disposeSession]) {
    const pending = await opening();
    const count = channels.length;
    data(printed);
    send({ type: "disconnected" });
    await cancel(leafId);
    mock.timers.tick(1_000);
    pending.finish();
    await pending.settled;
    await tick();
    assert.equal(channels.length, count, "no replacement after user close or disposal");
    assert.equal(opens.length, bindCount + 1, "no bind after user close or disposal");
    assert.equal(live(), undefined);
  }
  assert.equal(closed.length, 7, "all successful binds received exactly one close");
} finally {
  disposeSession(leafId);
  mock.timers.reset();
}

const pane = stripComments(
  readFileSync(new URL("../src/modules/panes/PaneTreeView.tsx", import.meta.url), "utf8"),
);
assert.ok(pane.includes("sshLocalForwardLabel("), "the pane uses the local-only label");
assert.match(pane, /live === sshForward/, "an expired browser action cannot open a reused address");
assert.match(
  pane,
  /isSsh \? "@max-\[10rem\]:hidden" : "@max-\[17rem\]:hidden"/,
  "SSH keeps the globe at narrow widths without changing the editor group",
);
console.log("SSH automatic URL forwarding checks passed.");
