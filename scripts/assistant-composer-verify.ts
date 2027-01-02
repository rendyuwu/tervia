import assert from "node:assert/strict";
import { mockIPC, clearMocks } from "@tauri-apps/api/mocks";
import { bridge } from "@/modules/assistant/bridge";
import { openRdp, type RdpOpenInput } from "@/modules/rdp/bridge";
import { createCaretArbiter, type CaretNode } from "@/lib/paneCaret";
import { yieldsToRawKeyboard } from "@/modules/shortcuts/lib/keyboardOwner";

const focused: CaretNode = {
  closest: (s) => (s.includes("[data-assistant]") ? focused : null),
  contains: () => false,
};
for (const id of ["terminal.paste", "pane.focusPrev", "pane.splitRight"] as const) {
  assert.ok(
    yieldsToRawKeyboard(id, focused, { code: "KeyV", shiftKey: true } as KeyboardEvent, false),
    id,
  );
}
createCaretArbiter(
  (run) => run(),
  () => focused,
).claim(1, {
  pane: () => null,
  stillOnScreen: () => true,
  take: () => assert.fail("terminal stole the composer caret"),
});
const {
  usageLabel,
  pasteSizeFits,
  pasteFiles,
  webKitImage,
  parseSlots,
  hitComposer,
  formatProvider,
  displayText,
  errorMessage,
} = await import("@/modules/assistant/composer");
assert.equal(usageLabel(null), "Usage unknown");
assert.equal(
  usageLabel({ input: 100, output: 0, cacheRead: 40, cacheWrite: null }),
  "Input 100 (cache read 40, written unknown) · Output 0",
);
assert.ok(pasteSizeFits([600 * 1024, 700 * 1024]));
assert.ok(!pasteSizeFits([300 * 1024 ** 2, 300 * 1024 ** 2]));
assert.ok(!pasteSizeFits([0]));
assert.deepEqual(parseSlots("-Pk|-h /"), [["-Pk", "-h"], ["/"]]);
assert.deepEqual(parseSlots(""), []);
assert.deepEqual(
  parseSlots("a||b"),
  [["a", "", "b"]],
  "invalid literals must reach validation, never silently widen",
);
assert.equal(
  hitComposer({ x: 14, y: 12 }, 2, (x, y) =>
    x === 7 && y === 6 ? { closest: (s) => (s === "[data-assistant-composer]" ? {} : null) } : null,
  ),
  true,
);
assert.equal(
  hitComposer({ x: 14, y: 12 }, 1, () => focused),
  false,
);
assert.equal(displayText("a\u202eb\x1b[3m"), "a\\u202eb\\u001b[3m");
assert.ok(!errorMessage(new Error("never render remote text")).includes("remote text"));
assert.equal(
  errorMessage({ code: "providerAuth", message: "private" }),
  "Provider authentication failed. Check the API key or access in setup. Nothing was retried.",
);
assert.match(
  errorMessage({ code: "provider" }),
  /Check the model, requested effort and image support/,
);
await assert.rejects(
  pasteFiles([new File(["a"], "a.gif", { type: "image/gif" })], new AbortController().signal),
  { code: "invalid" },
);
await assert.rejects(
  pasteFiles([new File([], "empty.png", { type: "image/png" })], new AbortController().signal),
  { code: "capacity" },
);
const local = "blob:https://localhost/6fbb8f0e-3cdc-4f99-a20e-a73985b51d93";
const image = `<img src="${local}">`;
assert.equal(webKitImage(image, "https://localhost"), local);
for (const html of [
  "",
  '<img src="https://example.invalid/image.png">',
  '<img src="file:///image.png">',
  image.replace("localhost", "localhost.invalid"),
  image.replace("blob:", "data:"),
  image + image,
  image.replace(">", ' alt="extra">'),
]) {
  assert.equal(webKitImage(html, "https://localhost"), null);
}
Object.assign(globalThis, { window: { crypto: globalThis.crypto } });
const commands: { cmd: string; input: unknown }[] = [];
mockIPC((cmd, args) => {
  assert.ok(args && "input" in args);
  assert.deepEqual(
    Object.keys(args).sort(),
    cmd === "assistant_open" ? ["input", "onEvent"] : ["input"],
  );
  commands.push({ cmd, input: args.input });
});
for (const protocol of ["openai", "anthropic"] as const) {
  const provider = {
    protocol,
    baseUrl: "https://example.invalid/v1",
    model: "Namespace/Case",
    auth: "key" as const,
    effort: null,
  };
  assert.match(formatProvider(provider), /Namespace\/Case.*Provider default/);
  assert.match(formatProvider({ ...provider, effort: "high" }), /Namespace\/Case.*high/);
  const input = { expectedGeneration: "generation", action: "save" as const, provider };
  await bridge.config();
  await bridge.configure(input);
  assert.deepEqual(
    commands.splice(0),
    [
      { cmd: "assistant_config", input: {} },
      { cmd: "assistant_configure", input },
    ],
    "setup and editing cannot start discovery or inference from the renderer",
  );
}
const scope = { chatId: "test", revision: 1 };
const binding = { leafId: 1, sessionId: 2, shellId: 3, binding: "bound" };
await bridge.open({ ...binding, generation: "one" }, () => assert.fail("unsolicited event"));
await bridge.view({ ...binding, ...scope, action: "suspend" });
await bridge.mode({ ...scope, mode: "read" });
await bridge.rules({ ...scope, rules: [] });
await bridge.exit(scope.chatId);
for (const action of [
  "pick" as const,
  { paste: { base64: ["YQ=="] } },
  { remove: { id: "a" } },
  { drop: { offer: "b" } },
])
  await bridge.images({ ...scope, action });
await bridge.send({ ...scope, sendSeq: 1, text: "hello", includeTerminal: false, imageIds: ["b"] });
await bridge.task({ ...scope, taskId: "first", action: "cancel" });
await bridge.endSharing(scope.chatId);
await bridge.job({ ...scope, jobId: "own", action: "stop" });
await bridge.close(scope.chatId);
await bridge.status();
assert.deepEqual(
  commands.map((c) => c.cmd),
  [
    "open",
    "view",
    "mode",
    "rules",
    "exit",
    "images",
    "images",
    "images",
    "images",
    "send",
    "task",
    "end_sharing",
    "job",
    "close",
    "status",
  ].map((n) => `assistant_${n}`),
);
assert.deepEqual(commands[8].input, { ...scope, action: { drop: { offer: "b" } } });
assert.deepEqual(commands[11].input, { chatId: "test" });
const input: RdpOpenInput = {
  host: "test.invalid",
  port: 3389,
  username: "test",
  width: 800,
  height: 600,
  credential: { kind: "keychain", service: "test", account: "test" },
};
const leaves: unknown[] = [];
mockIPC((cmd, args) => {
  assert.equal(cmd, "rdp_open");
  assert.ok(args && "input" in args);
  assert.ok(!Object.hasOwn(args.input as object, "leafId"));
  leaves.push(args.leafId);
  return { id: 9, binding: args.leafId === 7 ? "desk" : null };
});
const pane = await openRdp(input, {}, 7);
assert.equal(pane.id, 9);
assert.equal(pane.binding, "desk");
assert.equal((await openRdp(input, {})).binding, null);
await openRdp({ ...input, credential: { kind: "inline", password: "" } }, {}, 7);
assert.deepEqual(leaves, [7, null, null], "no binding for probes or inline credentials");
clearMocks();
console.log(
  "Assistant: shortcut and caret isolation, image admission, rule slots, usage and provider identity passed",
);
