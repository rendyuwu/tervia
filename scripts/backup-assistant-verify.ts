import assert from "node:assert/strict";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { setDirtySink } from "@/lib/dirtySink";
import { applyBackup, buildBackup } from "@/modules/backup/apply";
import { describeExport, summarize } from "@/modules/backup/summary";

Object.assign(globalThis, { window: { crypto: globalThis.crypto } });
const blob = { kdf: "mock", iterations: 1, salt: "salt", nonce: "nonce", ciphertext: "sealed" };
const calls: string[] = [];
const dirty: unknown[] = [];
setDirtySink((ids) => dirty.push(...ids));
let assistant: string | null = "openai";
let payload = "{}";
let mixed = false;
mockIPC((cmd, args) => {
  if (cmd === "plugin:path|resolve_directory") return "/mock";
  if (cmd === "fs_read_file") return { kind: "text", content: "{}" };
  if (cmd === "fs_write_file" || cmd.startsWith("plugin:event|")) return;
  calls.push(cmd);
  switch (cmd) {
    case "backup_seal_payload":
      assert.ok(args && "payload" in args);
      assert.deepEqual(JSON.parse(String(args.payload)), {
        hosts: [],
        groups: [],
        identities: [],
        keys: [],
        rules: [],
      });
      return { blob, assistant };
    case "backup_open_payload":
      return { handle: 7, payload, hasAssistant: assistant !== null };
    case "backup_apply_secrets":
      assert.ok(args && "refs" in args && Array.isArray(args.refs));
      if (mixed)
        assert.deepEqual([...new Set(args.refs.map((ref) => ref.id))], ["k", "i", "s", "r"]);
      else assert.deepEqual(args, { handle: 7, refs: [] });
      return { written: args.refs.map(() => true), assistant };
    case "backup_release":
      assert.deepEqual(args, { handle: 7 });
      return;
    default:
      assert.fail(cmd);
  }
});
const { text, counts } = await buildBackup("test");
assert.deepEqual(JSON.parse(text).payload, blob);
assert.ok(!text.includes("openai"));
assert.equal(describeExport(counts), "SSH assistant provider (OpenAI compatible)");
assistant = "anthropic";
const restored = await applyBackup(text, "test");
assert.equal(summarize(restored).line, "Imported: SSH assistant provider (Anthropic compatible).");
assert.deepEqual(calls.splice(0), [
  "backup_seal_payload",
  "backup_open_payload",
  "backup_apply_secrets",
  "backup_release",
]);
assistant = "refused";
const refused = summarize(await applyBackup(text, "test"));
assert.equal(refused.line, "Imported: nothing.");
assert.match(refused.problems.join(" "), /SSH assistant provider/);
assert.deepEqual(calls.splice(0), [
  "backup_open_payload",
  "backup_apply_secrets",
  "backup_release",
]);
assistant = null;
await assert.rejects(buildBackup("test"), /nothing saved/);
assert.equal((await applyBackup(text, "test")).assistant, null);
assert.deepEqual(calls.splice(0), ["backup_seal_payload", "backup_open_payload", "backup_release"]);
payload = "broken";
await assert.rejects(applyBackup(text, "test"), /readable/);
assert.deepEqual(calls, ["backup_open_payload", "backup_release"]);
assert.deepEqual(dirty, [{ kind: "assistant", id: "provider" }]);
setDirtySink(null);
mixed = true;
assistant = "refused";
payload = JSON.stringify({
  hosts: [
    {
      id: "s",
      name: "SSH",
      protocol: "ssh",
      host: "test.invalid",
      port: 22,
      credential: { kind: "inline", hostId: "s", user: "test", authMode: "password" },
    },
    {
      id: "r",
      name: "RDP",
      protocol: "rdp",
      host: "test.invalid",
      port: 3389,
      credential: { kind: "inline", hostId: "r", username: "test" },
    },
  ],
  identities: [{ id: "i", name: "Test", username: "test", authMode: "password" }],
  keys: [
    {
      id: "k",
      name: "Test",
      keyType: "ed25519",
      fingerprint: "SHA256:FPR",
      publicKey: "ssh-ed25519 AAAAC3Nz",
    },
  ],
});
const partial = await applyBackup(text, "test");
for (const counts of [partial.ssh, partial.rdp, partial.keys, partial.identities]) {
  assert.equal(counts.added, 1);
  assert.equal(counts.withoutSecrets, 0);
}
assert.deepEqual(partial.problems, []);
assert.equal(summarize(partial).problems.length, 1);
clearMocks();
console.log("Backup: provider-only seal, restore, refusal, omission and release passed");
