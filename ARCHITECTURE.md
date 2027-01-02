# Architecture

Code map. Contributor rules and gotchas: [TERVIA.md](TERVIA.md). Accepted
limits: [KNOWN-LIMITS.md](KNOWN-LIMITS.md).

## Shape

- Two processes. `src/`: React 19 webview, owns the UI. `src-tauri/`: Rust, owns every OS resource (PTYs, files, sockets, git, secret store).
- Webview to Rust: `invoke(cmd, args)`. Rust to webview: a Tauri `Channel` for streams, `tervia:` events for the rest.
- Every command is registered in `invoke_handler` in `src-tauri/src/lib.rs`. `scripts/command-registry-verify.ts` keeps that list matched to the `invoke` call sites.
- Three webviews: main (`index.html`), Settings (`settings.html`, `src/settings/`), float windows (`float.html`, `src/float/`). They share state through the store files and events, not React.

```mermaid
flowchart LR
  UI["Webview (src/)"] -- "invoke(cmd, args)" --> Cmd["lib.rs invoke_handler"]
  Cmd --> Mods["src-tauri/src/modules/*"]
  Mods --> OS["PTYs, files, sockets, secret store"]
  Mods -- "Channel, events" --> UI
```

## Invariants

- The webview never touches the OS. Only commands do.
- Modules import each other through `@/*`, never a relative path (`scripts/check-imports.mjs`).
- Tabs never unmount. Inactive ones are hidden (`panes/PaneStack.tsx`), so sessions keep streaming.
- Secrets live only in the secret store. The assistant profile is private to Rust, outside generic `secrets_*` commands. Store files hold metadata and `has*` flags.
- A remote path is never resolved against the local disk (`isRemoteEditorLeaf`, `editorPaneSession` in `terminal/lib/panes.ts`).
- Frontend paths are forward-slash. Split them with `src/lib/path.ts`.
- No blocking work in a sync command: Windows runs those on the UI thread. Pinned by `ui_thread_guard` in `lib.rs`.
- `app/App.tsx` wires modules together. Feature logic lives in `src/modules/<area>/`.

## Backend (`src-tauri/src/modules/`)

| Module                                             | Role                                                                                                                                                                                 |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ssh/`                                             | `russh` sessions, shells, jump chains, host-key pinning, `-L`/`-R`/`-D` forwards, SFTP (`sftp.rs`), remote git, key inspect and generate. One 2-worker tokio runtime.                |
| `rdp/`                                             | IronRDP sessions: TLS and CredSSP, certificate pinning (`tls.rs`), frames pulled with `rdp_take_frame` (`frame.rs`), clipboard (`cliprdr.rs`). Own 2-worker runtime, 8 sessions max. |
| `sync/`                                            | Sync: wire format and merge (`model.rs`), crypto (`crypto.rs`), pull and push (`engine.rs`), S3 and WebDAV (`providers/`).                                                           |
| `pty/`                                             | Local PTYs (`portable-pty`), shell integration scripts (`scripts/`), Windows Job Objects.                                                                                            |
| `pty_daemon/`                                      | Sidecar (same binary, `--pty-daemon`) that keeps PTYs alive across GUI restarts.                                                                                                     |
| `fs/`                                              | Explorer and editor IO, go to file, grep and replace, atomic writes (`atomic.rs`).                                                                                                   |
| `git/`                                             | Runs `git`, parses status. `git_run` and `ssh_git` share the `check_args` allowlist.                                                                                                 |
| `secrets.rs`                                       | Secret store: macOS Keychain, Windows DPAPI file (`secrets.bin`), Linux mode-0600 JSON file (`secrets.json`).                                                                        |
| `backup.rs`, `aesgcm.rs`                           | Backup sealing (PBKDF2-HMAC-SHA256, AES-256-GCM). The AES-GCM pair is shared with sync.                                                                                              |
| `clipboard.rs`                                     | Host-side clipboard (`arboard`) for paste and the RDP bridge.                                                                                                                        |
| `cli.rs`, `cli_paint.rs`                           | argv, `--help`/`--version`/`--update`, single-instance forwarding, the `~/.local/bin/tervia` shim.                                                                                   |
| `net.rs`                                           | HTTP probe and port check for URL detection.                                                                                                                                         |
| `format.rs`                                        | External formatter runner.                                                                                                                                                           |
| `shell/`                                           | One-shot and background commands. Registered, no frontend caller.                                                                                                                    |
| `appimage.rs`, `ids.rs`, `events.rs`, `lockext.rs` | AppImage env cleanup, bundle id and data paths, event names, poison-safe locks.                                                                                                      |

`src-tauri/tervia-cli/` builds the Windows console launcher `tervia.exe`. The
GUI binary is `TerviaApp`.

## Frontend (`src/modules/`)

| Module                                 | Role                                                                                   |
| -------------------------------------- | -------------------------------------------------------------------------------------- |
| `hosts/`                               | Host store (SSH and RDP), groups, tags, jump chains, Hosts and Known Hosts pages.      |
| `vault/`                               | Identities and keys, credential resolution (`resolve.ts`), Vault page.                 |
| `ssh/`                                 | One shared session per host (`tunnel.ts`), host-key prompt, SFTP explorer.             |
| `forwards/`                            | Forward rules store, runtime, autostart and retry, Port Forwarding page.               |
| `rdp/`                                 | RDP pane, frame blit, input, SSH tunnel dial (`dial.ts`).                              |
| `backup/`                              | Backup file format, import apply, `ssh_config` and PuTTY import.                       |
| `sync/`                                | Sync scheduler, envelopes, sync state.                                                 |
| `terminal/`                            | xterm sessions, local and SSH drivers, OSC 7/133, URL forwarding, agent CLI detection. |
| `editor/`                              | CodeMirror, languages, formatters, Markdown preview.                                   |
| `explorer/`                            | File tree, go to file, grep, git decorations.                                          |
| `panes/`, `tabs/`, `workspaces/`       | Split tree, tab model (`useTabs`), workspace persistence, board, float windows.        |
| `header/`, `statusbar/`, `rightPanel/` | Top bar and quick connect, bottom bar, sidebar placement.                              |
| `shortcuts/`, `commandPalette/`        | Keymap, command registry, palette (`@` files, `#` hosts).                              |
| `settings/`, `theme/`                  | Settings state (the UI is `src/settings/`), themes.                                    |
| `scm/`                                 | Git calls for decorations and branch name. No panel.                                   |
| `updater/`                             | In-app updater.                                                                        |

## Data

App-data dir of the bundle id (`dev.rendy.tervia`; `pnpm tauri:dev` uses
`dev.rendy.tervia.dev`):

| File                     | Holds                        |
| ------------------------ | ---------------------------- |
| `tervia-hosts.json`      | Hosts, groups                |
| `tervia-vault.json`      | Identities, keys (no bodies) |
| `tervia-forwards.json`   | Forward rules                |
| `tervia-sync.json`       | Sync config and state        |
| `tervia-settings.json`   | Preferences                  |
| `tervia-workspaces.json` | Tabs, panes, cwd             |
| `tervia-cli-agents.json` | Agent CLI list               |

- All but `tervia-sync.json` go through `createRecoveredStore` (`src/lib/recoveredStore.ts`): whole-file atomic write plus a `.bak` snapshot.
- Secret services: `tervia-hosts`, `tervia-vault`, `tervia-sync`. Accounts are `<id>::<field>`.
- Synced records carry `updatedAt`. Deletes leave 90-day tombstones (`src/lib/tombstones.ts`). Device-local fields never sync: pins, last connected, `startWithApp`.

## SSH and RDP assistant

`src/modules/assistant/lifecycle.ts` owns the dock and its transcript. The
winning SSH shell or RDP connection supplies a private binding, never a
mirrored status. `assistant_open` in `src-tauri/src/modules/assistant/mod.rs`
binds one live chat to the main document, leaf, transport, session, target,
provider generation and policy revision.
A bounded, ordered event channel carries state before dependent task events.
Only metadata and Stop for an outstanding job survive a page change.

`assistant/native/` collects setup, sharing, mode and action decisions.
`assistant/profile.rs` verifies both halves of a profile change around a
persisted disabled state. The versioned `tervia-assistant.json` holds the
active generation, provider change or deletion stamp, account bases and exact
rules, never keys. Only the provider settings and key travel together. Chats,
grants and decoded attachments are volatile. External replacement revokes
sharing and emits `tervia:assistant-provider-changed` with the old generation.
The dock drops stale replies, clears drafts and reloads configuration and job
control without opening a chat.

`assistant/task.rs` consumes one complete provider generation per step.
`assistant/provider.rs` streams one compatible dialect, with explicit model
listing independent of inference. Context compaction preserves the objective
and latest exchange. Reviewed images stay outside the text budget. A shared
synchronous gate orders HTTP admission, revocation and each poll of SSH exec.
`ssh/jobs.rs` runs a separate channel with no PTY and closed stdin. Once
committed it drains independently of chat cancellation. Continue waits for
the same job and appends the result once. No PTY input or job replay.

For RDP, `rdp/cliprdr.rs` (`ClipboardShared`) holds both clipboard directions
from chat open through teardown. A committed transfer makes open return Busy.
Epoch checks discard stale work rather than replay it after release.
If outbound sharing is enabled, the assistant can offer only its authorized
Unicode text without lifting the hold or reading either clipboard. The RDP
loop allows reads once the peer accepts the list. It waits up to 250 ms for
an eager fetch, replying before Shift+Insert if requested. Otherwise it sends
the shortcut first and allows 5 seconds for a request. Repeat reads end on
revocation, replacement or consumption of the next model response. This
replaces the remote clipboard.
After End chat, a fresh focus list must be accepted before local data is
served again if an AI offer went out.

`assistant/task.rs` handles `rdp_screenshot` in `screenshot`. After an optional
wait of up to 30 seconds, a blocking worker copies the desktop without
draining pane updates.
Only the latest task PNG enters the request, outside transcript records:
a user image after the OpenAI tool result or inside the Anthropic tool result.

RDP actions map screenshot pixel centres to desktop coordinates.
Ask reviews each action natively. YOLO skips that review, not the one-use
Rust grant. `rdp/session.rs` (`run`) rechecks authority and desktop epoch at
commit on the shared input queue. A drag sends four spaced moves so controls
can recognize the drag before release. It commits once and finishes through
button-up under one write deadline, without interleaved input. Other gestures
use one frame per commit. Single-line typing commits one Unicode scalar at a
time. Enter is a separate action. The task waits between acknowledged writes
outside the session loop.
Stop drops the unsent text. After the last write, a live task takes a fresh
screenshot. It may precede the remote repaint. Sent does not mean the
remote application acted on the input.

## Flows

- **Local terminal**: xterm, `pty_write`, daemon PTY, output over a Channel, xterm.
- **SSH terminal**: `ssh/tunnel.ts` reuses or opens the host's session (`ssh_open`: jump chain, host-key prompt), then one `ssh_shell_open` channel per tab. The last reference closes the session.
- **Forward**: rule, session for its host, then `ssh_forward_open` (`-L`), `ssh_remote_forward_open` (`-R`) or `ssh_socks_open` (`-D`).
- **RDP**: optional SSH tunnel (`rdp/dial.ts`), `rdp_open`, `frameReady` event, `rdp_take_frame`, canvas.
- **Backup**: Rust seals the complete provider under `keySecrets[""].assistant` in v3. Older readers withhold the group and cannot address the empty ID. `backup_open_payload` parks the provider outside metadata. `backup_apply_secrets` writes ordinary credentials first and separately reports the provider dialect or refusal. The file contains the sealed blob, not the report.
- **Sync**: an edit marks its record dirty and pushes after 5 s. Window focus pulls (60 s floor). Each pass and each change of the sync settings holds one Web Lock (`slot.ts`), so they do not overlap where the webview has Web Locks. Each write of `tervia-sync.json` holds a second, short one, because marking an edit does not wait for a pass. Rust merges records; JS stores land ordinary records through `applyRemote`. With sync and `carrySecrets` on, `includeAssistant` lets Rust reconcile `assistant:provider` even without JS envelopes. The key is `assistantKey` inside the sealed v1 object, outside the field older purges strip. Pull rechecks this slot regardless of etag. `assistantOwed` schedules one dirty flush. Save, Forget and import mark it dirty; remote apply does not.
