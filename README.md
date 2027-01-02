<div align="center">
  <img src="tervia.png" width="120" height="120" alt="Tervia" />
  <h1>Tervia</h1>
  <p><em>A desktop client for remote machines.</em></p>
  <p>
    <img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="license" />
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey" alt="platform" />
  </p>
</div>

SSH, RDP, port forwarding and SFTP for your saved machines, in one window.
Tauri 2: a Rust backend and one webview, no Electron. No telemetry.

## Features

**Hosts**

- SSH and RDP hosts in one list: nested groups, tags, icon and colour, last connected, search.
- Vault: identities and keys shared by many hosts. Generates Ed25519, ECDSA P-256 and RSA-4096 keys.
- Connect from the Hosts page, the header quick connect, or `#` in the Command Palette.
- Import from `~/.ssh/config` and PuTTY `.reg` exports.

**SSH**

- Auth: password, private key (with passphrase), ssh-agent, OpenSSH certificate, hardware key through ssh-agent.
- Host keys pinned by SHA-256 on first connect (trust prompt). The Known Hosts page lists and revokes pins.
- Jump host chains.
- One session per host, shared by its terminal tabs, forwards and RDP tunnels.

**Port forwarding**

- Local (`-L`), remote (`-R`) and dynamic SOCKS5 (`-D`) rules. Local listeners bind `127.0.0.1` only.
- Start a rule by hand, with the host's terminal (`-L` only), or when Tervia starts (retries with backoff).
- A `localhost:PORT` URL printed in a remote shell is forwarded automatically.

**SFTP**

- Remote file tree: drop, paste or drag files from the local Files tree to upload, download files (context menu, or drag onto the local Files tree), move by drag, open and save remote text files in the editor, create, rename, delete.
- Branch name of remote repos in the Workspaces panel.

**RDP**

- TLS and CredSSP (NTLM), or TLS only for a server with no NLA (xrdp). Server certificate pinned on first connect.
- Resolution follows the pane, or a fixed size. Clipboard text and images, both ways.
- Direct, or tunnelled through a saved SSH host.
- Optional [RDP assistant](#rdp-assistant) for screen inspection and control.

**Backup and sync**

- Encrypted backup: hosts, groups, vault, forward rules, stored credentials and the SSH assistant provider with its API key in one passphrase-sealed `.tervia-backup` file. This works even with sync off. Import replaces the provider only if the file includes one. Older v3 readers skip it.
- End-to-end encrypted sync over S3-compatible storage or WebDAV is off by default. With Sync on, **Carry private key bodies and the SSH assistant provider with its API key** controls both sending and receiving. Your saved switch value still applies, now to both. Turn it off and save on every device before choosing **Remove from the remote**. Older versions cannot remove the provider object.

**Local workspace**

- Terminals on xterm.js (WebGL). Shell integration for zsh, bash, fish and PowerShell. Local sessions survive closing the window.
- Split panes, tabs, saved workspaces, pop-out windows.
- CodeMirror 6 editor: vim mode, format on save, Markdown preview.
- File explorer: go to file, search and replace in files, git decorations.
- Shows the status of AI agent CLIs (Claude Code, Codex, Gemini, ...) running in a terminal, plus a board of them.
- Themes, rebindable shortcuts, Command Palette (`Mod+Shift+P`, `@` for files).

Secrets are stored per platform: macOS Keychain, a DPAPI-encrypted file on
Windows, a plaintext mode-0600 file on Linux. This includes the shared SSH and
RDP assistant profile and API key. See [known limits](KNOWN-LIMITS.md).

## SSH assistant

Select a connected POSIX SSH terminal in the main window. Open **SSH assistant**,
choose **Initialize**, then **Set up provider**. There is no default provider.
In the native window enter an OpenAI-compatible Chat Completions or
Anthropic-compatible Messages API root (including the version), authentication
and exact model ID. **List models** and **More** each request one page from
that provider with the selected credential. You can skip both and type an ID.
**Provider default** omits reasoning effort. An explicit effort can cost more
and take longer. A successful response does not prove the model used it.

Check the provider after import or sync. Changing it closes the chat, but
never starts one or contacts the provider. Permissions, chats and images do
not transfer. **Forget provider** keeps local rules and syncs the removal
when both switches are on. The newest change wins. A device offline for more
than 90 days can bring an old provider back. Resetting locked storage can
remove local rules and is not a synced deletion.

Choose **Start SSH chat**. Use **Mode** above the message box:

- **Read** rejects new commands. All modes can read or stop this chat's jobs,
  read an explicitly attached terminal excerpt and suggest a line as text.
- **Ask** (default) requires native approval for each exact command and directory.
- **Auto** runs exact allowed combinations from **Manage permission rules**.
  An Ask exception wins over Allow. A different directory, spacing or quoting
  requires approval. Exact blocks apply in every mode.
- **YOLO** bypasses command prompts for the chat. It can change or destroy data,
  disrupt services and disclose secrets with the SSH account's permissions.
  Avoid production. Prefer isolated staging or a dedicated host. This is not
  a sandbox. Verify the target, type it and accept responsibility to enable it.

Type a message. Optionally include a terminal snapshot or add PNG/JPEG files by
picker, drop or Ctrl+V in the composer. Check previews and remove unwanted
images. Use Tab and Shift+Tab to move between controls. **Send** starts a
single task; review sharing in the native window. Images are resent on that
task's follow-ups, not future messages. The provider may cache or retain data
and charge for writes. Cache savings are not guaranteed. Usage is for the latest
request, not a bill. See [what leaves the device](SECURITY.md#ssh-assistant).

Sharing and the selected mode can persist between messages without a time
limit. **Pause** revokes sharing. After switching views, resume the original
terminal, then use **Continue** and review sharing again. An interrupted
request can be billed twice. **Cancel** ends the task. **Exit YOLO** returns
to the saved mode. Neither stops a running command. Use **Stop** separately
and verify the remote state. Stop is not undo.

## RDP assistant

Select a connected RDP pane in the main window. Open **RDP assistant** and
use the same [provider setup](#ssh-assistant) as SSH. Choose a model that
accepts images and tool calls. Only one chat can be active at a time.

**Start RDP chat** pauses local clipboard sharing both ways on this connection
until **End chat**, even during Pause or Stop. No settings change. If the
connection allows sharing to the remote, the assistant can paste its own
text without reading or changing your local clipboard. This replaces the
remote clipboard. Programs there can read and keep the text.

After End chat, refocus the pane to share locally copied data, or copy again
remotely and leave the pane to receive it, as allowed by your settings. After
an AI paste, local data stays unavailable until the remote accepts normal
sharing again. Even a delayed Paste can then fetch your local clipboard.

On the first **Send** in every mode, check the target and provider in the
native window. Confirm image support and allow ongoing screenshots, including
on later messages. **AI can see this desktop** means sharing is on. The model
can wait up to 30 seconds before a screenshot without another prompt. Screens
can reveal secrets, including data already cached remotely. The provider may
retain them and charge for requests. See [security](SECURITY.md#rdp-assistant).

- **Read** allows screenshots only.
- **Ask** (default for every new chat) requires native approval for each
  action. Check the marked points, exact text or keys before approving.
- **YOLO** skips action prompts for this chat. Verify and type the target and
  accept responsibility. Malicious screen instructions can cause destructive
  actions. Watch the separate **YOLO** indicator. **Exit YOLO** returns to Ask.
  There is no Auto mode or rule list.

The assistant can single- or double-click either left or right, drag with the
left button, scroll up or down 1 to 10 notches, enter text and press keys
or shortcuts. It prefers **Paste** (Shift+Insert), including for multiple
lines. A terminal can run pasted lines. Some fields refuse paste or drop a
final line break. **Type** is a single-line fallback. Characters may arrive
incorrectly. Check the field before pressing Enter, a separate action.
Letter and digit shortcuts use US key positions, which can produce different
keys on other layouts. Use the pane header for Ctrl+Alt+Del.

Mouse or keyboard input in the pane pauses sharing. Moving the pointer
across a review or nudging it just after approval does not take over.
Click, scroll or press a key in the pane to take over immediately.
**Continue** requires fresh review. **Stop** ends sharing and cancels
waits and unsent input, not a gesture already committed. Neither Pause nor
Stop exits YOLO. Check the chat's action list and verify the result on the
desktop before retrying.
Text entries show the method, character count and any pasted line breaks,
not the text. Sent means the input went out, not that the field accepted it.

## Install

Download from [Releases](https://github.com/rendyuwu/tervia/releases):

| OS      | Files                                  |
| ------- | -------------------------------------- |
| macOS   | `.dmg` (Apple silicon, Intel), 10.15+  |
| Linux   | `.AppImage`, `.deb`, `.rpm`            |
| Windows | `-setup.exe` (per-user NSIS installer) |

Tervia checks for signed updates every 6 hours and installs only when you say so.

Builds are not code-signed:

- **macOS**: drag to `/Applications`, run `xattr -cr /Applications/Tervia.app` once.
- **Windows**: SmartScreen warns on first launch. Click _More info > Run anyway_.
- **Linux**: AppImage needs FUSE (or run it with `--appimage-extract-and-run`). Blank window or `EGL_BAD_PARAMETER`: set `WEBKIT_DISABLE_DMABUF_RENDERER=1`.

## CLI

```bash
tervia [PATH]                       # open a folder or file
tervia --help | --version | --update
```

A running Tervia receives the request; no second window opens. `tervia` on
`PATH`: the Windows installer and the `.deb`/`.rpm` add it. On macOS and the
AppImage use **Settings > General > Install `tervia` command in PATH**
(writes `~/.local/bin/tervia`).

## Build from source

Needs Rust stable, Node 20.19+ with pnpm, and
[Tauri's prerequisites](https://tauri.app/start/prerequisites/).

```bash
pnpm install
pnpm tauri:dev     # dev build, separate data dir
pnpm tauri build   # installers
```

Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Code map:
[ARCHITECTURE.md](ARCHITECTURE.md).

## Credits

Fork of [TEDI](https://github.com/IlhamriSKY/TEDI) `v0.4.22` by
[IlhamriSKY](https://github.com/IlhamriSKY), itself a fork of
[Terax](https://github.com/crynta/terax-ai) by
[Crynta](https://github.com/crynta), both Apache-2.0. Terax gave the Tauri
backend, terminal and editor; TEDI gave SSH, SFTP, port forwarding and the
encrypted backup. Tervia drops TEDI's AI agent, extension system, in-app
browser, Source Control panel and task scheduler, and is maintained
independently. The opt-in SSH and RDP assistant is a separate implementation.
Git history is intact back to both.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
