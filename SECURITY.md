# Security

## Reporting

File a private report through
**[GitHub Security Advisories](https://github.com/rendyuwu/tervia/security/advisories/new)**.
Do not open a public issue. Include what it lets an attacker do, steps to
reproduce, and version, OS, arch. Fixed reports are credited in the release
notes unless you ask otherwise.

Until `1.0.0`, only the latest minor gets security fixes.

## Scope

- In: the Rust backend (`src-tauri/`), the frontend wherever untrusted input lands (terminal output, remote files, RDP data, imported backups and configs, sync objects), the update feed and release signatures.
- Out: bugs in upstream dependencies (Tauri, `russh`, IronRDP, xterm.js, CodeMirror), report those upstream. Attacks that need an already-compromised machine or local shell access.

## What Tervia does

- **Secrets stay out of the store files.** macOS: Keychain. Windows: a DPAPI-encrypted file. Linux: a plaintext file with mode 0600. With ssh-agent auth the private key never enters Tervia.
- **Host keys and RDP certificates are pinned** (SHA-256). First connect asks before a password or key is used; a changed key fails the connection.
  RDP authenticates with NLA (CredSSP) by default. A connection can be set to
  TLS only for a server that has no NLA; that is an explicit per-connection
  downgrade, and the session is established before the server authenticates.
- **Local listeners bind `127.0.0.1`** (`-L`, `-D`). A `-R` rule listens on the server, at the address the rule names.
- **Backups are sealed in Rust**: PBKDF2-HMAC-SHA256 (600,000 rounds) into AES-256-GCM, fresh salt and nonce per file. A wrong passphrase or a corrupt file fails on the GCM tag.
- **Sync is end-to-end encrypted.** The storage provider sees ciphertext and opaque object names. Private key bodies and the shared SSH and RDP assistant provider with its API key share the same opt-in switch. A previously enabled switch now covers both.
- **Updates are signed** (minisign, key built into the app) and install only when you start them.
- **No telemetry.** Network traffic is what you ask for, plus the update check.
- **The webview reaches the OS only through registered Tauri commands.**

## SSH assistant

Provider setup, transfer and renderer boundaries also apply to RDP.

- **Opt-in egress.** Only native List models or More contacts the provider
  before Send. Each requests one catalog page at the chosen API root, without
  chat, host or attachment data. Use verified HTTPS with a key or explicitly
  keyless HTTP to a literal loopback address. Check which process owns that
  port. No proxy, redirects, failover or automatic request replay.
- **Private setup.** Enter a key only in the native window. The private profile
  persists in the platform secret store, including plaintext `secrets.json`
  (0600) on Linux. Blank keeps a credential only for unchanged destination,
  protocol, authentication and generation. Clipboard history may retain pasted
  secrets. Account rules stay local and unencrypted. Forget keeps them;
  resetting locked storage can remove all restrictions, including exact blocks.
- **Transfer.** Encrypted backups always include a configured provider and its
  key. Sync sends and accepts the complete pair or a Forget marker only with
  both Sync and the carry switch on. Trust the source and check the endpoint
  before using it: import or sync can replace the provider, never reuse this
  device's key for a new endpoint. Replacement ends sharing, not a committed
  job. It does not open a chat or contact the provider.
- **Renderer boundary.** Rust keeps the plaintext API key out of assistant,
  backup and sync IPC. This does not protect it from a compromised renderer:
  the webview chooses the backup passphrase, handles sync credentials and can
  read files accessible to your user account. Protect backups and sync access
  like the credentials themselves.
- **Sharing.** The configured provider receives your objective, retained
  dialogue, instructions, tool schemas, commands, paths, IDs, excerpts, status
  and omission records. Include terminal freezes an escaped tail of up to
  16 KiB, sent on tool request. Reviewed images are re-encoded as PNG and sent
  on each request for that task. Continue requires fresh native review.
  Sensitive data in pixels, terminal text or output can leave the device.
  Providers can retain and reuse inputs after revocation and charge for cache
  writes. Revocation prevents new requests, not processing already admitted.
- **Trust.** The main window can submit messages while sharing is enabled.
  A compromised renderer can forge Sends, incur charges and trigger repeated
  remote actions even after prolonged inactivity. Neither tasks nor session
  permissions expire on a timer. End sharing when finished. A new chat,
  connection or page cannot inherit the grant. Continue and command approvals
  require the native window where applicable, never a chat reply.
- **Remote authority.** Treat all provider and host data as untrusted. A
  command can act with the full SSH account's rights. Separate exec channels
  and exact blocks are not isolation: another command, directory or program
  may have the same effect. Use a restricted account. Stop can fail, children
  can escape and reported results depend on the remote server.

## RDP assistant

- **Screen consent.** In every mode the first Send needs native approval for
  ongoing screen sharing, including later messages. Verify the target,
  certificate fingerprint, provider and model. Image support is your declaration,
  not a probe. A negative catalog result or image rejection blocks RDP use,
  but a mistaken confirmation can expose tools to a text-only endpoint.
  Continue and mode changes require fresh consent before sharing again.
- **What leaves the device.** The provider receives messages, retained context,
  instructions, tool definitions, calls and results, including pasted or typed text and
  the latest task screenshot when available. Screenshots can contain secrets.
  The assistant keeps pixels in memory, not chat history, logs, files, backups
  or sync. It drops the image on replacement, pause, revocation or task end.
  In-flight copies can outlive Stop. Providers may retain data and charge for
  requests already admitted.
- **Control.** Read allows screenshots only. Ask requires native approval per
  action. YOLO requires a typed target and acceptance of responsibility, then
  skips action prompts across messages. Untrusted screen content or forged
  Sends can trigger destructive actions with the remote user's rights. Pause
  and Stop revoke sharing, not YOLO or committed input. Use Exit YOLO or End
  chat. There are no assistant tools to use saved passwords, transfer files
  or read either clipboard.
- **Clipboard.** Local sharing pauses both ways from Start chat to End chat,
  even after Stop. If outbound sharing is enabled, an approved or YOLO paste
  offers only its own Unicode text. It replaces the remote clipboard. Programs
  there can read and retain the text. Pasted lines can run commands. Already
  cached data can still appear on screen. After an offer, local data stays
  blocked until the remote accepts a fresh normal list after End chat. Even a
  delayed Paste can then fetch local data: requests identify only the format.
- **Renderer boundary.** Rust checks assistant permissions even for direct IPC.
  The separate manual `rdp_input` and `rdp_snapshot` commands cannot distinguish
  a person from a compromised renderer. Assistant consent does not secure them.

## What Tervia cannot promise

- It runs what you tell it to, locally and remotely, with your permissions.
- A remote host sees what you type and controls what your terminal renders. Connect to hosts you trust.
- An imported backup, `ssh_config` or PuTTY export is only as trustworthy as its source. Every field is re-validated, but the hosts in it were chosen by someone else.
