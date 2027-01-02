# Contributing

Issues and PRs welcome. Code map: [ARCHITECTURE.md](ARCHITECTURE.md).
Code rules and gotchas: [TERVIA.md](TERVIA.md), read it before a PR.

## Setup

Rust stable, Node 20.19+ (`.nvmrc` pins 24, what CI uses), pnpm, and
[Tauri's prerequisites](https://tauri.app/start/prerequisites/).

```bash
pnpm install
pnpm tauri:dev   # own bundle id and data dir; never touches an installed Tervia
```

## Before a PR

CI runs all of these:

```bash
pnpm lint:imports        # no relative imports across modules
pnpm typecheck:scripts
pnpm format:check        # Prettier (fix: pnpm format)
pnpm verify              # scripts/*-verify.ts behaviour checks
pnpm typecheck
pnpm build
pnpm lint:rust           # cargo fmt --check + clippy -D warnings (fix: pnpm fmt:rust)
cd src-tauri && cargo test --workspace
```

Touched `src-tauri/`? Build a bundle once: `pnpm tauri build`. CI also builds
installers for every OS on each PR.

## Branches and PRs

- Branch off `dev`, open the PR against `dev`. `main` only receives `dev`.
- Prefixes: `feat/`, `fix/`, `chore/`, `docs/`, `perf/`.
- PRs are squash-merged; the title is the commit, in [Conventional Commits](https://www.conventionalcommits.org/) form: `fix(sftp): keep the tree open after a rename`.
- One change per PR. Open an issue first for anything non-trivial.
- Fill in the PR template.

## Scope

- Yes: bug fixes, SSH, RDP, forwarding, SFTP, backup and sync, the local workspace they need.
- No: telemetry, AI features outside the opt-in SSH and RDP assistant, an extension API, an in-app browser, a default sync server, hardcoded credentials.
- Assistant changes: run `pnpm verify assistant`, then `cargo test --locked assistant` and `cargo test --locked ssh::jobs` in `src-tauri`. On Linux with a disposable OpenSSH server, run `cargo test --locked assistant_live -- --ignored --test-threads=1`. Use loopback mocks, not real keys or paid providers. Check native default denial, keyboard and screen reader access, narrow layouts, Exit during review, Stop after reload and attachment isolation on installed clients. Never put credentials, screenshots of private data or raw provider payloads in reports.
- RDP assistant changes: also run `pnpm verify rdp` and, in `src-tauri`, `cargo test --locked rdp`. Use a disposable desktop. Check both provider dialects, screen consent in all modes, action review, manual takeover, Stop and resize with queued input, and clipboard pause and recovery in both directions. Check one-way paste through the pause, repeated reads, delayed requests before and after normal sharing is accepted, and single-line typing with Enter as a separate action.
- Big dependency for a small win: no. Prefer nothing that adds a background thread, a poll loop or an unbounded buffer.

## Security

Do not open an issue. See [SECURITY.md](SECURITY.md).

## License

Contributions are Apache-2.0 ([LICENSE](LICENSE)).
