// The turns that the windows of the app take for sync.
//
// The address and switches are in the settings file and the login is in the
// keychain, and two windows use them: Settings writes both, `main` reads both
// for every pass. A pass beside a Save could send the new login to the old
// address, or a key body that was just switched off. So each pass and each
// change holds the slot from its first read to its last write.
//
// An edit in `main` marks its record in that file without the slot, so a write
// of the file has a second, short turn.

import type { SyncSettingsStore } from "./store";
import type { SyncConfig, SyncRequest } from "./types";

/** Run `work` when nothing else holds the turn. */
export type SyncSlot = <T>(work: () => Promise<T>) => Promise<T>;

/**
 * A Web Lock, which the webview engine shares between all windows of the app.
 * The engine also releases it when its window closes, reloads or crashes.
 *
 * Never ask for it inside its own `work`: that waits for itself.
 *
 * WKWebView before Safari 15.4 has no Web Locks. The work then runs at once.
 */
const turn =
  (name: string): SyncSlot =>
  async (work) => {
    const locks = globalThis.navigator?.locks as LockManager | undefined;
    return locks ? locks.request(name, () => work()) : work();
  };

/** Held by a whole pass or a whole change of the settings. */
export const syncSlot = turn("tervia-sync");

/**
 * Held by one write of the sync file, which reads and replaces all of it. Also
 * asked for inside {@link syncSlot}, so its work never asks for either turn.
 */
export const syncFileTurn = turn("tervia-sync-file");

/** What the Settings window needs to change the sync settings. */
export type SyncChangeIo = {
  /** The wait is over and the change starts. */
  started(): void;
  /** A new store for each change. One whose write failed keeps the value and
   *  reads it back as if it were in the file. */
  openSettings(): Pick<SyncSettingsStore, "readConfig" | "writeConfig" | "replaceConfig">;
  setLogin(account: string, value: string): Promise<void>;
  request(what: SyncRequest): Promise<void>;
  disable(): Promise<void>;
  purge(): Promise<number>;
};

/** What a rejected `invoke` or store call is worth showing. Tauri rejects with a
 *  bare string, so `String(e)` on its own would render "[object Object]" for the
 *  `Error` cases and nothing readable for the string ones. */
export function reasonOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Save the whole draft. `logins` maps a keychain account to what the user typed,
 * and an empty value keeps the stored one.
 *
 * Sync is off in the file until the login and the address are both written. If a
 * step between them fails, or the window dies there, no pass runs with a pair
 * that does not belong together.
 */
export function saveSync(
  io: SyncChangeIo,
  config: SyncConfig,
  logins: Record<string, string>,
): Promise<void> {
  return syncSlot(async () => {
    io.started();
    const settings = io.openSettings();
    let touched = false;
    try {
      // Before the first write, because writing "off" stops the assistant
      // transfer of the open session in Rust for good, and turning sync off
      // closed that session. A pass that already waits has to open a new one.
      await io.request("reset");
      const stored = await settings.readConfig();
      await settings.writeConfig({ ...stored, enabled: false });
      touched = true;
      for (const [account, value] of Object.entries(logins)) {
        if (value) await io.setLogin(account, value);
      }
      await settings.replaceConfig(config);
    } catch (e) {
      const state = touched
        ? "Not saved. The saved login and address may not belong together, so sync is off until you save again. Enter the address and login again and save."
        : "Not saved. Nothing was changed.";
      throw new Error(`${state} Reason: ${reasonOf(e)}`);
    }
    // Storing a configuration opens no session, `main` does that in a pull.
    if (config.enabled) await io.request("pull");
  });
}

/** Turn sync off. Only the switch is stored, not the rest of the draft. */
export function turnSyncOff(io: SyncChangeIo): Promise<void> {
  return syncSlot(async () => {
    io.started();
    const settings = io.openSettings();
    await settings.writeConfig({ ...(await settings.readConfig()), enabled: false });
    await io.disable();
  });
}

/**
 * Remove published key bodies and the assistant provider from the remote.
 *
 * The carry switch is stored off first, or the next push puts them back.
 */
export function removeSecrets(io: SyncChangeIo): Promise<number> {
  return syncSlot(async () => {
    io.started();
    const settings = io.openSettings();
    const stored = await settings.readConfig();
    // The draft can say on after a Save that failed, and off means no network.
    if (stored.enabled !== true) throw new Error("Sync is off. Save with sync on first.");
    await settings.writeConfig({ ...stored, carrySecrets: false });
    return io.purge();
  });
}
