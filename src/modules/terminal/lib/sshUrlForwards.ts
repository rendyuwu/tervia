import type { SshForwardHandle } from "@/modules/ssh/bridge";
import { remotePortOf, toLocalUrl } from "./forwardUrl";

type Deps = {
  open: (id: number, remotePort: number) => Promise<SshForwardHandle>;
  close: (id: number, boundPort: number, generation: number) => Promise<boolean>;
  publish: (url: string | null) => void;
  onBindFailure: (remotePort: number, error: unknown) => void;
};

// The bind says nothing about the destination. See KNOWN-LIMITS.md.
export function sshLocalForwardLabel(url: string): string {
  return `Open local forward ${url} in your browser (remote service not verified)`;
}

export function createSshUrlForwards(deps: Deps) {
  // A bind is shared by every URL on that remote port, even while it is pending.
  const forwards = new Map<number, Promise<SshForwardHandle | null>>();
  let sessionId: number | null = null;
  let latest: string | null = null;
  let published: string | null = null;
  let released = false;

  async function announce(url: string): Promise<void> {
    if (released) return;
    const port = remotePortOf(url);
    if (port === null) return;
    latest = url;
    if (sessionId === null || url === published) return;

    let pending = forwards.get(port);
    if (!pending) {
      pending = deps.open(sessionId, port).catch((error: unknown) => {
        forwards.delete(port);
        if (!released) deps.onBindFailure(port, error);
        return null;
      });
      forwards.set(port, pending);
    }

    const handle = await pending;
    if (released || !handle || url !== latest || url === published) return;
    const local = toLocalUrl(url, handle.boundPort);
    if (!local) return;
    published = url;
    deps.publish(local);
  }

  return {
    announce,
    start(id: number): void {
      if (released) return;
      sessionId = id;
      // Channel output can arrive before the shell claim resolves.
      if (latest !== null) void announce(latest);
    },
    release(): void {
      if (released) return;
      released = true;
      if (published !== null) deps.publish(null);
      latest = published = null;
      const id = sessionId;
      if (id !== null) {
        for (const pending of forwards.values()) {
          void pending.then((h) => h && deps.close(id, h.boundPort, h.generation)).catch(() => {});
        }
      }
      forwards.clear();
    },
  };
}
