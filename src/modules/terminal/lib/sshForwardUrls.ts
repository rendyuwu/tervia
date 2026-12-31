import { createStore } from "zustand/vanilla";

// The publication belongs to the live shell, not to its React mount.
export const sshForwardUrls = createStore<{ urls: ReadonlyMap<number, { url: string }> }>(() => ({
  urls: new Map(),
}));

export function setSshForwardUrl(leafId: number, url: string | null): void {
  sshForwardUrls.setState((s) => {
    if (url === null && !s.urls.has(leafId)) return s;
    const urls = new Map(s.urls);
    if (url === null) urls.delete(leafId);
    else urls.set(leafId, { url });
    return { urls };
  });
}
