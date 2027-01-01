import { assistant } from "@/modules/assistant/assistantRuntime";
import { leaves, disposeSession, leafIds } from "@/modules/terminal";
import { type Tab } from "@/modules/tabs";
import { savedActiveTabIndex, serializeTabs, useWorkspacesStore } from "@/modules/workspaces";
// Deep import: `restoreWorkspaceEntry` lives beside the serializer so the
// workspace verify script can execute it (see its doc comment).
import { restoreWorkspaceEntry } from "@/modules/workspaces/serialize";
import { useCallback, type RefObject } from "react";

type Params = {
  wsActiveId: string | null;
  wsList: { id: string }[];
  tabs: Tab[];
  activeId: number;
  wsSaveTabs: (
    workspaceId: string,
    saved: ReturnType<typeof serializeTabs>,
    activeTabIndex: number,
    liveTabCount?: number,
  ) => void;
  wsSetActive: (id: string | null) => void;
  wsCreate: (name: string) => { id: string };
  wsRemove: (id: string) => void;
  allocId: () => number;
  replaceAllTabs: (tabs: Tab[], activeId: number | null) => void;
  liveTabsByWorkspace: RefObject<Map<string, { tabs: Tab[]; activeId: number | null }>>;
  skipNextSnapshotRef: RefObject<boolean>;
};

/**
 * Workspace switch / create / close orchestration. Bundles the three
 * callbacks that move live tab trees between workspaces while keeping PTY /
 * xterm sessions attached. The shared refs (`liveTabsByWorkspace`,
 * `skipNextSnapshotRef`) live in App because other effects read them; they
 * are passed in here.
 */
export function useWorkspaceSwitching({
  wsActiveId,
  wsList,
  tabs,
  activeId,
  wsSaveTabs,
  wsSetActive,
  wsCreate,
  wsRemove,
  allocId,
  replaceAllTabs,
  liveTabsByWorkspace,
  skipNextSnapshotRef,
}: Params): {
  switchToWorkspace: (workspaceId: string) => void;
  createNewWorkspace: () => void;
  closeWorkspace: (workspaceId: string) => void;
} {
  const switchToWorkspace = useCallback(
    (workspaceId: string) => {
      if (workspaceId === wsActiveId) return;
      // Snapshot current first.
      if (wsActiveId) {
        // Disk snapshot for restart. Drops live ids, keeps cwd/path.
        const saved = serializeTabs(tabs);
        wsSaveTabs(wsActiveId, saved, savedActiveTabIndex(tabs, activeId), tabs.length);
        // Live snapshot for in-session switches. Keeps leaf ids so the
        // existing PTY/xterm sessions stay attached on return.
        liveTabsByWorkspace.current.set(wsActiveId, {
          tabs,
          activeId,
        });
      }
      wsSetActive(workspaceId);
      // Prefer the live cache so the leaf ids match the running terminal
      // sessions and the dispose effect doesn't kill them.
      const cached = liveTabsByWorkspace.current.get(workspaceId);
      if (cached && cached.tabs.length > 0) {
        replaceAllTabs(cached.tabs, cached.activeId);
        return;
      }
      const next = useWorkspacesStore.getState().workspaces.find((w) => w.id === workspaceId);
      if (!next) return;
      // One call for the tabs AND the tab to focus: the saved index has to be
      // re-based onto the tabs that survived restore, and doing that here (as
      // this used to, by clamping the raw index) is how two of the three call
      // sites landed on the wrong tab.
      const restored = restoreWorkspaceEntry(next, allocId);
      replaceAllTabs(restored.tabs, restored.activeId);
    },
    [wsActiveId, tabs, activeId, wsSaveTabs, wsSetActive, allocId, replaceAllTabs],
  );

  const createNewWorkspace = useCallback(() => {
    const n = wsList.length + 1;
    const ws = wsCreate(`Workspace ${n}`);
    switchToWorkspace(ws.id);
  }, [wsList.length, wsCreate, switchToWorkspace]);

  const disposeWorkspace = useCallback(
    (workspaceId: string) => {
      const wasActive = workspaceId === wsActiveId;
      // Closing the active workspace: skip the next auto-snapshot so the
      // closing workspace's live tabs don't clobber the neighbor's saved
      // tabs.
      if (wasActive) skipNextSnapshotRef.current = true;
      // Dispose the closed workspace's terminal sessions before dropping the
      // cache. For a NON-active workspace these leaves live only in this cache
      // (not in `tabs`), so the `[tabs]`-keyed orphan-reconcile effect never
      // runs for them - their xterm + 5k-line scrollback (~6 MB each) would
      // otherwise leak in the module `sessions` Map until the app exits.
      // disposeSession is idempotent, so this is safe even when the reconcile
      // pass (active-workspace close) also covers them.
      const closing = liveTabsByWorkspace.current.get(workspaceId);
      if (closing) {
        for (const t of closing.tabs) {
          if (t.kind !== "pane") continue;
          for (const leaf of leaves(t.paneTree)) {
            if (leaf.leafKind === "terminal") disposeSession(leaf.id);
          }
        }
      }
      // Drop the cached live tabs so the closed workspace's leaves stop
      // being "live" and the next tabs-effect pass disposes their PTYs.
      liveTabsByWorkspace.current.delete(workspaceId);
      wsRemove(workspaceId);
      if (!wasActive) return;
      const nextActiveId = useWorkspacesStore.getState().activeId;
      const next = useWorkspacesStore.getState().workspaces.find((w) => w.id === nextActiveId);
      if (!next) return;
      const cached = nextActiveId !== null ? liveTabsByWorkspace.current.get(nextActiveId) : null;
      if (cached && cached.tabs.length > 0) {
        replaceAllTabs(cached.tabs, cached.activeId);
        return;
      }
      // Same re-basing as the switch path above, for the neighbour this falls
      // back to.
      const restored = restoreWorkspaceEntry(next, allocId);
      replaceAllTabs(restored.tabs, restored.activeId);
    },
    [wsActiveId, wsRemove, allocId, replaceAllTabs],
  );

  const closeWorkspace = useCallback(
    (workspaceId: string) => {
      const closing =
        workspaceId === wsActiveId
          ? tabs
          : (liveTabsByWorkspace.current.get(workspaceId)?.tabs ?? []);
      const ids = closing.flatMap((t) => (t.kind === "pane" ? leafIds(t.paneTree) : []));
      assistant.guard(ids, () => disposeWorkspace(workspaceId));
    },
    [wsActiveId, tabs, disposeWorkspace, liveTabsByWorkspace],
  );

  return { switchToWorkspace, createNewWorkspace, closeWorkspace };
}
