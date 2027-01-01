import { isModalOpen } from "@/modules/shortcuts/lib/modalRegistry";
import { sessions } from "@/modules/terminal/lib/sessionState";
import { bridge } from "./bridge";
import { hitComposer } from "./composer";
import { createAssistant } from "./lifecycle";

export const assistant = createAssistant(
  bridge,
  (leaf) => {
    const session = sessions.get(leaf);
    return session && !session.disposed && session.sshStatus.kind === "connected"
      ? session.sshBinding
      : undefined;
  },
  () => !document.hidden && document.hasFocus() && !isModalOpen(),
  (drop) =>
    !isModalOpen() &&
    hitComposer(drop, window.devicePixelRatio || 1, (x, y) => document.elementFromPoint(x, y)),
);
