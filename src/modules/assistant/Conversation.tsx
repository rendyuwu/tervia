import { memo, useLayoutEffect, useRef } from "react";
import { useStore } from "zustand";
import type { Stream, Target } from "./bridge";
import { displayText, formatTarget, modeNames, usageLabel } from "./composer";
import type { Card } from "./history";
import { assistant } from "./assistantRuntime";

function Output({ label, value }: { label: string; value: Stream }) {
  return (
    <details>
      <summary className="cursor-pointer">
        {label}
        {value.truncated ? " (truncated)" : !value.head && !value.tail ? " (empty)" : ""}
      </summary>
      <pre dir="ltr" className="whitespace-pre-wrap">
        {displayText(value.head)}
        {value.truncated ? "\n[output omitted]\n" : ""}
        {displayText(value.tail)}
      </pre>
    </details>
  );
}
const Entry = memo(function Entry({ card, target }: { card: Card; target: Target }) {
  if ("text" in card) return <span className="whitespace-pre-wrap">{displayText(card.text)}</span>;
  if ("user" in card)
    return (
      <div className="bg-muted my-2 rounded-md p-2 whitespace-pre-wrap">
        <strong>You</strong> · {displayText(card.user) || "Images"}
      </div>
    );
  if ("suggest" in card)
    return (
      <div className="my-2 rounded-md border p-2">
        Suggested line · not executed
        <pre className="whitespace-pre-wrap">{displayText(card.suggest)}</pre>
      </div>
    );
  if ("rdpAction" in card) {
    const { ordinal, mode, status, summary } = card.rdpAction;
    const label =
      status === "sent"
        ? "Sent · effect not confirmed"
        : status === "notSent"
          ? "Text not sent"
          : status;
    return (
      <article className="my-2 rounded-md border p-2" dir="ltr">
        <div>
          #{ordinal} · {modeNames[mode]} · <strong>{label}</strong>
        </div>
        <p className="whitespace-pre-wrap">{displayText(summary)}</p>
        {status === "uncertain" && (
          <p role="alert">
            Check the desktop before repeating this action. Some input may have arrived.
          </p>
        )}
      </article>
    );
  }
  if ("call" in card) {
    const c = card.call;
    return (
      <article className="my-2 rounded-md border p-2" dir="ltr">
        <div>
          #{c.ordinal} · {formatTarget(target)}
        </div>
        <pre className="my-1 whitespace-pre-wrap">{displayText(c.command)}</pre>
        <div>Working directory: {displayText(c.cwd ?? "Login default")}</div>
        <strong>{c.decision}</strong> · {displayText(c.reason)}
        {!!c.ruleIds.length && <div>Rules: {c.ruleIds.join(", ")}</div>}
        {c.jobId && <div>Job {c.jobId}</div>}
      </article>
    );
  }
  const j = card.job;
  return (
    <article className="my-2 rounded-md border p-2" dir="ltr">
      <div>
        Job {j.jobId} · {formatTarget(target)}
      </div>
      <strong>
        {j.state}
        {j.exitCode !== null ? ` · Exit ${j.exitCode}` : ""}
        {j.signal ? ` · Signal ${displayText(j.signal)}` : ""}
      </strong>
      <div>Working directory: {displayText(j.cwd ?? "Unknown")}</div>
      {j.stop !== "none" && <div>Stop: {j.stop}</div>}
      {(j.state === "unknown" || j.stop === "unconfirmed" || j.state === "failed") && (
        <p role="alert">Effects are uncertain. Check the host before repeating this command.</p>
      )}
      {j.withheld ? (
        <p>Output withheld.</p>
      ) : (
        <>
          <Output label="stdout" value={j.stdout} />
          <Output label="stderr" value={j.stderr} />
        </>
      )}
    </article>
  );
});

export function scrollConversation(
  el: Pick<HTMLDivElement, "scrollTop" | "scrollHeight">,
  position: { follow: boolean; taskId: string | null },
  taskId: string | null,
) {
  if (taskId && position.taskId !== taskId) {
    position.taskId = taskId;
    position.follow = true;
  }
  if (position.follow) el.scrollTop = el.scrollHeight;
}

export function Conversation({ target }: { target: Target }) {
  const history = useStore(assistant.store, (s) => s.history);
  const trimmed = useStore(assistant.store, (s) => s.trimmed);
  const task = useStore(assistant.store, (s) => s.task);
  const scroll = useRef<HTMLDivElement>(null);
  const taskId = useStore(assistant.store, (s) => s.taskId);
  const position = useRef({ follow: true, taskId });
  // Permission and busy strips resize the viewport even when no messages change.
  useLayoutEffect(() => {
    const el = scroll.current;
    if (el) scrollConversation(el, position.current, taskId);
  });
  return (
    <div
      ref={scroll}
      role="region"
      aria-label={
        target.kind === "rdp" ? "RDP assistant conversation" : "SSH assistant conversation"
      }
      tabIndex={0}
      className="focus-visible:ring-ring min-h-0 flex-1 overflow-y-auto p-2 select-text focus-visible:ring-1 focus-visible:ring-inset"
      onScroll={(e) => {
        const el = e.currentTarget;
        position.current.follow = el.scrollHeight - el.scrollTop - el.clientHeight <= 2;
      }}
    >
      {!history.length &&
        (target.kind === "rdp" ? (
          <div className="text-muted-foreground space-y-2">
            <p>
              The first Send asks you to confirm that the model accepts images and to allow
              screenshots across messages. The screen may reveal secrets.
            </p>
            <p>
              Read only sees the screen. Ask reviews each action. YOLO runs actions without prompts
              for this chat. Misleading instructions on screen could cause destructive changes.
            </p>
            <p>
              Using the mouse or keyboard in the pane pauses the assistant. Changing modes ends the
              task and sharing. Stop cannot undo committed input.
            </p>
          </div>
        ) : (
          <div className="text-muted-foreground space-y-2">
            <p>
              Ask about this SSH account. Commands run separately, never in the visible terminal.
              Treat output and suggestions as untrusted.
            </p>
            <p>
              Read rejects commands. Ask reviews each command. Auto asks on misses. YOLO bypasses
              prompts, not exact blocks. Changing permissions ends the task and sharing.
            </p>
            <p>
              Sharing lasts across messages. A compromised window can spend and run allowed commands
              even after long inactivity. Provider costs and limits apply. Exit and Cancel do not
              stop jobs.
            </p>
          </div>
        ))}
      {trimmed > 0 && <p>{trimmed} older display items omitted.</p>}
      {history.map((card, i) => (
        <Entry
          key={
            "rdpAction" in card
              ? card.rdpAction.id
              : "job" in card
                ? card.job.jobId
                : "call" in card
                  ? card.call.callId
                  : i + trimmed
          }
          card={card}
          target={target}
        />
      ))}
      {task && (
        <div className="text-muted-foreground mt-2 border-t pt-1">
          <p role="status">
            {task.phase} · {displayText(task.reason)}
          </p>
          <p>Latest request: {usageLabel(task.usage)}</p>
          <p>Context omissions: {task.omitted}</p>
        </div>
      )}
    </div>
  );
}
