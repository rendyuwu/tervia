import { useLayoutEffect, useRef, useState, type ReactNode } from "react";

type EditorError = { kind: "validation" | "failure"; message: string };

export function afterEdit(error: EditorError | null): EditorError | null {
  return error?.kind === "validation" ? null : error;
}

export function useEditorError() {
  const [error, setNotice] = useState<EditorError | null>(null);
  return {
    error,
    setError: (message: string | null) =>
      setNotice(message === null ? null : { kind: "failure", message }),
    setValidation: (message: string) => setNotice({ kind: "validation", message }),
    clearValidation: () => setNotice(afterEdit),
  };
}

export function EditorErrorLine({ error }: { error: EditorError | null }) {
  return error ? (
    <p
      role="alert"
      tabIndex={0}
      className="text-destructive max-h-24 shrink-0 overflow-y-auto text-[11px] [overflow-wrap:anywhere] focus-visible:outline"
    >
      {error.message}
    </p>
  ) : null;
}

/** Keep field-specific refusals by the control they refer to, even on a retry. */
export function InlineEditorError({ notice }: { notice: EditorError | string }) {
  const line = useRef<HTMLParagraphElement>(null);
  useLayoutEffect(() => {
    line.current?.scrollIntoView({ block: "nearest" });
  }, [notice]);
  return (
    <p ref={line} role="alert" className="text-destructive text-[10.5px] [overflow-wrap:anywhere]">
      {typeof notice === "string" ? notice : notice.message}
    </p>
  );
}

// The two presentational primitives both connection dialogs carried a private
// copy of. Shared here because the merged editor needs each of them twice - the
// label wrapper on every row, and the segmented button for the protocol toggle as
// well as the SSH auth tabs - and two toggles that look almost the same read as a
// bug.

/** A label above one control. */
export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-muted-foreground text-[11px] font-medium tracking-tight">{label}</span>
      {children}
    </div>
  );
}

/** One segment of a small exclusive group. `disabled` (optional, default
 *  `false`) is for a choice the CURRENT selection makes unavailable rather
 *  than one that never applies - `RuleEditorDialog.tsx`'s "with the host's
 *  terminal" option for a `-R`/`-D` rule, explained by that dialog's own
 *  caption rather than by a `title` here: this component is shared with the
 *  host and vault editors' Type rows, which have no such copy to give it. */
export function ToggleButton({
  active,
  onClick,
  disabled,
  title,
  children,
}: {
  active: boolean;
  onClick: () => void;
  disabled?: boolean;
  /** Hover name for a segment whose only visible content is an icon. */
  title?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      disabled={disabled}
      title={title}
      className={
        "flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] transition-colors " +
        (disabled
          ? "border-border/40 text-muted-foreground cursor-not-allowed bg-transparent opacity-60"
          : "cursor-pointer " +
            (active
              ? "border-accent bg-accent/60"
              : "border-border/60 hover:bg-accent/30 bg-transparent"))
      }
    >
      {children}
    </button>
  );
}
