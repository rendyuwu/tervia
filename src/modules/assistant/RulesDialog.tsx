import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import type { Chat, Rule } from "./bridge";
import { formatTarget, parseSlots } from "./composer";
import { assistant } from "./assistantRuntime";

export function RulesDialog({ chat, disabled }: { chat: Chat; disabled: boolean }) {
  const [open, setOpen] = useState(false);
  const [rules, setRules] = useState<Rule[]>([]);
  function update(id: string, patch: Partial<Rule>) {
    setRules((rows) => rows.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(value) => {
        if (value) setRules(chat.rules);
        setOpen(value);
      }}
    >
      <DialogTrigger asChild>
        <Button
          variant="link"
          size="xs"
          className="h-auto min-h-6 min-w-0 px-1 whitespace-normal"
          disabled={disabled}
        >
          Manage permission rules
        </Button>
      </DialogTrigger>
      <DialogContent data-assistant="" className="gap-3 sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Permission rules</DialogTitle>
          <DialogDescription className="[overflow-wrap:anywhere]">
            Device only · {formatTarget(chat.target)}. Exact blocks apply in every mode. In Auto,
            Ask overrides Allow. Unmatched commands ask. A rule is not a sandbox.
          </DialogDescription>
        </DialogHeader>
        {/* Leave room for the button's 1px press so a scrollbar cannot move it under the pointer. */}
        <div className="min-h-0 space-y-3 overflow-y-auto px-1 pb-px text-xs">
          <p>
            Use absolute program and working directory paths. Separate arguments with one space,
            alternatives with | (example: -Pk|-h /). No quotes, wildcards or dot segments. Up to 8
            arguments with 8 choices each, 32 expansions in total.
          </p>
          {!rules.length && <p>No rules. Auto needs an effective Allow.</p>}
          {rules.map((rule, i) => (
            <fieldset
              key={rule.id}
              className="border-border grid min-w-0 gap-2 rounded-md border p-2"
            >
              <legend>Rule {i + 1}</legend>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <select
                  aria-label={`Rule ${i + 1} decision`}
                  className="bg-background focus-visible:ring-ring h-7 rounded border px-1 focus-visible:ring-2"
                  value={rule.effect}
                  onChange={(e) => update(rule.id, { effect: e.target.value as Rule["effect"] })}
                >
                  <option value="block">Block in all modes</option>
                  <option value="askAuto">Ask in Auto</option>
                  <option value="allowAuto">Allow in Auto</option>
                </select>
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => setRules((rows) => rows.filter((r) => r.id !== rule.id))}
                >
                  Remove rule {i + 1}
                </Button>
              </div>
              <label>
                Program
                <Input
                  spellCheck={false}
                  placeholder="/usr/bin/df"
                  value={rule.program}
                  onChange={(e) => update(rule.id, { program: e.target.value })}
                />
              </label>
              <label>
                Arguments
                <Input
                  spellCheck={false}
                  placeholder="-Pk /"
                  value={rule.args.map((slot) => slot.join("|")).join(" ")}
                  onChange={(e) => update(rule.id, { args: parseSlots(e.target.value) })}
                />
              </label>
              <label>
                Working directory
                <Input
                  spellCheck={false}
                  placeholder="/"
                  value={rule.cwd}
                  onChange={(e) => update(rule.id, { cwd: e.target.value })}
                />
              </label>
            </fieldset>
          ))}
          <Button
            size="xs"
            variant="outline"
            disabled={rules.length >= 16}
            onClick={() =>
              setRules([
                ...rules,
                { id: crypto.randomUUID(), program: "", cwd: "", args: [], effect: "askAuto" },
              ])
            }
          >
            Add rule ({rules.length}/16)
          </Button>
        </div>
        <p className="text-xs">
          Review ends the task, sharing and elevated mode, even if declined. Check all expansions
          before saving.
        </p>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            Cancel
          </Button>
          <Button
            disabled={disabled}
            onClick={() => {
              setOpen(false);
              void assistant.change({ rules });
            }}
          >
            Review changes
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
