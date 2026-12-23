import type { Filters } from "./api";
import { labelOf } from "./fields";
import { describeRule } from "./RulePicker";
import { formatTime } from "./time";

interface Props {
  filters: Filters;
  onChange: (part: Partial<Filters>) => void;
  onToggle: (field: string, value: string) => void;
}

const at = (ts: number | null, open: string) => (ts === null ? open : formatTime(ts).slice(0, 19));

/** The active filters, each with a button to remove it. */
export default function FilterChips({ filters, onChange, onToggle }: Props) {
  const { from, to, rules, lists } = filters;
  if (from === null && to === null && !rules.length && !lists.length) return null;
  return (
    <div className="flex max-h-28 flex-wrap gap-2 overflow-y-auto border-b border-line px-4 py-2">
      {(from !== null || to !== null) && <Chip label={`${at(from, "Start")} to ${at(to, "end")}`} onRemove={() => onChange({ from: null, to: null })} />}
      {rules.map((rule, index) => (
        <Chip key={`rule:${index}`} label={describeRule(rule)} onRemove={() => onChange({ rules: rules.filter((_, other) => other !== index) })} />
      ))}
      {lists.flatMap(({ field, values }) => values.map(value => (
        <Chip key={`list:${field}:${value}`} label={`${labelOf(field)}: ${value}`} onRemove={() => onToggle(field, value)} />
      )))}
    </div>
  );
}

function Chip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="flex max-w-80 items-center gap-1 rounded-full bg-raised py-0.5 pl-3 pr-1">
      <span title={label} className="truncate">{label}</span>
      <button type="button" onClick={onRemove} aria-label={`Remove filter ${label}`} className="rounded-full px-1.5 text-muted hover:text-ink">×</button>
    </span>
  );
}
