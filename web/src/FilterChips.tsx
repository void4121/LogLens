import { FACETS, type FacetName, type Filters } from "./api";
import { describeRule } from "./RulePicker";
import { formatTime } from "./time";

interface Props {
  filters: Filters;
  onChange: (part: Partial<Filters>) => void;
  onToggle: (name: FacetName, value: string) => void;
  onToggleField: (field: string, value: string) => void;
}

/** The active filters, each with a button to remove it. */
export default function FilterChips({ filters, onChange, onToggle, onToggleField }: Props) {
  const { from, to, rules, lists } = filters;
  if (from === null && to === null && !rules.length && !lists.length && FACETS.every(name => !filters[name].length)) return null;
  return (
    <div className="flex flex-wrap gap-2 border-b border-line px-4 py-2">
      {from !== null && to !== null && (
        <Chip label={`${formatTime(from).slice(0, 19)} to ${formatTime(to).slice(0, 19)}`} onRemove={() => onChange({ from: null, to: null })} />
      )}
      {rules.map((rule, index) => (
        <Chip key={`rule:${index}`} label={describeRule(rule)} onRemove={() => onChange({ rules: rules.filter((_, other) => other !== index) })} />
      ))}
      {FACETS.flatMap(name => filters[name].map(value => <Chip key={`${name}:${value}`} label={value} onRemove={() => onToggle(name, value)} />))}
      {lists.flatMap(({ field, values }) => values.map(value => (
        <Chip key={`list:${field}:${value}`} label={`${field}: ${value}`} onRemove={() => onToggleField(field, value)} />
      )))}
    </div>
  );
}

function Chip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="flex max-w-80 items-center gap-1 rounded-full bg-raised py-0.5 pl-3 pr-1">
      <span className="truncate">{label}</span>
      <button type="button" onClick={onRemove} aria-label={`Remove filter ${label}`} className="rounded-full px-1.5 text-muted hover:text-ink">×</button>
    </span>
  );
}
