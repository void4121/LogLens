import { useState } from "react";
import type { Filters } from "./api";
import Popover from "./Popover";
import { fromInput, toInput, zone } from "./time";

const HOUR = 3_600_000;
const RANGES: [string, number][] = [
  ["Last hour", HOUR], ["Last 24 hours", 24 * HOUR], ["Last 7 days", 7 * 24 * HOUR], ["Last 30 days", 30 * 24 * HOUR],
  ["Last 90 days", 90 * 24 * HOUR], ["Last 6 months", 182 * 24 * HOUR], ["Last 12 months", 365 * 24 * HOUR],
];

/** Limits the events to a recent period or to exact times. */
export default function TimeRange({ filters, onChange }: { filters: Filters; onChange: (part: Partial<Filters>) => void }) {
  const active = filters.from !== null || filters.to !== null;
  const choice = "rounded-md border border-line bg-raised px-2 py-1 text-left hover:border-accent";
  return (
    <Popover label={active ? "Time range (on)" : "All time"}>
      <div className="grid grid-cols-2 gap-1">
        <button type="button" onClick={() => onChange({ from: null, to: null })} className={choice}>All time</button>
        {RANGES.map(([name, length]) => (
          <button key={name} type="button" onClick={() => { const now = Date.now(); onChange({ from: now - length, to: now }); }} className={choice}>{name}</button>
        ))}
      </div>
      <p className="mt-3 text-muted">Exact times, in {zone()}</p>
      <TimeInput key={`from${filters.from}${zone()}`} label="From" value={filters.from} onChange={from => onChange({ from })} />
      <TimeInput key={`to${filters.to}${zone()}`} label="To" value={filters.to} onChange={to => onChange({ to })} />
    </Popover>
  );
}

/** Applies the time when the analyst leaves the box or presses Enter, not after each digit. */
function TimeInput({ label, value, onChange }: { label: string; value: number | null; onChange: (value: number | null) => void }) {
  const [text, setText] = useState(toInput(value));
  const apply = () => { if (text !== toInput(value)) onChange(text ? fromInput(text) : null); };
  return (
    <label className="mt-2 flex items-center gap-2">
      <span className="w-10">{label}</span>
      <input
        type="datetime-local" step={1} value={text} onChange={event => setText(event.target.value)} onBlur={apply}
        onKeyDown={event => { if (event.key === "Enter") apply(); }}
        className="min-w-0 flex-1 rounded-md border border-line bg-raised px-2 py-1"
      />
    </label>
  );
}
