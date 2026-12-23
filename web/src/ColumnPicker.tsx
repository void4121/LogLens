import { useState } from "react";
import Popover from "./Popover";

const SHOWN = 100;
const MAX = 40;

interface Props {
  fields: { value: string; count: number }[];
  columns: string[];
  onOpen: () => void;
  onChange: (columns: string[]) => void;
}

/** Adds any imported field to the table and to CSV exports. */
export default function ColumnPicker({ fields, columns, onOpen, onChange }: Props) {
  const [text, setText] = useState("");
  const matches = fields.filter(({ value }) => !columns.includes(value) && value.toLowerCase().includes(text.trim().toLowerCase()));
  const row = "flex cursor-pointer items-center gap-2 rounded px-1 py-0.5 hover:bg-raised";
  return (
    <Popover label={`Columns${columns.length ? ` (${columns.length} added)` : ""}`} onOpen={onOpen}>
      <input
        type="search" autoFocus value={text} onChange={event => setText(event.target.value)}
        placeholder="Find an imported field" aria-label="Find an imported field"
        className="mb-2 rounded-md border border-line bg-raised px-2 py-1.5"
      />
      {columns.map(name => (
        <label key={name} title={name} className={row}>
          <input type="checkbox" checked onChange={() => onChange(columns.filter(column => column !== name))} className="accent-accent" />
          <span className="truncate">{name}</span>
        </label>
      ))}
      {columns.length > 0 && <hr className="my-1 border-line" />}
      {matches.slice(0, SHOWN).map(({ value, count }) => (
        <label key={value} title={value} className={row}>
          <input type="checkbox" checked={false} disabled={columns.length >= MAX} onChange={() => onChange([...columns, value])} className="accent-accent" />
          <span className="min-w-0 flex-1 truncate">{value}</span>
          <span className="tabular-nums text-muted">{count.toLocaleString()}</span>
        </label>
      ))}
      {matches.length > SHOWN && <p className="px-1 text-xs text-muted">{matches.length - SHOWN} more. Type to narrow them.</p>}
      {matches.length === 0 && <p className="px-1 text-muted">No other fields match.</p>}
    </Popover>
  );
}
