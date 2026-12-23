import { useState } from "react";
import { deleteLayout, fieldsOf, layoutExists, matchingPresets, readLayouts, saveLayout } from "./columnSets";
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
      <Layouts fieldNames={fields.map(field => field.value)} columns={columns} onChange={names => onChange(names.slice(0, MAX))} />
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

interface LayoutProps {
  fieldNames: string[];
  columns: string[];
  onChange: (columns: string[]) => void;
}

/** Presets that suit these logs, and the analyst's own saved layouts. */
function Layouts({ fieldNames, columns, onChange }: LayoutProps) {
  const [layouts, setLayouts] = useState(readLayouts);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const presets = matchingPresets(fieldNames);
  const small = "rounded-md border border-line bg-raised px-2 py-1 hover:border-accent disabled:opacity-40";
  const store = (work: () => void) => {
    try {
      work();
      setError("");
    } catch {
      setError("This browser would not save the layout.");
    }
    setLayouts(readLayouts());
  };
  const save = () => {
    const wanted = name.trim();
    if (!wanted || (layoutExists(wanted) && !confirm(`Replace the saved "${wanted}" layout?`))) return;
    store(() => saveLayout(wanted, columns));
    setName("");
  };
  return (
    <div className="mb-3 space-y-2 border-b border-line pb-3">
      <div role="group" aria-label="Column presets" className="flex flex-wrap gap-1">
        {presets.map((preset, index) => (
          <button key={preset.name} type="button" title={preset.columns.join(", ")} onClick={() => onChange(preset.columns)} className={small}>
            {preset.name}{index === 0 && " (best match)"}
          </button>
        ))}
        <button type="button" disabled={!columns.length} onClick={() => onChange([])} className={small}>None</button>
      </div>
      {layouts.map(layout => (
        <div key={layout.name} className="flex items-center gap-1">
          <button type="button" onClick={() => onChange(fieldsOf(layout))} className={`${small} min-w-0 flex-1 truncate text-left`}>{layout.name}</button>
          <button
            type="button" aria-label={`Delete the ${layout.name} layout`} className="px-1.5 text-muted hover:text-ink"
            onClick={() => { if (confirm(`Delete the saved "${layout.name}" layout?`)) store(() => deleteLayout(layout.name)); }}
          >×</button>
        </div>
      ))}
      <form className="flex gap-1" onSubmit={event => { event.preventDefault(); save(); }}>
        <input value={name} onChange={event => setName(event.target.value)} maxLength={80} placeholder="Save these columns as…" aria-label="Layout name" className="min-w-0 flex-1 rounded-md border border-line bg-raised px-2 py-1" />
        <button type="submit" disabled={!name.trim()} className={small}>Save</button>
      </form>
      {error && <p role="alert" className="text-danger">{error}</p>}
    </div>
  );
}
