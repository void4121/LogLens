import { useState } from "react";
import type { FieldName } from "./api";
import {
  DEFAULT_COLUMNS, MAIN_COLUMNS, MAX_FIELDS, columnLabel, deleteLayout, fieldColumn, importedField, layoutExists, matchingPresets, readLayouts, saveLayout,
} from "./columnSets";
import Popover from "./Popover";

const SHOWN = 100;

interface Props {
  fields: FieldName[];
  columns: string[];
  onOpen: () => void;
  onChange: (columns: string[]) => void;
}

/** Chooses and orders the columns of the table. Imported fields shown here are also in CSV exports. */
export default function ColumnPicker({ fields, columns, onOpen, onChange }: Props) {
  const [text, setText] = useState("");
  const about = new Map(fields.map(field => [fieldColumn(field.name), field]));
  const everything = [...Object.keys(MAIN_COLUMNS), ...about.keys()];
  const wanted = text.trim().toLowerCase();
  const matches = everything.filter(column =>
    !columns.includes(column) && `${columnLabel(column)} ${about.get(column)?.example ?? ""}`.toLowerCase().includes(wanted));
  const full = columns.filter(column => importedField(column) !== null).length >= MAX_FIELDS;
  const move = (index: number, step: number) => {
    const next = [...columns];
    next.splice(index + step, 0, ...next.splice(index, 1));
    onChange(next);
  };
  const limited = (names: string[]) => {
    let left = MAX_FIELDS;
    onChange(names.filter(column => importedField(column) === null || left-- > 0));
  };
  const row = "flex min-w-0 flex-1 cursor-pointer items-center gap-2 rounded px-1 py-0.5 hover:bg-raised";
  const arrow = "px-1 text-muted hover:text-ink disabled:opacity-30";
  return (
    <Popover label="Columns" onOpen={onOpen}>
      <Layouts fields={fields} columns={columns} everything={everything} onChange={limited} />
      <p className="px-1 text-xs text-muted">Time is always shown. You can also drag the headings in the table.</p>
      {columns.map((column, index) => (
        <div key={column} className="flex items-center">
          <label title={columnLabel(column)} className={row}>
            <input type="checkbox" checked onChange={() => onChange(columns.filter(other => other !== column))} className="accent-accent" />
            <span className="truncate">{columnLabel(column)}</span>
          </label>
          <button type="button" disabled={index === 0} onClick={() => move(index, -1)} aria-label={`Move ${columnLabel(column)} left`} className={arrow}>↑</button>
          <button type="button" disabled={index === columns.length - 1} onClick={() => move(index, 1)} aria-label={`Move ${columnLabel(column)} right`} className={arrow}>↓</button>
        </div>
      ))}
      <input
        type="search" value={text} onChange={event => setText(event.target.value)}
        placeholder="Find a column by name or example" aria-label="Find a column"
        className="my-2 rounded-md border border-line bg-raised px-2 py-1.5"
      />
      {matches.slice(0, SHOWN).map(column => {
        const field = about.get(column);
        return (
          <label key={column} title={field?.example} className={row}>
            <input type="checkbox" checked={false} disabled={full && field !== undefined} onChange={() => onChange([...columns, column])} className="accent-accent" />
            <span className="min-w-0 flex-1">
              <span className="block truncate">{columnLabel(column)}</span>
              {field && <span className="block truncate text-xs text-muted">{field.example ? `Example: ${field.example}` : "No values in these logs"}</span>}
            </span>
            {field && <span title="Events with a value" className="tabular-nums text-muted">{field.count.toLocaleString()}</span>}
          </label>
        );
      })}
      {matches.length > SHOWN && <p className="px-1 text-xs text-muted">{matches.length - SHOWN} more. Type to narrow them.</p>}
      {matches.length === 0 && <p className="px-1 text-muted">No other columns match.</p>}
    </Popover>
  );
}

interface LayoutProps {
  fields: FieldName[];
  columns: string[];
  everything: string[];
  onChange: (columns: string[]) => void;
}

/** Presets that suit these logs, and the analyst's own saved layouts. */
function Layouts({ fields, columns, everything, onChange }: LayoutProps) {
  const [layouts, setLayouts] = useState(readLayouts);
  const [name, setName] = useState("");
  const presets = matchingPresets(fields.map(field => field.name));
  const small = "rounded-md border border-line bg-raised px-2 py-1 hover:border-accent disabled:opacity-40";
  const save = () => {
    const wanted = name.trim();
    if (!wanted || (layoutExists(wanted) && !confirm(`Replace the saved "${wanted}" layout?`))) return;
    saveLayout(wanted, columns);
    setLayouts(readLayouts());
    setName("");
  };
  return (
    <div className="mb-3 space-y-2 border-b border-line pb-3">
      <div role="group" aria-label="Column presets" className="flex flex-wrap gap-1">
        {presets.map((preset, index) => (
          <button key={preset.name} type="button" title={preset.columns.map(columnLabel).join(", ")} onClick={() => onChange(preset.columns)} className={small}>
            {preset.name}{index === 0 && " (best match)"}
          </button>
        ))}
        <button type="button" onClick={() => onChange(DEFAULT_COLUMNS)} className={small}>Main columns</button>
        <button type="button" onClick={() => onChange(everything)} className={small}>All fields</button>
        <button type="button" onClick={() => onChange([])} className={small}>Time only</button>
      </div>
      {layouts.map(layout => (
        <div key={layout.name} className="flex items-center gap-1">
          <button type="button" onClick={() => onChange(layout.columns)} className={`${small} min-w-0 flex-1 truncate text-left`}>{layout.name}</button>
          <button
            type="button" aria-label={`Delete the ${layout.name} layout`} className="px-1.5 text-muted hover:text-ink"
            onClick={() => { if (confirm(`Delete the saved "${layout.name}" layout?`)) { deleteLayout(layout.name); setLayouts(readLayouts()); } }}
          >×</button>
        </div>
      ))}
      <form className="flex gap-1" onSubmit={event => { event.preventDefault(); save(); }}>
        <input value={name} onChange={event => setName(event.target.value)} maxLength={80} placeholder="Save these columns as…" aria-label="Layout name" className="min-w-0 flex-1 rounded-md border border-line bg-raised px-2 py-1" />
        <button type="submit" disabled={!name.trim()} className={small}>Save</button>
      </form>
    </div>
  );
}
