import { useEffect, useRef, useState } from "react";
import { getFieldNames } from "./api";

const SHOWN = 100;
const MAX = 40;

interface Props {
  caseId: string;
  repo: string;
  columns: string[];
  onChange: (columns: string[]) => void;
}

/** Adds any imported field to the table and to CSV exports. */
export default function ColumnPicker({ caseId, repo, columns, onChange }: Props) {
  const [open, setOpen] = useState(false);
  const [fields, setFields] = useState<{ value: string; count: number }[] | null>(null);
  const [error, setError] = useState("");
  const [text, setText] = useState("");
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    getFieldNames(caseId, repo).then(setFields).catch((reason: Error) => setError(reason.message));
    const close = (event: Event) => {
      if (event instanceof KeyboardEvent ? event.key === "Escape" : !box.current?.contains(event.target as Node)) setOpen(false);
    };
    addEventListener("pointerdown", close);
    addEventListener("keydown", close);
    return () => { removeEventListener("pointerdown", close); removeEventListener("keydown", close); };
  }, [open, caseId, repo]);

  const matches = (fields ?? []).filter(({ value }) => !columns.includes(value) && value.toLowerCase().includes(text.trim().toLowerCase()));
  const row = "flex cursor-pointer items-center gap-2 rounded px-1 py-0.5 hover:bg-raised";
  return (
    <div ref={box} className="relative">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent">
        Columns{columns.length > 0 && ` (${columns.length} added)`}
      </button>
      {open && (
        <div className="absolute right-0 z-20 mt-1 flex max-h-[60vh] w-80 flex-col rounded-md border border-line bg-panel p-3 shadow-xl">
          <input
            type="search" autoFocus value={text} onChange={event => setText(event.target.value)}
            placeholder="Find an imported field" aria-label="Find an imported field"
            className="mb-2 rounded-md border border-line bg-raised px-2 py-1.5"
          />
          <div className="overflow-y-auto">
            {error && <p role="alert" className="text-danger">{error}</p>}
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
            {fields && matches.length === 0 && <p className="px-1 text-muted">No other fields match.</p>}
          </div>
        </div>
      )}
    </div>
  );
}
