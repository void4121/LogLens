import { useEffect, useState, type DragEvent } from "react";
import { getValues, type Facet, type FieldName, type Filters } from "./api";
import { allFields, labelOf, typeColor } from "./fields";
import { readSaved, save } from "./saved";

interface List {
  field: string;
  hidden: boolean;
}

const KEY = "ll-next-lists";
const DEFAULT: List[] = ["@type", "@source", "@event", "@actor", "@ip"].map(field => ({ field, hidden: false }));
const FEW = 12;
const ALL = 1000;

function savedLists(): List[] {
  const saved = readSaved(KEY);
  return Array.isArray(saved) ? saved.filter(list => typeof list?.field === "string").map(list => ({ field: list.field, hidden: list.hidden === true })) : DEFAULT;
}

interface Props {
  caseId: string;
  repo: string;
  filters: Filters;
  /** Imported fields that can get a list of their own. */
  fields: FieldName[];
  /** Changes when logs were added or removed. */
  version: number;
  onToggle: (field: string, value: string) => void;
  onRemove: (field: string) => void;
  onClearSource: (source: string) => void;
}

/** Lists of the most common values. The analyst chooses which fields get a list, and in what order. */
export default function FacetPanel({ caseId, repo, filters, fields, version, onToggle, onRemove, onClearSource }: Props) {
  const [lists, setLists] = useState(savedLists);
  const [dragged, setDragged] = useState<string | null>(null);
  const change = (next: List[]) => { setLists(next); save(KEY, next); };
  const place = (field: string, index: number) => {
    const moving = lists.find(list => list.field === field);
    if (!moving || index < 0 || index >= lists.length) return;
    const rest = lists.filter(list => list !== moving);
    change([...rest.slice(0, index), moving, ...rest.slice(index)]);
  };
  const unused = allFields(fields).filter(field => !lists.some(list => list.field === field));
  return (
    <>
      {lists.map((list, index) => (
        <ValueList
          key={list.field} caseId={caseId} repo={repo} filters={filters} version={version} {...list}
          onToggle={value => onToggle(list.field, value)}
          onHide={() => change(lists.map(other => (other === list ? { ...list, hidden: !list.hidden } : other)))}
          onRemove={() => { change(lists.filter(other => other !== list)); onRemove(list.field); }}
          onMove={step => place(list.field, index + step)}
          onDrag={setDragged}
          onDrop={event => { event.preventDefault(); if (dragged !== null) place(dragged, index); setDragged(null); }}
          onClearSource={list.field === "@source" ? onClearSource : undefined}
        />
      ))}
      <select
        aria-label="Add a filter list" value=""
        onChange={event => change([...lists, { field: event.target.value, hidden: false }])}
        className="w-full rounded-md border border-line bg-raised px-2 py-1.5 text-muted"
      >
        <option value="">Filter by another field…</option>
        {unused.map(field => <option key={field} value={field}>{labelOf(field)}</option>)}
      </select>
    </>
  );
}

interface ListProps extends List {
  caseId: string;
  repo: string;
  filters: Filters;
  version: number;
  onToggle: (value: string) => void;
  onHide: () => void;
  onRemove: () => void;
  onMove: (step: number) => void;
  onDrag: (field: string | null) => void;
  onDrop: (event: DragEvent) => void;
  onClearSource: ((source: string) => void) | undefined;
}

/** Ticking several values in one list matches any of them. */
function ValueList({ caseId, repo, filters, version, field, hidden, onToggle, onHide, onRemove, onMove, onDrag, onDrop, onClearSource }: ListProps) {
  const [facet, setFacet] = useState<Facet | null>(null);
  const [text, setText] = useState("");
  const [find, setFind] = useState("");
  const [all, setAll] = useState(false);
  const [error, setError] = useState("");
  const label = labelOf(field);
  const chosen = filters.lists.find(list => list.field === field)?.values ?? [];
  // The sort order does not change the counts.
  const query = JSON.stringify({ ...filters, oldest_first: false });

  useEffect(() => {
    const timer = setTimeout(() => setFind(text), 250);
    return () => clearTimeout(timer);
  }, [text]);

  useEffect(() => {
    if (hidden) return;
    const controller = new AbortController();
    getValues(caseId, repo, JSON.parse(query) as Filters, field, { limit: all ? ALL : FEW, find }, controller.signal)
      .then(found => { setFacet(found); setError(""); })
      .catch((reason: Error) => { if (!controller.signal.aborted) setError(reason.message); });
    return () => controller.abort();
  }, [caseId, repo, field, query, find, all, hidden, version]);

  const more = facet ? facet.distinct - facet.values.length : 0;
  const small = "px-1 text-muted hover:text-ink";
  return (
    <fieldset className="mb-4 min-w-0" onDragOver={event => event.preventDefault()} onDrop={onDrop}>
      <legend className="mb-1 flex w-full items-center font-semibold">
        <button
          type="button" draggable aria-label={`Move the ${label} list`} title="Drag to reorder, or press the up and down arrow keys"
          onDragStart={event => { event.dataTransfer.setData("text/plain", field); onDrag(field); }} onDragEnd={() => onDrag(null)}
          onKeyDown={event => {
            const step = event.key === "ArrowUp" ? -1 : event.key === "ArrowDown" ? 1 : 0;
            if (step) { event.preventDefault(); onMove(step); }
          }}
          className={`${small} cursor-grab`}
        >⋮⋮</button>
        <span className="min-w-0 flex-1 wrap-anywhere">{label}{facet && !hidden && <span className="font-normal text-muted"> ({facet.distinct.toLocaleString()})</span>}</span>
        <button type="button" onClick={onHide} aria-expanded={!hidden} aria-label={`${hidden ? "Show" : "Hide"} the ${label} values`} className={`${small} font-normal`}>{hidden ? "Show" : "Hide"}</button>
        <button type="button" onClick={onRemove} aria-label={`Remove the ${label} list`} className={small}>×</button>
      </legend>
      {!hidden && (
        <>
          {facet && (text || facet.distinct > FEW) && (
            <input type="search" value={text} onChange={event => setText(event.target.value)} placeholder={`Search ${label.toLowerCase()}`} aria-label={`Search ${label}`} className="mb-1 w-full rounded-md border border-line bg-raised px-2 py-1" />
          )}
          <div className={all ? "max-h-96 overflow-y-auto" : ""}>
            {facet?.values.map(({ value, count }) => (
              <div key={value} className="group flex items-center rounded hover:bg-raised">
                <label title={value} className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 px-1 py-0.5">
                  <input type="checkbox" checked={chosen.includes(value)} onChange={() => onToggle(value)} className="accent-accent" />
                  {field === "@type" && <span className="size-2.5 shrink-0 rounded-sm" style={{ background: typeColor(value) }} />}
                  <span className="min-w-0 flex-1 truncate">{value}</span>
                  <span className="tabular-nums text-muted">{count.toLocaleString()}</span>
                </label>
                {onClearSource && <button type="button" onClick={() => onClearSource(value)} aria-label={`Remove all events from ${value}`} title="Remove this source" className={small}>×</button>}
              </div>
            ))}
          </div>
          {facet && !facet.values.length && <p className="px-1 text-xs text-muted">No values {find ? "match" : "in these events"}.</p>}
          {more > 0 && !all && <button type="button" onClick={() => setAll(true)} className="px-1 text-xs text-accent hover:underline">Show all {facet!.distinct.toLocaleString()}</button>}
          {more > 0 && all && <p className="px-1 text-xs text-muted">{more.toLocaleString()} more. Search to narrow them.</p>}
          {all && <button type="button" onClick={() => setAll(false)} className="px-1 text-xs text-accent hover:underline">Show fewer</button>}
          {error && <p role="alert" className="text-danger">{error}</p>}
        </>
      )}
    </fieldset>
  );
}
