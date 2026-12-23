import { useEffect, useMemo, useState } from "react";
import { FACETS, NO_FILTERS, getSummary, type EventRow, type EventSummary, type FacetName, type Filters } from "./api";
import EventDetail from "./EventDetail";
import EventTable from "./EventTable";
import FacetPanel from "./FacetPanel";
import TimeChart from "./TimeChart";
import { formatTime } from "./time";

/** Searches and browses one log set. */
export default function LogView({ caseId, repo }: { caseId: string; repo: string }) {
  const [filters, setFilters] = useState(NO_FILTERS);
  const [text, setText] = useState("");
  const [summary, setSummary] = useState<EventSummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [selected, setSelected] = useState<EventRow | null>(null);

  const change = (part: Partial<Filters>) => setFilters(current => ({ ...current, ...part }));

  useEffect(() => {
    const timer = setTimeout(() => setFilters(current => (current.q === text ? current : { ...current, q: text })), 250);
    return () => clearTimeout(timer);
  }, [text]);

  // Sorting changes the rows but not the counts, so it does not reload the summary.
  const countKey = useMemo(() => JSON.stringify({ ...filters, oldest_first: false }), [filters]);
  useEffect(() => {
    const controller = new AbortController();
    setBusy(true);
    getSummary(caseId, repo, JSON.parse(countKey) as Filters, controller.signal)
      .then(result => { setSummary(result); setError(""); setBusy(false); })
      .catch((reason: Error) => {
        if (controller.signal.aborted) return;
        setError(reason.message);
        setBusy(false);
      });
    return () => controller.abort();
  }, [caseId, repo, countKey]);

  const toggle = (name: FacetName, value: string) => {
    const chosen = filters[name];
    change({ [name]: chosen.includes(value) ? chosen.filter(item => item !== value) : [...chosen, value] });
  };
  const filtered = countKey !== JSON.stringify(NO_FILTERS);

  return (
    <div className="flex min-h-0 flex-1">
      <FacetPanel facets={summary?.facets} filters={filters} onToggle={toggle} />
      <main className="flex min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center gap-3 border-b border-line bg-panel px-4 py-2.5">
          <input
            type="search" value={text} onChange={event => setText(event.target.value)}
            placeholder="Search every field" aria-label="Search every field"
            className="min-w-56 flex-1 rounded-md border border-line bg-raised px-3 py-1.5"
          />
          <button type="button" onClick={() => change({ oldest_first: !filters.oldest_first })} className="rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent">
            {filters.oldest_first ? "Oldest first" : "Newest first"}
          </button>
          <button type="button" disabled={!filtered && !text} onClick={() => { setText(""); setFilters({ ...NO_FILTERS, oldest_first: filters.oldest_first }); }} className="rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40">
            Clear filters
          </button>
          <span role="status" className="w-full text-muted sm:w-auto">
            {summary ? `${summary.total.toLocaleString()} events${summary.undated ? `, ${summary.undated.toLocaleString()} without a time` : ""}` : ""}
            {busy ? " · Loading…" : ""}
          </span>
        </div>
        {error && <p role="alert" className="border-b border-line px-4 py-2 text-danger">{error}</p>}
        {(filters.from !== null || filters.to !== null || FACETS.some(name => filters[name].length > 0)) && (
          <div className="flex flex-wrap gap-2 border-b border-line px-4 py-2">
            {filters.from !== null && filters.to !== null && (
              <Chip label={`${formatTime(filters.from).slice(0, 19)} to ${formatTime(filters.to).slice(0, 19)}`} onRemove={() => change({ from: null, to: null })} />
            )}
            {FACETS.flatMap(name => filters[name].map(value => <Chip key={`${name}:${value}`} label={value} onRemove={() => toggle(name, value)} />))}
          </div>
        )}
        {summary && summary.bars.length > 1 && (
          <TimeChart bars={summary.bars} width={summary.bar_ms} onSelect={(from, to) => change({ from, to })} />
        )}
        {summary && (
          <EventTable caseId={caseId} repo={repo} filters={filters} total={summary.total} selectedId={selected?.id ?? null} onSelect={setSelected} onError={setError} />
        )}
      </main>
      {selected && <EventDetail caseId={caseId} repo={repo} event={selected} onClose={() => setSelected(null)} />}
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
