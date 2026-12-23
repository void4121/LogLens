import { useEffect, useMemo, useState } from "react";
import { FACETS, NO_FILTERS, getCsv, getFieldNames, getPage, getSummary, type EventRow, type EventSummary, type FacetName, type Filters } from "./api";
import { pinEvents, pinsOf, readCase, unpinEvent, type CaseFile } from "./caseFile";
import ColumnPicker from "./ColumnPicker";
import EventDetail from "./EventDetail";
import EventTable from "./EventTable";
import FacetPanel from "./FacetPanel";
import ImportPanel from "./ImportPanel";
import RulePicker, { describeRule } from "./RulePicker";
import TimeChart from "./TimeChart";
import { formatTime } from "./time";

/** Larger sets are better narrowed first: a timeline is meant to be read. */
const PIN_ALL_LIMIT = 200;
const COLUMNS_KEY = "ll-next-columns";

function savedColumns(): string[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(COLUMNS_KEY) ?? "[]");
    return Array.isArray(saved) ? saved.filter(name => typeof name === "string") : [];
  } catch {
    return [];
  }
}

/** Searches and browses one log set. */
export default function LogView({ caseId, repo }: { caseId: string; repo: string }) {
  const [filters, setFilters] = useState(NO_FILTERS);
  const [text, setText] = useState("");
  const [summary, setSummary] = useState<EventSummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [selected, setSelected] = useState<EventRow | null>(null);
  const [columns, setColumns] = useState(savedColumns);
  const [caseFile, setCaseFile] = useState<CaseFile | null>(null);
  const [fields, setFields] = useState<{ value: string; count: number }[]>([]);
  const [imports, setImports] = useState(0);
  const pins = useMemo(() => pinsOf(caseFile), [caseFile]);
  const [working, setWorking] = useState(false);
  const query = useMemo(() => ({ ...filters, columns }), [filters, columns, imports]);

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
  }, [caseId, repo, countKey, imports]);

  useEffect(() => {
    // Read again on return to this tab, because the case may have changed there.
    const load = () => { readCase(caseId).then(setCaseFile).catch((reason: Error) => setError(reason.message)); };
    load();
    addEventListener("focus", load);
    return () => removeEventListener("focus", load);
  }, [caseId]);

  const run = async (work: () => Promise<void>) => {
    setWorking(true);
    setError("");
    try {
      await work();
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setWorking(false);
    }
  };
  const togglePin = (event: EventRow) => {
    if (pins.get(event.id) && !confirm("Remove this event and its note from the timeline?")) return;
    void run(async () => setCaseFile(pins.has(event.id) ? await unpinEvent(caseId, event.id) : await pinEvents(caseId, repo, [event])));
  };
  const pinAll = () => {
    if (!summary || !confirm(`Pin all ${summary.total} matching events to the case timeline?`)) return;
    void run(async () => {
      const events = await getPage(caseId, repo, query, 0, PIN_ALL_LIMIT, new AbortController().signal);
      setCaseFile(await pinEvents(caseId, repo, events));
    });
  };
  const loadFields = () => { getFieldNames(caseId, repo).then(setFields).catch((reason: Error) => setError(reason.message)); };
  const exportCsv = () => run(async () => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await getCsv(caseId, repo, query));
    link.download = "events.csv";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
  });
  const changeColumns = (names: string[]) => {
    setColumns(names);
    try {
      localStorage.setItem(COLUMNS_KEY, JSON.stringify(names));
    } catch {
      // Storage is blocked: the choice lasts until the page closes.
    }
  };

  const toggle = (name: FacetName, value: string) => {
    const chosen = filters[name];
    change({ [name]: chosen.includes(value) ? chosen.filter(item => item !== value) : [...chosen, value] });
  };
  const filtered = countKey !== JSON.stringify(NO_FILTERS);

  const button = "rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40";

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
          <button type="button" onClick={() => change({ oldest_first: !filters.oldest_first })} className={button}>
            {filters.oldest_first ? "Oldest first" : "Newest first"}
          </button>
          <button type="button" disabled={!filtered && !text} onClick={() => { setText(""); setFilters({ ...NO_FILTERS, oldest_first: filters.oldest_first }); }} className={button}>
            Clear filters
          </button>
          <RulePicker filters={filters} fieldNames={fields.map(field => field.value)} onOpen={loadFields} onChange={change} />
          <ColumnPicker fields={fields} columns={columns} onOpen={loadFields} onChange={changeColumns} />
          <button type="button" disabled={working || !summary?.total} onClick={exportCsv} className={button}>Export CSV</button>
          <ImportPanel caseId={caseId} repo={repo} onImported={() => setImports(count => count + 1)} />
          {filtered && !busy && summary !== null && summary.total > 0 && summary.total <= PIN_ALL_LIMIT && (
            <button type="button" disabled={working} onClick={pinAll} className={button}>Pin all {summary.total}</button>
          )}
          <span role="status" className="w-full text-muted sm:w-auto">
            {summary ? `${summary.total.toLocaleString()} event${summary.total === 1 ? "" : "s"}${summary.undated ? `, ${summary.undated.toLocaleString()} without a time` : ""}` : ""}
            {busy ? " · Loading…" : working ? " · Working…" : ""}
          </span>
        </div>
        {error && <p role="alert" className="border-b border-line px-4 py-2 text-danger">{error}</p>}
        {(filters.from !== null || filters.to !== null || filters.rules.length > 0 || FACETS.some(name => filters[name].length > 0)) && (
          <div className="flex flex-wrap gap-2 border-b border-line px-4 py-2">
            {filters.from !== null && filters.to !== null && (
              <Chip label={`${formatTime(filters.from).slice(0, 19)} to ${formatTime(filters.to).slice(0, 19)}`} onRemove={() => change({ from: null, to: null })} />
            )}
            {filters.rules.map((rule, index) => (
              <Chip key={`rule:${index}`} label={describeRule(rule)} onRemove={() => change({ rules: filters.rules.filter((_, other) => other !== index) })} />
            ))}
            {FACETS.flatMap(name => filters[name].map(value => <Chip key={`${name}:${value}`} label={value} onRemove={() => toggle(name, value)} />))}
          </div>
        )}
        {summary && summary.bars.length > 1 && (
          <TimeChart bars={summary.bars} width={summary.bar_ms} onSelect={(from, to) => change({ from, to })} />
        )}
        {summary && (
          <EventTable caseId={caseId} repo={repo} query={query} pins={pins} total={summary.total} selectedId={selected?.id ?? null} onSelect={setSelected} onError={setError} />
        )}
      </main>
      {selected && (
        <EventDetail
          caseId={caseId} repo={repo} event={selected} caseFile={caseFile} pinned={pins.has(selected.id)} busy={working}
          onPin={() => togglePin(selected)}
          onCase={saving => void run(async () => setCaseFile(await saving))}
          onRule={rule => change({ rules: [...filters.rules, rule] })}
          onClose={() => setSelected(null)}
        />
      )}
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
