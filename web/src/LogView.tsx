import { useCallback, useEffect, useMemo, useState } from "react";
import { NO_FILTERS, getCsv, getFieldNames, getPage, getSummary, type EventRow, type EventSummary, type FacetName, type Filters } from "./api";
import { pinEvents, pinsOf, readCase, unpinEvent, type CaseFile } from "./caseFile";
import ColumnPicker from "./ColumnPicker";
import CopilotDialog from "./CopilotDialog";
import EventDetail from "./EventDetail";
import EventTable from "./EventTable";
import FacetPanel from "./FacetPanel";
import FilterChips from "./FilterChips";
import ImportPanel from "./ImportPanel";
import RulePicker from "./RulePicker";
import TimeChart from "./TimeChart";

/** Larger sets are better narrowed first: a timeline is meant to be read. */
const PIN_ALL_LIMIT = 200;
const COLUMNS_KEY = "ll-next-columns";

const flip = (values: string[], value: string) =>
  (values.includes(value) ? values.filter(item => item !== value) : [...values, value]);

function savedColumns(): string[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(COLUMNS_KEY) ?? "[]");
    return Array.isArray(saved) ? saved.filter(name => typeof name === "string") : [];
  } catch {
    return [];
  }
}

interface Props {
  caseId: string;
  caseTitle: string;
  repo: string;
  /** The event to open first, from a link to a pinned event. */
  eventId: number | null;
}

/** Searches and browses one log set. */
export default function LogView({ caseId, caseTitle, repo, eventId }: Props) {
  const [chosen, setFilters] = useState(NO_FILTERS);
  const [pinnedOnly, setPinnedOnly] = useState(false);
  const [asking, setAsking] = useState(false);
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
  const pinnedHere = useMemo(() => JSON.stringify([...pinsOf(caseFile, repo).keys()]), [caseFile, repo]);
  const pinnedIds = pinnedOnly ? pinnedHere : "null";
  const filters = useMemo<Filters>(() => ({ ...chosen, ids: JSON.parse(pinnedIds) as number[] | null }), [chosen, pinnedIds]);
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

  const loadFields = useCallback(() => {
    getFieldNames(caseId, repo).then(setFields).catch((reason: Error) => setError(reason.message));
  }, [caseId, repo]);
  useEffect(loadFields, [loadFields, imports]);

  useEffect(() => {
    if (eventId === null) return;
    const controller = new AbortController();
    getPage(caseId, repo, { ...NO_FILTERS, ids: [eventId], columns: [] }, 0, 1, controller.signal)
      .then(([event]) => { if (event) setSelected(event); else setError("The linked event is no longer in this log set."); })
      .catch((reason: Error) => { if (!controller.signal.aborted) setError(reason.message); });
    return () => controller.abort();
  }, [caseId, repo, eventId]);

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
    change({ [name]: flip(filters[name], value) });
  };
  const toggleField = (field: string, value: string) => {
    const others = filters.lists.filter(list => list.field !== field);
    const values = flip(filters.lists.find(list => list.field === field)?.values ?? [], value);
    change({ lists: values.length ? [...others, { field, values }] : others });
  };
  const filtered = countKey !== JSON.stringify(NO_FILTERS);

  const button = "rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40";

  return (
    <div className="flex min-h-0 flex-1">
      <FacetPanel
        caseId={caseId} repo={repo} facets={summary?.facets} filters={filters} fieldNames={fields.map(field => field.value)}
        onToggle={toggle} onToggleField={toggleField}
        onRemoveField={field => change({ lists: filters.lists.filter(list => list.field !== field) })}
      />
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
          <button type="button" disabled={!filtered && !text} onClick={() => { setText(""); setPinnedOnly(false); setFilters({ ...NO_FILTERS, oldest_first: filters.oldest_first }); }} className={button}>
            Clear filters
          </button>
          <button type="button" aria-pressed={pinnedOnly} disabled={!pinnedOnly && pinnedHere === "[]"} onClick={() => setPinnedOnly(!pinnedOnly)} className={`${button} aria-pressed:border-accent aria-pressed:text-accent`}>
            Pinned only
          </button>
          <RulePicker filters={filters} fieldNames={fields.map(field => field.value)} onOpen={loadFields} onChange={change} />
          <ColumnPicker fields={fields} columns={columns} onOpen={loadFields} onChange={changeColumns} />
          <button type="button" disabled={working || !summary?.total} onClick={exportCsv} className={button}>Export CSV</button>
          <button type="button" disabled={busy || !summary?.total} onClick={() => setAsking(true)} className={button}>Copilot</button>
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
        <FilterChips filters={filters} onChange={change} onToggle={toggle} onToggleField={toggleField} />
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
      {asking && summary && (
        <CopilotDialog caseId={caseId} caseTitle={caseTitle} repo={repo} filters={filters} total={summary.total} onClose={() => setAsking(false)} />
      )}
    </div>
  );
}
