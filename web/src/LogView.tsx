import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { NO_FILTERS, clearLogs, getCsv, getFieldNames, getPage, getSummary, type EventRow, type EventSummary, type FieldName, type Filters } from "./api";
import { pinEvents, pinsOf, readCase, unpinEvent, type CaseFile } from "./caseFile";
import { DEFAULT_COLUMNS, importedField, matchingPresets, readColumns, saveColumns } from "./columnSets";
import ColumnPicker from "./ColumnPicker";
import CopilotDialog from "./CopilotDialog";
import EventDetail from "./EventDetail";
import EventTable from "./EventTable";
import FacetPanel from "./FacetPanel";
import FilterChips from "./FilterChips";
import ImportPanel from "./ImportPanel";
import RulePicker from "./RulePicker";
import { readSaved, save } from "./saved";
import SidePanel from "./SidePanel";
import TimeChart from "./TimeChart";
import TimeRange from "./TimeRange";

/** The most events that one click can pin. */
const PIN_ALL_LIMIT = 2000;

const flip = (values: string[], value: string) =>
  (values.includes(value) ? values.filter(item => item !== value) : [...values, value]);

const filtersKey = (caseId: string, repo: string) => `ll-next-filters/${caseId}/${repo}`;

/** The filters last used for this log set in this browser tab. */
function savedFilters(caseId: string, repo: string): Filters {
  const saved = readSaved(filtersKey(caseId, repo), () => sessionStorage);
  return typeof saved === "object" ? { ...NO_FILTERS, ...saved } : NO_FILTERS;
}

interface Props {
  caseId: string;
  caseTitle: string;
  repo: string;
  /** The event to open first, from a link to a pinned event. */
  eventId: number | null;
  /** Logs were imported or removed here. */
  onLogsChanged: () => void;
}

/** Searches and browses one log set. */
export default function LogView({ caseId, caseTitle, repo, eventId, onLogsChanged }: Props) {
  const [chosen, setFilters] = useState(() => savedFilters(caseId, repo));
  const [pinnedOnly, setPinnedOnly] = useState(false);
  const [asking, setAsking] = useState(false);
  const [text, setText] = useState(chosen.q);
  const [summary, setSummary] = useState<EventSummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [selected, setSelected] = useState<{ event: EventRow; index: number | null } | null>(null);
  const [chosenColumns, setColumns] = useState(readColumns);
  const [panel, setPanel] = useState(true);
  const [chart, setChart] = useState(true);
  const [caseFile, setCaseFile] = useState<CaseFile | null>(null);
  const [fields, setFields] = useState<FieldName[]>([]);
  const [imports, setImports] = useState(0);
  const pins = useMemo(() => pinsOf(caseFile), [caseFile]);
  const pinnedHere = useMemo(() => JSON.stringify([...pinsOf(caseFile, repo).keys()]), [caseFile, repo]);
  const pinnedIds = pinnedOnly ? pinnedHere : "null";
  const filters = useMemo<Filters>(() => ({ ...chosen, ids: JSON.parse(pinnedIds) as number[] | null }), [chosen, pinnedIds]);
  const [working, setWorking] = useState(false);
  // Until columns are chosen, the preset that fits these logs best is shown.
  const columns = useMemo(
    () => chosenColumns ?? matchingPresets(fields.map(field => field.name))[0]?.columns ?? DEFAULT_COLUMNS, [chosenColumns, fields]);
  const fieldList = JSON.stringify(columns.map(importedField).filter(name => name !== null));
  const query = useMemo(() => ({ ...filters, columns: JSON.parse(fieldList) as string[] }), [filters, fieldList, imports]);

  const change = (part: Partial<Filters>) => setFilters(current => ({ ...current, ...part }));

  useEffect(() => save(filtersKey(caseId, repo), chosen, () => sessionStorage), [caseId, repo, chosen]);
  // The event keeps its place in the list only while the list stays the same.
  useEffect(() => setSelected(current => current && { ...current, index: null }), [filters, imports]);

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
      .then(([event]) => { if (event) setSelected({ event, index: null }); else setError("The linked event is no longer in this log set."); })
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
  const changeColumns = (names: string[]) => { setColumns(names); saveColumns(names); };
  const reload = () => { setImports(count => count + 1); onLogsChanged(); };
  const clearSource = (source: string) => {
    if (!confirm(`Remove all events from "${source}" in this log set? This cannot be undone.`)) return;
    void run(async () => {
      await clearLogs(caseId, repo, source);
      change({ lists: filters.lists.filter(list => list.field !== "@source") });
      setSelected(null);
      reload();
    });
  };

  // Holding an arrow key asks for many events in a row. Only the last one is shown.
  const moving = useRef<AbortController | null>(null);
  const position = useRef<number | null>(null);
  useEffect(() => { position.current = selected?.index ?? null; }, [selected]);
  const move = (step: number) => {
    if (position.current === null || !summary) return;
    const index = position.current + step;
    if (index < 0 || index >= summary.total) return;
    position.current = index;
    moving.current?.abort();
    const controller = new AbortController();
    moving.current = controller;
    getPage(caseId, repo, query, index, 1, controller.signal)
      .then(([event]) => { if (event && !controller.signal.aborted) setSelected({ event, index }); })
      .catch((reason: Error) => { if (!controller.signal.aborted) setError(reason.message); });
  };
  const latestMove = useRef(move);
  useEffect(() => { latestMove.current = move; });
  useEffect(() => {
    const press = (event: KeyboardEvent) => {
      const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
      if (!step || (event.target as Element).closest?.("input, textarea, select, dialog, [role=separator]")) return;
      latestMove.current(step);
    };
    addEventListener("keydown", press);
    return () => removeEventListener("keydown", press);
  }, []);

  const toggle = (field: string, value: string) => {
    const others = filters.lists.filter(list => list.field !== field);
    const values = flip(filters.lists.find(list => list.field === field)?.values ?? [], value);
    change({ lists: values.length ? [...others, { field, values }] : others });
  };
  const filtered = countKey !== JSON.stringify(NO_FILTERS);

  const button = "rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40";

  return (
    <div className="flex min-h-0 flex-1">
      {panel && (
        <SidePanel label="Filters" side="left" defaultWidth={250}>
          <FacetPanel
            caseId={caseId} repo={repo} filters={filters} fields={fields} version={imports}
            onToggle={toggle} onClearSource={clearSource}
            onRemove={field => change({ lists: filters.lists.filter(list => list.field !== field) })}
          />
        </SidePanel>
      )}
      <main className="flex min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center gap-3 border-b border-line bg-panel px-4 py-2.5">
          <button type="button" aria-pressed={panel} onClick={() => setPanel(!panel)} className={button}>{panel ? "Hide lists" : "Show lists"}</button>
          <input
            type="search" value={text} onChange={event => setText(event.target.value)}
            placeholder="Search every field" aria-label="Search every field"
            className="min-w-56 flex-1 rounded-md border border-line bg-raised px-3 py-1.5"
          />
          <TimeRange filters={filters} onChange={change} />
          <button type="button" aria-pressed={chart} onClick={() => setChart(!chart)} className={button}>{chart ? "Hide chart" : "Show chart"}</button>
          <button type="button" onClick={() => change({ oldest_first: !filters.oldest_first })} className={button}>
            {filters.oldest_first ? "Oldest first" : "Newest first"}
          </button>
          <button type="button" disabled={!filtered && !text} onClick={() => { setText(""); setPinnedOnly(false); setFilters({ ...NO_FILTERS, oldest_first: filters.oldest_first }); }} className={button}>
            Clear filters
          </button>
          <button type="button" aria-pressed={pinnedOnly} disabled={!pinnedOnly && pinnedHere === "[]"} onClick={() => setPinnedOnly(!pinnedOnly)} className={`${button} aria-pressed:border-accent aria-pressed:text-accent`}>
            Pinned only
          </button>
          <RulePicker caseId={caseId} repo={repo} filters={filters} fields={fields} onOpen={loadFields} onChange={change} />
          <ColumnPicker fields={fields} columns={columns} onOpen={loadFields} onChange={changeColumns} />
          <button type="button" disabled={working || !summary?.total} onClick={exportCsv} className={button}>Export CSV</button>
          <button type="button" disabled={busy || !summary?.total} onClick={() => setAsking(true)} className={button}>Copilot</button>
          <ImportPanel caseId={caseId} repo={repo} onImported={reload} />
          {!busy && summary !== null && summary.total > 0 && summary.total <= PIN_ALL_LIMIT && (
            <button type="button" disabled={working} onClick={pinAll} className={button}>Pin all {summary.total}</button>
          )}
          <span role="status" className="w-full text-muted sm:w-auto">
            {summary ? `${summary.total.toLocaleString()} event${summary.total === 1 ? "" : "s"}${summary.undated ? `, ${summary.undated.toLocaleString()} without a time` : ""}` : ""}
            {busy ? " · Loading…" : working ? " · Working…" : ""}
          </span>
        </div>
        {error && <p role="alert" className="border-b border-line px-4 py-2 text-danger">{error}</p>}
        <FilterChips filters={filters} onChange={change} onToggle={toggle} />
        {chart && summary && summary.bars.length > 1 && (
          <TimeChart bars={summary.bars} width={summary.bar_ms} onSelect={(from, to) => change({ from, to })} />
        )}
        {summary && (
          <EventTable caseId={caseId} repo={repo} query={query} columns={columns} onColumns={changeColumns} pins={pins} total={summary.total}
            selectedId={selected?.event.id ?? null} selectedIndex={selected?.index ?? null}
            onSelect={(event, index) => setSelected({ event, index })} onMove={move} onError={setError}
          />
        )}
      </main>
      {selected && (
        <EventDetail
          caseId={caseId} repo={repo} event={selected.event} index={selected.index} total={summary?.total ?? 0} onMove={move}
          caseFile={caseFile} pinned={pins.has(selected.event.id)} busy={working}
          onPin={() => togglePin(selected.event)}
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
