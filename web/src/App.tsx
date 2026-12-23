import { useEffect, useState } from "react";
import { getCaseTitle, getLogSets, type LogSet } from "./api";
import LogSetPanel from "./LogSetPanel";
import LogView from "./LogView";
import { switchZone, zone } from "./time";

/** Reads `#/case/<id>?repo=<log set>&event=<event id>`, the same addresses the current interface uses. */
function readAddress() {
  const [path = "", search] = location.hash.split("?");
  const caseId = path.match(/^#\/case\/([^/]+)/)?.[1];
  const query = new URLSearchParams(search);
  const event = query.get("event") ?? "";
  return {
    caseId: caseId ? decodeURIComponent(caseId) : null,
    repo: query.get("repo") ?? "default",
    eventId: /^\d+$/.test(event) ? Number(event) : null,
  };
}

export default function App() {
  const [address, setAddress] = useState(readAddress);
  const [loaded, setLoaded] = useState<{ caseId: string; title: string; logSets: LogSet[] } | null>(null);
  const [error, setError] = useState("");
  const [, setZone] = useState(zone);
  const [changes, setChanges] = useState(0);
  const { caseId, repo, eventId } = address;

  useEffect(() => {
    const update = () => setAddress(readAddress());
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, []);

  useEffect(() => {
    if (!caseId) return;
    let current = true;
    setError("");
    Promise.all([getCaseTitle(caseId), getLogSets(caseId)])
      .then(([title, logSets]) => { if (current) setLoaded({ caseId, title, logSets }); })
      .catch((reason: Error) => { if (current) setError(reason.message); });
    return () => { current = false; };
  }, [caseId]);

  if (!caseId) return <Message text="Open a case first, then choose “New log view” on its Logs tab." />;
  if (error) return <Message text={error} />;
  if (loaded?.caseId !== caseId) return <Message text="Loading…" />;

  const selected = loaded.logSets.some(set => set.id === repo) ? repo : "default";
  const logSet = loaded.logSets.find(set => set.id === selected);
  const open = (id: string) => { location.hash = `#/case/${encodeURIComponent(caseId)}?repo=${encodeURIComponent(id)}`; };
  const refresh = async () => {
    try {
      const logSets = await getLogSets(caseId);
      setLoaded(current => (current?.caseId === caseId ? { ...current, logSets } : current));
    } catch (reason) {
      setError((reason as Error).message);
    }
  };
  return (
    <div className="flex h-full flex-col">
      <header className="flex h-12 shrink-0 items-center gap-4 border-b border-line bg-panel px-4">
        <a href={`/#/case/${encodeURIComponent(caseId)}/logs`} className="text-accent hover:underline">← Back to case</a>
        <h1 className="truncate text-[15px] font-semibold">{loaded.title || "Untitled"}</h1>
        <span className="rounded bg-raised px-2 py-0.5 text-xs text-muted">New log view, preview</span>
        <button type="button" title="Switch between UTC and local time" onClick={() => { switchZone(); setZone(zone()); }} className="ml-auto rounded border border-line bg-raised px-2 py-1 hover:border-accent">{zone()}</button>
        <label className=" flex items-center gap-2 text-muted">
          Log set
          <select
            value={selected}
            onChange={event => open(event.target.value)}
            className="max-w-64 rounded border border-line bg-raised px-2 py-1 text-ink"
          >
            {loaded.logSets.map(set => <option key={set.id} value={set.id}>{set.name}{set.event_count === null ? "" : ` (${set.event_count.toLocaleString()})`}</option>)}
          </select>
        </label>
        {logSet && (
          <LogSetPanel
            caseId={caseId} logSet={logSet} onRefresh={() => void refresh()}
            onChanged={id => void refresh().then(() => { open(id); setChanges(count => count + 1); })}
          />
        )}
      </header>
      <LogView key={`${caseId}/${selected}/${changes}`} caseId={caseId} caseTitle={loaded.title} repo={selected} eventId={eventId} onLogsChanged={() => void refresh()} />
    </div>
  );
}

function Message({ text }: { text: string }) {
  return (
    <main className="mx-auto max-w-md p-10 text-center text-muted">
      <p>{text}</p>
      <a href="/" className="mt-3 inline-block text-accent hover:underline">Go to the dashboard</a>
    </main>
  );
}
