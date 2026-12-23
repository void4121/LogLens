import { useEffect, useState } from "react";
import { getCaseTitle, getLogSets, type LogSet } from "./api";
import LogView from "./LogView";

/** Reads `#/case/<id>?repo=<log set>`, the same addresses the current interface uses. */
function readAddress() {
  const [path = "", search] = location.hash.split("?");
  const caseId = path.match(/^#\/case\/([^/]+)/)?.[1];
  return { caseId: caseId ? decodeURIComponent(caseId) : null, repo: new URLSearchParams(search).get("repo") ?? "default" };
}

export default function App() {
  const [address, setAddress] = useState(readAddress);
  const [loaded, setLoaded] = useState<{ caseId: string; title: string; logSets: LogSet[] } | null>(null);
  const [error, setError] = useState("");
  const { caseId, repo } = address;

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
  return (
    <div className="flex h-full flex-col">
      <header className="flex h-12 shrink-0 items-center gap-4 border-b border-line bg-panel px-4">
        <a href={`/#/case/${encodeURIComponent(caseId)}/logs`} className="text-accent hover:underline">← Back to case</a>
        <h1 className="truncate text-[15px] font-semibold">{loaded.title || "Untitled"}</h1>
        <span className="rounded bg-raised px-2 py-0.5 text-xs text-muted">New log view, preview</span>
        <label className="ml-auto flex items-center gap-2 text-muted">
          Log set
          <select
            value={selected}
            onChange={event => { location.hash = `#/case/${encodeURIComponent(caseId)}?repo=${encodeURIComponent(event.target.value)}`; }}
            className="max-w-64 rounded border border-line bg-raised px-2 py-1 text-ink"
          >
            {loaded.logSets.map(set => <option key={set.id} value={set.id}>{set.name}</option>)}
          </select>
        </label>
      </header>
      <LogView key={`${caseId}/${selected}`} caseId={caseId} repo={selected} />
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
