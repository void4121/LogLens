import { useState } from "react";
import { clearLogs, deleteLogSet, getValues, renameLogSet, saveLogSet, NO_FILTERS, type Facet, type LogSet } from "./api";
import { pinsOf, readCase } from "./caseFile";
import Popover from "./Popover";

interface Props {
  caseId: string;
  logSet: LogSet;
  /** Reads the list of log sets again, for example after an import changed the counts. */
  onRefresh: () => void;
  /** The logs themselves changed. `repo` is the log set to show now. */
  onChanged: (repo: string) => void;
}

const events = (count: number | null) => (count === null ? "its logs" : `${count.toLocaleString()} event${count === 1 ? "" : "s"}`);

/** Saves, renames, clears and deletes log sets. */
export default function LogSetPanel(props: Props) {
  return <Popover label="Manage" onOpen={props.onRefresh}><Form key={props.logSet.id} {...props} /></Popover>;
}

function Form({ caseId, logSet, onRefresh, onChanged }: Props) {
  const isNew = logSet.id === "default";
  const [name, setName] = useState(isNew ? "" : logSet.name);
  const [description, setDescription] = useState(logSet.description);
  const [sources, setSources] = useState<Facet | null>(null);
  const [source, setSource] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const button = "w-full rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40";
  const control = "w-full rounded-md border border-line bg-raised px-2 py-1.5";

  const run = async (work: () => Promise<string>) => {
    setBusy(true);
    setStatus("");
    try {
      setStatus(await work());
    } catch (reason) {
      setStatus((reason as Error).message);
    }
    setBusy(false);
  };
  const save = () => run(async () => {
    if (!isNew) {
      await renameLogSet(caseId, logSet.id, name, description);
      onRefresh();
      return "Saved.";
    }
    const saved = await saveLogSet(caseId, name, description);
    setName("");
    setDescription("");
    onChanged("default");
    return `Saved ${events(saved.event_count)} as "${saved.name}". The new log set is empty and ready for the next import.`;
  });
  const loadSources = () => {
    getValues(caseId, logSet.id, NO_FILTERS, "@source", { limit: 1000 }).then(setSources).catch((reason: Error) => setStatus(reason.message));
  };
  const clear = () => {
    const what = source ? `all events from "${source}"` : "every event";
    if (!confirm(`Remove ${what} in "${logSet.name}"? This cannot be undone.`)) return;
    void run(async () => {
      await clearLogs(caseId, logSet.id, source);
      setSource("");
      loadSources();
      onChanged(logSet.id);
      return "Cleared.";
    });
  };
  const remove = () => run(async () => {
    const pins = pinsOf(await readCase(caseId), logSet.id).size;
    const note = pins ? `\n${pins} timeline ${pins === 1 ? "entry stays but loses its" : "entries stay but lose their"} link to the logs.` : "";
    if (!confirm(`Delete "${logSet.name}" and ${events(logSet.event_count)}?${note}\nThis cannot be undone.`)) return "";
    const warning = await deleteLogSet(caseId, logSet.id);
    if (warning) alert(warning);
    onChanged("default");
    return "";
  });

  return (
    <div className="space-y-2">
      <p className="text-muted">
        {isNew ? "Save the current logs under a name. That empties the new log set for the next import." : `Contains ${events(logSet.event_count)}.`}
      </p>
      <input aria-label="Log set name" placeholder="Name" maxLength={80} value={name} onChange={event => setName(event.target.value)} className={control} />
      <textarea aria-label="Log set description" placeholder="Description (optional)" rows={2} value={description} onChange={event => setDescription(event.target.value)} className={control} />
      <button
        type="button" onClick={() => void save()} className={button}
        disabled={busy || !name.trim() || (isNew ? !logSet.has_logs : name.trim() === logSet.name && description.trim() === logSet.description)}
      >
        {isNew ? "Save as a log set" : "Save name and description"}
      </button>
      <details className="border-t border-line pt-2" onToggle={loadSources}>
        <summary className="cursor-pointer text-muted">Remove logs</summary>
        <div className="mt-2 space-y-2">
          <select aria-label="Logs to clear" value={source} onChange={event => setSource(event.target.value)} className={control}>
            <option value="">Every source</option>
            {sources?.values.map(({ value, count }) => <option key={value} value={value}>{value} ({count.toLocaleString()})</option>)}
          </select>
          <button type="button" disabled={busy || !logSet.has_logs} onClick={clear} className={`${button} text-danger`}>Clear logs</button>
          {!isNew && <button type="button" disabled={busy} onClick={() => void remove()} className={`${button} text-danger`}>Delete this log set</button>}
        </div>
      </details>
      <p role="status" className="wrap-anywhere">{busy ? "Working…" : status}</p>
    </div>
  );
}
