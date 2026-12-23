import { useRef, useState } from "react";
import { LOG_TYPES, importLogs, type ImportResult } from "./api";
import Popover from "./Popover";
import TimeZones from "./TimeZones";
import ZoneSelect from "./ZoneSelect";

/** Imports log files into the open log set and shows what to check afterwards. */
export default function ImportPanel({ caseId, repo, onImported }: { caseId: string; repo: string; onImported: () => void }) {
  const [options, setOptions] = useState({ log_type: "auto", source: "", date_order: "auto", time_zone: "" });
  const [version, setVersion] = useState(0);
  const [results, setResults] = useState<ImportResult[]>([]);
  const [status, setStatus] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const control = "w-full rounded-md border border-line bg-raised px-2 py-1.5";

  const send = async (files: File[]) => {
    if (!files.length || status === "busy") return;
    setStatus("busy");
    setResults([]);
    try {
      setResults(await importLogs(caseId, repo, options, files));
      setStatus("");
    } catch (reason) {
      setStatus((reason as Error).message);
    }
    setVersion(current => current + 1);
    onImported();
  };

  return (
    <Popover label="Import and time zones">
      <div
        className="space-y-2"
        onDragOver={event => event.preventDefault()}
        onDrop={event => { event.preventDefault(); void send([...event.dataTransfer.files]); }}
      >
        <select aria-label="Log type" value={options.log_type} onChange={event => setOptions({ ...options, log_type: event.target.value })} className={control}>
          <option value="auto">Log type: detect automatically</option>
          {LOG_TYPES.map(type => <option key={type}>{type}</option>)}
        </select>
        <select aria-label="Date order" value={options.date_order} onChange={event => setOptions({ ...options, date_order: event.target.value })} className={control}>
          <option value="auto">Dates like 03/04/2026: work out from the file</option>
          <option value="month">Dates like 03/04/2026: month first</option>
          <option value="day">Dates like 03/04/2026: day first</option>
        </select>
        <ZoneSelect
          label="Time zone of times that do not state one" empty="No time zone in the log: mark unknown"
          value={options.time_zone} onChange={time_zone => setOptions({ ...options, time_zone })} className={control}
        />
        <input aria-label="Source label" placeholder="Source label (optional)" value={options.source} onChange={event => setOptions({ ...options, source: event.target.value })} className={control} />
        <button type="button" disabled={status === "busy"} onClick={() => input.current?.click()} className="w-full rounded-md border border-dashed border-line px-3 py-5 text-muted hover:border-accent disabled:opacity-40">
          {status === "busy" ? "Importing…" : "Drop log files here or click to choose"}
          <span className="block text-xs">CSV, JSON, JSONL, XML, EVTX</span>
        </button>
        <input ref={input} type="file" multiple hidden aria-label="Log files" onChange={event => { void send([...(event.target.files ?? [])]); event.target.value = ""; }} />
      </div>
      <div role="status" className="wrap-anywhere">
        {status && status !== "busy" && <p className="mt-2 text-danger">{status}</p>}
        {results.map((result, index) => (
          <div key={index} className="mt-2">
            <p className={result.error ? "text-danger" : ""}>
              {result.file}: {result.error ?? `${result.events?.toLocaleString()} event${result.events === 1 ? "" : "s"} as ${result.log_type}${result.undated ? `, ${result.undated.toLocaleString()} without a time` : ""}`}
            </p>
            {result.warnings?.map(warning => <p key={warning} className="mt-1 text-danger">{warning}</p>)}
          </div>
        ))}
      </div>
      <TimeZones caseId={caseId} repo={repo} version={version} onChanged={() => { setResults([]); onImported(); }} />
    </Popover>
  );
}
