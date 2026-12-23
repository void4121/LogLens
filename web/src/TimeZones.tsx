import { useEffect, useState } from "react";
import { getTimeZones, setTimeZone, type FileZones } from "./api";
import ZoneSelect from "./ZoneSelect";

const count = (events: number) => `${events.toLocaleString()} event${events === 1 ? "" : "s"}`;

interface Props {
  caseId: string;
  repo: string;
  /** Changes after an import, so that the list is read again. */
  version: number;
  onChanged: () => void;
}

/** Shows where the time zone of each imported file came from, and sets it for times that do not state one. */
export default function TimeZones({ caseId, repo, version, onChanged }: Props) {
  const [files, setFiles] = useState<FileZones[]>([]);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let current = true;
    getTimeZones(caseId, repo)
      .then(found => { if (current) setFiles(found); })
      .catch((reason: Error) => { if (current) setStatus(reason.message); });
    return () => { current = false; };
  }, [caseId, repo, version]);

  const change = async (file: FileZones, zone: string) => {
    setBusy(true);
    try {
      const done = await setTimeZone(caseId, repo, file, zone);
      setStatus([
        `${file.file}: time zone ${zone ? `set to ${zone}` : "set back to unknown"} for ${count(done.events)}.`,
        done.pins ? `${done.pins} timeline ${done.pins === 1 ? "entry" : "entries"} moved with them.` : "",
        done.clock_changes ? `${count(done.clock_changes)} fall in an hour when clocks changed, so they can be 1 hour off.` : "",
      ].filter(Boolean).join(" "));
      setFiles(await getTimeZones(caseId, repo));
      onChanged();
    } catch (reason) {
      setStatus((reason as Error).message);
    }
    setBusy(false);
  };

  if (!files.length && !status) return null;
  // Files that need an answer come first.
  const sorted = [...files].sort((left, right) => Number(right.unknown > 0) - Number(left.unknown > 0));
  return (
    <section aria-label="Time zones" className="mt-3 border-t border-line pt-2">
      <h3 className="font-semibold">Time zones</h3>
      {sorted.map(file => {
        const chosen = Object.keys(file.zones).find(label => label.includes(" (chosen)"))?.split(" (chosen)")[0] ?? "";
        return (
          <div key={`${file.file}/${file.source}`} className="mt-2">
            <p className="wrap-anywhere">{file.file}{file.source !== file.file && <span className="text-muted"> · {file.source}</span>}</p>
            <ul className="text-xs">
              {Object.entries(file.zones).map(([label, events]) => (
                <li key={label} className={label.startsWith("UNKNOWN") ? "text-danger" : "text-muted"}>{label}: {count(events)}</li>
              ))}
            </ul>
            {file.settable > 0 && (
              <ZoneSelect
                label={`Time zone of ${file.file}`} empty="Unknown: set the time zone" value={chosen} disabled={busy}
                onChange={zone => void change(file, zone)}
                className="mt-1 w-full rounded-md border border-line bg-raised px-2 py-1.5"
              />
            )}
          </div>
        );
      })}
      <p role="status" className="mt-2 wrap-anywhere">{busy ? "Working…" : status}</p>
    </section>
  );
}
