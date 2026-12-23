import { useEffect, useState } from "react";
import { getEvent, type EventDetails, type EventRow } from "./api";
import { formatTime, zone } from "./time";

interface Props {
  caseId: string;
  repo: string;
  event: EventRow;
  pinned: boolean;
  busy: boolean;
  onPin: () => void;
  onClose: () => void;
}

/** Every original field of the chosen event. */
export default function EventDetail({ caseId, repo, event, pinned, busy, onPin, onClose }: Props) {
  const [details, setDetails] = useState<EventDetails | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    setError("");
    getEvent(caseId, repo, event.id)
      .then(found => { if (current) { setDetails(found); if (!found) setError("This event was removed."); } })
      .catch((reason: Error) => { if (current) setError(reason.message); });
    return () => { current = false; };
  }, [caseId, repo, event.id]);

  return (
    <aside aria-label="Event details" className="w-[380px] shrink-0 overflow-y-auto border-l border-line bg-panel p-4">
      <div className="flex items-start gap-3">
        <h2 className="min-w-0 flex-1 text-[15px] font-semibold wrap-anywhere">{event.event || event.log_type}</h2>
        <button type="button" onClick={onClose} aria-label="Close details" className="rounded px-2 text-lg leading-none text-muted hover:text-ink">×</button>
      </div>
      <p className="mt-1 tabular-nums text-muted">{formatTime(event.ts)} {zone}</p>
      <p className="text-muted wrap-anywhere">{event.source}{event.file !== event.source && ` · ${event.file}`}</p>
      <button type="button" disabled={busy} onClick={onPin} className="mt-3 rounded-md border border-line bg-raised px-3 py-1.5 hover:border-accent disabled:opacity-40">
        {pinned ? "Remove from timeline" : "Pin to timeline"}
      </button>
      {error && <p role="alert" className="mt-3 text-danger">{error}</p>}
      {details?.id === event.id && (
        <>
          {details.attack_techniques.length > 0 && <p className="mt-3">ATT&amp;CK: {details.attack_techniques.join(", ")}</p>}
          <dl className="mt-4 space-y-2">
            {Object.entries(details.fields).map(([name, value]) => (
              <div key={name}>
                <dt className="text-xs text-muted wrap-anywhere">{name}</dt>
                <dd className="whitespace-pre-wrap wrap-anywhere">{value || "—"}</dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </aside>
  );
}
