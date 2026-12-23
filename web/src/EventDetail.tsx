import { useEffect, useState } from "react";
import { getEvent, tagEvent, type EventDetails, type EventRow, type Rule } from "./api";
import { addEntity, addIoc, hasEntity, hasIoc, type CaseFile } from "./caseFile";
import { formatTime, zone } from "./time";

const TECHNIQUE = /^T\d{4}(\.\d{3})?$/i;
/** The Windows event ID, from a field such as `EventID` or from the event name of a Windows log. */
function windowsEventId(event: EventRow, fields: Record<string, string>): string | null {
  const field = Object.entries(fields).find(([name, value]) => name.toLowerCase().replace(/[^a-z0-9]/g, "").endsWith("eventid") && value.trim());
  const id = (field ? field[1] : event.log_type.toLowerCase().includes("windows") ? event.event : "").trim();
  return /^\d+$/.test(id) ? id : null;
}

const action = "rounded border border-line bg-raised px-2 py-1 hover:border-accent disabled:opacity-40";

interface Props {
  caseId: string;
  repo: string;
  event: EventRow;
  caseFile: CaseFile | null;
  pinned: boolean;
  busy: boolean;
  onPin: () => void;
  onCase: (change: Promise<CaseFile>) => void;
  onRule: (rule: Rule) => void;
  onClose: () => void;
}

/** Every original field of the chosen event, with what can be done with it. */
export default function EventDetail({ caseId, repo, event, caseFile, pinned, busy, onPin, onCase, onRule, onClose }: Props) {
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

  const tag = async (technique: string, add: boolean) => {
    setError("");
    try {
      const attack_techniques = await tagEvent(caseId, repo, event.id, technique, add);
      setDetails(current => (current?.id === event.id ? { ...current, attack_techniques } : current));
    } catch (reason) {
      setError((reason as Error).message);
    }
  };
  const windowsId = details?.id === event.id ? windowsEventId(event, details.fields) : null;
  const indicators = [["ip", event.ip, "IP"], ["user", event.actor, "actor"]] as const;

  return (
    <aside aria-label="Event details" className="w-[380px] shrink-0 overflow-y-auto border-l border-line bg-panel p-4">
      <div className="flex items-start gap-3">
        <h2 className="min-w-0 flex-1 text-[15px] font-semibold wrap-anywhere">{event.event || event.log_type}</h2>
        <button type="button" onClick={onClose} aria-label="Close details" className="rounded px-2 text-lg leading-none text-muted hover:text-ink">×</button>
      </div>
      <p className="mt-1 tabular-nums text-muted">{formatTime(event.ts)} {zone}</p>
      <p className="text-muted wrap-anywhere">{event.source}{event.file !== event.source && ` · ${event.file}`}</p>
      {windowsId && (
        <a href={`https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-${windowsId}`} target="_blank" rel="noopener" className="text-accent hover:underline">
          Windows event {windowsId} on Microsoft Learn
        </a>
      )}
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" disabled={busy} onClick={onPin} className={action}>{pinned ? "Remove from timeline" : "Pin to timeline"}</button>
        {indicators.filter(([, value]) => value.trim()).map(([kind, value, name]) => {
          const listed = hasIoc(caseFile, kind, value);
          return (
            <button key={kind} type="button" disabled={busy || listed} onClick={() => onCase(addIoc(caseId, kind, value))} className={action}>
              {listed ? `${name === "IP" ? "IP" : "Actor"} is in IOCs` : `Add ${name} to IOCs`}
            </button>
          );
        })}
      </div>
      {error && <p role="alert" className="mt-3 text-danger">{error}</p>}
      {details?.id === event.id && (
        <>
          <Techniques key={event.id} tags={details.attack_techniques} onTag={tag} />
          <dl className="mt-4 space-y-1">
            {Object.entries(details.fields).map(([name, value]) => (
              <div key={name} className="group rounded px-1 py-0.5 hover:bg-raised focus-within:bg-raised">
                <dt className="flex items-center gap-2 text-xs text-muted">
                  <span className="min-w-0 flex-1 wrap-anywhere">{name}</span>
                  {value.trim() && (
                    <span className="flex shrink-0 gap-2 opacity-0 group-focus-within:opacity-100 group-hover:opacity-100">
                      <button type="button" onClick={() => onRule({ field: name, operator: "equals", value })} className="text-accent hover:underline">Only this</button>
                      <button type="button" onClick={() => onRule({ field: name, operator: "not_equals", value })} className="text-accent hover:underline">Hide</button>
                      {hasEntity(caseFile, name, value, event.id)
                        ? <span>Entity saved</span>
                        : <button type="button" disabled={busy} onClick={() => onCase(addEntity(caseId, name, value, event.id))} className="text-accent hover:underline">Save as entity</button>}
                    </span>
                  )}
                </dt>
                <dd className="whitespace-pre-wrap wrap-anywhere">{value || "—"}</dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </aside>
  );
}

function Techniques({ tags, onTag }: { tags: string[]; onTag: (technique: string, add: boolean) => Promise<void> }) {
  const [text, setText] = useState("");
  const [saving, setSaving] = useState(false);
  const change = async (technique: string, add: boolean) => {
    setSaving(true);
    await onTag(technique, add);
    setSaving(false);
    setText("");
  };
  return (
    <section aria-label="ATT&CK techniques" className="mt-4">
      <h3 className="text-xs text-muted">ATT&amp;CK techniques</h3>
      <div className="mt-1 flex flex-wrap gap-2">
        {tags.filter(tag => TECHNIQUE.test(tag)).map(tag => (
          <span key={tag} className="flex items-center gap-1 rounded-full bg-raised py-0.5 pl-3 pr-1">
            <a href={`https://attack.mitre.org/techniques/${tag.replace(".", "/")}/`} target="_blank" rel="noopener" className="text-accent hover:underline">{tag}</a>
            <button type="button" disabled={saving} onClick={() => void change(tag, false)} aria-label={`Remove ${tag}`} className="rounded-full px-1.5 text-muted hover:text-ink">×</button>
          </span>
        ))}
      </div>
      <form className="mt-2 flex gap-2" onSubmit={event => { event.preventDefault(); void change(text.trim().toUpperCase(), true); }}>
        <input value={text} onChange={event => setText(event.target.value)} maxLength={9} placeholder="T1059.001" aria-label="ATT&CK technique ID" className="w-32 rounded border border-line bg-raised px-2 py-1" />
        <button type="submit" disabled={saving || !TECHNIQUE.test(text.trim())} className={action}>{saving ? "Saving…" : "Tag"}</button>
      </form>
    </section>
  );
}
