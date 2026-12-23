/** Changes to the case itself: timeline, IOCs, entities and notes. The entries match what the current interface writes. */
import type { EventRow } from "./api";

interface TimelineEntry {
  id: string;
  ts: number | null;
  title: string;
  ip: string;
  detail: string;
  note: string;
  source: string;
  ev: number | null;
  repo: string;
}
interface Ioc {
  kind: string;
  value: string;
  note: string;
  source_entities: string[];
}
interface Entity {
  id: string;
  field: string;
  value: string;
  event_ids: number[];
  note: string;
}
/** The parts used here. Everything else in the case is sent back as it came. */
export interface CaseFile {
  timeline: TimelineEntry[];
  iocs: Ioc[];
  entities: Entity[];
  notes_log: { id: string; ts: number; by: string; text: string }[];
  fields: Record<string, unknown>;
}

const url = (caseId: string) => `/api/cases/${encodeURIComponent(caseId)}`;
const newId = () => Math.random().toString(36).slice(2, 10);
const same = (left: string, right: string) => left.trim().toLowerCase() === right.trim().toLowerCase();

async function load(caseId: string): Promise<{ file: CaseFile; revision: string }> {
  const response = await fetch(url(caseId));
  if (!response.ok) throw new Error((await response.text()) || "Could not read the case.");
  return { file: (await response.json()) as CaseFile, revision: response.headers.get("ETag") ?? "" };
}

export const readCase = async (caseId: string) => (await load(caseId)).file;

/** Applies a change to the latest version of the case, and again if someone else saved it in between. */
async function changeCase(caseId: string, change: (file: CaseFile) => Partial<CaseFile>): Promise<CaseFile> {
  let { file, revision } = await load(caseId);
  for (let attempt = 0; attempt < 5; attempt++) {
    const changed = { ...file, ...change(file) };
    const response = await fetch(url(caseId), {
      method: "PUT",
      headers: { "Content-Type": "application/json", "If-Match": revision },
      body: JSON.stringify(changed),
    });
    if (response.ok) return changed;
    if (response.status !== 409) throw new Error((await response.text()) || "Could not save the case.");
    const latest = (await response.json()) as { case: CaseFile; revision: string };
    file = latest.case;
    revision = `"${latest.revision}"`;
  }
  throw new Error("Others are saving this case right now. Try again in a moment.");
}

/** Pinned events and the analyst's note on each, from every log set or just one. */
export const pinsOf = (file: CaseFile | null, repo?: string) =>
  new Map((file?.timeline ?? []).flatMap(entry =>
    (entry.ev === null || (repo && (entry.repo || "default") !== repo) ? [] : [[entry.ev, entry.note] as const])));

export const pinEvents = (caseId: string, repo: string, events: EventRow[]) =>
  changeCase(caseId, file => {
    const pinned = pinsOf(file);
    const added = events.filter(event => !pinned.has(event.id)).map(event => ({
      id: newId(),
      ts: event.ts,
      title: (event.event || event.log_type) + (event.actor ? ` - ${event.actor}` : ""),
      ip: event.ip,
      detail: event.summary,
      note: "",
      source: `${event.log_type} / ${event.source}`,
      ev: event.id,
      repo,
    }));
    return { timeline: [...file.timeline, ...added] };
  });

export const unpinEvent = (caseId: string, eventId: number) =>
  changeCase(caseId, file => ({ timeline: file.timeline.filter(entry => entry.ev !== eventId) }));

/** Signed like notes on the Notes tab: the case owner, or the name last used on this computer. */
function author(file: CaseFile): string {
  if (typeof file.fields.owner === "string" && file.fields.owner) return file.fields.owner;
  try {
    return localStorage.getItem("ll-author") ?? "";
  } catch {
    return "";
  }
}

export const addNote = (caseId: string, text: string) =>
  changeCase(caseId, file => ({ notes_log: [...file.notes_log, { id: newId(), ts: Date.now(), by: author(file), text }] }));

/** Any note on the indicator goes with it, so the caller asks first when there is one. */
export const iocNote = (file: CaseFile | null, kind: string, value: string) =>
  file?.iocs.find(ioc => ioc.kind === kind && same(ioc.value, value))?.note ?? "";

export const removeIoc = (caseId: string, kind: string, value: string) =>
  changeCase(caseId, file => ({ iocs: file.iocs.filter(ioc => ioc.kind !== kind || !same(ioc.value, value)) }));

export const hasIoc = (file: CaseFile | null, kind: string, value: string) =>
  file?.iocs.some(ioc => ioc.kind === kind && same(ioc.value, value)) ?? false;

export const addIoc = (caseId: string, kind: string, value: string) =>
  changeCase(caseId, file => (hasIoc(file, kind, value)
    ? {}
    : { iocs: [...file.iocs, { kind, value: value.trim(), note: "", source_entities: [] }] }));

const isEntity = (entity: Entity, field: string, value: string) => entity.field === field && same(entity.value, value);

export const hasEntity = (file: CaseFile | null, field: string, value: string, eventId: number) =>
  file?.entities.some(entity => isEntity(entity, field, value) && entity.event_ids.includes(eventId)) ?? false;

/** Saves a field value as an entity, or links this event to the one that exists. */
export const addEntity = (caseId: string, field: string, value: string, eventId: number) =>
  changeCase(caseId, file => {
    if (hasEntity(file, field, value, eventId)) return {};
    if (!file.entities.some(entity => isEntity(entity, field, value))) {
      return { entities: [...file.entities, { id: newId(), field, value: value.trim(), event_ids: [eventId], note: "" }] };
    }
    return {
      entities: file.entities.map(entity =>
        isEntity(entity, field, value) ? { ...entity, event_ids: [...entity.event_ids, eventId] } : entity),
    };
  });
