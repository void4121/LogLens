/** Pins log events to the case timeline. The entries match what the current interface writes. */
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
/** Only the timeline is changed here. Everything else in the case is sent back as it came. */
interface CaseFile {
  timeline: TimelineEntry[];
}

const url = (caseId: string) => `/api/cases/${encodeURIComponent(caseId)}`;

async function readCase(caseId: string): Promise<{ file: CaseFile; revision: string }> {
  const response = await fetch(url(caseId));
  if (!response.ok) throw new Error((await response.text()) || "Could not read the case.");
  return { file: (await response.json()) as CaseFile, revision: response.headers.get("ETag") ?? "" };
}

/** Pinned events and the analyst's note on each. */
export async function getPins(caseId: string): Promise<Map<number, string>> {
  return pinsOf((await readCase(caseId)).file.timeline);
}

const pinsOf = (timeline: TimelineEntry[]) =>
  new Map(timeline.flatMap(entry => (entry.ev === null ? [] : [[entry.ev, entry.note] as const])));

/** Applies a change to the latest timeline, and again if someone else saved the case in between. */
async function changeTimeline(caseId: string, change: (timeline: TimelineEntry[]) => TimelineEntry[]) {
  let { file, revision } = await readCase(caseId);
  for (let attempt = 0; attempt < 5; attempt++) {
    const timeline = change(file.timeline);
    const response = await fetch(url(caseId), {
      method: "PUT",
      headers: { "Content-Type": "application/json", "If-Match": revision },
      body: JSON.stringify({ ...file, timeline }),
    });
    if (response.ok) return pinsOf(timeline);
    if (response.status !== 409) throw new Error((await response.text()) || "Could not save the timeline.");
    const latest = (await response.json()) as { case: CaseFile; revision: string };
    file = latest.case;
    revision = `"${latest.revision}"`;
  }
  throw new Error("Others are saving this case right now. Try again in a moment.");
}

export const pinEvents = (caseId: string, repo: string, events: EventRow[]) =>
  changeTimeline(caseId, timeline => {
    const pinned = pinsOf(timeline);
    return [
      ...timeline,
      ...events.filter(event => !pinned.has(event.id)).map(event => ({
        id: Math.random().toString(36).slice(2, 10),
        ts: event.ts,
        title: (event.event || event.log_type) + (event.actor ? ` - ${event.actor}` : ""),
        ip: event.ip,
        detail: event.summary,
        note: "",
        source: `${event.log_type} / ${event.source}`,
        ev: event.id,
        repo,
      })),
    ];
  });

export const unpinEvent = (caseId: string, eventId: number) =>
  changeTimeline(caseId, timeline => timeline.filter(entry => entry.ev !== eventId));
