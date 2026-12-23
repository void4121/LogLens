/** Shows times in UTC or local time. The choice is shared with the current interface. */
const KEY = "ll-time-display";

let local = (() => {
  try {
    return localStorage.getItem(KEY) === "local";
  } catch {
    return false;
  }
})();

export const zone = () => (local ? "Local time" : "UTC");

/** The caller redraws the page, because times are formatted while drawing. */
export function switchZone() {
  local = !local;
  try {
    localStorage.setItem(KEY, local ? "local" : "utc");
  } catch {
    // Storage is blocked: the choice lasts until the page closes.
  }
}

export function formatTime(ts: number | null): string {
  if (ts === null) return "no timestamp";
  const date = new Date(local ? ts - new Date(ts).getTimezoneOffset() * 60_000 : ts);
  return date.toISOString().replace("T", " ").replace("Z", "");
}

/** The value of a date and time input, in the shown time zone. */
export const toInput = (ts: number | null) => (ts === null ? "" : formatTime(ts).slice(0, 19).replace(" ", "T"));

export function fromInput(text: string): number | null {
  const ts = Date.parse(local ? text : `${text}Z`);
  return Number.isNaN(ts) ? null : ts;
}

/** Shown with a time whose log did not state a time zone, or null for every other time. */
export const unknownZoneNote = (event: { ts: number | null; time_zone: string }) =>
  event.ts !== null && event.time_zone.startsWith("UNKNOWN")
    ? "Time zone not known. This time is treated as UTC, so it may be several hours off. Set the time zone under Import and time zones."
    : null;
