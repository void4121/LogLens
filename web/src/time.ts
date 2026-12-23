/** Shows times the way the current interface does: UTC unless the analyst chose local time there. */
const local = (() => {
  try {
    return localStorage.getItem("ll-time-display") === "local";
  } catch {
    return false;
  }
})();

export const zone = local ? "Local time" : "UTC";

export function formatTime(ts: number | null): string {
  if (ts === null) return "no timestamp";
  const date = new Date(local ? ts - new Date(ts).getTimezoneOffset() * 60_000 : ts);
  return date.toISOString().replace("T", " ").replace("Z", "");
}
