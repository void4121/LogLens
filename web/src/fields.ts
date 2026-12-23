/** Names for what can be filtered on or shown: main columns such as `@actor`, and imported fields by their own name. */
import { LOG_TYPES, type EventRow, type FieldName } from "./api";

export const MAIN_FIELDS: Record<string, string> = {
  "@type": "Log type", "@source": "Source", "@event": "Event", "@actor": "Actor", "@ip": "IP address",
  "@summary": "Detail", "@file": "File",
};

export const labelOf = (field: string) => (field === "" ? "Any field" : MAIN_FIELDS[field] ?? field);

/** The field for a label the analyst typed or picked. */
export const fieldNamed = (label: string) =>
  (label === labelOf("") ? "" : Object.entries(MAIN_FIELDS).find(([, name]) => name === label)?.[0] ?? label);

/** The main values of an event, with the field that filters on each. */
export const mainValues = (event: EventRow) => [
  ["@type", event.log_type], ["@source", event.source], ["@event", event.event], ["@actor", event.actor],
  ["@ip", event.ip], ["@summary", event.summary], ["@file", event.file],
] as const;

/** Every main and imported field, for pickers. */
export const allFields = (imported: FieldName[]) => [...Object.keys(MAIN_FIELDS), ...imported.map(field => field.name)];

const PALETTE = ["#6fb1ff", "#f2b05e", "#7ad6a0", "#e78ac3", "#b79cff", "#ff8f7a", "#5fd3d3", "#d6d36b", "#a0aec0", "#c58b5a"];

/** A fixed color for each log type, so that the chart, lists and table match. */
export const typeColor = (type: string) => PALETTE[(LOG_TYPES.indexOf(type) + PALETTE.length) % PALETTE.length];
