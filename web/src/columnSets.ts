/** The columns of the event table: ready-made choices, and those an analyst saves. The current interface shares both. */
import type { EventRow } from "./api";
import { readSaved, save } from "./saved";

/** For each kind of column, the field names it may have, best match first. */
const ALIASES = {
  event_name: ["event_simpleName", "event.name", "event_name", "eventtype", "event_type"],
  host: ["host.name", "hostname", "host", "device.name", "device_name", "computer_name", "endpoint.name", "aid"],
  user: ["user.name", "user", "username", "userprincipalname", "actor.email", "account.name", "target.user.name"],
  process: ["process.name", "process", "image", "imagefilename", "filename"],
  command: ["process.command_line", "command_line", "cmdline", "command"],
  parent: ["parent_process.name", "parentbasefilename", "parentimagefilename"],
  path: ["filetarget_path", "file.path", "target_path", "path"],
  sha256: ["file.sha256", "sha256", "hash.sha256", "sha256hash", "sha256hashdata"],
  md5: ["file.md5", "md5", "hash.md5", "md5hash", "md5hashdata"],
  action: ["event.action", "action", "action_taken", "disposition", "pattern_disposition", "patterndispositiondescription", "patterndispositionvalue", "disposition_name", "status"],
  source_ip: ["source.ip", "src.ip", "local_address_ip4", "localip", "client.ip"],
  destination_ip: ["destination.ip", "dest.ip", "dst_ip", "remote_address_ip4", "remoteip", "server.ip"],
  source_port: ["source.port", "src.port", "local_port"],
  destination_port: ["destination.port", "dest.port", "dst_port", "remote_port"],
  protocol: ["network.protocol", "protocol", "ip_protocol"],
  direction: ["network.direction", "direction", "traffic_direction"],
  file_name: ["file.name", "filename", "targetfilename", "filetarget_filename"],
  application: ["application.name", "application", "app_name", "service.name"],
  result: ["result", "outcome", "event.outcome", "status"],
  sender: ["sender", "sender.address", "sender_email", "from", "from.address", "mailfrom"],
  recipient: ["recipient", "recipients", "recipient.address", "recipient_email", "to", "to.address", "mailto"],
  subject: ["subject", "email.subject", "message.subject"],
  message_id: ["message_id", "internetmessageid"],
  attachment: ["attachment", "attachments", "attachment.name", "filename"],
} satisfies Record<string, string[]>;

type Kind = keyof typeof ALIASES;
const PRESETS: Record<string, Kind[]> = {
  Endpoint: ["event_name", "host", "process", "command", "parent", "path", "sha256", "action"],
  Network: ["event_name", "host", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "direction", "process", "action"],
  Files: ["event_name", "host", "process", "file_name", "path", "sha256", "md5", "action"],
  Identity: ["event_name", "host", "user", "application", "source_ip", "action", "result"],
  Email: ["event_name", "sender", "recipient", "subject", "message_id", "attachment", "action"],
};

/** Ignores case and punctuation, so `File.SHA256` and `file_sha256` count as the same name. */
const plain = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, "");

const FIELD = "field:";
export const fieldColumn = (name: string) => FIELD + name;
/** The imported field a column shows, or null for a main column. */
export const importedField = (column: string) => (column.startsWith(FIELD) ? column.slice(FIELD.length) : null);

/** Main columns, named as the current interface saves them. The time is always shown first. */
export const TIME = "time";
export const MAIN_COLUMNS: Record<string, { label: string; width: string; value: (event: EventRow) => string }> = {
  type: { label: "Type", width: "130px", value: event => event.log_type },
  event: { label: "Event", width: "minmax(150px,1.2fr)", value: event => event.event },
  actor: { label: "Actor", width: "minmax(150px,1fr)", value: event => event.actor },
  ip: { label: "IP address", width: "150px", value: event => event.ip },
  detail: { label: "Detail", width: "minmax(180px,1.6fr)", value: event => event.summary },
  source: { label: "Source", width: "minmax(150px,1fr)", value: event => event.source },
  file: { label: "File", width: "minmax(150px,1fr)", value: event => event.file },
};
export const DEFAULT_COLUMNS = ["type", "event", "actor", "ip", "detail"];
/** The server returns at most this many imported fields. */
export const MAX_FIELDS = 200;

export const columnLabel = (column: string) => importedField(column) ?? MAIN_COLUMNS[column]?.label ?? column;

/** The presets that find at least one field in this log set, with the best match first. */
export function matchingPresets(fieldNames: string[]) {
  const known = new Map([...fieldNames].reverse().map(name => [plain(name), name]));
  return Object.entries(PRESETS)
    .map(([name, kinds]) => {
      const found = kinds.map(kind => ALIASES[kind].map(alias => known.get(plain(alias))).find(Boolean));
      return { name, fields: [...new Set(found.filter(field => field !== undefined))] };
    })
    .filter(preset => preset.fields.length > 0)
    .sort((left, right) => right.fields.length - left.fields.length)
    .map(({ name, fields }) => ({ name, columns: ["type", "event", "actor", "ip", ...fields.map(fieldColumn)] }));
}

const CHOICE_KEY = "ll-log-columns";
const isColumn = (column: unknown): column is string =>
  typeof column === "string" && (column in MAIN_COLUMNS || (column.startsWith(FIELD) && column.length > FIELD.length));
/** Without the time, which is always shown. */
const clean = (columns: unknown[]) => [...new Set(columns.filter(isColumn))];

/** The columns last chosen here or in the current interface, or null if none were chosen yet. */
export function readColumns(): string[] | null {
  const saved = readSaved(CHOICE_KEY);
  return Array.isArray(saved) ? clean(saved) : null;
}

export const saveColumns = (columns: string[]) => save(CHOICE_KEY, [TIME, ...columns]);

export interface Layout {
  name: string;
  columns: string[];
}

const LAYOUTS_KEY = "ll-log-column-layouts";
const sameName = (left: string, right: string) => left.toLowerCase() === right.toLowerCase();

export function readLayouts(): Layout[] {
  const saved = readSaved(LAYOUTS_KEY);
  return Array.isArray(saved)
    ? saved.filter(layout => typeof layout?.name === "string" && Array.isArray(layout.columns)).map(({ name, columns }) => ({ name, columns: clean(columns) }))
    : [];
}

const write = (layouts: Layout[]) =>
  save(LAYOUTS_KEY, layouts.map(({ name, columns }) => ({ name, columns: [TIME, ...columns] })));

/** Saves the shown columns, replacing a layout with the same name. */
export function saveLayout(name: string, columns: string[]) {
  const layouts = readLayouts();
  const existing = layouts.findIndex(saved => sameName(saved.name, name));
  const layout = { name, columns };
  write(existing < 0 ? [...layouts, layout] : layouts.map((saved, index) => (index === existing ? layout : saved)));
}

export const deleteLayout = (name: string) => write(readLayouts().filter(layout => layout.name !== name));

export const layoutExists = (name: string) => readLayouts().some(layout => sameName(layout.name, name));
