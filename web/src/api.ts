/** Calls to the LogLens server used by the log view. The shapes mirror src/event_db.rs. */

export interface LogSet {
  id: string;
  name: string;
  description: string;
  event_count: number | null;
  has_logs: boolean;
}

export interface EventRow {
  id: number;
  ts: number | null;
  log_type: string;
  source: string;
  file: string;
  actor: string;
  event: string;
  ip: string;
  summary: string;
  /** How the time zone was found. It starts with "UNKNOWN" when the log did not say. */
  time_zone: string;
  /** Values of the requested columns, in the same order. */
  extra: string[];
  /** Every original field, only when asked for. */
  fields?: Record<string, string>;
}

export interface Facet {
  values: { value: string; count: number }[];
  distinct: number;
}

/** An imported field, with how many events have a value for it. */
export interface FieldName {
  name: string;
  count: number;
  example: string;
}

export interface EventSummary {
  total: number;
  undated: number;
  /** Events by log type in each stretch of time. */
  bars: { t: number; counts: Record<string, number> }[];
  bar_ms: number;
}

export interface EventDetails {
  id: number;
  fields: Record<string, string>;
  attack_techniques: string[];
}

export const OPERATORS = {
  contains: "contains", not_contains: "does not contain", equals: "is", not_equals: "is not",
} as const;
/** `field` is an imported field name, a main column such as `@actor`, or empty for any field. */
export interface Rule {
  field: string;
  operator: keyof typeof OPERATORS;
  /** Any of these counts as a match. */
  values: string[];
}

export interface Filters {
  rules: Rule[];
  match_any: boolean;
  /** Ticked values, by field. The field is named as in a rule. */
  lists: { field: string; values: string[] }[];
  /** Only these events, or null for all. */
  ids: number[] | null;
  q: string;
  from: number | null;
  to: number | null;
  oldest_first: boolean;
}

export type RowQuery = Filters & { columns: string[]; with_fields?: boolean };

export const NO_FILTERS: Filters = {
  q: "", from: null, to: null, oldest_first: false, rules: [], match_any: false, lists: [], ids: null,
};

async function send(path: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(`/api${path}`, init);
  if (!response.ok) {
    throw new Error((await response.text()) || (response.status === 404 ? "This case or log set no longer exists." : `Request failed (${response.status}).`));
  }
  return response;
}

const request = async <T>(path: string, init?: RequestInit) => (await send(path, init)).json() as Promise<T>;

const json = (body: unknown): RequestInit => ({
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});

const post = <T>(path: string, body: unknown, signal?: AbortSignal) => request<T>(path, { ...json(body), signal });

const caseUrl = (caseId: string) => `/cases/${encodeURIComponent(caseId)}`;

export const getCaseTitle = async (caseId: string) => (await request<{ title: string }>(caseUrl(caseId))).title;

export const getLogSets = async (caseId: string) =>
  (await request<{ repositories: LogSet[] }>(`${caseUrl(caseId)}/log-repositories`)).repositories
    .map(set => (set.id === "default" ? { ...set, name: "New log set" } : set));

export const saveLogSet = async (caseId: string, name: string, description: string) =>
  (await post<{ repository: LogSet }>(`${caseUrl(caseId)}/log-repositories/save-current`, { name, description })).repository;

const logSetUrl = (caseId: string, id: string) => `${caseUrl(caseId)}/log-repositories/${encodeURIComponent(id)}`;

export const renameLogSet = (caseId: string, id: string, name: string, description: string) =>
  request<LogSet>(logSetUrl(caseId, id), { ...json({ name, description }), method: "PATCH" });

/** Returns a warning when the log set is gone but some of its files are not. */
export const deleteLogSet = async (caseId: string, id: string) =>
  (await request<{ cleanup_warning: string | null }>(logSetUrl(caseId, id), { method: "DELETE" })).cleanup_warning;

/** Removes one source's events, or all of them when `source` is empty. */
export async function clearLogs(caseId: string, repo: string, source: string) {
  const query = new URLSearchParams(source ? { repo, source } : { repo });
  await send(`${caseUrl(caseId)}/clear?${query}`, { method: "DELETE" });
}

/** The most common values of an imported field, or of a main column such as `@source`. */
export const getValues = (caseId: string, repo: string, filters: Filters, field: string, options: { limit: number; find?: string }, signal?: AbortSignal) =>
  post<Facet>(`${caseUrl(caseId)}/events/values`, { ...filters, repo, field, ...options }, signal);

export const getSummary = (caseId: string, repo: string, filters: Filters, signal: AbortSignal) =>
  post<EventSummary>(`${caseUrl(caseId)}/events/summary`, { ...filters, repo }, signal);

export const getPage = (caseId: string, repo: string, query: RowQuery, offset: number, limit: number, signal: AbortSignal) =>
  post<EventRow[]>(`${caseUrl(caseId)}/events/page`, { ...query, repo, offset, limit }, signal);

export const getEvent = (caseId: string, repo: string, id: number) =>
  request<EventDetails | null>(`${caseUrl(caseId)}/events/${id}?repo=${encodeURIComponent(repo)}`);

export const getFieldNames = (caseId: string, repo: string) =>
  request<FieldName[]>(`${caseUrl(caseId)}/events/fields?repo=${encodeURIComponent(repo)}`);

export const getCsv = async (caseId: string, repo: string, query: RowQuery) =>
  (await send(`${caseUrl(caseId)}/events/export`, json({ ...query, repo }))).blob();

export const tagEvent = (caseId: string, repo: string, id: number, technique: string, add: boolean) =>
  request<string[]>(`${caseUrl(caseId)}/events/${id}/attack-techniques?repo=${encodeURIComponent(repo)}`, {
    ...json({ technique, add }), method: "PATCH",
  });

/** The types that src/parse.rs detects. */
export const LOG_TYPES = [
  "purview", "drive", "login", "admin", "token", "gmail", "saml", "groups", "calendar", "chat", "meet", "rules",
  "devices", "user-accounts", "windows-evtx", "crowdstrike", "checkpoint-harmony", "unknown",
];

export interface ImportResult {
  file: string;
  error?: string;
  events?: number;
  log_type?: string;
  undated?: number;
  warnings?: string[];
}

/** An imported file and how the time zones of its events are known. */
export interface FileZones {
  file: string;
  source: string;
  log_type: string;
  zones: Record<string, number>;
  unknown: number;
  /** Events whose time zone can be set. */
  settable: number;
}

const zonesUrl = (caseId: string) => `${caseUrl(caseId)}/time-zones`;

export const getTimeZones = (caseId: string, repo: string) =>
  request<FileZones[]>(`${zonesUrl(caseId)}?repo=${encodeURIComponent(repo)}`);

/** Sets the zone of one file's times that do not state one. An empty zone means unknown. */
export const setTimeZone = (caseId: string, repo: string, { file, source }: FileZones, zone: string) =>
  post<{ events: number; pins: number; clock_changes: number }>(zonesUrl(caseId), { repo, file, source, zone });

export async function importLogs(caseId: string, repo: string, options: Record<string, string>, files: File[]) {
  const body = new FormData();
  // The server reads the form in order, so the options go before the files.
  for (const [name, value] of Object.entries(options)) body.append(name, value);
  for (const file of files) body.append("files", file, file.name);
  const path = `${caseUrl(caseId)}/upload?repo=${encodeURIComponent(repo)}`;
  return (await request<{ results: ImportResult[] }>(path, { method: "POST", body })).results;
}
