//! A DuckDB copy of each log set, used to answer log queries quickly.
//!
//! `events.json` in the case folder stays the record. The copy lives on this computer only, is rebuilt
//! whenever that file changes, and can be deleted at any time (docs/adr/0002-event-database.md).
use crate::*;
use duckdb::{params, params_from_iter, types::Value, Connection};
use std::path::Path as FsPath;

/// Bump when the table layout changes, so that older copies are rebuilt.
const LAYOUT: i64 = 4;
const FACET_LIMIT: usize = 12;
const CHART_BARS: i64 = 80;
/// Log sets kept open at once. Reopening a copy is quick, and each open one uses memory.
const OPEN_COPIES: usize = 4;
const MAX_COLUMNS: usize = 200;
const MAX_RULES: usize = 25;
const MAX_LISTED_VALUES: usize = 1000;
const MAX_RULE_VALUES: usize = 500;

const SCHEMA: &str = "
CREATE TABLE source (layout BIGINT, stamp VARCHAR);
CREATE TABLE events (
  id UBIGINT, ts BIGINT, log_type VARCHAR, source VARCHAR, file VARCHAR,
  actor VARCHAR, event VARCHAR, ip VARCHAR, summary VARCHAR,
  fields VARCHAR,      -- every original field, as JSON
  techniques VARCHAR,  -- analyst tags, as a JSON list
  time_zone VARCHAR,   -- how the time zone was found, empty for events imported before it was recorded
  search VARCHAR       -- lowercase text that the search box looks through
);
CREATE TABLE field_names (name VARCHAR, uses UBIGINT, example VARCHAR);";

/// Open copies, by case and log set. Each has its own lock, so one slow import does not block other cases.
#[derive(Default)]
pub(crate) struct EventDatabases {
    folder: PathBuf,
    open: Mutex<HashMap<String, Arc<Mutex<Option<OpenCopy>>>>>,
}

struct OpenCopy {
    connection: Connection,
    stamp: String,
}

#[derive(Deserialize, Default, Clone)]
pub(crate) struct EventQuery {
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) q: String,
    pub(crate) from: Option<i64>,
    pub(crate) to: Option<i64>,
    #[serde(default)]
    pub(crate) oldest_first: bool,
    #[serde(default)]
    pub(crate) rules: Vec<EventRule>,
    /// Keep events that match any rule, instead of all of them.
    #[serde(default)]
    pub(crate) match_any: bool,
    /// Ticked values of main columns or imported fields. An event must match one value from every list.
    #[serde(default)]
    pub(crate) lists: Vec<FieldList>,
    /// Only these events, for example the pinned ones.
    pub(crate) ids: Option<Vec<u64>>,
    /// Return every original field with each row.
    #[serde(default)]
    pub(crate) with_fields: bool,
    /// Imported fields to show as extra columns.
    #[serde(default)]
    pub(crate) columns: Vec<String>,
    #[serde(default)]
    pub(crate) offset: usize,
    pub(crate) limit: Option<usize>,
}

#[derive(Deserialize, Clone)]
pub(crate) struct FieldList {
    pub(crate) field: String,
    pub(crate) values: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct ValuesQuery {
    /// An imported field name, or a main column such as `@source`.
    field: String,
    /// Only values that contain this text.
    #[serde(default)]
    find: String,
    #[serde(flatten)]
    query: EventQuery,
}

#[derive(Deserialize, Clone)]
pub(crate) struct EventRule {
    /// An imported field name, a main column such as `@actor`, or empty for any field.
    pub(crate) field: String,
    pub(crate) operator: RuleOperator,
    /// Any of these counts as a match.
    pub(crate) values: Vec<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RuleOperator {
    Contains,
    NotContains,
    Equals,
    NotEquals,
}

#[derive(Serialize)]
pub(crate) struct EventRow {
    pub(crate) id: u64,
    pub(crate) ts: Option<i64>,
    pub(crate) log_type: String,
    pub(crate) source: String,
    pub(crate) file: String,
    pub(crate) actor: String,
    pub(crate) event: String,
    pub(crate) ip: String,
    pub(crate) summary: String,
    /// How the time zone was found, such as `times::UNKNOWN_LABEL`.
    pub(crate) time_zone: String,
    /// Values of the requested `columns`, in the same order.
    pub(crate) extra: Vec<String>,
    /// Present only when the query asks for `with_fields`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fields: Option<serde_json::Value>,
}

#[derive(Serialize)]
pub(crate) struct FacetValue {
    pub(crate) value: String,
    pub(crate) count: u64,
}

#[derive(Serialize)]
pub(crate) struct FacetCounts {
    pub(crate) values: Vec<FacetValue>,
    /// How many different values there are, including those not listed.
    pub(crate) distinct: u64,
}

#[derive(Serialize)]
pub(crate) struct FieldName {
    pub(crate) name: String,
    /// How many events have a value for this field.
    pub(crate) count: u64,
    pub(crate) example: String,
}

#[derive(Serialize)]
pub(crate) struct Bar {
    pub(crate) t: i64,
    /// Events by log type.
    pub(crate) counts: BTreeMap<String, u64>,
}

#[derive(Serialize)]
pub(crate) struct EventSummary {
    pub(crate) total: u64,
    pub(crate) undated: u64,
    pub(crate) bars: Vec<Bar>,
    pub(crate) bar_ms: i64,
}

fn failed(error: duckdb::Error) -> String {
    format!("The log database could not answer: {error}")
}

impl EventDatabases {
    pub(crate) fn new(settings_dir: &FsPath) -> Self {
        // LOCALAPPDATA never roams or syncs, unlike the folders cases may live in.
        let folder = std::env::var_os("LOCALAPPDATA")
            .map(|local| PathBuf::from(local).join("LogLens"))
            .unwrap_or_else(|| settings_dir.to_path_buf())
            .join("log-cache");
        Self {
            folder,
            open: Mutex::default(),
        }
    }

    /// Runs `read` against an up-to-date copy of a log set.
    fn with_copy<T>(
        &self,
        case_id: &str,
        repo_id: &str,
        case_folder: &FsPath,
        read: impl FnOnce(&Connection) -> duckdb::Result<T>,
    ) -> Result<T, String> {
        let events_path = repository_event_path(case_folder, repo_id)?;
        let slot = {
            let mut open = self.open.lock().unwrap();
            if open.len() >= OPEN_COPIES {
                // Only copies nobody is using are closed: one file must never be opened twice at once.
                open.retain(|_, slot| Arc::strong_count(slot) > 1);
            }
            open.entry(format!("{case_id}/{repo_id}"))
                .or_default()
                .clone()
        };
        let mut slot = slot.lock().unwrap();
        let stamp = stamp_of(&events_path);
        if slot.as_ref().is_none_or(|copy| copy.stamp != stamp) {
            *slot = None; // closes the old file before it is replaced
            *slot = Some(self.open_copy(case_id, repo_id, case_folder, stamp)?);
        }
        read(&slot.as_ref().expect("opened above").connection).map_err(failed)
    }

    fn open_copy(
        &self,
        case_id: &str,
        repo_id: &str,
        case_folder: &FsPath,
        stamp: String,
    ) -> Result<OpenCopy, String> {
        let path = self.folder.join(format!("{case_id}.{repo_id}.duckdb"));
        if path.exists() {
            if let Ok(connection) = Connection::open(&path) {
                let current = connection
                    .query_row("SELECT layout, stamp FROM source", [], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                    })
                    .is_ok_and(|saved| saved == (LAYOUT, stamp.clone()));
                if current {
                    limit_memory(&connection).map_err(failed)?;
                    return Ok(OpenCopy { connection, stamp });
                }
            }
        }
        let _ = fs::create_dir_all(&self.folder);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("duckdb.wal"));
        // A second LogLens on this PC, or a read-only disk, still works: it keeps its copy in memory.
        let mut connection = Connection::open(&path)
            .or_else(|_| Connection::open_in_memory())
            .map_err(failed)?;
        limit_memory(&connection).map_err(failed)?;
        let events = read_repository_events(case_folder, repo_id)?;
        fill(&mut connection, &events, &stamp).map_err(failed)?;
        Ok(OpenCopy { connection, stamp })
    }

    /// The version of a log set's file, for [`Self::retag`].
    pub(crate) fn stamp(&self, case_folder: &FsPath, repo_id: &str) -> Option<String> {
        repository_event_path(case_folder, repo_id)
            .ok()
            .map(|path| stamp_of(&path))
    }

    /// Updates one event's tags in an open copy, so that a tag does not cost a full rebuild.
    /// `before` is the version the tags were added to. A copy of any other version is left to rebuild itself.
    pub(crate) fn retag(
        &self,
        case_id: &str,
        repo_id: &str,
        case_folder: &FsPath,
        before: Option<String>,
        event: &Event,
    ) {
        let slot = self
            .open
            .lock()
            .unwrap()
            .get(&format!("{case_id}/{repo_id}"))
            .cloned();
        let (Some(slot), Some(after)) = (slot, self.stamp(case_folder, repo_id)) else {
            return;
        };
        let mut slot = slot.lock().unwrap();
        let Some(copy) = slot
            .as_mut()
            .filter(|copy| Some(&copy.stamp) == before.as_ref())
        else {
            return;
        };
        let tags = serde_json::to_string(&event.attack_techniques).unwrap_or_default();
        let saved = copy.connection.transaction().and_then(|transaction| {
            transaction.execute(
                "UPDATE events SET techniques = ? WHERE id = ?",
                params![tags, event.id],
            )?;
            transaction.execute("UPDATE source SET stamp = ?", params![after])?;
            transaction.commit()
        });
        if saved.is_ok() {
            copy.stamp = after;
        }
    }

    /// Deletes this computer's copy of a deleted log set, or of a whole case when `repo_id` is `None`.
    pub(crate) fn forget(&self, case_id: &str, repo_id: Option<&str>) {
        let prefix = format!("{case_id}/");
        self.open.lock().unwrap().retain(|key, _| match repo_id {
            Some(repo_id) => *key != format!("{prefix}{repo_id}"),
            None => !key.starts_with(&prefix),
        });
        self.remove_files(|name| match repo_id {
            Some(repo_id) => name.starts_with(&format!("{case_id}.{repo_id}.duckdb")),
            None => name.starts_with(&format!("{case_id}.")),
        });
    }

    /// Deletes copies of cases that are gone, for example because someone else deleted them.
    pub(crate) fn keep_only(&self, case_ids: &[&str]) {
        self.remove_files(|name| {
            !case_ids
                .iter()
                .any(|id| name.starts_with(&format!("{id}.")))
        });
    }

    fn remove_files(&self, unwanted: impl Fn(&str) -> bool) {
        for file in fs::read_dir(&self.folder).into_iter().flatten().flatten() {
            if file.file_name().to_str().is_some_and(&unwanted) {
                if let Err(error) = fs::remove_file(file.path()) {
                    eprintln!("Could not remove '{}': {error}", file.path().display());
                }
            }
        }
    }

    pub(crate) fn page(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        query: &EventQuery,
    ) -> Result<Vec<EventRow>, String> {
        self.rows(
            case_id,
            case_folder,
            query,
            query.limit.unwrap_or(200).min(2000),
        )
    }

    fn rows(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        query: &EventQuery,
        limit: usize,
    ) -> Result<Vec<EventRow>, String> {
        if query.columns.len() > MAX_COLUMNS {
            return Err(format!("Choose at most {MAX_COLUMNS} extra columns."));
        }
        if query.rules.len() > MAX_RULES {
            return Err(format!("Use at most {MAX_RULES} rules."));
        }
        let fields = if query.columns.is_empty() && !query.with_fields {
            "''"
        } else {
            "fields"
        };
        let (condition, values) = conditions(query);
        let direction = if query.oldest_first { "ASC" } else { "DESC" };
        let sql = format!(
            "SELECT id, ts, log_type, source, file, actor, event, ip, summary, time_zone, {fields} FROM events
             WHERE {condition} ORDER BY ts {direction} NULLS LAST, id {direction} LIMIT {limit} OFFSET {}",
            query.offset
        );
        self.with_copy(case_id, repo(query), case_folder, |connection| {
            let mut statement = connection.prepare(&sql)?;
            let rows = statement.query_map(params_from_iter(values), |row| {
                let fields: String = row.get(10)?;
                Ok(EventRow {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    log_type: row.get(2)?,
                    source: row.get(3)?,
                    file: row.get(4)?,
                    actor: row.get(5)?,
                    event: row.get(6)?,
                    ip: row.get(7)?,
                    summary: row.get(8)?,
                    time_zone: row.get(9)?,
                    extra: pick_columns(&fields, &query.columns),
                    fields: query
                        .with_fields
                        .then(|| serde_json::from_str(&fields).unwrap_or_default()),
                })
            })?;
            rows.collect()
        })
    }

    /// Every matching event as CSV, with the same columns and order as the page.
    pub(crate) fn export(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        query: &EventQuery,
    ) -> Result<Vec<u8>, String> {
        let rows = self.rows(case_id, case_folder, query, i64::MAX as usize)?;
        let mut csv = csv::Writer::from_writer(vec![]);
        let names = [
            "time_utc",
            "log_type",
            "source",
            "file",
            "actor",
            "event",
            "ip",
            "summary",
            "time_zone",
        ];
        let header = names
            .into_iter()
            .chain(query.columns.iter().map(String::as_str));
        let failed = |error: csv::Error| format!("Could not write the CSV file: {error}");
        csv.write_record(header.map(|name| csv_cell(name).into_owned()))
            .map_err(failed)?;
        for row in rows {
            let time = row
                .ts
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map(|time| time.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                .unwrap_or_default();
            let cells = [
                &time,
                &row.log_type,
                &row.source,
                &row.file,
                &row.actor,
                &row.event,
                &row.ip,
                &row.summary,
                &row.time_zone,
            ];
            csv.write_record(
                cells
                    .into_iter()
                    .chain(&row.extra)
                    .map(|cell| csv_cell(cell).into_owned()),
            )
            .map_err(failed)?;
        }
        csv.into_inner()
            .map_err(|error| format!("Could not write the CSV file: {error}"))
    }

    /// Imported field names, most used first.
    pub(crate) fn field_names(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        repo_id: &str,
    ) -> Result<Vec<FieldName>, String> {
        self.with_copy(case_id, repo_id, case_folder, |connection| {
            let mut statement = connection
                .prepare("SELECT name, uses, example FROM field_names ORDER BY uses DESC, name")?;
            let rows = statement.query_map([], |row| {
                Ok(FieldName {
                    name: row.get(0)?,
                    count: row.get(1)?,
                    example: row.get(2)?,
                })
            })?;
            rows.collect()
        })
    }

    pub(crate) fn summary(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        query: &EventQuery,
    ) -> Result<EventSummary, String> {
        self.with_copy(case_id, repo(query), case_folder, |connection| {
            summarize(connection, query)
        })
    }

    /// The most common values of one field among the matching events. The field's own list is left
    /// out, so that it keeps offering the values that could still be ticked.
    pub(crate) fn field_values(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        wanted: &ValuesQuery,
    ) -> Result<FacetCounts, String> {
        let mut query = wanted.query.clone();
        let own = query
            .lists
            .iter()
            .position(|list| list.field == wanted.field)
            .map(|index| query.lists.remove(index).values)
            .unwrap_or_default();
        let limit = query.limit.unwrap_or(FACET_LIMIT).min(MAX_LISTED_VALUES);
        self.with_copy(case_id, repo(&query), case_folder, |connection| {
            let mut bound = vec![];
            let subject = field_text(&wanted.field, &mut bound);
            let (condition, values) = conditions(&query);
            bound.extend(values);
            count_values(
                connection,
                &subject,
                &condition,
                bound,
                &wanted.find,
                &own,
                limit,
            )
        })
    }

    /// Which of these lowercase values appear as an IP address or actor in a log set.
    pub(crate) fn seen_in_logs(
        &self,
        case_id: &str,
        repo_id: &str,
        case_folder: &FsPath,
        values: Vec<String>,
    ) -> Result<Vec<String>, String> {
        let list = vec!["?"; values.len()].join(", ");
        let sql = format!(
            "SELECT DISTINCT value FROM (SELECT lower(ip) AS value FROM events
             UNION ALL SELECT lower(actor) FROM events) WHERE value IN ({list}) ORDER BY value"
        );
        self.with_copy(case_id, repo_id, case_folder, |connection| {
            let mut statement = connection.prepare(&sql)?;
            let rows = statement.query_map(params_from_iter(values), |row| row.get(0))?;
            rows.collect()
        })
    }

    /// One event with all of its original fields.
    pub(crate) fn event(
        &self,
        case_id: &str,
        case_folder: &FsPath,
        repo_id: &str,
        event_id: u64,
    ) -> Result<Option<serde_json::Value>, String> {
        self.with_copy(case_id, repo_id, case_folder, |connection| {
            let mut statement =
                connection.prepare("SELECT fields, techniques FROM events WHERE id = ?")?;
            let mut rows = statement.query([event_id])?;
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            let parse = |text: String| serde_json::from_str(&text).unwrap_or(json!(null));
            let (fields, techniques): (serde_json::Value, serde_json::Value) =
                (parse(row.get(0)?), parse(row.get(1)?));
            Ok(Some(
                json!({"id": event_id, "fields": fields, "attack_techniques": techniques}),
            ))
        })
    }
}

/// The path is part of the stamp: two case folders may hold the same case ID.
fn stamp_of(events_path: &FsPath) -> String {
    format!("{events_path:?} {:?}", sync::file_stamp(events_path))
}

fn pick_columns(fields: &str, columns: &[String]) -> Vec<String> {
    if columns.is_empty() {
        return vec![];
    }
    let mut fields: HashMap<String, String> = serde_json::from_str(fields).unwrap_or_default();
    columns
        .iter()
        .map(|name| fields.remove(name).unwrap_or_default())
        .collect()
}

fn repo(query: &EventQuery) -> &str {
    query.repo.as_deref().unwrap_or("default")
}

/// DuckDB would otherwise allow itself most of the computer's memory for each open copy.
fn limit_memory(connection: &Connection) -> duckdb::Result<()> {
    connection.execute_batch("SET memory_limit = '2GB'")
}

fn fill(connection: &mut Connection, events: &[Event], stamp: &str) -> duckdb::Result<()> {
    let transaction = connection.transaction()?;
    transaction.execute_batch(SCHEMA)?;
    {
        let mut rows = transaction.appender("events")?;
        for event in events {
            let mut search = format!("{}\n{}", event.file, event.log_type);
            for value in event.fields.values() {
                search.push('\n');
                search.push_str(value);
            }
            rows.append_row(params![
                event.id,
                event.ts,
                event.log_type.as_ref(),
                event.source.as_ref(),
                event.file.as_ref(),
                event.actor,
                event.event,
                event.ip,
                event.summary,
                serde_json::to_string(&event.fields).unwrap_or_default(),
                serde_json::to_string(&event.attack_techniques).unwrap_or_default(),
                event
                    .fields
                    .get(times::ZONE_FIELD)
                    .map_or("", String::as_str),
                search.to_lowercase(),
            ])?;
        }
        rows.flush()?;
    }
    {
        let mut uses: BTreeMap<&str, (u64, &str)> = BTreeMap::new();
        for (name, value) in events.iter().flat_map(|event| &event.fields) {
            let (count, example) = uses.entry(name.as_ref()).or_default();
            if !value.trim().is_empty() {
                *count += 1;
                if example.is_empty() {
                    *example = value;
                }
            }
        }
        let mut names = transaction.appender("field_names")?;
        for (name, (count, example)) in uses {
            let example: String = example.chars().take(120).collect();
            names.append_row(params![name, count, example])?;
        }
        names.flush()?;
    }
    // Written last, inside the same transaction, so a half-built copy is never trusted.
    transaction.execute("INSERT INTO source VALUES (?, ?)", params![LAYOUT, stamp])?;
    transaction.commit()
}

/// The WHERE clause for a query. User input only ever travels as bound values.
fn conditions(query: &EventQuery) -> (String, Vec<Value>) {
    let mut parts = vec!["true".to_string()];
    let mut values = vec![];
    let text = query.q.trim().to_lowercase();
    if !text.is_empty() {
        parts.push("contains(search, ?)".into());
        values.push(Value::Text(text));
    }
    for (operator, bound) in [(">=", query.from), ("<=", query.to)] {
        if let Some(bound) = bound {
            parts.push(format!("ts {operator} ?"));
            values.push(Value::BigInt(bound));
        }
    }
    for list in query.lists.iter().filter(|list| !list.values.is_empty()) {
        let subject = field_text(&list.field, &mut values);
        parts.push(format!(
            "{subject} IN ({})",
            vec!["?"; list.values.len()].join(", ")
        ));
        values.extend(list.values.iter().cloned().map(Value::Text));
    }
    if let Some(ids) = &query.ids {
        let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
        parts.push(if ids.is_empty() {
            "false".into()
        } else {
            format!("id IN ({})", ids.join(", "))
        });
    }
    let rules: Vec<String> = query
        .rules
        .iter()
        .map(|rule| rule_condition(rule, &mut values))
        .collect();
    if !rules.is_empty() {
        let joiner = if query.match_any { " OR " } else { " AND " };
        parts.push(format!("({})", rules.join(joiner)));
    }
    (parts.join(" AND "), values)
}

/// SQL for the text of a main column such as `@actor`, or of an imported field ('' when missing).
fn field_text(field: &str, values: &mut Vec<Value>) -> String {
    let column = match field {
        "@type" => "log_type",
        "@event" => "event",
        "@actor" => "actor",
        "@ip" => "ip",
        "@summary" => "summary",
        "@source" => "source",
        "@file" => "file",
        name => {
            let pointer = format!("/{}", name.replace('~', "~0").replace('/', "~1"));
            values.push(Value::Text(pointer));
            "coalesce(json_extract_string(fields, ?), '')"
        }
    };
    column.into()
}

/// One rule as SQL. An event without the field counts as having an empty value there.
fn rule_condition(rule: &EventRule, values: &mut Vec<Value>) -> String {
    let any_field = rule.field.is_empty();
    let subject = |values: &mut Vec<Value>| {
        if any_field {
            // Each value sits on its own line in `search`.
            "concat(chr(10), search, chr(10))".to_string()
        } else {
            format!("lower({})", field_text(&rule.field, values))
        }
    };
    let exact = matches!(
        rule.operator,
        RuleOperator::Equals | RuleOperator::NotEquals
    );
    let wanted = rule.values.iter().map(|value| value.trim().to_lowercase());
    let tests: Vec<String> = wanted
        .filter(|text| !text.is_empty())
        .take(MAX_RULE_VALUES)
        .map(|text| {
            let subject = subject(values);
            let (test, value) = if exact && !any_field {
                (format!("trim({subject}) = ?"), text)
            } else if exact {
                (format!("contains({subject}, ?)"), format!("\n{text}\n"))
            } else if text.contains('*') {
                (
                    format!("regexp_matches({subject}, ?)"),
                    wildcard_pattern(&text),
                )
            } else {
                (format!("contains({subject}, ?)"), text)
            };
            values.push(Value::Text(value));
            test
        })
        .collect();
    let test = if tests.is_empty() {
        "true".to_string()
    } else {
        format!("({})", tests.join(" OR "))
    };
    if matches!(
        rule.operator,
        RuleOperator::NotContains | RuleOperator::NotEquals
    ) {
        format!("NOT {test}")
    } else {
        test
    }
}

/// `*` matches any text within one value. Everything else is literal.
fn wildcard_pattern(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '*' => "[^\\n]*".to_string(),
            c if c.is_ascii_punctuation() => format!("\\{c}"),
            c => c.to_string(),
        })
        .collect()
}

/// Counts the values of `subject`, most common first. `bound` holds the values for `subject` and
/// then for `condition`.
fn count_values(
    connection: &Connection,
    subject: &str,
    condition: &str,
    mut bound: Vec<Value>,
    find: &str,
    chosen: &[String],
    limit: usize,
) -> duckdb::Result<FacetCounts> {
    bound.push(Value::Text(find.trim().to_lowercase()));
    // Chosen values come first, so they stay visible and can be unticked.
    let chosen_first = if chosen.is_empty() {
        String::new()
    } else {
        bound.extend(chosen.iter().cloned().map(Value::Text));
        format!("value IN ({}) DESC, ", vec!["?"; chosen.len()].join(", "))
    };
    let mut statement = connection.prepare(&format!(
        "WITH found AS (SELECT {subject} AS value FROM events WHERE {condition}),
              counted AS (SELECT value, count(*) AS n FROM found
                          WHERE value <> '' AND contains(lower(value), ?) GROUP BY 1)
         SELECT value, n::UBIGINT, (SELECT count(*) FROM counted)::UBIGINT FROM counted
         ORDER BY {chosen_first}n DESC, value LIMIT {}",
        limit.max(chosen.len())
    ))?;
    let mut facet = FacetCounts {
        values: vec![],
        distinct: 0,
    };
    let mut rows = statement.query(params_from_iter(bound))?;
    while let Some(row) = rows.next()? {
        facet.values.push(FacetValue {
            value: row.get(0)?,
            count: row.get(1)?,
        });
        facet.distinct = row.get(2)?;
    }
    Ok(facet)
}

fn summarize(connection: &Connection, query: &EventQuery) -> duckdb::Result<EventSummary> {
    let (condition, values) = conditions(query);
    let (total, undated, first, last): (u64, u64, Option<i64>, Option<i64>) = connection
        .query_row(
            &format!(
                "SELECT count(*)::UBIGINT, (count(*) - count(ts))::UBIGINT, min(ts), max(ts)
                 FROM events WHERE {condition}"
            ),
            params_from_iter(values.clone()),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;

    let (mut bars, mut bar_ms) = (vec![], 0);
    if let (Some(first), Some(last)) = (first, last) {
        bar_ms = ((last - first) / CHART_BARS).max(1000);
        let mut statement = connection.prepare(&format!(
            "SELECT {first} + (ts - {first}) // {bar_ms} * {bar_ms} AS t, log_type, count(*)::UBIGINT
             FROM events WHERE {condition} AND ts IS NOT NULL GROUP BY 1, 2 ORDER BY 1"
        ))?;
        let mut rows = statement.query(params_from_iter(values))?;
        while let Some(row) = rows.next()? {
            let (t, log_type, count) = (row.get(0)?, row.get(1)?, row.get(2)?);
            if bars.last().map(|bar: &Bar| bar.t) != Some(t) {
                bars.push(Bar {
                    t,
                    counts: BTreeMap::new(),
                });
            }
            if let Some(bar) = bars.last_mut() {
                bar.counts.insert(log_type, count);
            }
        }
    }
    Ok(EventSummary {
        total,
        undated,
        bars,
        bar_ms,
    })
}

// ---------- endpoints for the new log view ----------

/// Runs a database read off the async threads, after checking the case and log set exist.
async fn read_events<T: Serialize + 'static>(
    app: Shared,
    id: String,
    repo_id: String,
    read: impl FnOnce(&App, &str, &FsPath) -> Result<T, String> + Send + 'static,
) -> Response {
    read_events_as(app, id, repo_id, read, |result| {
        Json(result).into_response()
    })
    .await
}

async fn read_events_as<T: 'static>(
    app: Shared,
    id: String,
    repo_id: String,
    read: impl FnOnce(&App, &str, &FsPath) -> Result<T, String> + Send + 'static,
    respond: impl FnOnce(T) -> Response + Send + 'static,
) -> Response {
    let work = tokio::task::spawn_blocking(move || {
        if let Some(error) = refresh_case(&app, &id) {
            return error;
        }
        let folder = {
            let cases = app.cases.read().unwrap();
            match cases.get(&id) {
                Some(data) if data.repositories.iter().any(|repo| repo.id == repo_id) => {
                    data.folder.clone()
                }
                _ => return StatusCode::NOT_FOUND.into_response(),
            }
        };
        match read(&app, &id, &folder) {
            Ok(result) => respond(result),
            Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        }
    });
    work.await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) async fn events_page(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(query): Json<EventQuery>,
) -> Response {
    let repo_id = repo(&query).to_string();
    read_events(app, id, repo_id, move |app, id, folder| {
        app.event_databases.page(id, folder, &query)
    })
    .await
}

pub(crate) async fn events_summary(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(query): Json<EventQuery>,
) -> Response {
    let repo_id = repo(&query).to_string();
    read_events(app, id, repo_id, move |app, id, folder| {
        app.event_databases.summary(id, folder, &query)
    })
    .await
}

pub(crate) async fn event_values(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(wanted): Json<ValuesQuery>,
) -> Response {
    let repo_id = repo(&wanted.query).to_string();
    read_events(app, id, repo_id, move |app, id, folder| {
        app.event_databases.field_values(id, folder, &wanted)
    })
    .await
}

pub(crate) async fn event_fields(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(selection): Query<RepoSelection>,
) -> Response {
    let repo_id = selection.repo.unwrap_or_else(|| "default".into());
    let wanted = repo_id.clone();
    read_events(app, id, repo_id, move |app, id, folder| {
        app.event_databases.field_names(id, folder, &wanted)
    })
    .await
}

pub(crate) async fn events_export(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(query): Json<EventQuery>,
) -> Response {
    let repo_id = repo(&query).to_string();
    read_events_as(
        app,
        id,
        repo_id,
        move |app, id, folder| app.event_databases.export(id, folder, &query),
        |csv| ([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response(),
    )
    .await
}

pub(crate) async fn event_details(
    State(app): State<Shared>,
    Path((id, event_id)): Path<(String, u64)>,
    Query(selection): Query<RepoSelection>,
) -> Response {
    let repo_id = selection.repo.unwrap_or_else(|| "default".into());
    let wanted = repo_id.clone();
    read_events(app, id, repo_id, move |app, id, folder| {
        app.event_databases.event(id, folder, &wanted, event_id)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        root: PathBuf,
        databases: EventDatabases,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn event(id: u64, ts: Option<i64>, actor: &str, detail: &str) -> Event {
        Event {
            id,
            file: Arc::from("signin.csv"),
            source: Arc::from("identity"),
            log_type: Arc::from("login"),
            ts,
            actor: actor.into(),
            event: "SignIn".into(),
            ip: "203.0.113.7".into(),
            summary: String::new(),
            fields: BTreeMap::from([(Arc::from("detail"), detail.to_string())]),
            attack_techniques: vec!["T1078".into()],
        }
    }

    fn list(field: &str, value: &str) -> FieldList {
        FieldList {
            field: field.into(),
            values: vec![value.into()],
        }
    }

    fn fixture(label: &str, events: &[Event]) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "loglens-event-db-{label}-{}-{}",
            std::process::id(),
            now()
        ));
        fs::create_dir_all(&root).unwrap();
        save_repository_events(&root, "default", events).unwrap();
        let databases = EventDatabases {
            folder: root.join("cache"),
            open: Mutex::default(),
        };
        Fixture { root, databases }
    }

    fn sample() -> Vec<Event> {
        vec![
            event(1, Some(1_000), "ana", "Failed PASSWORD"),
            event(2, Some(90_000_000), "sam", "it's 100% \"fine\""),
            event(3, None, "ana", "no time"),
        ]
    }

    #[test]
    fn filters_pages_and_sorts() {
        let f = fixture("filters", &sample());
        let ids = |query: EventQuery| -> Vec<u64> {
            f.databases
                .page("c1", &f.root, &query)
                .unwrap()
                .iter()
                .map(|row| row.id)
                .collect()
        };
        assert_eq!(ids(EventQuery::default()), [2, 1, 3]);
        let oldest = EventQuery {
            oldest_first: true,
            offset: 1,
            limit: Some(1),
            ..Default::default()
        };
        assert_eq!(ids(oldest), [2]);
        let search = |q: &str| {
            ids(EventQuery {
                q: q.into(),
                ..Default::default()
            })
        };
        assert_eq!(search("password"), [1]);
        assert_eq!(search("signin.csv").len(), 3);
        // Quotes and wildcards are plain text, never SQL.
        assert_eq!(search("it's 100% \"fine\""), [2]);
        assert!(search("%").len() == 1 && search("' OR 1=1 --").is_empty());
        let ranged = EventQuery {
            from: Some(500),
            to: Some(2_000),
            lists: vec![list("@actor", "ana")],
            ..Default::default()
        };
        assert_eq!(ids(ranged), [1]);
    }

    #[test]
    fn summary_counts_events_and_time() {
        let f = fixture("summary", &sample());
        let query = EventQuery {
            lists: vec![list("@actor", "sam")],
            ..Default::default()
        };
        let summary = f.databases.summary("c1", &f.root, &query).unwrap();
        assert_eq!((summary.total, summary.undated), (1, 0));
        let all = f
            .databases
            .summary("c1", &f.root, &EventQuery::default())
            .unwrap();
        assert_eq!((all.total, all.undated), (3, 1));
        assert_eq!(
            all.bars.iter().map(|bar| bar.counts["login"]).sum::<u64>(),
            2
        );
        assert_eq!(all.bars[0].t, 1_000);
    }

    #[test]
    fn lists_ids_and_field_values() {
        let mut events = sample();
        for (event, office) in events.iter_mut().zip(["North/1", "South", "South"]) {
            event.fields.insert(Arc::from("a/b~c"), office.into());
        }
        let f = fixture("lists", &events);
        let south = EventQuery {
            lists: vec![list("a/b~c", "South")],
            with_fields: true,
            ..Default::default()
        };
        let rows = f.databases.page("c1", &f.root, &south).unwrap();
        assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(rows[0].fields.as_ref().unwrap()["a/b~c"], "South");

        let count = |field: &str, find: &str, query: &EventQuery| {
            let wanted = ValuesQuery {
                field: field.into(),
                find: find.into(),
                query: query.clone(),
            };
            let found = f.databases.field_values("c1", &f.root, &wanted).unwrap();
            let values = found.values.into_iter();
            values
                .map(|value| (value.value, value.count))
                .collect::<Vec<_>>()
        };
        // A field's own list keeps offering its other values. Other fields are narrowed by it.
        assert_eq!(
            count("a/b~c", "", &south),
            [("South".into(), 2), ("North/1".into(), 1)]
        );
        assert_eq!(count("@source", "", &south), [("identity".into(), 2)]);
        assert_eq!(count("a/b~c", "NORTH", &south), [("North/1".into(), 1)]);
        let everything = EventQuery::default();
        assert_eq!(count("a/b~c", "o_t", &everything), []);

        let names = f.databases.field_names("c1", &f.root, "default").unwrap();
        let office = names.iter().find(|field| field.name == "a/b~c").unwrap();
        assert_eq!((office.count, office.example.as_str()), (3, "North/1"));

        let several = |operator| EventQuery {
            rules: vec![EventRule {
                field: "a/b~c".into(),
                operator,
                values: vec![" north* ".into(), String::new(), "nowhere".into()],
            }],
            ..Default::default()
        };

        let only = |ids: &[u64]| EventQuery {
            ids: Some(ids.to_vec()),
            ..Default::default()
        };
        let total = |query| f.databases.summary("c1", &f.root, &query).unwrap().total;
        assert_eq!((total(only(&[1, 3, 99])), total(only(&[]))), (2, 0));
        // Several values match any of them, or hide all of them.
        assert_eq!(total(several(RuleOperator::Contains)), 1);
        assert_eq!(total(several(RuleOperator::NotContains)), 2);
    }

    #[test]
    fn follows_the_case_file_and_survives_a_damaged_copy() {
        let f = fixture("rebuild", &sample());
        let total = |databases: &EventDatabases| {
            databases
                .summary("c1", &f.root, &EventQuery::default())
                .unwrap()
                .total
        };
        assert_eq!(total(&f.databases), 3);
        // Another copy of LogLens replaces the file.
        save_repository_events(&f.root, "default", &sample()[..1]).unwrap();
        assert_eq!(total(&f.databases), 1);

        let path = f.root.join("cache/c1.default.duckdb");
        assert!(path.exists());
        let reopened = EventDatabases {
            folder: f.root.join("cache"),
            open: Mutex::default(),
        };
        f.databases.open.lock().unwrap().clear();
        assert_eq!(total(&reopened), 1);
        reopened.open.lock().unwrap().clear();
        fs::write(&path, b"damaged").unwrap();
        assert_eq!(total(&reopened), 1);
    }

    #[test]
    fn deleted_cases_and_log_sets_leave_no_copy_behind() {
        let f = fixture("forget", &sample());
        let query = EventQuery::default();
        let copies = || fs::read_dir(f.root.join("cache")).unwrap().count();
        for case_id in ["c1", "c2", "c3"] {
            f.databases.summary(case_id, &f.root, &query).unwrap();
        }
        let before = copies();
        f.databases.forget("c1", Some("other"));
        assert_eq!(copies(), before);
        f.databases.forget("c1", Some("default"));
        assert!(!f.root.join("cache/c1.default.duckdb").exists());
        f.databases.forget("c2", None);
        assert!(!f.root.join("cache/c2.default.duckdb").exists());
        assert!(f.root.join("cache/c3.default.duckdb").exists());
        f.databases.open.lock().unwrap().clear();
        f.databases.keep_only(&["c1"]);
        assert_eq!(copies(), 0);
    }

    #[test]
    fn finds_shared_people_and_addresses_with_few_copies_open() {
        let f = fixture("shared", &sample());
        let wanted = ["ana", "203.0.113.7", "nobody"].map(String::from).to_vec();
        for case_id in ["c1", "c2", "c3", "c4", "c5", "c6"] {
            assert_eq!(
                f.databases
                    .seen_in_logs(case_id, "default", &f.root, wanted.clone())
                    .unwrap(),
                ["203.0.113.7", "ana"]
            );
            assert!(f.databases.open.lock().unwrap().len() <= OPEN_COPIES);
        }
    }

    #[test]
    fn extra_columns_appear_in_pages_and_exports() {
        let f = fixture("columns", &sample());
        let names = f.databases.field_names("c1", &f.root, "default").unwrap();
        assert_eq!((names[0].name.as_str(), names[0].count), ("detail", 3));
        let query = EventQuery {
            q: "it's".into(),
            columns: vec!["missing".into(), "detail".into()],
            limit: Some(1),
            ..Default::default()
        };
        let rows = f.databases.page("c1", &f.root, &query).unwrap();
        assert_eq!(rows[0].extra, ["", "it's 100% \"fine\""]);
        let csv = String::from_utf8(f.databases.export("c1", &f.root, &query).unwrap()).unwrap();
        assert_eq!(
            csv,
            "time_utc,log_type,source,file,actor,event,ip,summary,time_zone,missing,detail\n\
             1970-01-02 01:00:00.000,login,identity,signin.csv,sam,SignIn,203.0.113.7,,,,\"it's 100% \"\"fine\"\"\"\n"
        );
        // The page limit does not apply to exports.
        let all = EventQuery {
            limit: Some(1),
            ..Default::default()
        };
        let csv = f.databases.export("c1", &f.root, &all).unwrap();
        assert_eq!(csv.iter().filter(|byte| **byte == b'\n').count(), 4);
    }

    #[test]
    fn unknown_time_zones_reach_pages_and_exports() {
        let mut events = sample();
        events[0].fields.insert(
            Arc::from(times::ZONE_FIELD),
            times::UNKNOWN_LABEL.to_string(),
        );
        let marked = events[0].id;
        let f = fixture("zones", &events);
        let query = EventQuery::default();
        for row in f.databases.page("c1", &f.root, &query).unwrap() {
            let expected = if row.id == marked {
                times::UNKNOWN_LABEL
            } else {
                ""
            };
            assert_eq!(row.time_zone, expected);
        }
        let csv = f.databases.export("c1", &f.root, &query).unwrap();
        let mut reader = csv::Reader::from_reader(csv.as_slice());
        let at = reader
            .headers()
            .unwrap()
            .iter()
            .position(|name| name == "time_zone")
            .unwrap();
        let marks = reader
            .records()
            .filter(|row| &row.as_ref().unwrap()[at] == times::UNKNOWN_LABEL)
            .count();
        assert_eq!(marks, 1);
    }

    #[test]
    fn rules_keep_and_hide_events() {
        let mut events = sample();
        events[0]
            .fields
            .insert(Arc::from("a/b \"x\""), "Needle*One".into());
        let f = fixture("rules", &events);
        let ids = |match_any: bool, rules: &[(&str, RuleOperator, &str)]| -> Vec<u64> {
            let query = EventQuery {
                match_any,
                oldest_first: true,
                rules: rules
                    .iter()
                    .map(|(field, operator, value)| EventRule {
                        field: field.to_string(),
                        operator: *operator,
                        values: vec![value.to_string()],
                    })
                    .collect(),
                ..Default::default()
            };
            let rows = f.databases.page("c1", &f.root, &query).unwrap();
            let summary = f.databases.summary("c1", &f.root, &query).unwrap();
            assert_eq!(summary.total as usize, rows.len());
            rows.iter().map(|row| row.id).collect()
        };
        use RuleOperator::*;
        assert_eq!(ids(false, &[("@actor", Equals, "ANA")]), [1, 3]);
        assert_eq!(ids(false, &[("@actor", NotEquals, "ana")]), [2]);
        assert_eq!(ids(false, &[("detail", Contains, "password")]), [1]);
        assert_eq!(ids(false, &[("a/b \"x\"", Contains, "needle")]), [1]);
        // Events without the field are kept by "is not" and "does not contain".
        assert_eq!(ids(false, &[("a/b \"x\"", NotContains, "needle")]), [2, 3]);
        assert_eq!(ids(false, &[("", Equals, "failed password")]), [1]);
        assert!(ids(false, &[("", Equals, "password")]).is_empty());
        assert_eq!(ids(false, &[("", Contains, "it's*fine")]), [2]);
        assert_eq!(ids(false, &[("", Contains, "100% \"")]), [2]);
        // A wildcard never runs from one value into the next.
        assert!(ids(false, &[("", Contains, "signin.csv*password")]).is_empty());
        let either = [("@actor", Equals, "sam"), ("detail", Contains, "no*time")];
        assert_eq!(ids(true, &either), [2, 3]);
        assert!(ids(false, &either).is_empty());
    }

    #[test]
    fn a_tag_updates_the_open_copy_without_a_rebuild() {
        let mut events = sample();
        let f = fixture("retag", &events);
        let tags = || {
            let found = f.databases.event("c1", &f.root, "default", 1).unwrap();
            found.unwrap()["attack_techniques"].clone()
        };
        assert_eq!(tags(), json!(["T1078"]));
        let before = f.databases.stamp(&f.root, "default");
        events[0].attack_techniques.push("T1110".into());
        save_repository_events(&f.root, "default", &events).unwrap();
        f.databases
            .retag("c1", "default", &f.root, before.clone(), &events[0]);
        let slot = f.databases.open.lock().unwrap()["c1/default"].clone();
        assert_eq!(
            slot.lock().unwrap().as_ref().map(|copy| copy.stamp.clone()),
            f.databases.stamp(&f.root, "default")
        );
        assert_eq!(tags(), json!(["T1078", "T1110"]));

        // A copy of another version is not patched: it is rebuilt from the file.
        events.pop();
        save_repository_events(&f.root, "default", &events).unwrap();
        f.databases
            .retag("c1", "default", &f.root, before, &events[0]);
        let all = f
            .databases
            .summary("c1", &f.root, &EventQuery::default())
            .unwrap();
        assert_eq!(all.total, 2);
    }

    #[test]
    fn returns_one_event_with_its_original_fields() {
        let f = fixture("details", &sample());
        let found = f
            .databases
            .event("c1", &f.root, "default", 2)
            .unwrap()
            .unwrap();
        assert_eq!(found["fields"]["detail"], "it's 100% \"fine\"");
        assert_eq!(found["attack_techniques"][0], "T1078");
        assert!(f
            .databases
            .event("c1", &f.root, "default", 99)
            .unwrap()
            .is_none());
    }
}
