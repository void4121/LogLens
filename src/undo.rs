//! Undoing and redoing a change on the audit trail (docs/adr/0009).
//!
//! An entry keeps `Edit`s: the values before and after. Undoing puts the old ones back, but only while the case still
//! has the new ones, so that later work is never lost. An undo is an entry with edits of its own, so redoing it is
//! the same step the other way round.
use crate::{
    audit::{item_id, items, text, visible, written_by_hand, Change, Entry},
    *,
};
use serde_json::{Map, Value};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "edit", rename_all = "snake_case")]
pub(crate) enum Edit {
    /// An item that was added to a list (no `old`) or removed from it (no `new`).
    Item {
        list: String,
        id: String,
        place: usize,
        old: Option<Value>,
        new: Option<Value>,
    },
    /// Values of one item.
    Fields {
        list: String,
        id: String,
        old: Map<String, Value>,
        new: Map<String, Value>,
    },
    /// Values of the case itself, or of an object in it.
    Keys {
        path: Vec<String>,
        old: Map<String, Value>,
        new: Map<String, Value>,
    },
    /// One part of the write-up, which is kept in two ways (`audit::write_up`).
    WriteUp { key: String, old: Value, new: Value },
    /// The order of the tasks, by their text.
    Order { old: Vec<String>, new: Vec<String> },
}

const AGAIN: &str = "It was changed again later. Undo the later change first.";
const GONE: &str = "It is no longer in the case.";
const BACK: &str = "It is already back in the case.";

fn pick(from: &Value, keys: &[&str]) -> Map<String, Value> {
    let value = |key: &&str| from.get(*key).cloned().unwrap_or(Value::Null);
    keys.iter()
        .map(|key| (key.to_string(), value(key)))
        .collect()
}
fn object<'a>(case: &'a Value, path: &[String]) -> &'a Value {
    let next = |at: &'a Value, key: &String| at.get(key.as_str());
    let found = path.iter().try_fold(case, next);
    found.unwrap_or(&Value::Null)
}
/// The ID that an item has before an edit. A task is found by its text, which the edit may be about.
fn id_now(list: &str, id: &str, old: &Map<String, Value>) -> String {
    match old.get("text") {
        Some(name) if list == "/checklist" => text(Some(name)),
        _ => id.into(),
    }
}
/// Whether `item` has these values. Only what an analyst sees counts.
fn has(item: &Value, values: &Map<String, Value>, seen: impl Fn(&str) -> bool) -> bool {
    let mut seen = values.iter().filter(|(key, _)| seen(key));
    seen.all(|(key, value)| text(item.get(key)) == text(Some(value)))
}
fn set(target: &mut Map<String, Value>, values: &Map<String, Value>) {
    for (key, value) in values {
        if value.is_null() {
            target.remove(key);
        } else {
            target.insert(key.clone(), value.clone());
        }
    }
}

impl Edit {
    pub(crate) fn added(list: &str, place: usize, item: &Value) -> Self {
        Self::Item {
            list: list.into(),
            id: item_id(item, list),
            place,
            old: None,
            new: Some(item.clone()),
        }
    }
    pub(crate) fn removed(list: &str, place: usize, item: &Value) -> Self {
        Self::added(list, place, item).inverse()
    }
    pub(crate) fn fields(list: &str, old: &Value, new: &Value, keys: &[&str]) -> Self {
        Self::Fields {
            list: list.into(),
            id: item_id(new, list),
            old: pick(old, keys),
            new: pick(new, keys),
        }
    }
    pub(crate) fn keys(path: &[&str], old: &Value, new: &Value, keys: &[&str]) -> Self {
        let path: Vec<String> = path.iter().map(|key| key.to_string()).collect();
        Self::Keys {
            old: pick(object(old, &path), keys),
            new: pick(object(new, &path), keys),
            path,
        }
    }
    pub(crate) fn inverse(&self) -> Self {
        let mut edit = self.clone();
        match &mut edit {
            Self::Item { old, new, .. } => std::mem::swap(old, new),
            Self::Fields { list, id, old, new } => {
                std::mem::swap(old, new);
                // A task is found by its text.
                if let ("/checklist", Some(name)) = (list.as_str(), new.get("text")) {
                    *id = text(Some(name));
                }
            }
            Self::Keys { old, new, .. } => std::mem::swap(old, new),
            Self::WriteUp { old, new, .. } => std::mem::swap(old, new),
            Self::Order { old, new } => std::mem::swap(old, new),
        }
        edit
    }
    /// Makes this edit end where `later` ends, for text that is still being typed.
    pub(crate) fn extend(&mut self, later: Self) {
        match (self, later) {
            (
                Self::Fields { id, new, .. },
                Self::Fields {
                    id: next,
                    new: last,
                    ..
                },
            ) => {
                *id = next;
                *new = last;
            }
            (Self::Keys { new, .. }, Self::Keys { new: last, .. }) => *new = last,
            (Self::WriteUp { new, .. }, Self::WriteUp { new: last, .. }) => *new = last,
            _ => {}
        }
    }

    /// Whether the case is as this edit expects it, or else why not.
    fn check(&self, case: &Value) -> Result<(), &'static str> {
        let find = |list: &str, id: &str| {
            let found = items(case, list).iter();
            found.clone().find(|item| item_id(item, list) == id)
        };
        let expect = |right: bool| if right { Ok(()) } else { Err(AGAIN) };
        match self {
            Self::Item { list, id, old, .. } => match (find(list, id), old) {
                (None, None) => Ok(()),
                (Some(_), None) => Err(BACK),
                (None, Some(_)) => Err(GONE),
                (Some(item), Some(old)) => expect(has(item, &pick(old, &visible(list)), |_| true)),
            },
            Self::Fields { list, id, old, .. } => {
                let id = id_now(list, id, old);
                let item = find(list, &id).ok_or(GONE)?;
                let visible = visible(list);
                expect(has(item, old, |key| visible.contains(&key)))
            }
            Self::Keys { path, old, .. } => expect(has(object(case, path), old, |_| true)),
            Self::WriteUp { key, old, .. } => {
                expect(audit::write_up(case, key) == audit::write_up_text(old))
            }
            Self::Order { old, .. } => {
                let now: Vec<String> = items(case, "/checklist")
                    .iter()
                    .map(|task| text(task.get("text")))
                    .collect();
                expect(now == *old)
            }
        }
    }

    /// Keeps what else changed in the item since, such as the formatting of a note, so that redoing brings it back.
    fn keep_current(&mut self, case: &Value) {
        let (list, id, old) = match self {
            Self::Item { list, id, old, .. } => (list, id, old.as_mut()),
            Self::Fields { list, id, old, .. } => {
                let id = id_now(list, id, old);
                let found = items(case, list).iter();
                let item = found.clone().find(|item| item_id(item, list) == id);
                for (key, value) in old.iter_mut() {
                    *value = item
                        .and_then(|item| item.get(key))
                        .cloned()
                        .unwrap_or(Value::Null);
                }
                return;
            }
            _ => return,
        };
        let now = items(case, list)
            .iter()
            .find(|item| item_id(item, list) == *id);
        if let (Some(old), Some(now)) = (old, now) {
            *old = now.clone();
        }
    }

    fn apply(&self, case: &mut Value) -> Result<(), &'static str> {
        self.check(case)?;
        match self {
            Self::Item {
                list,
                id,
                place,
                new,
                ..
            } => {
                let items = list_mut(case, list).ok_or(GONE)?;
                match new {
                    Some(item) => items.insert((*place).min(items.len()), item.clone()),
                    None => {
                        let at = items.iter().position(|item| item_id(item, list) == *id);
                        items.remove(at.ok_or(GONE)?);
                    }
                }
            }
            Self::Fields { list, id, old, new } => {
                let id = id_now(list, id, old);
                let mut items = list_mut(case, list).ok_or(GONE)?.iter_mut();
                let item = items.find(|item| item_id(item, list) == id);
                set(item.and_then(Value::as_object_mut).ok_or(GONE)?, new);
            }
            Self::Keys { path, new, .. } => {
                let mut target = case;
                for key in path {
                    let object = target.as_object_mut().ok_or(GONE)?;
                    target = object.entry(key.clone()).or_insert_with(|| json!({}));
                }
                set(target.as_object_mut().ok_or(GONE)?, new);
            }
            Self::WriteUp { key, new, .. } => {
                let by_hand = written_by_hand(case);
                let (part, value) = if by_hand {
                    let as_text = new.as_str().map(str::to_string);
                    let value = as_text.unwrap_or_else(|| audit::write_up_text(new));
                    ("fields", json!(value))
                } else if new.is_array() {
                    ("response_attributes", new.clone())
                } else {
                    let lines = audit::write_up_text(new);
                    (
                        "response_attributes",
                        json!(lines.lines().collect::<Vec<_>>()),
                    )
                };
                let case = case.as_object_mut().ok_or(GONE)?;
                let part = case.entry(part).or_insert_with(|| json!({}));
                part.as_object_mut().ok_or(GONE)?.insert(key.clone(), value);
            }
            Self::Order { new, .. } => {
                let tasks = list_mut(case, "/checklist").ok_or(GONE)?;
                let mut left = std::mem::take(tasks);
                for name in new {
                    let at = left.iter().position(|task| text(task.get("text")) == *name);
                    if let Some(at) = at {
                        tasks.push(left.remove(at));
                    }
                }
                tasks.append(&mut left);
            }
        }
        Ok(())
    }
}
/// The list at a path such as `/log_guide/requests`, made if the case has none. Empty lists are not always saved.
fn list_mut<'a>(case: &'a mut Value, path: &str) -> Option<&'a mut Vec<Value>> {
    let mut target = case;
    let mut keys = path.split('/').skip(1).peekable();
    while let Some(key) = keys.next() {
        let empty = if keys.peek().is_some() {
            json!({})
        } else {
            json!([])
        };
        target = target.as_object_mut()?.entry(key).or_insert(empty);
    }
    target.as_array_mut()
}

/// Why a kind of change can never be undone here.
fn never(change: &Change) -> &'static str {
    match (change.area.as_str(), change.field.as_str()) {
        _ if change.with_logs => "The time came from the log file. Set its time zone or columns again on the Logs tab.",
        ("logs" | "log_sets" | "events", _) => "Changes to logs can't be undone, because LogLens keeps no second copy of them. Change them on the Logs tab.",
        ("evidence", _) if change.action == "added" => "Undoing this would delete the file. You can remove it on the Evidence tab.",
        ("evidence", _) if change.action == "removed" => "The file was deleted. Add it again on the Evidence tab.",
        ("iocs", "lookups") => "Lookup results stay with the indicator.",
        ("case", "category_label") => "The category also decides which questions and suggestions the case has.",
        _ => "It was recorded by a version that couldn't undo changes yet.",
    }
}
/// The last step of a change: the change itself, or the newest undo or redo of it. Counted, because the clocks of
/// two computers can differ.
fn last_step<'a>(entries: &'a [Entry], key: &str) -> Option<&'a Entry> {
    let steps = entries
        .iter()
        .filter(|entry| entry.key == key || entry.change.of == key);
    steps.max_by_key(|entry| entry.change.turn)
}
fn check_step(step: &Entry, case: &Value) -> Result<(), &'static str> {
    if step.change.edits.is_empty() {
        return Err(never(&step.change));
    }
    let mut edits = step.change.edits.iter();
    edits.try_for_each(|edit| edit.inverse().check(case))
}

/// The entries for the page. Each says whether it is undone, and why it can't be undone or redone.
pub(crate) fn listed(entries: &[Entry], case: &Case) -> Vec<Value> {
    let case = serde_json::to_value(case).unwrap_or_default();
    let mut last: HashMap<&str, &Entry> = HashMap::new();
    for entry in entries {
        let of = &entry.change.of;
        let key = if of.is_empty() { &entry.key } else { of };
        let newest = last.entry(key).or_insert(entry);
        if entry.change.turn > newest.change.turn {
            *newest = entry;
        }
    }
    let show = |entry: &Entry| {
        let mut shown = serde_json::to_value(entry).unwrap_or_default();
        let change = &entry.change;
        let object = shown.as_object_mut()?;
        object.remove("edits");
        let made = matches!(change.action.as_str(), "created" | "imported");
        if change.of.is_empty() && !made {
            // Entries from before there were keys have no edits either.
            let step = if entry.key.is_empty() {
                entry
            } else {
                last.get(entry.key.as_str()).copied().unwrap_or(entry)
            };
            let why = check_step(step, &case).err();
            object.insert(
                "undo".into(),
                json!({"undone": step.change.action == "undone", "turn": step.change.turn, "why": why}),
            );
        }
        Some(shown)
    };
    entries.iter().filter_map(show).collect()
}

/// An item that comes back may point at an event of a log set that was saved under a name or deleted since.
fn relink(
    item: &mut Value,
    folder: &std::path::Path,
    sets: &[LogRepository],
) -> Result<(), String> {
    let mut holders = Vec::new();
    if let Some(item) = item.as_object_mut() {
        if let Some(Value::Object(mut origin)) = item.remove("origin") {
            relink_one(&mut origin, folder, sets)?;
            holders.push(origin);
        }
        relink_one(item, folder, sets)?;
        if let Some(origin) = holders.pop() {
            item.insert("origin".into(), Value::Object(origin));
        }
    }
    Ok(())
}
fn relink_one(
    holder: &mut Map<String, Value>,
    folder: &std::path::Path,
    sets: &[LogRepository],
) -> Result<(), String> {
    let Some(event) = holder.get("ev").and_then(Value::as_u64) else {
        return Ok(());
    };
    let stored = text(holder.get("repo"));
    let stored = if stored.is_empty() {
        "default"
    } else {
        &stored
    };
    // Event IDs are unique in a case, so the set that has it is the right one. It is usually the same as before.
    let (first, others): (Vec<_>, Vec<_>) = sets.iter().partition(|set| set.id == stored);
    for set in first.into_iter().chain(others) {
        let events = read_repository_events(folder, &set.id)?;
        if events.iter().any(|one| one.id == event) {
            holder.insert("repo".into(), json!(set.id));
            return Ok(());
        }
    }
    holder.remove("ev");
    holder.remove("repo");
    Ok(())
}

/// What undoing or redoing the last step of a change makes of the case, and the entry for it.
fn turn_back(
    step: &Entry,
    key: &str,
    case: &Case,
    folder: &std::path::Path,
    sets: &[LogRepository],
) -> Result<(Case, Change), String> {
    let mut value = serde_json::to_value(case).map_err(|error| error.to_string())?;
    check_step(step, &value)?;
    let mut edits: Vec<Edit> = step.change.edits.iter().map(Edit::inverse).collect();
    // Items go back to their places from the top down.
    edits.sort_by_key(|edit| match edit {
        Edit::Item { place, .. } => *place,
        _ => 0,
    });
    for edit in &mut edits {
        if let Edit::Item {
            new: Some(item), ..
        } = edit
        {
            relink(item, folder, sets)?;
        }
        edit.check(&value)?;
        edit.keep_current(&value);
        edit.apply(&mut value)?;
    }
    let mut changed: Case = serde_json::from_value(value)
        .map_err(|error| format!("The earlier values can't be put back: {error}"))?;
    // The entries can come from someone else's package, and evidence IDs are file names.
    let files = |case: &Case| -> Vec<(String, String)> {
        let files = case.evidence.iter();
        files
            .map(|file| (file.id.clone(), file.sha256.clone()))
            .collect()
    };
    let links_valid = changed.links.iter().all(|link| valid_case_id(&link.id));
    if changed.id != case.id || files(&changed) != files(case) || !links_valid {
        return Err("This entry of the audit trail is damaged.".into());
    }
    changed.updated = now();
    let undo = step.change.action != "undone";
    let entry = Change {
        action: if undo { "undone" } else { "redone" }.into(),
        was: if step.change.was.is_empty() {
            step.change.action.clone()
        } else {
            step.change.was.clone()
        },
        before: step.change.after.clone(),
        after: step.change.before.clone(),
        of: key.into(),
        turn: step.change.turn + 1,
        edits,
        ..step.change.clone()
    };
    Ok((changed, entry))
}

#[derive(Deserialize)]
pub(crate) struct Turn {
    /// The step that the page showed, so that two clicks or two people don't undo and redo at once.
    turn: u32,
}
/// Undoes a change, or redoes it when it is undone.
pub(crate) async fn undo_change(
    State(app): State<Shared>,
    Path((id, key)): Path<(String, String)>,
    Json(asked): Json<Turn>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        return sync_failed(error);
    }
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (entries, _) = audit::read(&data.folder);
    let known = !key.is_empty() && entries.iter().any(|entry| entry.key == key);
    let Some(step) = last_step(&entries, &key).filter(|_| known) else {
        return (StatusCode::NOT_FOUND, "This change is no longer listed.").into_response();
    };
    if step.change.turn != asked.turn {
        return (
            StatusCode::CONFLICT,
            "It was undone or redone in the meantime.",
        )
            .into_response();
    }
    let (case, entry) = match turn_back(step, &key, &data.case, &data.folder, &data.repositories) {
        Ok(done) => done,
        Err(error) => return (StatusCode::CONFLICT, error).into_response(),
    };
    let undone = entry.action == "undone";
    match save_case_as(
        &app.dir,
        Some(&data.folder),
        &case,
        audit::Record::As(entry),
    ) {
        Ok(folder) => data.folder = folder,
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
    data.case = case;
    Json(json!({"case": data.case, "revision": sync::revision(&data.case), "undone": undone}))
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    /// A saved case that is changed, undone and redone as the page does it.
    struct Desk {
        _root: Folder,
        root: PathBuf,
        folder: PathBuf,
        case: Case,
        sets: Vec<LogRepository>,
    }
    impl Desk {
        fn new(name: &str, case: Value) -> Self {
            let root =
                std::env::temp_dir().join(format!("loglens-undo-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let mut case: Case = serde_json::from_value(case).unwrap();
            case.id = "c1".into();
            let folder = save_case(&root, None, &case).unwrap();
            let sets = load_log_repositories(&folder).unwrap().repositories;
            Self {
                _root: Folder(root.clone()),
                root,
                folder,
                case,
                sets,
            }
        }
        fn change(&mut self, change: impl FnOnce(&mut Case)) {
            change(&mut self.case);
            self.folder = save_case(&self.root, Some(&self.folder), &self.case).unwrap();
        }
        fn key(&self, area: &str, field: &str) -> String {
            let (entries, _) = audit::read(&self.folder);
            let mut found = entries.iter().filter(|entry| {
                entry.change.area == area
                    && entry.change.field == field
                    && entry.change.of.is_empty()
            });
            found.next().expect("recorded").key.clone()
        }
        fn turn(&mut self, key: &str) -> Result<String, String> {
            let (entries, _) = audit::read(&self.folder);
            let step = last_step(&entries, key).unwrap();
            let (case, entry) = turn_back(step, key, &self.case, &self.folder, &self.sets)?;
            let action = entry.action.clone();
            let record = audit::Record::As(entry);
            self.folder = save_case_as(&self.root, Some(&self.folder), &case, record).unwrap();
            self.case = case;
            Ok(action)
        }
        fn json(&self) -> Value {
            serde_json::to_value(&self.case).unwrap()
        }
        /// Undoes and redoes, and expects the case from before and after the change.
        fn there_and_back(&mut self, area: &str, field: &str, change: impl FnOnce(&mut Case)) {
            let plain = |mut case: Value| {
                case["updated"] = json!(0);
                case
            };
            let before = plain(self.json());
            self.change(change);
            let (after, key) = (plain(self.json()), self.key(area, field));
            assert_ne!(before, after);
            for _ in 0..2 {
                assert_eq!(self.turn(&key), Ok("undone".into()), "{area} {field}");
                assert_eq!(plain(self.json()), before, "{area} {field}");
                assert_eq!(self.turn(&key), Ok("redone".into()), "{area} {field}");
                assert_eq!(plain(self.json()), after, "{area} {field}");
            }
        }
    }
    fn full_case() -> Value {
        json!({
            "title": "Case", "response_mode": "assisted", "fields": {"status": "Open"},
            "response_attributes": {"analysis": ["One"]},
            "checklist": [{"text": "A"}, {"text": "B", "done": true}, {"text": "C"}],
            "timeline": [{"id": "t1", "ts": 5, "title": "First"}, {"id": "t2", "ts": 6, "title": "Second", "note": "Why", "source": "manual"}],
            "iocs": [{"kind": "ip", "value": "203.0.113.9", "lookups": [{"provider": "x", "verdict": "bad"}]}],
            "evidence": [{"id": "e1", "name": "a.png", "size": 1, "sha256": "ab", "added": 1}],
            "edges": [{"a": "x", "b": "y", "label": "sent"}],
            "findings": [{"id": "r|*", "title": "Rule", "state": "kept", "events": 3, "at": 1}],
        })
    }

    #[test]
    fn every_part_of_a_case_can_be_undone_and_redone() {
        let mut desk = Desk::new("parts", full_case());
        desk.there_and_back("details", "status", |case| {
            case.fields.insert("status".into(), "Closed".into());
        });
        desk.there_and_back("details", "owner", |case| {
            case.fields.insert("owner".into(), "Alex".into());
        });
        desk.there_and_back("case", "title", |case| case.title = "Renamed".into());
        desk.there_and_back("case", "archived", |case| case.archived = true);
        desk.there_and_back("writeup", "analysis", |case| {
            case.response_attributes
                .insert("analysis".into(), vec!["One".into(), "Two".into()]);
        });
        desk.there_and_back("tasks", "done", |case| case.checklist[0].done = true);
        desk.there_and_back("tasks", "text", |case| {
            case.checklist[1].text = "B, again".into()
        });
        desk.there_and_back("tasks", "order", |case| case.checklist.swap(0, 2));
        desk.there_and_back("tasks", "", |case| {
            case.checklist.remove(1);
        });
        desk.there_and_back("timeline", "ts", |case| case.timeline[0].ts = Some(9));
        desk.there_and_back("timeline", "note", |case| {
            case.timeline[1].note = "Other".into()
        });
        desk.there_and_back("timeline", "", |case| {
            case.timeline.remove(0);
        });
        desk.there_and_back("iocs", "", |case| {
            case.iocs.remove(0);
        });
        desk.there_and_back("evidence", "skip", |case| case.evidence[0].skip = true);
        desk.there_and_back("graph", "", |case| {
            case.edges.remove(0);
        });
        desk.there_and_back("findings", "state", |case| {
            case.findings[0].state = "dismissed".into();
            case.findings[0].events = 8;
        });
        desk.there_and_back("log_tools", "tools", |case| {
            case.log_guide.tools = vec!["okta".into()]
        });
        desk.there_and_back("log_requests", "", |case| {
            case.log_guide.requests.push(LogRequest {
                id: "q".into(),
                title: "Okta".into(),
                ..Default::default()
            })
        });
        desk.there_and_back("report", "review", |case| {
            let review = ReportSectionReview {
                state: "approved".into(),
                ..Default::default()
            };
            case.report_workflow.qa.insert("timeline".into(), review);
        });
        desk.there_and_back("report", "finalized", |case| {
            case.report_workflow.finalized_at = Some(7);
            case.report_workflow.finalized_hash = "abc".into();
        });
    }

    #[test]
    fn a_later_change_is_never_lost() {
        let mut desk = Desk::new("later", full_case());
        desk.change(|case| {
            case.timeline.push(Tl {
                id: "t3".into(),
                title: "Third".into(),
                ..Default::default()
            })
        });
        let added = desk.key("timeline", "");
        desk.change(|case| case.timeline[2].note = "Important".into());
        let note = desk.key("timeline", "note");
        assert_eq!(desk.turn(&added), Err(AGAIN.into()));
        desk.turn(&note).unwrap();
        desk.turn(&added).unwrap();
        assert_eq!(desk.case.timeline.len(), 2);
        assert_eq!(desk.turn(&note), Err(GONE.into()));

        let shown = listed(&audit::read(&desk.folder).0, &desk.case);
        let undo = |key: &str| {
            let found = shown.iter().find(|entry| entry["key"] == *key);
            found.unwrap()["undo"].clone()
        };
        assert_eq!(
            undo(&added),
            json!({"undone": true, "turn": 1, "why": null})
        );
        assert_eq!(undo(&note), json!({"undone": true, "turn": 1, "why": GONE}));
        assert!(shown.iter().all(|entry| entry.get("edits").is_none()));
        assert_eq!(desk.turn(&added).unwrap(), "redone");
    }

    #[test]
    fn many_changes_at_once_are_undone_together() {
        let mut desk = Desk::new("many", full_case());
        desk.there_and_back("iocs", "", |case| {
            case.iocs = (0..30)
                .map(|n| Ioc {
                    kind: "ip".into(),
                    value: format!("192.0.2.{n}"),
                    ..Default::default()
                })
                .chain(std::mem::take(&mut case.iocs))
                .collect()
        });
        desk.there_and_back("iocs", "", |case| case.iocs.truncate(1));
    }

    #[test]
    fn typing_is_undone_to_where_it_began() {
        let mut desk = Desk::new("typing", full_case());
        for text in ["F", "Fi", "Final"] {
            desk.change(|case| case.timeline[0].title = text.into());
        }
        let key = desk.key("timeline", "title");
        desk.turn(&key).unwrap();
        assert_eq!(desk.case.timeline[0].title, "First");
        desk.turn(&key).unwrap();
        assert_eq!(desk.case.timeline[0].title, "Final");
        // The same edit by hand is a change of its own.
        desk.change(|case| case.timeline[0].title = "First".into());
        assert_ne!(desk.key("timeline", "title"), key);
    }

    #[test]
    fn the_write_up_is_put_back_in_the_way_it_is_written_now() {
        let mut desk = Desk::new("writeup", full_case());
        desk.change(|case| {
            case.response_attributes
                .insert("analysis".into(), vec!["One".into(), "Two".into()]);
        });
        let key = desk.key("writeup", "analysis");
        desk.change(|case| {
            case.response_mode = "manual".into();
            case.fields.insert("analysis".into(), "One\nTwo".into());
        });
        desk.turn(&key).unwrap();
        assert_eq!(desk.case.fields["analysis"], "One");
    }

    #[test]
    fn an_entry_that_comes_back_follows_its_event_to_the_set_it_is_in_now() {
        let mut case = full_case();
        case["timeline"][0]["ev"] = json!(4);
        case["timeline"][1]["ev"] = json!(5);
        let mut desk = Desk::new("events", case);
        desk.change(|case| case.timeline.clear());
        let (entries, _) = audit::read(&desk.folder);
        let keys: Vec<String> = entries
            .iter()
            .filter(|entry| entry.change.area == "timeline")
            .map(|entry| entry.key.clone())
            .collect();
        let events = json!([{"id": 4, "file": "a", "source": "a", "log_type": "x", "ts": 1, "actor": "", "event": "", "ip": "", "summary": "", "fields": {}}]);
        let events: Vec<Event> = serde_json::from_value(events).unwrap();
        save_repository_events(&desk.folder, "r1", &events).unwrap();
        desk.sets.push(LogRepository {
            id: "r1".into(),
            name: "Saved".into(),
            description: String::new(),
            event_count: Some(1),
            has_logs: true,
        });
        for key in keys {
            desk.turn(&key).unwrap();
        }
        let find = |id: &str| {
            let entry = desk.case.timeline.iter().find(|entry| entry.id == id);
            entry.map(|entry| (entry.ev, entry.repo.as_str())).unwrap()
        };
        assert_eq!(find("t1"), (Some(4), "r1"));
        assert_eq!(find("t2"), (None, ""), "its event was deleted");
    }

    #[test]
    fn a_note_keeps_its_formatting() {
        let mut case = full_case();
        case["notes_log"] = json!([{"id": "n", "ts": 1, "text": "Old", "html": "<b>Old</b>"}]);
        let mut desk = Desk::new("notes", case);
        desk.change(|case| {
            case.notes_log[0].text = "New".into();
            case.notes_log[0].html = String::new();
        });
        // Formatting alone is not listed as a change.
        desk.change(|case| case.notes_log[0].html = "<i>New</i>".into());
        let key = desk.key("notes", "text");
        desk.turn(&key).unwrap();
        assert_eq!(desk.case.notes_log[0].html, "<b>Old</b>");
        desk.turn(&key).unwrap();
        assert_eq!(desk.case.notes_log[0].html, "<i>New</i>");
    }

    #[test]
    fn files_and_logs_are_left_alone_even_if_an_entry_says_otherwise() {
        let mut desk = Desk::new("files", full_case());
        desk.change(|case| {
            case.evidence.push(Evidence {
                id: "e2".into(),
                name: "b.png".into(),
                ..Default::default()
            })
        });
        let key = desk.key("evidence", "");
        assert!(desk.turn(&key).unwrap_err().contains("delete the file"));
        let harm = json!({"id": "../../x", "name": "x", "size": 1, "sha256": "", "added": 1});
        let entry = Entry {
            key: "k".into(),
            change: Change {
                edits: vec![Edit::removed("/evidence", 0, &harm)],
                ..Change::new("removed", "evidence", "../../x", "x")
            },
            ..Default::default()
        };
        assert!(turn_back(&entry, "k", &desk.case, &desk.folder, &desk.sets).is_err());
    }
}
