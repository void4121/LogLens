//! The audit trail: what changed in a case, when, and on which computer. Shown by `static/audit.js`.
//!
//! `save_case` compares the case with what was on disk, so every way of changing a case is covered. Changes to logs
//! are recorded where they are made. Each computer and account writes files of its own in `<case>/history/`, so
//! people who share a folder never overwrite each other's entries (docs/adr/0008).
use crate::{undo::Edit, *};
use serde_json::Value;
use std::{path::Path as FsPath, sync::OnceLock};

const FOLDER: &str = "history";
/// Entries from before a case was imported. This computer never adds to it.
const EARLIER: &str = "before-import.json";
/// A full file is left alone and a new one is started, so saving stays fast and nothing is dropped.
const MAX_IN_FILE: usize = 1000;
const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Typing saves every half second. Edits of one text within this time become one entry.
const SAME_EDIT_MS: i64 = 10 * 60 * 1000;
const MAX_TEXT: usize = 2000;
/// More alike changes than this in one save, such as an import, are one entry.
const MAX_ALIKE: usize = 20;

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(default)]
pub(crate) struct Entry {
    /// Names the entry, so that it can be undone.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) key: String,
    pub(crate) at: i64,
    /// When the first of several edits was made that are one entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) since: Option<i64>,
    /// The account signed in to the computer, and the computer's name. Neither is checked by LogLens.
    pub(crate) by: String,
    pub(crate) computer: String,
    #[serde(flatten)]
    pub(crate) change: Change,
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(default)]
pub(crate) struct Change {
    /// `added`, `removed`, `changed`, `created` or `imported`, or `undone` or `redone`.
    pub(crate) action: String,
    /// The part of the case, such as `timeline`.
    pub(crate) area: String,
    /// What was changed there, so that it can be found again.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) field: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) before: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) after: String,
    /// How many events or items it was about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) count: Option<usize>,
    /// Text that is typed, so that edits right after each other are one entry.
    #[serde(skip)]
    pub(crate) typed: bool,
    /// Set when the change followed from a change to a log file, such as its time zone.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) with_logs: bool,
    /// For an undo or redo: the entry it is about, what that did, and how many steps there were before.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) of: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) was: String,
    #[serde(skip_serializing_if = "is_first")]
    pub(crate) turn: u32,
    /// The values before and after, to undo it with. The page doesn't get them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) edits: Vec<Edit>,
}
fn is_first(turn: &u32) -> bool {
    *turn == 0
}
impl Change {
    fn edit(mut self, edit: Edit) -> Self {
        self.edits = vec![edit];
        self
    }
    pub(crate) fn new(action: &str, area: &str, id: &str, name: &str) -> Self {
        Self {
            action: action.into(),
            area: area.into(),
            id: id.into(),
            name: name.into(),
            ..Self::default()
        }
    }
    pub(crate) fn field(mut self, field: &str, before: &str, after: &str) -> Self {
        self.field = field.into();
        self.before = before.into();
        self.after = after.into();
        self
    }
    pub(crate) fn count(mut self, count: usize) -> Self {
        self.count = Some(count);
        self
    }
}

/// A list in the case whose items are compared one by one.
struct List {
    /// Where it is in the case file.
    path: &'static str,
    area: &'static str,
    /// The first of these with a value names an item.
    names: &'static [&'static str],
    /// Text that is typed.
    texts: &'static [&'static str],
    /// Values that are chosen.
    choices: &'static [&'static str],
}
const LISTS: [List; 9] = [
    List {
        path: "/timeline",
        area: "timeline",
        names: &["title"],
        texts: &["title", "ip", "detail", "note"],
        choices: &["ts"],
    },
    List {
        path: "/iocs",
        area: "iocs",
        names: &["value"],
        texts: &["value", "note"],
        choices: &["kind"],
    },
    List {
        path: "/entities",
        area: "entities",
        names: &["value"],
        texts: &["note"],
        choices: &[],
    },
    List {
        path: "/notes_log",
        area: "notes",
        names: &["text"],
        texts: &["text"],
        choices: &[],
    },
    List {
        path: "/evidence",
        area: "evidence",
        names: &["name"],
        texts: &["title", "note"],
        choices: &["skip"],
    },
    List {
        path: "/links",
        area: "links",
        names: &["id"],
        texts: &["note"],
        choices: &["unlinked"],
    },
    List {
        path: "/log_guide/requests",
        area: "log_requests",
        names: &["title"],
        texts: &["targets", "note"],
        choices: &["from", "to", "status"],
    },
    List {
        path: "/findings",
        area: "findings",
        names: &["title", "id"],
        texts: &[],
        choices: &["state"],
    },
    List {
        path: "/finding_exclusions",
        area: "exclusions",
        names: &["value"],
        texts: &["value", "note"],
        choices: &[],
    },
];
/// The write-up. Its text is in `response_attributes` or, when written by hand, in `fields`.
const WRITE_UP: [&str; 8] = [
    "detection",
    "analysis",
    "attack_vector",
    "containment",
    "eradication",
    "recovery",
    "post",
    "operations",
];

pub(crate) fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null | Value::Bool(false)) => String::new(),
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| text(Some(item)))
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Some(other) => other.to_string(),
    }
}
fn shorten(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}
/// The first line, because a name is shown on one.
fn name_of(item: &Value, names: &[&str]) -> String {
    let name = names.iter().map(|key| text(item.get(key)));
    let name = name.into_iter().find(|name| !name.is_empty());
    shorten(name.unwrap_or_default().lines().next().unwrap_or(""), 120)
}
pub(crate) fn items<'a>(case: &'a Value, path: &str) -> &'a [Value] {
    let items = case.pointer(path).and_then(Value::as_array);
    items.map_or(&[], Vec::as_slice)
}
/// The values of an item in a list that an analyst sees and changes.
pub(crate) fn visible(path: &str) -> Vec<&'static str> {
    if let Some(list) = LISTS.iter().find(|list| list.path == path) {
        return list.texts.iter().chain(list.choices).copied().collect();
    }
    match path {
        "/checklist" => vec!["text", "done", "due", "note", "owner"],
        _ => vec!["label"],
    }
}
/// The same key that `static/merge.js` uses: a corrected indicator keeps the ID of what it was before.
/// Tasks and graph connections have none, so their text and their ends are used.
pub(crate) fn item_id(item: &Value, path: &str) -> String {
    match path {
        "/checklist" => return text(item.get("text")),
        "/edges" => return format!("{} – {}", text(item.get("a")), text(item.get("b"))),
        _ => {}
    }
    let id = text(item.get("id"));
    if id.is_empty() && path == "/iocs" {
        let value = text(item.get("value")).to_lowercase();
        return format!("ioc:{}|{value}", text(item.get("kind")));
    }
    id
}

/// Adds `base`, which says what is compared, when the two texts differ.
fn compare_text(changes: &mut Vec<Change>, base: Change, old: String, new: String, typed: bool) {
    if old != new {
        changes.push(Change {
            before: old,
            after: new,
            typed,
            ..base
        });
    }
}
fn compare_list(changes: &mut Vec<Change>, list: &List, old: &Value, new: &Value) {
    let (old, new) = (items(old, list.path), items(new, list.path));
    let named = |action: &str, item: &Value| {
        let name = name_of(item, list.names);
        Change::new(action, list.area, &item_id(item, list.path), &name)
    };
    // What an item said, for when it is gone.
    let content = |item: &Value| {
        let keys = list.texts.iter().chain(list.choices);
        let keys = keys.filter(|key| !["ts", "skip", "unlinked"].contains(*key));
        let lines: Vec<String> = keys.map(|key| text(item.get(*key))).collect();
        lines
            .into_iter()
            .filter(|line| !line.is_empty() && *line != name_of(item, list.names))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let ids = |all: &[Value]| -> HashMap<String, usize> {
        // The first one counts when two have the same ID.
        let ids = all.iter().enumerate().rev();
        ids.map(|(at, item)| (item_id(item, list.path), at))
            .collect()
    };
    let (old_ids, new_ids) = (ids(old), ids(new));
    // A file can't be brought back or taken away here, only the text about it.
    let files = list.area == "evidence";
    for (place, item) in new.iter().enumerate() {
        let Some(before) = old_ids.get(&item_id(item, list.path)).map(|at| &old[*at]) else {
            let mut change = named("added", item).field("", "", &content(item));
            // A case that was linked by itself has no entry until it is unlinked.
            if !text(item.get("unlinked")).is_empty() {
                change = change.field("unlinked", "", "true");
            }
            if !files {
                change = change.edit(Edit::added(list.path, place, item));
            }
            changes.push(change);
            continue;
        };
        for (keys, typed) in [(list.texts, true), (list.choices, false)] {
            for key in keys {
                let mut base = named("changed", item);
                base.field = key.to_string();
                // These go with it: how many events a decision was for, and the formatting of a note.
                let keys: &[&str] = if list.area == "findings" {
                    &[key, "events", "at"]
                } else if list.area == "notes" {
                    &[key, "html"]
                } else {
                    &[key]
                };
                if text(before.get(*key)) != text(item.get(*key)) {
                    base = base.edit(Edit::fields(list.path, before, item, keys));
                }
                compare_text(
                    changes,
                    base,
                    text(before.get(*key)),
                    text(item.get(*key)),
                    typed,
                );
            }
        }
        if list.area == "iocs" && before.get("lookups") != item.get("lookups") {
            let verdicts = items(item, "/lookups");
            let verdicts = verdicts.iter().map(|one| {
                let (provider, verdict) = (text(one.get("provider")), text(one.get("verdict")));
                format!("{provider}: {verdict}")
            });
            let verdicts = verdicts.collect::<Vec<_>>().join("\n");
            if !verdicts.is_empty() {
                changes.push(named("changed", item).field("lookups", "", &verdicts));
            }
        }
    }
    for (place, item) in old.iter().enumerate() {
        if !new_ids.contains_key(&item_id(item, list.path)) {
            let mut change = named("removed", item).field("", &content(item), "");
            if !files {
                change = change.edit(Edit::removed(list.path, place, item));
            }
            changes.push(change);
        }
    }
}
/// Tasks have no ID. One is the same task when its text is, or when only the text at its place changed.
fn compare_tasks(changes: &mut Vec<Change>, old: &Value, new: &Value) {
    let (old, new) = (items(old, "/checklist"), items(new, "/checklist"));
    let named = |action: &str, item: &Value| {
        let id = text(item.get("text"));
        Change::new(action, "tasks", &id, &name_of(item, &["text"]))
    };
    let mut left: Vec<Option<&Value>> = old.iter().map(Some).collect();
    let mut order = Vec::new();
    let mut fresh = Vec::new();
    for (index, item) in new.iter().enumerate() {
        let same = left.iter().position(|other| {
            other.is_some_and(|other| text(other.get("text")) == text(item.get("text")))
        });
        let Some(at) = same else {
            fresh.push((index, item));
            continue;
        };
        order.push(at);
        let before = left[at].take().expect("found above");
        for (key, typed) in [
            ("done", false),
            ("due", false),
            ("note", true),
            ("owner", true),
        ] {
            let mut base = named("changed", item);
            base.field = key.into();
            if text(before.get(key)) != text(item.get(key)) {
                base = base.edit(Edit::fields("/checklist", before, item, &[key]));
            }
            compare_text(
                changes,
                base,
                text(before.get(key)),
                text(item.get(key)),
                typed,
            );
        }
    }
    for (index, item) in fresh {
        let renamed = (old.len() == new.len())
            .then(|| left[index].take())
            .flatten();
        match renamed {
            Some(before) => {
                let (old, new) = (text(before.get("text")), text(item.get("text")));
                let edit = Edit::fields("/checklist", before, item, &["text"]);
                changes.push(named("changed", item).field("text", &old, &new).edit(edit));
            }
            None => {
                let edit = Edit::added("/checklist", index, item);
                changes.push(named("added", item).edit(edit));
            }
        }
    }
    let gone = left.into_iter().enumerate();
    let gone = gone.filter_map(|(place, item)| Some((place, item?)));
    changes.extend(gone.map(|(place, item)| {
        let edit = Edit::removed("/checklist", place, item);
        named("removed", item).edit(edit)
    }));
    if order.windows(2).any(|pair| pair[0] > pair[1]) {
        let names = |tasks: &[Value]| tasks.iter().map(|task| text(task.get("text"))).collect();
        let mut change = Change::new("changed", "tasks", "", "").field("order", "", "");
        // Together with other changes, the old order alone can't be put back.
        if order.len() == old.len() && order.len() == new.len() {
            change = change.edit(Edit::Order {
                old: names(old),
                new: names(new),
            });
        }
        changes.push(change);
    }
}
/// A missing mode means a case from before there were modes, which is written by hand.
pub(crate) fn written_by_hand(case: &Value) -> bool {
    matches!(text(case.get("response_mode")).as_str(), "" | "manual")
}
fn write_up_value<'a>(case: &'a Value, key: &str) -> &'a Value {
    let part = if written_by_hand(case) {
        "fields"
    } else {
        "response_attributes"
    };
    let part = case.get(part).and_then(|part| part.get(key));
    part.unwrap_or(&Value::Null)
}
pub(crate) fn write_up_text(value: &Value) -> String {
    let text = text(Some(value));
    let lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    lines.collect::<Vec<_>>().join("\n")
}
pub(crate) fn write_up(case: &Value, key: &str) -> String {
    write_up_text(write_up_value(case, key))
}
fn compare_case(changes: &mut Vec<Change>, old: &Value, new: &Value) {
    for (key, typed) in [
        ("title", true),
        ("mode", false),
        ("category_label", false),
        ("archived", false),
    ] {
        let mut base = Change::new("changed", "case", key, "");
        base.field = key.into();
        if key != "category_label" {
            base = base.edit(Edit::keys(&[], old, new, &[key]));
        }
        compare_text(changes, base, text(old.get(key)), text(new.get(key)), typed);
    }
    let keys = |case: &Value, part: &str| -> Vec<String> {
        let part = case.pointer(part).and_then(Value::as_object);
        part.map(|part| part.keys().cloned().collect())
            .unwrap_or_default()
    };
    let both = |part: &str| -> BTreeSet<String> {
        keys(old, part).into_iter().chain(keys(new, part)).collect()
    };
    for key in both("/fields") {
        if WRITE_UP.contains(&key.as_str()) {
            continue;
        }
        let mut base = Change::new("changed", "details", &key, "");
        base.field = key.clone();
        base = base.edit(Edit::keys(&["fields"], old, new, &[key.as_str()]));
        let at = |case: &Value| text(case.get("fields").and_then(|fields| fields.get(&key)));
        let typed = !matches!(key.as_str(), "status" | "severity" | "date");
        compare_text(changes, base, at(old), at(new), typed);
    }
    for key in WRITE_UP {
        let mut base = Change::new("changed", "writeup", key, "");
        base.field = key.into();
        base = base.edit(Edit::WriteUp {
            key: key.into(),
            old: write_up_value(old, key).clone(),
            new: write_up_value(new, key).clone(),
        });
        compare_text(changes, base, write_up(old, key), write_up(new, key), true);
    }
    let tools = |case: &Value| text(case.pointer("/log_guide/tools"));
    let mut base = Change::new("changed", "log_tools", "", "");
    base.field = "tools".into();
    base = base.edit(Edit::keys(&["log_guide"], old, new, &["tools"]));
    compare_text(changes, base, tools(old), tools(new), true);
}
fn compare_report(changes: &mut Vec<Change>, old: &Value, new: &Value) {
    let reviews = |case: &Value| {
        let reviews = case.pointer("/report_workflow/qa");
        reviews
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let (before, after) = (reviews(old), reviews(new));
    for (section, review) in &after {
        // Reviewing a section again after an edit counts, although it had been approved before.
        if before.get(section) != Some(review) {
            let state = |review: Option<&Value>| text(review.and_then(|one| one.get("state")));
            let (was, is) = (state(before.get(section)), state(Some(review)));
            let change = Change::new("changed", "report", section, "").field("review", &was, &is);
            let path = ["report_workflow", "qa"];
            changes.push(change.edit(Edit::keys(&path, old, new, &[section.as_str()])));
        }
    }
    let finalized = |case: &Value| text(case.pointer("/report_workflow/finalized_at"));
    let (before, after) = (finalized(old), finalized(new));
    if before != after {
        let field = if after.is_empty() {
            "reopened"
        } else {
            "finalized"
        };
        let keys = ["finalized_at", "finalized_by", "finalized_hash"];
        let edit = Edit::keys(&["report_workflow"], old, new, &keys);
        let change = Change::new("changed", "report", "", "").field(field, "", "");
        changes.push(change.edit(edit));
    }
}
fn compare_edges(changes: &mut Vec<Change>, old: &Value, new: &Value) {
    let edges = |case| -> BTreeMap<String, (usize, &Value)> {
        let edges = items(case, "/edges").iter().enumerate().rev();
        edges
            .map(|(place, edge)| (item_id(edge, "/edges"), (place, edge)))
            .collect()
    };
    let label = |edge: &Value| text(edge.get("label"));
    let (old, new) = (edges(old), edges(new));
    for (name, (place, edge)) in &new {
        let change = |action| Change::new(action, "graph", name, name);
        match old.get(name) {
            None => {
                let edit = Edit::added("/edges", *place, edge);
                changes.push(change("added").field("", "", &label(edge)).edit(edit));
            }
            Some((_, before)) if label(before) != label(edge) => {
                let edit = Edit::fields("/edges", before, edge, &["label"]);
                let change = change("changed").field("label", &label(before), &label(edge));
                changes.push(change.edit(edit));
            }
            Some(_) => {}
        }
    }
    for (name, (place, edge)) in old.iter().filter(|(name, _)| !new.contains_key(*name)) {
        let change = Change::new("removed", "graph", name, name).field("", &label(edge), "");
        changes.push(change.edit(Edit::removed("/edges", *place, edge)));
    }
}

/// Everything an analyst would call a change. Links to log events, origins and dismissed suggestions are not.
fn compare(old: &Value, new: &Value) -> Vec<Change> {
    let mut changes = Vec::new();
    compare_case(&mut changes, old, new);
    compare_tasks(&mut changes, old, new);
    for list in &LISTS {
        compare_list(&mut changes, list, old, new);
    }
    compare_edges(&mut changes, old, new);
    compare_report(&mut changes, old, new);
    group_alike(changes)
}
fn group_alike(changes: Vec<Change>) -> Vec<Change> {
    let kind = |change: &Change| {
        let Change {
            action,
            area,
            field,
            ..
        } = change;
        [action.clone(), area.clone(), field.clone()]
    };
    let mut groups: Vec<([String; 3], Vec<Change>)> = Vec::new();
    for change in changes {
        let kind = kind(&change);
        match groups.iter_mut().find(|(other, _)| *other == kind) {
            Some((_, group)) => group.push(change),
            None => groups.push((kind, vec![change])),
        }
    }
    let one = |([action, area, field], group): ([String; 3], Vec<Change>)| {
        if group.len() <= MAX_ALIKE {
            return group;
        }
        let names: Vec<&str> = group.iter().map(|change| change.name.as_str()).collect();
        let names = names.join("\n");
        let (before, after) = if action == "removed" {
            (names.as_str(), "")
        } else {
            ("", names.as_str())
        };
        let change = Change::new(&action, &area, "", "").field(&field, before, after);
        let mut change = change.count(group.len());
        // Either all of them can be undone, or none.
        if group.iter().all(|one| !one.edits.is_empty()) {
            change.edits = group.into_iter().flat_map(|one| one.edits).collect();
        }
        vec![change]
    };
    groups.into_iter().flat_map(one).collect()
}

/// The account and the computer that changes are recorded under.
fn here() -> &'static (String, String) {
    static HERE: OnceLock<(String, String)> = OnceLock::new();
    HERE.get_or_init(|| {
        let first = |names: &[&str]| {
            let mut values = names.iter().filter_map(|name| std::env::var(name).ok());
            values.find(|value| !value.trim().is_empty())
        };
        let computer = first(&["COMPUTERNAME"])
            .or_else(|| fs::read_to_string("/proc/sys/kernel/hostname").ok())
            .or_else(|| first(&["HOSTNAME"]));
        let account = first(&["USERNAME", "USER", "LOGNAME"]);
        let clean = |name: Option<String>| shorten(name.unwrap_or_default().trim(), 100);
        (clean(account), clean(computer))
    })
}
/// File names of one account on one computer start with this. The hash keeps names apart that look alike.
fn file_stem((account, computer): &(String, String)) -> String {
    let readable: String = computer
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(40)
        .collect();
    let hash = format!("{:x}", Sha256::digest(format!("{account}\n{computer}")));
    format!("{readable}-{}-", &hash[..10])
}
fn read_file(path: &FsPath) -> Result<Vec<Entry>, String> {
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}
/// The file to add to, and what is in it. One that is full or can't be read is left as it is.
fn open_file(folder: &FsPath, stem: &str) -> (PathBuf, Vec<Entry>) {
    let numbers = fs::read_dir(folder).into_iter().flatten().flatten();
    let numbers = numbers.filter_map(|file| {
        let name = file.file_name().to_string_lossy().into_owned();
        let number = name.strip_prefix(stem)?.strip_suffix(".json")?;
        number.parse::<u32>().ok()
    });
    let last = numbers.max().unwrap_or(0);
    let path = |number: u32| folder.join(format!("{stem}{number}.json"));
    if last > 0 {
        let small = fs::metadata(path(last)).is_ok_and(|file| file.len() < MAX_FILE_BYTES);
        match read_file(&path(last)) {
            Ok(entries) if small && entries.len() < MAX_IN_FILE => return (path(last), entries),
            _ => {}
        }
    }
    (path(last + 1), Vec::new())
}
/// Unlike any other in the case, also when two computers save at the same moment.
fn new_key(who: &(String, String), at: i64) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let hash = Sha256::digest(format!("{who:?} {} {next} {at}", std::process::id()));
    format!("{at:x}-{}", &format!("{hash:x}")[..12])
}
/// Adds a change, or makes it part of the entry for the text that is being typed.
fn add(entries: &mut Vec<Entry>, mut change: Change, who: &(String, String), at: i64) {
    change.before = shorten(&change.before, MAX_TEXT);
    change.after = shorten(&change.after, MAX_TEXT);
    let earlier = entries.iter().rposition(|entry| {
        let other = &entry.change;
        other.area == change.area && other.id == change.id && other.field == change.field
    });
    let earlier = earlier.filter(|index| {
        let entry = &entries[*index];
        change.typed
            && entry.change.action == "changed"
            && entry.change.count.is_none()
            && entry.change.edits.len() == change.edits.len()
            && entry.change.after == change.before
            && (0..=SAME_EDIT_MS).contains(&(at - entry.at))
    });
    let Some(index) = earlier else {
        let (by, computer) = who.clone();
        entries.push(Entry {
            key: new_key(who, at),
            at,
            since: None,
            by,
            computer,
            change,
        });
        return;
    };
    let mut entry = entries.remove(index);
    if entry.change.before == change.after {
        return; // typed and taken back
    }
    entry.since = entry.since.or(Some(entry.at));
    entry.at = at;
    entry.change.name = change.name;
    entry.change.after = change.after;
    for (edit, later) in entry.change.edits.iter_mut().zip(change.edits) {
        edit.extend(later);
    }
    entries.push(entry);
}
fn write(folder: &FsPath, changes: Vec<Change>, who: &(String, String), at: i64) {
    if changes.is_empty() {
        return;
    }
    let folder = folder.join(FOLDER);
    let (path, mut entries) = open_file(&folder, &file_stem(who));
    for change in changes {
        add(&mut entries, change, who, at);
    }
    let written = fs::create_dir_all(&folder)
        .and_then(|_| sync::write_atomic(&path, |file| Ok(serde_json::to_writer(file, &entries)?)));
    // The change itself is saved by now, so failing here must not look as if it was not.
    if let Err(error) = written {
        eprintln!("Could not record a change in '{}': {error}", path.display());
    }
}

/// Records changes that are not in `case.json`, such as an imported log file.
pub(crate) fn record(folder: &FsPath, changes: Vec<Change>) {
    write(folder, changes, here(), now());
}
/// The case as it is on disk, to compare with after saving.
pub(crate) fn saved(folder: &FsPath) -> Option<Value> {
    serde_json::from_slice(&fs::read(folder.join("case.json")).ok()?).ok()
}
/// How a save is recorded.
pub(crate) enum Record {
    /// What differs from the case on disk.
    Changes,
    /// The same, for changes that followed from a change to a log file.
    WithLogs,
    /// An undo or redo.
    As(Change),
}
/// Records what a save changed. `old` is `None` when there was nothing readable to compare with.
pub(crate) fn record_save(
    folder: &FsPath,
    old: Option<Value>,
    new: &Case,
    created: bool,
    how: Record,
) {
    if let Record::As(change) = how {
        record(folder, vec![change]);
    } else if created {
        record(folder, vec![Change::new("created", "case", "", &new.title)]);
    } else if let (Some(old), Ok(new)) = (old, serde_json::to_value(new)) {
        let mut changes = compare(&old, &new);
        if matches!(how, Record::WithLogs) {
            for change in &mut changes {
                change.with_logs = true;
                change.edits.clear();
            }
        }
        record(folder, changes);
    }
}

/// Every entry of a case, the newest first, and how many files could not be read.
pub(crate) fn read(folder: &FsPath) -> (Vec<Entry>, usize) {
    let (mut all, mut unreadable) = (Vec::new(), 0);
    let files = fs::read_dir(folder.join(FOLDER)).into_iter().flatten();
    for file in files.flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        // Files that are being written start with a dot.
        if name.starts_with('.') || !name.ends_with(".json") {
            continue;
        }
        match read_file(&file.path()) {
            Ok(entries) => all.extend(entries),
            Err(error) => {
                eprintln!("Could not read '{}': {error}", file.path().display());
                unreadable += 1;
            }
        }
    }
    all.reverse();
    all.sort_by_key(|entry| std::cmp::Reverse(entry.at));
    // A sync service may leave a second copy of a file, perhaps with an entry as it was before more was typed.
    let mut seen = HashSet::new();
    all.retain(|entry| {
        seen.insert(if entry.key.is_empty() {
            serde_json::to_string(entry).unwrap_or_default()
        } else {
            entry.key.clone()
        })
    });
    (all, unreadable)
}
/// Keeps the entries that came with an imported case, and records the import.
pub(crate) fn record_import(folder: &FsPath, mut earlier: Vec<Entry>, title: &str) {
    if !earlier.is_empty() {
        earlier.sort_by_key(|entry| entry.at);
        let path = folder.join(FOLDER).join(EARLIER);
        let written = fs::create_dir_all(folder.join(FOLDER)).and_then(|_| {
            sync::write_atomic(&path, |file| Ok(serde_json::to_writer(file, &earlier)?))
        });
        if let Err(error) = written {
            eprintln!("Could not keep the audit trail of an import: {error}");
        }
    }
    record(folder, vec![Change::new("imported", "case", "", title)]);
}

pub(crate) async fn case_audit(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    let found = {
        let cases = app.cases.read().unwrap();
        cases
            .get(&id)
            .map(|data| (data.folder.clone(), data.case.clone()))
    };
    let Some((folder, case)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tokio::task::spawn_blocking(move || {
        let (entries, unreadable) = read(&folder);
        (undo::listed(&entries, &case), unreadable)
    })
    .await
    {
        Ok((entries, unreadable)) => {
            let (by, computer) = here();
            Json(json!({"entries": entries, "unreadable": unreadable, "here": {"by": by, "computer": computer}}))
                .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000;

    fn folder(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("loglens-audit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }
    fn who(name: &str) -> (String, String) {
        (name.into(), format!("PC-{name}"))
    }
    fn typed(before: &str, after: &str) -> Change {
        let mut change = Change::new("changed", "timeline", "a", "Sign-in");
        change.typed = true;
        change.field("note", before, after)
    }
    /// What changed, as short lines.
    fn told(old: Value, new: Value) -> Vec<String> {
        let told = compare(&old, &new).into_iter().map(|change| {
            let Change {
                action,
                area,
                id,
                name,
                field,
                before,
                after,
                ..
            } = change;
            format!("{action} {area} {id}|{name}|{field}|{before}>{after}")
        });
        told.collect()
    }

    #[test]
    fn each_part_of_a_case_is_compared() {
        let old = json!({
            "title": "Case", "fields": {"status": "Open", "owner": "Alex"},
            "timeline": [{"id": "a", "ts": 1, "title": "Sign-in", "ev": 4, "repo": "default"}, {"id": "b", "title": "Gone", "detail": "It said this"}],
            "iocs": [{"kind": "ip", "value": "203.0.113.9"}],
            "report_workflow": {"finalized_at": 5},
        });
        let new = json!({
            "title": "Case", "fields": {"status": "Closed", "owner": "Alex", "snow": ""},
            // Saving a log set moves the links to its events. That is not a change by the analyst.
            "timeline": [{"id": "a", "ts": 2, "title": "Sign-in", "ev": 4, "repo": "r1"}],
            "iocs": [{"id": "ioc:ip|203.0.113.9", "kind": "ip", "value": "203.0.113.90"}, {"kind": "user", "value": "Alex@example.org"}],
            "finding_exclusions": [{"id": "x", "value": "198.51.100.0/24"}],
            "report_workflow": {"finalized_at": null},
        });
        assert_eq!(
            told(old, new),
            [
                "changed details status||status|Open>Closed",
                "changed timeline a|Sign-in|ts|1>2",
                "removed timeline b|Gone||It said this>",
                "changed iocs ioc:ip|203.0.113.9|203.0.113.90|value|203.0.113.9>203.0.113.90",
                "added iocs ioc:user|alex@example.org|Alex@example.org||>user",
                "added exclusions x|198.51.100.0/24||>",
                "changed report ||reopened|>",
            ]
        );
    }

    #[test]
    fn unlinking_a_case_is_told_apart_from_linking_it() {
        let linked = json!({"links": [{"id": "c1", "note": "Same sender"}]});
        let unlinked = json!({"links": [{"id": "c1", "note": "Same sender", "unlinked": true}]});
        assert_eq!(
            told(linked.clone(), unlinked.clone()),
            ["changed links c1|c1|unlinked|>true"]
        );
        assert_eq!(
            told(unlinked.clone(), linked.clone()),
            ["changed links c1|c1|unlinked|true>"]
        );
        assert_eq!(
            told(json!({}), unlinked),
            ["added links c1|c1|unlinked|>true"]
        );
        assert_eq!(told(json!({}), linked), ["added links c1|c1||>Same sender"]);
    }

    #[test]
    fn tasks_are_told_apart_without_an_id() {
        let old = json!({"checklist": [{"text": "One"}, {"text": "Two"}, {"text": "Three"}]});
        let ticked = json!({"checklist": [{"text": "One", "done": true}, {"text": "Second"}, {"text": "Three"}]});
        assert_eq!(
            told(old.clone(), ticked),
            [
                "changed tasks One|One|done|>true",
                "changed tasks Second|Second|text|Two>Second"
            ]
        );
        let moved = json!({"checklist": [{"text": "Three"}, {"text": "One"}]});
        assert_eq!(
            told(old, moved),
            ["removed tasks Two|Two||>", "changed tasks ||order|>"]
        );
    }

    #[test]
    fn changing_how_the_write_up_is_edited_is_not_a_change_to_it() {
        let assisted = json!({"response_mode": "assisted", "response_attributes": {"analysis": ["First", "", "Second"]}});
        let manual = json!({"response_mode": "manual", "fields": {"analysis": "First\nSecond"}});
        assert!(told(assisted.clone(), manual).is_empty());
        let longer = json!({"response_mode": "manual", "fields": {"analysis": "First\nThird"}});
        assert_eq!(
            told(assisted, longer),
            ["changed writeup analysis||analysis|First\nSecond>First\nThird"]
        );
    }

    #[test]
    fn many_alike_changes_are_one_entry() {
        let many: Vec<Value> = (0..30)
            .map(|n| json!({"kind": "ip", "value": format!("192.0.2.{n}")}))
            .collect();
        let changes = compare(&json!({}), &json!({"iocs": many}));
        assert_eq!((changes.len(), changes[0].count), (1, Some(30)));
        assert!(changes[0].after.starts_with("192.0.2.0\n192.0.2.1\n"));
    }

    #[test]
    fn typing_is_one_entry_until_there_is_a_pause_or_someone_else_edits() {
        let mut entries = Vec::new();
        let me = who("a");
        add(&mut entries, typed("", "The us"), &me, 0);
        add(&mut entries, typed("The us", "The user"), &me, MINUTE);
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0].since, entries[0].at), (Some(0), MINUTE));
        assert_eq!(entries[0].change.after, "The user");
        // A coworker's edit came in between.
        add(&mut entries, typed("Their text", "Both"), &me, 2 * MINUTE);
        assert_eq!(entries.len(), 2);
        add(&mut entries, typed("Both", "Later"), &me, 60 * MINUTE);
        assert_eq!(entries.len(), 3);
        add(&mut entries, typed("Later", "Both"), &me, 61 * MINUTE);
        assert_eq!(entries.len(), 2, "typed and taken back");
        // Choices are not typed: each one counts.
        let choice = |a: &str, b: &str| {
            Change::new("changed", "details", "status", "").field("status", a, b)
        };
        add(&mut entries, choice("Open", "Closed"), &me, 62 * MINUTE);
        add(&mut entries, choice("Closed", "Open"), &me, 62 * MINUTE);
        assert_eq!(entries.len(), 4);
    }

    #[test]
    fn each_computer_has_its_own_files_and_a_damaged_one_is_kept() {
        let case = folder("files");
        write(&case, vec![typed("", "Mine")], &who("a"), 1);
        write(&case, vec![typed("Mine", "Theirs")], &who("b"), 2);
        let (entries, unreadable) = read(&case);
        let by: Vec<&str> = entries.iter().map(|entry| entry.by.as_str()).collect();
        assert_eq!((by, unreadable), (vec!["b", "a"], 0));

        let mine = case
            .join(FOLDER)
            .join(format!("{}1.json", file_stem(&who("a"))));
        fs::copy(&mine, mine.with_file_name("copy (1).json")).unwrap();
        assert_eq!(read(&case).0.len(), 2, "a copy adds nothing");
        fs::remove_file(mine.with_file_name("copy (1).json")).unwrap();

        fs::write(&mine, "[{\"at\":").unwrap();
        write(&case, vec![typed("Theirs", "Again")], &who("a"), 3);
        assert_eq!(fs::read_to_string(&mine).unwrap(), "[{\"at\":");
        let (entries, unreadable) = read(&case);
        assert_eq!((entries.len(), unreadable), (2, 1));
        fs::remove_dir_all(&case).unwrap();
    }

    #[test]
    fn a_full_file_is_followed_by_a_new_one() {
        let case = folder("full");
        let change = |n: usize| Change::new("added", "iocs", &n.to_string(), "x");
        write(&case, (0..MAX_IN_FILE).map(change).collect(), &who("a"), 1);
        write(&case, vec![change(MAX_IN_FILE)], &who("a"), 2);
        assert_eq!(fs::read_dir(case.join(FOLDER)).unwrap().count(), 2);
        assert_eq!(read(&case).0.len(), MAX_IN_FILE + 1);
        fs::remove_dir_all(&case).unwrap();
    }

    #[test]
    fn saving_a_case_records_it() {
        let root = folder("save");
        let mut case = Case {
            id: "c1".into(),
            title: "First".into(),
            ..Case::default()
        };
        let made = save_case(&root, None, &case).unwrap();
        assert!(save_case(&root, Some(&made), &case).is_ok());
        case.title = "Second".into();
        let renamed = save_case(&root, Some(&made), &case).unwrap();
        let told: Vec<_> = read(&renamed).0.into_iter().map(|e| e.change).collect();
        assert_eq!(told.len(), 2, "a save without changes adds nothing");
        assert_eq!(
            (told[0].before.as_str(), told[0].after.as_str()),
            ("First", "Second")
        );
        assert_eq!(told[1].action, "created");
        fs::remove_dir_all(&root).unwrap();
    }
}
