//! Lets the analyst say which columns of an imported file hold the time, user, event, IP address and detail.
//! For products LogLens does not know, and for files where it picked the wrong column.
use crate::*;
use times::{TimeReader, LOGGED_FIELD, OWN_FIELDS, ZONE_FIELD};

/// Column names listed for one file. Some JSON logs have thousands, which no list can show.
const MOST_COLUMNS: usize = 1000;

/// A column of a file, with a value to recognise it by.
#[derive(Serialize, PartialEq, Debug)]
pub(crate) struct ColumnExample {
    name: Arc<str>,
    example: String,
}

/// Which column holds each common value. Empty means LogLens works it out.
#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Debug)]
#[serde(default)]
pub(crate) struct Matches {
    time: String,
    actor: String,
    event: String,
    ip: String,
    summary: String,
}

impl Matches {
    /// The choices with the field that records each one. The records stay on the event, so a case shows
    /// where its values came from.
    fn choices(&self) -> [(&'static str, &str); 5] {
        [
            ("LogLens time column", &self.time),
            ("LogLens user column", &self.actor),
            ("LogLens event column", &self.event),
            ("LogLens IP column", &self.ip),
            ("LogLens detail column", &self.summary),
        ]
    }

    fn of(event: &Event) -> Self {
        let [time, actor, name, ip, summary] = Self::default()
            .choices()
            .map(|(field, _)| event.fields.get(field).cloned().unwrap_or_default());
        Self {
            time,
            actor,
            event: name,
            ip,
            summary,
        }
    }
}

/// The columns of one imported file and how they are matched.
#[derive(Serialize, PartialEq, Debug)]
pub(crate) struct FileColumns {
    file: Arc<str>,
    source: Arc<str>,
    log_type: Arc<str>,
    events: usize,
    /// Events for which each value was not found.
    missing: BTreeMap<&'static str, usize>,
    columns: Vec<ColumnExample>,
    matches: Matches,
}

#[derive(Deserialize)]
pub(crate) struct MatchChange {
    #[serde(default)]
    repo: Option<String>,
    file: String,
    source: String,
    matches: Matches,
}

/// What a change of columns did.
#[derive(Serialize, PartialEq, Debug)]
pub(crate) struct Matched {
    events: usize,
    /// Timeline entries that moved with their event.
    pins: usize,
    undated: usize,
    unknown_zone: usize,
}

fn list_columns(events: &[Event]) -> Vec<FileColumns> {
    let mut files: BTreeMap<(&str, &str), (FileColumns, BTreeMap<&Arc<str>, &str>)> =
        BTreeMap::new();
    for event in events {
        let (file, columns) = files
            .entry((event.file.as_ref(), event.source.as_ref()))
            .or_insert_with(|| {
                let file = FileColumns {
                    file: event.file.clone(),
                    source: event.source.clone(),
                    log_type: event.log_type.clone(),
                    events: 0,
                    missing: BTreeMap::new(),
                    columns: vec![],
                    matches: Matches::of(event),
                };
                (file, BTreeMap::new())
            });
        file.events += 1;
        for (name, empty) in [
            ("time", event.ts.is_none()),
            ("actor", event.actor.is_empty()),
            ("event", event.event.is_empty()),
            ("ip", event.ip.is_empty()),
            ("summary", event.summary.is_empty()),
        ] {
            *file.missing.entry(name).or_default() += usize::from(empty);
        }
        for (name, value) in &event.fields {
            if !name.starts_with(OWN_FIELDS) {
                columns.entry(name).or_insert(value);
            }
        }
    }
    files
        .into_values()
        .map(|(mut file, columns)| {
            file.columns = columns
                .into_iter()
                .take(MOST_COLUMNS)
                .map(|(name, value)| ColumnExample {
                    name: name.clone(),
                    example: value.chars().take(60).collect(),
                })
                .collect();
            file
        })
        .collect()
}

/// Applies the choices to the events of one file. Values whose choice did not change are left alone, so a
/// time zone set earlier is kept.
fn match_columns(
    data: &mut CaseData,
    change: &MatchChange,
    repo_id: &str,
) -> Result<Matched, String> {
    let mut events = data.events.clone();
    let chosen: Vec<&mut Event> = events
        .iter_mut()
        .filter(|event| *event.file == *change.file && *event.source == *change.source)
        .collect();
    let Some(first) = chosen.first() else {
        return Err("This file has no events in this log set any more.".into());
    };
    for (_, column) in change.matches.choices() {
        if !column.is_empty()
            && (column.starts_with(OWN_FIELDS)
                || !chosen.iter().any(|event| event.fields.contains_key(column)))
        {
            return Err(format!("This file has no column called \"{column}\"."));
        }
    }
    let zone = chosen
        .iter()
        .filter_map(|event| event.fields.get(ZONE_FIELD))
        .find_map(|label| times::zone_in_label(label));
    let records: Vec<BTreeMap<String, String>> = chosen
        .iter()
        .map(|event| {
            event
                .fields
                .iter()
                .map(|(name, value)| (name.to_string(), value.clone()))
                .collect()
        })
        .collect();
    let mut reader = TimeReader::new(sources::profile(&first.log_type), None, zone, &records);
    let mut done = Matched {
        events: chosen.len(),
        pins: 0,
        undated: 0,
        unknown_zone: 0,
    };
    let mut moved: HashMap<u64, (i64, i64)> = HashMap::new();
    let new = &change.matches;
    for (event, fields) in chosen.into_iter().zip(&records) {
        let old = Matches::of(event);
        let found = parse::common_values(fields, &event.log_type);
        let value = |column: &str, automatic: String| match column {
            "" => automatic,
            column => fields.get(column).cloned().unwrap_or_default(),
        };
        if new.actor != old.actor {
            event.actor = value(&new.actor, found.actor);
        }
        if new.event != old.event {
            event.event = value(&new.event, found.event);
        }
        if new.ip != old.ip {
            event.ip = parse::clean_ip(&value(&new.ip, found.ip));
        }
        if new.summary != old.summary {
            event.summary = value(&new.summary, found.summary);
        }
        if new.time != old.time {
            let timed = if new.time.is_empty() {
                reader.event_time(fields)
            } else {
                reader.time_in(fields, &new.time)
            };
            event.fields.remove(ZONE_FIELD);
            event.fields.remove(LOGGED_FIELD);
            for (name, value) in timed.iter().flat_map(|timed| timed.fields()) {
                event.fields.insert(Arc::from(name), value);
            }
            let ts = timed.map(|timed| timed.ts);
            if let (Some(before), Some(after)) = (event.ts, ts) {
                moved.insert(event.id, (before, after));
            }
            event.ts = ts;
        }
        for (field, column) in new.choices() {
            if column.is_empty() {
                event.fields.remove(field);
            } else {
                event.fields.insert(Arc::from(field), column.to_string());
            }
        }
        done.undated += usize::from(event.ts.is_none());
        done.unknown_zone += usize::from(
            event
                .fields
                .get(ZONE_FIELD)
                .is_some_and(|label| label == times::UNKNOWN_LABEL),
        );
    }
    done.pins = save_changed(data, repo_id, events, &moved)?;
    Ok(done)
}

pub(crate) async fn list_log_columns(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(repository): Query<RepoSelection>,
) -> Response {
    let repo_id = repository.repo.as_deref().unwrap_or("default");
    let mut cases = app.cases.write().unwrap();
    match ensure_repository_events_loaded(&mut cases, &id, repo_id) {
        Ok(data) => Json(list_columns(&data.events)).into_response(),
        Err(error) => load_failed(error),
    }
}

pub(crate) async fn match_log_columns(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(change): Json<MatchChange>,
) -> Response {
    let repo_id = change.repo.clone().unwrap_or_else(|| "default".into());
    let mut cases = app.cases.write().unwrap();
    let data = match ensure_repository_events_loaded(&mut cases, &id, &repo_id) {
        Ok(data) => data,
        Err(error) => return load_failed(error),
    };
    match match_columns(data, &change, &repo_id) {
        Ok(done) => {
            let recorded = audit::Change::new("changed", "logs", &repo_id, &change.file);
            audit::record(&data.folder, vec![recorded.field("columns", "", "")]);
            Json(done).into_response()
        }
        Err(error) => (StatusCode::CONFLICT, error).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chosen_columns_fill_the_values_move_pins_and_can_be_undone() {
        let text = "First Packet,Initiator User,Rule,Initiator IP,Responder IP\n\
                    2026-11-05T14:15:00Z,ana,Block-Bad,192.0.2.5,203.0.113.9\n\
                    2026-11-05T14:16:00Z,sam,Allow-Web,192.0.2.6,203.0.113.9\n";
        let mut next = 0;
        let events = parse::parse_file(
            "firewall.csv",
            text.as_bytes(),
            &parse::ImportOptions::default(),
            "src",
            &mut next,
        )
        .unwrap()
        .events;
        let imported = events.clone();
        let root = std::env::temp_dir().join(format!("loglens-columns-{}", std::process::id()));
        let case = Case {
            id: "case-1".into(),
            title: "Columns".into(),
            timeline: vec![Tl {
                id: "pin".into(),
                ev: Some(1),
                ts: Some(5),
                repo: "default".into(),
                ..Tl::default()
            }],
            ..Case::default()
        };
        let folder = root.join(case_folder_name(&case));
        fs::create_dir_all(&folder).unwrap();
        let mut data = sync::load_case_data(folder, case, None);
        data.events = events;

        let listed = list_columns(&data.events);
        assert_eq!(listed[0].columns.len(), 5);
        assert_eq!(listed[0].missing["time"], 2);
        assert_eq!(listed[0].missing["event"], 2);

        let change = |matches: Matches| MatchChange {
            repo: None,
            file: "firewall.csv".into(),
            source: "src".into(),
            matches,
        };
        let wanted = Matches {
            time: "First Packet".into(),
            event: "Rule".into(),
            ip: "Responder IP".into(),
            ..Matches::default()
        };
        let done = match_columns(&mut data, &change(wanted.clone()), "default").unwrap();
        assert_eq!((done.events, done.undated, done.unknown_zone), (2, 0, 0));
        let saved = read_repository_events(&data.folder, "default").unwrap();
        assert_eq!(saved[0].ts, Some(1_793_888_100_000));
        assert_eq!(saved[0].event, "Block-Bad");
        assert_eq!(saved[1].ip, "203.0.113.9");
        assert_eq!(saved[1].actor, "sam");
        assert_eq!(list_columns(&saved)[0].matches, wanted);

        // The pin's own time was never the event's, so it stays.
        assert_eq!((done.pins, data.case.timeline[0].ts), (0, Some(5)));
        data.case.timeline[0].ts = saved[0].ts;
        for event in &mut data.events {
            event
                .fields
                .insert("Last Packet".into(), "2026-11-05T14:20:00Z".into());
        }
        let later = Matches {
            time: "Last Packet".into(),
            ..wanted
        };
        let done = match_columns(&mut data, &change(later), "default").unwrap();
        assert_eq!(done.pins, 1);
        assert_eq!(data.case.timeline[0].ts, Some(1_793_888_400_000));

        let missing = Matches {
            event: "Nope".into(),
            ..Matches::default()
        };
        assert!(match_columns(&mut data, &change(missing), "default").is_err());

        match_columns(&mut data, &change(Matches::default()), "default").unwrap();
        for (now, before) in data.events.iter().zip(&imported) {
            assert_eq!(
                (now.ts, &now.event, &now.ip, &now.actor),
                (before.ts, &before.event, &before.ip, &before.actor)
            );
            assert!(!now.fields.keys().any(|name| name.ends_with(" column")));
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_zone_set_earlier_stays_when_other_columns_change() {
        let zone = times::chosen_zone("America/New_York").unwrap();
        let options = parse::ImportOptions {
            zone,
            ..Default::default()
        };
        let text = "Seen time,Start time,Who\n2026-11-05 09:15:00,2026-11-05 09:10:00,ana\n";
        let events = parse::parse_file("a.csv", text.as_bytes(), &options, "src", &mut 0)
            .unwrap()
            .events;
        let root = std::env::temp_dir().join(format!("loglens-colzone-{}", std::process::id()));
        let case = Case {
            id: "case-1".into(),
            title: "Zone".into(),
            ..Case::default()
        };
        let folder = root.join(case_folder_name(&case));
        fs::create_dir_all(&folder).unwrap();
        let mut data = sync::load_case_data(folder, case, None);
        data.events = events;
        let mut set = |time: &str, actor: &str| {
            let change = MatchChange {
                repo: None,
                file: "a.csv".into(),
                source: "src".into(),
                matches: Matches {
                    time: time.into(),
                    actor: actor.into(),
                    ..Matches::default()
                },
            };
            match_columns(&mut data, &change, "default").unwrap();
            (data.events[0].ts.unwrap(), data.events[0].actor.clone())
        };
        assert_eq!(set("", "Who"), (1_793_888_100_000, "ana".into()));
        // Another time column uses the zone that was chosen for this file.
        assert_eq!(set("Start time", "Who").0, 1_793_887_800_000);
        let _ = fs::remove_dir_all(root);
    }
}
