//! Lists where each imported file's time zone came from, and lets the analyst set it afterwards.
use crate::*;
use times::{Timed, LOGGED_FIELD, ZONE_FIELD};

/// Shown for events that an older version imported and whose time no longer matches a fresh reading.
const UNCHECKED: &str = "Imported by an older version, not checked";

/// The files of a log set and how their time zones are known.
#[derive(Serialize, PartialEq, Debug)]
pub(crate) struct FileZones {
    file: Arc<str>,
    source: Arc<str>,
    log_type: Arc<str>,
    /// Events by how their zone is known.
    zones: BTreeMap<String, usize>,
    unknown: usize,
    /// Events whose zone the analyst may set.
    settable: usize,
}

#[derive(Deserialize)]
pub(crate) struct ZoneChange {
    #[serde(default)]
    repo: Option<String>,
    file: String,
    source: String,
    /// Such as `America/New_York`, or empty for unknown.
    zone: String,
}

/// How an event's time is known. Events from older versions carry no label, so they are read again.
pub(crate) fn timing(event: &Event) -> Option<Timed> {
    let ts = event.ts?;
    if let Some(label) = event.fields.get(ZONE_FIELD) {
        return Some(Timed {
            ts,
            label: label.clone(),
            logged: event
                .fields
                .get(LOGGED_FIELD)
                .and_then(|text| times::parse_logged(text)),
        });
    }
    let fields = event
        .fields
        .iter()
        .map(|(name, value)| (name.to_string(), value.clone()))
        .collect();
    times::recheck(sources::profile(&event.log_type), &fields, ts)
}

fn list_zones(events: &[Event]) -> Vec<FileZones> {
    let mut files: BTreeMap<(&str, &str), FileZones> = BTreeMap::new();
    for event in events.iter().filter(|event| event.ts.is_some()) {
        let entry = files
            .entry((event.file.as_ref(), event.source.as_ref()))
            .or_insert_with(|| FileZones {
                file: event.file.clone(),
                source: event.source.clone(),
                log_type: event.log_type.clone(),
                zones: BTreeMap::new(),
                unknown: 0,
                settable: 0,
            });
        let timed = timing(event);
        let settable = timed
            .as_ref()
            .is_some_and(|timed| timed.logged.is_some() && times::can_set_zone(&timed.label));
        let label = timed.map_or_else(|| UNCHECKED.to_string(), |timed| timed.label);
        entry.unknown += usize::from(label == times::UNKNOWN_LABEL);
        entry.settable += usize::from(settable);
        *entry.zones.entry(label).or_default() += 1;
    }
    files.into_values().collect()
}

/// Why the time of a timeline entry cannot be called UTC, by entry ID.
pub(crate) type TimeMarks = HashMap<String, &'static str>;

/// Finds the timeline entries whose event has no confirmed time zone. Entries typed in by an analyst, or
/// whose time an analyst corrected, are not marked. This reads every log set that the timeline uses.
pub(crate) fn timeline_marks(case: &Case, folder: &std::path::Path) -> TimeMarks {
    let mut pins: BTreeMap<&str, HashMap<u64, Vec<&Tl>>> = BTreeMap::new();
    for pin in case.timeline.iter().filter(|pin| pin.ts.is_some()) {
        let Some(id) = pin.ev else { continue };
        let repo = if pin.repo.is_empty() {
            "default"
        } else {
            &pin.repo
        };
        pins.entry(repo)
            .or_default()
            .entry(id)
            .or_default()
            .push(pin);
    }
    let mut marks = TimeMarks::new();
    for (repo, mut pins) in pins {
        for event in read_repository_events(folder, repo).unwrap_or_default() {
            let Some(pins) = pins.remove(&event.id) else {
                continue;
            };
            let mark = match timing(&event) {
                Some(timed) if timed.label == times::UNKNOWN_LABEL => "time zone unknown",
                Some(_) => continue,
                None => "time zone not checked",
            };
            for pin in pins.into_iter().filter(|pin| pin.ts == event.ts) {
                marks.insert(pin.id.clone(), mark);
            }
        }
        // The logs were removed or cannot be read, so nothing backs these times up.
        for pin in pins.into_values().flatten() {
            marks.insert(pin.id.clone(), "time zone not checked");
        }
    }
    marks
}

pub(crate) async fn list_timeline_marks(
    State(app): State<Shared>,
    Path(id): Path<String>,
) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    let found = {
        let cases = app.cases.read().unwrap();
        cases
            .get(&id)
            .map(|data| (data.case.clone(), data.folder.clone()))
    };
    let Some((case, folder)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tokio::task::spawn_blocking(move || timeline_marks(&case, &folder)).await {
        Ok(marks) => Json(marks).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// What a zone change did.
#[derive(Serialize, PartialEq, Debug)]
pub(crate) struct ZoneChanged {
    events: usize,
    /// Timeline entries that moved with their event.
    pins: usize,
    /// Events in an hour when clocks changed.
    clock_changes: usize,
}

/// Sets the zone of one file's times that do not state one, and moves its timeline entries along.
fn change_zone(
    data: &mut CaseData,
    change: &ZoneChange,
    repo_id: &str,
    zone: Option<chrono_tz::Tz>,
) -> Result<ZoneChanged, String> {
    let mut events = data.events.clone();
    let mut moved: HashMap<u64, (i64, i64)> = HashMap::new();
    let mut done = ZoneChanged {
        events: 0,
        pins: 0,
        clock_changes: 0,
    };
    for event in events
        .iter_mut()
        .filter(|event| *event.file == *change.file && *event.source == *change.source)
    {
        let Some(old) = timing(event).filter(|timed| times::can_set_zone(&timed.label)) else {
            continue;
        };
        let Some(clock) = old.logged else { continue };
        let new = times::in_chosen_zone(clock, zone);
        done.events += 1;
        done.clock_changes += usize::from(new.label.contains(", clocks"));
        moved.insert(event.id, (old.ts, new.ts));
        event.ts = Some(new.ts);
        for (name, value) in new.fields() {
            event.fields.insert(Arc::from(name), value);
        }
    }
    if done.events == 0 {
        return Err("No events in this file have a time zone that can be set.".into());
    }
    done.pins = save_changed(data, repo_id, events, &moved)?;
    Ok(done)
}

/// Saves changed events, and moves the timeline entries of events whose time changed. `moved` holds the old
/// and new time by event ID. Returns how many entries moved. If saving fails, nothing is changed.
pub(crate) fn save_changed(
    data: &mut CaseData,
    repo_id: &str,
    mut events: Vec<Event>,
    moved: &HashMap<u64, (i64, i64)>,
) -> Result<usize, String> {
    let mut pins = 0;
    let mut case = data.case.clone();
    for pin in &mut case.timeline {
        let same_set = pin.repo == repo_id || pin.repo.is_empty() && repo_id == "default";
        let Some((old, new)) = pin.ev.filter(|_| same_set).and_then(|id| moved.get(&id)) else {
            continue;
        };
        // A time the analyst typed in themselves is left alone.
        if pin.ts == Some(*old) && old != new {
            pin.ts = Some(*new);
            pins += 1;
        }
    }
    parse::intern_event_strings(&mut events);
    save_repository_events(&data.folder, repo_id, &events)?;
    if pins > 0 {
        case.updated = now();
        let saved = data
            .folder
            .parent()
            .ok_or_else(|| "The case folder has no parent directory.".to_string())
            .and_then(|root| {
                save_case_as(root, Some(&data.folder), &case, audit::Record::WithLogs)
            });
        match saved {
            Ok(folder) => {
                data.folder = folder;
                data.case = case;
            }
            Err(error) => {
                let restored = save_repository_events(&data.folder, repo_id, &data.events);
                mark_events_saved(data, repo_id);
                return Err(match restored {
                    Ok(()) => format!("{error} Nothing was changed."),
                    Err(second) => format!("{error} The logs could not be restored: {second}"),
                });
            }
        }
    }
    data.events = events;
    mark_events_saved(data, repo_id);
    Ok(pins)
}

pub(crate) fn load_failed(error: String) -> Response {
    if error == "Case not found" || error == "Log repository not found" {
        StatusCode::NOT_FOUND.into_response()
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
    }
}

pub(crate) async fn list_time_zones(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(repository): Query<RepoSelection>,
) -> Response {
    let repo_id = repository.repo.as_deref().unwrap_or("default");
    let mut cases = app.cases.write().unwrap();
    match ensure_repository_events_loaded(&mut cases, &id, repo_id) {
        Ok(data) => Json(list_zones(&data.events)).into_response(),
        Err(error) => load_failed(error),
    }
}

pub(crate) async fn set_time_zone(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(change): Json<ZoneChange>,
) -> Response {
    let zone = match times::chosen_zone(&change.zone) {
        Ok(zone) => zone,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    let repo_id = change.repo.clone().unwrap_or_else(|| "default".into());
    let mut cases = app.cases.write().unwrap();
    let data = match ensure_repository_events_loaded(&mut cases, &id, &repo_id) {
        Ok(data) => data,
        Err(error) => return load_failed(error),
    };
    match change_zone(data, &change, &repo_id, zone) {
        Ok(done) => {
            let recorded = audit::Change::new("changed", "logs", &repo_id, &change.file);
            let recorded = recorded.field("zone", "", &change.zone).count(done.events);
            audit::record(&data.folder, vec![recorded]);
            Json(done).into_response()
        }
        Err(error) => (StatusCode::CONFLICT, error).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOON: i64 = 1_791_547_200_000; // 2026-10-09T12:00:00Z
    const HOUR: i64 = 3_600_000;

    fn event(id: u64, file: &str, date: &str) -> Event {
        Event {
            id,
            file: Arc::from(file),
            source: Arc::from("src"),
            log_type: Arc::from("login"),
            ts: Some(NOON),
            actor: String::new(),
            event: String::new(),
            ip: String::new(),
            summary: String::new(),
            fields: BTreeMap::from([(Arc::from("Date"), date.to_string())]),
            attack_techniques: Vec::new(),
        }
    }

    fn pin(id: &str, ev: u64, ts: i64) -> Tl {
        Tl {
            id: id.into(),
            ev: Some(ev),
            ts: Some(ts),
            repo: "default".into(),
            ..Tl::default()
        }
    }

    #[test]
    fn setting_a_zone_moves_unlabelled_events_and_their_pins_and_can_be_undone() {
        let root = std::env::temp_dir().join(format!("loglens-zones-{}", std::process::id()));
        let case = Case {
            id: "case-1".into(),
            title: "Zones".into(),
            timeline: vec![
                pin("follows", 1, NOON),
                pin("typed", 1, 5),
                pin("other file", 3, NOON),
            ],
            ..Case::default()
        };
        let folder = root.join(case_folder_name(&case));
        fs::create_dir_all(&folder).unwrap();
        let mut data = sync::load_case_data(folder.clone(), case, None);
        // As older versions stored them: no label, and read as UTC.
        data.events = vec![
            event(1, "a.csv", "2026-10-09 12:00:00"),
            event(2, "a.csv", "2026-10-09T12:00:00Z"),
            event(3, "b.csv", "2026-10-09 12:00:00"),
            event(4, "b.csv", "something else"),
        ];
        let zones = list_zones(&data.events);
        assert_eq!((zones[0].unknown, zones[0].settable), (1, 1));
        assert_eq!(zones[1].zones[UNCHECKED], 1);

        let change = |zone: &str| ZoneChange {
            repo: None,
            file: "a.csv".into(),
            source: "src".into(),
            zone: zone.into(),
        };
        let marked = |set_events: &[Event], case: &Case, folder: &std::path::Path| {
            save_repository_events(folder, "default", set_events).unwrap();
            let mut ids: Vec<_> = timeline_marks(case, folder).into_keys().collect();
            ids.sort();
            ids
        };
        assert_eq!(
            marked(&data.events, &data.case, &folder),
            ["follows", "other file"]
        );
        assert_eq!(marked(&[], &data.case, &folder).len(), 3);
        let mut set = |zone: &str| {
            let zone_value = times::chosen_zone(zone).unwrap();
            let done = change_zone(&mut data, &change(zone), "default", zone_value).unwrap();
            let events = read_repository_events(&data.folder, "default").unwrap();
            let pins: Vec<_> = data
                .case
                .timeline
                .iter()
                .map(|pin| pin.ts.unwrap())
                .collect();
            (done, events, pins)
        };
        let (done, events, pins) = set("America/New_York");
        assert_eq!((done.events, done.pins), (1, 1));
        assert_eq!(events[0].ts, Some(NOON + 4 * HOUR));
        assert_eq!(events[1].ts, Some(NOON));
        assert_eq!(events[2].ts, Some(NOON));
        assert_eq!(pins, [NOON + 4 * HOUR, 5, NOON]);

        let (_, events, pins) = set("Europe/Berlin");
        assert_eq!(events[0].ts, Some(NOON - 2 * HOUR));
        assert_eq!(pins[0], NOON - 2 * HOUR);

        let (_, events, _) = set("");
        assert_eq!(events[0].ts, Some(NOON));
        assert_eq!(events[0].fields[ZONE_FIELD], times::UNKNOWN_LABEL);
        assert_eq!(timeline_marks(&data.case, &folder).len(), 2);
        let zone = times::chosen_zone("Europe/Berlin").unwrap();
        change_zone(&mut data, &change("Europe/Berlin"), "default", zone).unwrap();
        assert!(!timeline_marks(&data.case, &folder).contains_key("follows"));
        let _ = fs::remove_dir_all(root);
    }
}
