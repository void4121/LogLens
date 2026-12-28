//! Search and relations across cases.
use crate::*;

#[derive(Deserialize)]
pub(crate) struct SQ {
    pub(crate) q: String,
}
/// Counts matching events in every log set of a case, saved or not.
pub(crate) fn search_log_sets(data: &CaseData, query: &str) -> Vec<serde_json::Value> {
    let mut hits = vec![];
    if let Some(error) = &data.repository_load_error {
        hits.push(json!({"k": "warning", "t": format!("Logs were not searched: {error}")}));
        return hits;
    }
    for repository in &data.repositories {
        let count = match count_matching_events(&data.folder, &repository.id, query) {
            Ok(count) => count,
            Err(error) => {
                hits.push(json!({"k": "warning", "repo": repository.id,
                    "t": format!("\"{}\" was not searched: {error}", repository.name)}));
                continue;
            }
        };
        if count > 0 {
            hits.push(json!({"k": "events", "repo": repository.id,
                "t": format!("{count} matching in {}", repository.name)}));
        }
    }
    hits
}

pub(crate) fn count_matching_events(
    folder: &std::path::Path,
    repo_id: &str,
    query: &str,
) -> Result<usize, String> {
    let text = match fs::read_to_string(repository_event_path(folder, repo_id)?) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("could not read its log file: {error}")),
    };
    // Most log sets do not match, and checking the raw text is far quicker than parsing it.
    // Characters that JSON escapes look different in the file, so those searches always parse.
    let escaped = query
        .chars()
        .any(|character| matches!(character, '"' | '\\') || character.is_control());
    if !escaped && !text.to_lowercase().contains(query) {
        return Ok(0);
    }
    let events: Vec<Event> = serde_json::from_str(&text)
        .map_err(|error| format!("its log file could not be read: {error}"))?;
    Ok(events
        .iter()
        .filter(|event| {
            event
                .fields
                .values()
                .any(|value| value.to_lowercase().contains(query))
        })
        .count())
}

pub(crate) async fn search(State(app): State<Shared>, Query(s): Query<SQ>) -> Response {
    let q = s.q.trim().to_lowercase();
    if q.len() < 2 {
        return Json(json!([])).into_response();
    }
    let mut g = app.cases.write().unwrap();
    let mut out = vec![];
    sync::sync_all(&app.dir, &mut g);
    let ids: Vec<String> = g.keys().cloned().collect();
    for case_id in ids {
        let Some(d) = g.get(&case_id) else {
            continue;
        };
        let c = &d.case;
        let mut hits: Vec<serde_json::Value> = vec![];
        if c.title.to_lowercase().contains(&q) {
            hits.push(json!({"k": "title", "t": c.title}));
        }
        for (k, v) in &c.fields {
            if v.to_lowercase().contains(&q) {
                hits.push(json!({"k": "field", "t": format!("{k}: {}", v.chars().take(120).collect::<String>())}));
            }
        }
        for i in &c.iocs {
            if i.value.to_lowercase().contains(&q) || i.note.to_lowercase().contains(&q) {
                hits.push(json!({"k": "ioc", "t": format!("{}: {}", i.kind, i.value)}));
            }
        }
        for t in &c.timeline {
            if t.title.to_lowercase().contains(&q) || t.detail.to_lowercase().contains(&q) {
                hits.push(json!({"k": "timeline", "t": t.title}));
            }
        }
        for n in &c.notes_log {
            if n.text.to_lowercase().contains(&q) {
                hits.push(json!({"k": "note", "t": n.text.chars().take(120).collect::<String>()}));
            }
        }
        // Log hits go first so that a long list of other hits never hides them.
        let mut log_hits = search_log_sets(d, &q);
        log_hits.append(&mut hits);
        let mut hits = log_hits;
        if !hits.is_empty() {
            hits.truncate(24);
            out.push(
                json!({"id": c.id, "title": c.title, "category": c.category_label, "hits": hits}),
            );
        }
    }
    Json(json!(out)).into_response()
}

/// Indicators that another case lists as an IOC or tracked entity.
pub(crate) fn shared_ioc_values(mine: &[(String, String)], other: &Case) -> Vec<String> {
    mine.iter()
        .filter(|(_, value)| {
            other
                .iocs
                .iter()
                .any(|ioc| ioc.value.trim().eq_ignore_ascii_case(value))
                || other
                    .entities
                    .iter()
                    .any(|entity| entity.value.trim().eq_ignore_ascii_case(value))
        })
        .map(|(_, value)| value.clone())
        .collect()
}

pub(crate) async fn related(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    let work = tokio::task::spawn_blocking(move || related_cases(&app, &id));
    match work.await {
        Ok(Some(found)) => Json(found).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The two parts of a saved event that are compared between cases.
#[derive(Deserialize)]
struct EventPeople {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    actor: String,
}

type People = Arc<std::collections::HashSet<String>>;
type FileStamp = (u64, std::time::SystemTime);
/// The addresses and actors of each log file that was read, kept until the file changes. Reading every log of every
/// case takes seconds, and log files rarely change.
static PEOPLE_IN_LOGS: Mutex<Option<HashMap<PathBuf, (FileStamp, People)>>> = Mutex::new(None);

/// Every IP address and actor in a log set, in lowercase.
fn people_in_logs(folder: &std::path::Path, repo_id: &str) -> Result<People, String> {
    let path = repository_event_path(folder, repo_id)?;
    let failed = |error: String| format!("Could not read log repository '{repo_id}': {error}");
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(People::default()),
        Err(error) => return Err(failed(error.to_string())),
    };
    let details = file.metadata().map_err(|e| failed(e.to_string()))?;
    let stamp = (
        details.len(),
        details.modified().map_err(|e| failed(e.to_string()))?,
    );
    if let Some((known, people)) = PEOPLE_IN_LOGS
        .lock()
        .unwrap()
        .get_or_insert_default()
        .get(&path)
    {
        if *known == stamp {
            return Ok(people.clone());
        }
    }
    let mut bytes = Vec::with_capacity(stamp.0 as usize);
    std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|e| failed(e.to_string()))?;
    let events: Vec<EventPeople> =
        serde_json::from_slice(&bytes).map_err(|e| failed(e.to_string()))?;
    let people: People = Arc::new(
        events
            .into_iter()
            .flat_map(|event| [event.ip, event.actor])
            .filter(|text| !text.is_empty())
            .map(|text| text.to_lowercase())
            .collect(),
    );
    PEOPLE_IN_LOGS
        .lock()
        .unwrap()
        .get_or_insert_default()
        .insert(path, (stamp, people.clone()));
    Ok(people)
}

/// Finds cases that share indicators with this one. Every log set is checked, saved or not, so the answer never
/// depends on what was opened earlier. Log sets that could not be checked are named in `unchecked`.
/// `unlinked_by` has the cases that were unlinked from this one there. The page leaves out what is unlinked, so that
/// linking again shows at once.
pub(crate) fn related_cases(app: &App, id: &str) -> Option<serde_json::Value> {
    let mut g = app.cases.write().unwrap();
    sync::sync_all(&app.dir, &mut g);
    let me = g.get(id)?;
    let mine: Vec<(String, String)> = me
        .case
        .iocs
        .iter()
        .map(|i| (i.kind.clone(), i.value.trim().to_lowercase()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let people: Vec<String> = mine
        .iter()
        .filter(|(kind, _)| kind == "ip" || kind == "user")
        .map(|(_, value)| value.clone())
        .collect();
    let mut others = vec![];
    let (mut rel, mut linked_by, mut unlinked_by, mut unchecked) = (vec![], vec![], vec![], vec![]);
    for (oid, o) in g.iter().filter(|(case_id, _)| *case_id != id) {
        if let Some(link) = o.case.links.iter().find(|link| link.id == id) {
            let there = if link.unlinked {
                &mut unlinked_by
            } else {
                &mut linked_by
            };
            there.push(json!({"id": oid, "title": o.case.title}));
        }
        if o.repository_load_error.is_some() {
            unchecked.push(o.case.title.clone());
        }
        others.push((
            oid.clone(),
            o.case.title.clone(),
            o.case.category_label.clone(),
            o.folder.clone(),
            o.repositories
                .iter()
                .map(|repo| (repo.id.clone(), repo.name.clone()))
                .collect::<Vec<_>>(),
            shared_ioc_values(&mine, &o.case),
        ));
    }
    drop(g); // reading logs can take a while, and nobody should have to wait for it to save a case
    for (oid, title, category, folder, repositories, mut shared) in others {
        for (repo_id, name) in repositories {
            let missing: Vec<String> = people
                .iter()
                .filter(|value| !shared.contains(value))
                .cloned()
                .collect();
            if missing.is_empty() {
                break;
            }
            match people_in_logs(&folder, &repo_id) {
                Ok(people) => {
                    shared.extend(missing.into_iter().filter(|value| people.contains(value)))
                }
                Err(error) => {
                    eprintln!("{error}");
                    unchecked.push(format!("{title}: {name}"));
                }
            }
        }
        if !shared.is_empty() {
            rel.push(json!({"id": oid, "title": title, "category": category, "shared": shared}));
        }
    }
    Some(
        json!({"related": rel, "linked_by": linked_by, "unlinked_by": unlinked_by, "unchecked": unchecked}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people_in_logs_are_remembered_until_the_file_changes() {
        let folder = std::env::temp_dir().join(format!("loglens-people-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("events.json");
        fs::write(&file, r#"[{"ip":"192.0.2.1","actor":"User1@Example.org"}]"#).unwrap();
        let first = people_in_logs(&folder, "default").unwrap();
        assert!(first.contains("192.0.2.1") && first.contains("user1@example.org"));
        let again = people_in_logs(&folder, "default").unwrap();
        assert!(Arc::ptr_eq(&first, &again), "the file was read twice");

        fs::write(&file, r#"[{"ip":"192.0.2.200","actor":""}]"#).unwrap();
        let changed = people_in_logs(&folder, "default").unwrap();
        assert!(changed.contains("192.0.2.200") && !changed.contains("192.0.2.1"));

        fs::write(&file, "not json").unwrap();
        assert!(people_in_logs(&folder, "default").is_err());
        fs::remove_dir_all(&folder).unwrap();
        assert!(people_in_logs(&folder, "default").unwrap().is_empty());
    }
}
