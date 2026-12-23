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
pub(crate) fn shared_ioc_values(
    mine: &[(String, String)],
    other: &Case,
    events: Option<&[Event]>,
) -> Vec<String> {
    mine.iter()
        .filter(|(kind, value)| {
            other
                .iocs
                .iter()
                .any(|ioc| ioc.value.trim().eq_ignore_ascii_case(value))
                || other
                    .entities
                    .iter()
                    .any(|entity| entity.value.trim().eq_ignore_ascii_case(value))
                || ((kind == "ip" || kind == "user")
                    && events.map_or(false, |events| {
                        events.iter().any(|event| {
                            event.ip.eq_ignore_ascii_case(value)
                                || event.actor.eq_ignore_ascii_case(value)
                        })
                    }))
        })
        .map(|(_, value)| value.clone())
        .collect()
}

pub(crate) async fn related(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    let mut g = app.cases.write().unwrap();
    sync::sync_all(&app.dir, &mut g);
    let Some(me) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mine: Vec<(String, String)> = me
        .case
        .iocs
        .iter()
        .map(|i| (i.kind.clone(), i.value.trim().to_lowercase()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let (mut rel, mut linked_by) = (vec![], vec![]);
    for (oid, o) in g.iter().filter(|(case_id, _)| *case_id != &id) {
        if o.case.links.iter().any(|l| l.id == id) {
            linked_by.push(json!({"id": oid, "title": o.case.title}));
        }
        let shared = shared_ioc_values(
            &mine,
            &o.case,
            o.events_loaded.then_some(o.events.as_slice()),
        );
        if !shared.is_empty() {
            rel.push(json!({"id": oid, "title": o.case.title, "category": o.case.category_label, "shared": shared}));
        }
    }
    Json(json!({"related": rel, "linked_by": linked_by})).into_response()
}
