//! Case endpoints: list, create, read, save, archive, delete and report export.
use crate::*;

pub(crate) async fn list_cases(State(app): State<Shared>) -> Json<serde_json::Value> {
    let mut g = app.cases.write().unwrap();
    sync::sync_all(&app.dir, &mut g);
    let mut v: Vec<_> = g.values().map(|d| {
        let f = |k: &str| d.case.fields.get(k).cloned().unwrap_or_default();
        json!({"id": d.case.id, "title": d.case.title, "mode": d.case.mode, "archived": d.case.archived,
               "status": f("status"), "severity": f("severity"), "district": f("district"), "snow": f("snow"), "reference": f("reference"),
               "category": d.case.category_label, "owner": f("owner"), "updated": d.case.updated, "events": d.event_count, "has_logs": d.has_logs,
               "log_sets": d.repositories.iter().filter(|repository| repository.has_logs).count(), "timeline": d.case.timeline.len(), "iocs": d.case.iocs.len(),
               "conflict_copies": sync::conflict_copies(&d.folder)})
    }).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x["updated"].as_i64()));
    Json(json!(v))
}
#[derive(Deserialize)]
pub(crate) struct NewCase {
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) mode: CaseMode,
    #[serde(default)]
    pub(crate) owner: String,
    #[serde(default)]
    pub(crate) reference: String,
    #[serde(default)]
    pub(crate) severity: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) category: String,
    #[serde(default)]
    pub(crate) category_label: String,
    #[serde(default)]
    pub(crate) intake: Vec<Intake>,
    #[serde(default)]
    pub(crate) checklist: Vec<Check>,
}
pub(crate) async fn create_case(State(app): State<Shared>, Json(n): Json<NewCase>) -> Response {
    let t = now();
    let mut fields = BTreeMap::new();
    fields.insert("status".into(), "Open".into());
    if !n.owner.trim().is_empty() {
        fields.insert("owner".into(), n.owner.trim().to_string());
    }
    if !n.reference.trim().is_empty() {
        fields.insert("reference".into(), n.reference.trim().to_string());
    }
    if !n.severity.trim().is_empty() {
        fields.insert("severity".into(), n.severity.trim().to_string());
    }
    if !n.description.trim().is_empty() {
        fields.insert("notes".into(), n.description.trim().to_string());
    }
    fields.insert(
        "date".into(),
        chrono::Utc::now().format("%Y-%m-%d").to_string(),
    );
    let case = Case {
        mode: n.mode,
        response_mode: "assisted".into(),
        id: format!("c{t}"),
        title: n.title.trim().to_string(),
        created: t,
        updated: t,
        fields,
        checklist: if n.checklist.is_empty() {
            default_checklist()
        } else {
            n.checklist
        },
        category: n.category,
        category_label: n.category_label,
        intake: n.intake,
        ..Default::default()
    };
    let folder = match save_case(&app.dir, None, &case) {
        Ok(folder) => folder,
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    };
    let mut cases = app.cases.write().unwrap();
    cases.insert(
        case.id.clone(),
        CaseData {
            case: case.clone(),
            case_stamp: None,
            events: vec![],
            events_loaded: true,
            events_stamp: None,
            loaded_repo_id: Some("default".into()),
            event_count: Some(0),
            has_logs: false,
            next_id: 0,
            repositories: vec![LogRepository {
                id: "default".into(),
                name: "Default".into(),
                description: String::new(),
                event_count: Some(0),
                has_logs: false,
            }],
            repository_next_event_id: 0,
            repository_load_error: None,
            folder,
        },
    );
    Json(case).into_response()
}
pub(crate) async fn get_case(
    State(app): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    let cases = app.cases.read().unwrap();
    match cases.get(&id) {
        Some(d) => {
            let revision = sync::revision(&d.case);
            if sync::header_revision(&headers, header::IF_NONE_MATCH).as_ref() == Some(&revision) {
                return StatusCode::NOT_MODIFIED.into_response();
            }
            (sync::etag(&revision), Json(&d.case)).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(crate) async fn put_case(
    State(app): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(mut c): Json<Case>,
) -> Response {
    let Some(base) = sync::header_revision(&headers, header::IF_MATCH) else {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            "This page is out of date. Reload LogLens, then make the change again.",
        )
            .into_response();
    };
    let mut g = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut g, &id) {
        return sync_failed(error);
    }
    let Some(d) = g.get_mut(&id) else {
        return (StatusCode::NOT_FOUND, "This case was deleted or moved.").into_response();
    };
    if c.entities.len() > 10_000
        || c.entities.iter().any(|entity| {
            entity.id.is_empty()
                || entity.id.len() > 128
                || entity.field.is_empty()
                || entity.field.len() > 512
                || entity.value.len() > 16_384
                || entity.event_ids.len() > 10_000
                || entity.note.len() > 4096
        })
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let current = sync::revision(&d.case);
    if base != current {
        // Someone else saved first. The page merges both versions and tries again.
        return (
            StatusCode::CONFLICT,
            Json(json!({"case": d.case, "revision": current})),
        )
            .into_response();
    }
    c.id = id;
    c.created = d.case.created;
    c.updated = now();
    c.evidence = d.case.evidence.clone(); // evidence is only changed via its own endpoints
    let folder = match save_case(&app.dir, Some(&d.folder), &c) {
        Ok(folder) => folder,
        Err(error) => {
            eprintln!("{error}");
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
    };
    d.case = c;
    d.folder = folder;
    (StatusCode::NO_CONTENT, sync::etag(&sync::revision(&d.case))).into_response()
}
#[derive(Deserialize)]
pub(crate) struct ArchiveCaseRequest {
    pub(crate) archived: bool,
}
pub(crate) async fn set_case_archived(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(update): Json<ArchiveCaseRequest>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        return sync_failed(error);
    }
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut case = data.case.clone();
    case.archived = update.archived;
    case.updated = now();
    let folder = match save_case(&app.dir, Some(&data.folder), &case) {
        Ok(folder) => folder,
        Err(error) => {
            eprintln!("{error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    data.case = case;
    data.folder = folder;
    StatusCode::NO_CONTENT.into_response()
}
pub(crate) async fn delete_case(State(app): State<Shared>, Path(id): Path<String>) -> StatusCode {
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        eprintln!("{error}");
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    if let Some(data) = cases.remove(&id) {
        if let Err(error) = fs::remove_dir_all(&data.folder) {
            eprintln!(
                "Could not remove case folder '{}': {error}",
                data.folder.display()
            );
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        app.event_databases.forget(&id, None);
    }
    StatusCode::NO_CONTENT
}
pub(crate) async fn report_docx(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    // Evidence is hashed for the report, so the case list is released first.
    let found = {
        let cases = app.cases.read().unwrap();
        cases
            .get(&id)
            .map(|data| (data.case.clone(), data.folder.clone()))
    };
    let Some((case, folder)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tpl = fs::read(app.settings_dir.join("ir_template.docx"))
        .unwrap_or_else(|_| include_bytes!("../assets/ir_template.docx").to_vec());
    let built = tokio::task::spawn_blocking(move || {
        let built = report::build(
            &case,
            &tpl,
            &folder.join("evidence"),
            &timeline_marks(&case, &folder),
        );
        (case, built)
    })
    .await;
    let Ok((case, built)) = built else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match built {
        Ok(bytes) => {
            let base = case
                .fields
                .get("snow")
                .filter(|s| !s.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| case.title.clone());
            let safe: String = base
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            (
                [
                    (
                        header::CONTENT_TYPE,
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                            .to_string(),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"LogLens_Report_{safe}.docx\""),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}
pub(crate) async fn short_report_docx(
    State(app): State<Shared>,
    Path((id, kind)): Path<(String, String)>,
) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    let g = app.cases.read().unwrap();
    let Some(d) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !matches!(kind.as_str(), "dhses" | "nysed") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Err(missing) = report::validate_short(&d.case, &kind) {
        return (StatusCode::UNPROCESSABLE_ENTITY, missing.join("\n")).into_response();
    }
    let tpl = fs::read(app.settings_dir.join("ir_template.docx"))
        .unwrap_or_else(|_| include_bytes!("../assets/ir_template.docx").to_vec());
    let marks = if kind == "dhses" {
        timeline_marks(&d.case, &d.folder)
    } else {
        TimeMarks::new()
    };
    match report::build_short(&d.case, &tpl, &kind, &marks) {
        Ok(bytes) => (
            [
                (
                    header::CONTENT_TYPE,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                        .to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!(
                        "attachment; filename=\"LogLens_{}_{}.docx\"",
                        kind.to_uppercase(),
                        d.case.id
                    ),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}
