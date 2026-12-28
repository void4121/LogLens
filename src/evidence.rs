//! Evidence files attached to a case.
use crate::*;

pub(crate) async fn ev_upload(
    State(app): State<Shared>,
    Path(id): Path<String>,
    mut mp: Multipart,
) -> Response {
    let (mut by, mut note) = (String::new(), String::new());
    let mut origin: Option<Origin> = None;
    let mut n = 0u64;
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(String::from) {
            let Ok(data) = field.bytes().await else {
                continue;
            };
            let eid = format!("e{}{}", now(), n);
            n += 1;
            let sha256 = format!("{:x}", Sha256::digest(&data));
            let mut g = app.cases.write().unwrap();
            if let Err(error) = sync::sync_case(&app.dir, &mut g, &id) {
                return sync_failed(error);
            }
            let Some(d) = g.get_mut(&id) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let dir = d.folder.join("evidence");
            if let Err(error) =
                fs::create_dir_all(&dir).and_then(|_| fs::write(dir.join(&eid), &data))
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Could not save evidence file: {error}"),
                )
                    .into_response();
            }
            d.case.evidence.push(Evidence {
                id: eid.clone(),
                name: fname,
                title: String::new(),
                size: data.len() as u64,
                sha256,
                added: now(),
                by: by.clone(),
                note: note.clone(),
                skip: false,
                origin: origin.clone(),
            });
            match save_case(&app.dir, Some(&d.folder), &d.case) {
                Ok(folder) => d.folder = folder,
                Err(error) => {
                    d.case.evidence.pop();
                    let _ = fs::remove_file(dir.join(&eid));
                    eprintln!("{error}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }
        } else {
            let v = field.text().await.unwrap_or_default();
            match name.as_str() {
                "by" => by = v,
                "note" => note = v,
                "origin" => origin = serde_json::from_str(&v).ok(),
                _ => {}
            }
        }
    }
    let g = app.cases.read().unwrap();
    match g.get(&id) {
        Some(d) => Json(&d.case.evidence).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
/// Finds one evidence item and its folder, without holding the case list while the file is read.
#[allow(clippy::result_large_err)]
pub(crate) fn find_evidence(
    app: &App,
    id: &str,
    eid: &str,
) -> Result<(Evidence, PathBuf), Response> {
    if let Some(error) = refresh_case(app, id) {
        return Err(error);
    }
    let cases = app.cases.read().unwrap();
    cases
        .get(id)
        .and_then(|data| {
            let evidence = data.case.evidence.iter().find(|item| item.id == eid)?;
            Some((evidence.clone(), data.folder.join("evidence")))
        })
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub(crate) fn evidence_changed(name: &str) -> Response {
    (
        StatusCode::CONFLICT,
        format!("'{name}' no longer matches the SHA-256 recorded when it was added."),
    )
        .into_response()
}

pub(crate) async fn ev_check(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
) -> Response {
    let (item, folder) = match find_evidence(&app, &id, &eid) {
        Ok(found) => found,
        Err(error) => return error,
    };
    match tokio::task::spawn_blocking(move || integrity::check(&folder, &item)).await {
        Ok(status) => Json(json!({ "status": status })).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct EvidenceDownload {
    /// Set by the page after it has warned that the file changed.
    #[serde(default)]
    pub(crate) allow_changed: bool,
}

pub(crate) async fn ev_get(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
    Query(options): Query<EvidenceDownload>,
) -> Response {
    let (ev, folder) = match find_evidence(&app, &id, &eid) {
        Ok(found) => found,
        Err(error) => return error,
    };
    match fs::read(folder.join(&ev.id)) {
        Ok(b) => {
            if !options.allow_changed && !integrity::matches_recorded_hash(&ev, &b) {
                return evidence_changed(&ev.name);
            }
            let safe: String = ev
                .name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "._-".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            (
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{safe}\""),
                    ),
                ],
                b,
            )
                .into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
pub(crate) fn evidence_image_content_type(name: &str) -> Option<&'static str> {
    let extension = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match extension.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}
pub(crate) async fn ev_preview(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
) -> Response {
    let (ev, folder) = match find_evidence(&app, &id, &eid) {
        Ok(found) => found,
        Err(error) => return error,
    };
    let Some(content_type) = evidence_image_content_type(&ev.name) else {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    };
    match fs::read(folder.join(&ev.id)) {
        Ok(bytes) if !integrity::matches_recorded_hash(&ev, &bytes) => evidence_changed(&ev.name),
        Ok(bytes) => ([(header::CONTENT_TYPE, content_type)], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
pub(crate) async fn ev_del(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
) -> Response {
    let mut g = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut g, &id) {
        return sync_failed(error);
    }
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(i) = d.case.evidence.iter().position(|e| e.id == eid) {
        let evidence = d.case.evidence[i].clone();
        let mut case = d.case.clone();
        case.evidence.remove(i);
        let folder = match save_case(&app.dir, Some(&d.folder), &case) {
            Ok(folder) => folder,
            Err(error) => {
                eprintln!("{error}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        d.case = case;
        d.folder = folder;
        if let Err(error) = fs::remove_file(d.folder.join("evidence").join(&evidence.id)) {
            eprintln!(
                "Could not remove evidence file '{}': {error}",
                evidence.name
            );
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
pub(crate) struct EvPatch {
    pub(crate) title: Option<String>,
    pub(crate) note: Option<String>,
    pub(crate) skip: Option<bool>,
}

pub(crate) async fn ev_patch(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
    Json(p): Json<EvPatch>,
) -> Response {
    let mut g = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut g, &id) {
        return sync_failed(error);
    }
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(e) = d.case.evidence.iter_mut().find(|e| e.id == eid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(title) = p.title {
        let title = title.trim();
        if title.chars().count() > 500 {
            return (
                StatusCode::BAD_REQUEST,
                "Figure titles must be 500 characters or fewer.",
            )
                .into_response();
        }
        e.title = title.to_string();
    }
    {
        if let Some(n) = p.note {
            e.note = n;
        }
        if let Some(s) = p.skip {
            e.skip = s;
        }
        match save_case(&app.dir, Some(&d.folder), &d.case) {
            Ok(folder) => d.folder = folder,
            Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        }
    }
    StatusCode::NO_CONTENT.into_response()
}
