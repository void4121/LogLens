//! Settings endpoints: threat intel keys, folders and the GeoLite2 database.
use crate::*;

pub(crate) async fn get_intel_settings(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(intel::public_settings(&app.intel.read().unwrap()))
}

pub(crate) async fn get_storage(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({
        "path": app.dir.display().to_string(),
        "settings_path": app.settings_dir.display().to_string(),
        "previous_path": app.previous_case_dir.read().unwrap().as_ref().map(|path| path.display().to_string()),
        "configurable": app.storage_config.is_some()
    }))
}

pub(crate) async fn get_knowledge_storage(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({
        "path": app.knowledge_dir.display().to_string(),
        "settings_path": app.settings_dir.display().to_string(),
        "configurable": app.knowledge_storage_config.is_some()
    }))
}

#[derive(Deserialize)]
pub(crate) struct GeolocationLookupRequest {
    #[serde(default)]
    pub(crate) ips: Vec<String>,
}

pub(crate) fn geolocation_status(state: &geolocation::DatabaseState) -> serde_json::Value {
    match state {
        geolocation::DatabaseState::NotConfigured => json!({
            "configured": false,
            "error": null
        }),
        geolocation::DatabaseState::Ready { .. } => json!({
            "configured": true,
            "error": null
        }),
        geolocation::DatabaseState::Unavailable { error, .. } => json!({
            "configured": false,
            "error": error
        }),
    }
}

pub(crate) async fn get_geolocation(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(geolocation_status(&app.geolocation.read().unwrap()))
}

pub(crate) async fn lookup_geolocation(
    State(app): State<Shared>,
    Json(request): Json<GeolocationLookupRequest>,
) -> Response {
    if request.ips.len() > 10_000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "A lookup can contain at most 10,000 IP addresses."})),
        )
            .into_response();
    }
    let state = app.geolocation.read().unwrap();
    let reader = match &*state {
        geolocation::DatabaseState::Ready { reader, .. } => reader,
        geolocation::DatabaseState::NotConfigured => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": "GeoLite2 City is not configured."})),
            )
                .into_response()
        }
        geolocation::DatabaseState::Unavailable { error, .. } => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": error})),
            )
                .into_response()
        }
    };
    match geolocation::lookup(reader, &request.ips) {
        Ok(locations) => Json(json!({"locations": locations})).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": error})),
        )
            .into_response(),
    }
}

pub(crate) async fn upload_geolocation(
    State(app): State<Shared>,
    mut multipart: Multipart,
) -> Response {
    let mut database_bytes = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("Could not read upload: {error}")})),
                )
                    .into_response()
            }
        };
        if field.name() != Some("database") || field.file_name().is_none() {
            continue;
        }
        if database_bytes.is_some() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "Upload one GeoLite2 City database at a time."})),
            )
                .into_response();
        }
        let mut bytes = Vec::new();
        let mut field = field;
        loop {
            let chunk =
                match field.chunk().await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => break,
                    Err(error) => return (
                        StatusCode::BAD_REQUEST,
                        Json(
                            json!({"error": format!("Could not read uploaded database: {error}")}),
                        ),
                    )
                        .into_response(),
                };
            if bytes.len().saturating_add(chunk.len()) > MAX_GEOLOCATION_DATABASE_BYTES {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({"error": "GeoLite2 database uploads are limited to 256 MiB."})),
                )
                    .into_response();
            }
            bytes.extend_from_slice(&chunk);
        }
        database_bytes = Some(bytes);
    }
    let Some(bytes) = database_bytes.filter(|bytes| !bytes.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Choose a non-empty GeoLite2 City .mmdb file."})),
        )
            .into_response();
    };

    let upload_id = GEOLOCATION_UPLOAD_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = format!(
        "GeoLite2-City-{}-{}-{upload_id}.mmdb",
        std::process::id(),
        now()
    );
    let staged = app.settings_dir.join(format!(".{file_name}.tmp"));
    let target = app.settings_dir.join(&file_name);
    if let Err(error) = fs::write(&staged, bytes) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("Could not stage GeoLite2 database: {error}")})),
        )
            .into_response();
    }
    if let Err(error) = fs::rename(&staged, &target) {
        let cleanup = cleanup_file(&staged);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("Could not stage GeoLite2 database: {error}.{cleanup}")})),
        )
            .into_response();
    }
    let reader = match geolocation::open_reader(&target) {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = cleanup_file(&target);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("{error}{cleanup}")})),
            )
                .into_response();
        }
    };

    let mut state = app.geolocation.write().unwrap();
    let previous_path = match &*state {
        geolocation::DatabaseState::Ready { path, .. } => Some(path.clone()),
        geolocation::DatabaseState::Unavailable { path, .. } => path.clone(),
        geolocation::DatabaseState::NotConfigured => None,
    };
    let selection_warning = match geolocation::save_database_selection(
        &app.settings_dir,
        Some(&file_name),
        upload_id,
    ) {
        Ok(warning) => warning,
        Err(error) => {
            drop(reader);
            let cleanup = cleanup_file(&target);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("{error}{cleanup}")})),
            )
                .into_response();
        }
    };
    *state = geolocation::DatabaseState::Ready {
        reader,
        path: target.clone(),
    };
    drop(state);

    let previous_warning = previous_path
        .filter(|path| path != &target)
        .and_then(|path| match fs::remove_file(&path) {
            Ok(()) => None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => Some(format!(
                "The new database is active, but the previous database file '{}' could not be removed; it may still be in use: {error}",
                path.display()
            )),
        });
    let warning = [selection_warning, previous_warning]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    Json(json!({
        "configured": true,
        "warning": if warning.is_empty() { None } else { Some(warning) }
    }))
    .into_response()
}

pub(crate) async fn remove_geolocation(State(app): State<Shared>) -> Response {
    let mut state = app.geolocation.write().unwrap();
    let active_path = match &*state {
        geolocation::DatabaseState::Ready { path, .. } => Some(path.clone()),
        geolocation::DatabaseState::Unavailable { path, .. } => path.clone(),
        geolocation::DatabaseState::NotConfigured => None,
    };
    let operation_id = GEOLOCATION_UPLOAD_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let selection_warning =
        match geolocation::save_database_selection(&app.settings_dir, None, operation_id) {
            Ok(warning) => warning,
            Err(error) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": error})),
                )
                    .into_response()
            }
        };
    *state = geolocation::DatabaseState::NotConfigured;
    drop(state);

    let mut cleanup_warnings = Vec::new();
    let legacy_path = app.settings_dir.join("GeoLite2-City.mmdb");
    for path in [active_path, Some(legacy_path)].into_iter().flatten() {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => cleanup_warnings.push(format!(
                "The database is disabled, but '{}' could not be removed; it may still be in use: {error}",
                path.display()
            )),
        }
    }
    if let Some(warning) = selection_warning {
        cleanup_warnings.push(warning);
    }
    Json(json!({
        "configured": false,
        "error": null,
        "warning": if cleanup_warnings.is_empty() { None } else { Some(cleanup_warnings.join(" ")) }
    }))
    .into_response()
}

pub(crate) async fn pick_storage_folder() -> Response {
    match tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Choose or create a shared folder")
            .pick_folder()
    })
    .await
    {
        Ok(Some(path)) => Json(json!({"path": path.display().to_string()})).into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Folder picker failed: {error}"),
        )
            .into_response(),
    }
}

pub(crate) async fn select_case_folder(
    State(app): State<Shared>,
    Json(request): Json<StorageMoveRequest>,
) -> Response {
    let Some(config) = app.storage_config.as_ref() else {
        return (
            StatusCode::CONFLICT,
            "Storage path is controlled by LOGLENS_DATA and cannot be changed in Profile.",
        )
            .into_response();
    };
    let requested = request.path.trim();
    if requested.is_empty() || requested.len() > 32767 {
        return (StatusCode::BAD_REQUEST, "Choose a valid folder.").into_response();
    }

    let requested = PathBuf::from(requested);
    let selected = match fs::canonicalize(&requested) {
        Ok(path) => path,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("The selected folder must already exist and be accessible: {e}"),
            )
                .into_response()
        }
    };
    if !selected.is_dir() {
        return (StatusCode::BAD_REQUEST, "Choose a folder, not a file.").into_response();
    }
    let is_cases_folder = selected
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.eq_ignore_ascii_case("Cases"))
        .unwrap_or(false);
    let target = if is_cases_folder {
        selected
    } else {
        selected.join("Cases")
    };
    let source = match fs::canonicalize(&app.dir) {
        Ok(path) => path,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not resolve current data folder: {e}"),
            )
                .into_response()
        }
    };
    if target == source {
        return Json(json!({
            "path": source.display().to_string(),
            "settings_path": app.settings_dir.display().to_string(),
            "restart_required": false
        }))
        .into_response();
    }
    if target.starts_with(&source) || source.starts_with(&target) {
        return (
            StatusCode::BAD_REQUEST,
            "Choose a shared folder separate from the current Cases folder.",
        )
            .into_response();
    }
    if let Err(error) = fs::create_dir_all(&target) {
        return (
            StatusCode::BAD_REQUEST,
            format!("Could not create or access the shared Cases folder: {error}"),
        )
            .into_response();
    }
    let target = match fs::canonicalize(&target) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not resolve the shared Cases folder: {error}"),
            )
                .into_response()
        }
    };
    if target == source {
        return Json(json!({
            "path": source.display().to_string(),
            "settings_path": app.settings_dir.display().to_string(),
            "restart_required": false
        }))
        .into_response();
    }
    if target.starts_with(&source) || source.starts_with(&target) {
        return (
            StatusCode::BAD_REQUEST,
            "Choose a shared folder separate from the current Cases folder.",
        )
            .into_response();
    }
    if let Err(error) = write_storage_location(config, &target, Some(&source)) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "The shared folder is ready at {}, but LogLens could not save the selection: {error}",
                target.display(),
            ),
        )
            .into_response();
    }
    *app.previous_case_dir.write().unwrap() = Some(source);
    Json(json!({
        "path": target.display().to_string(),
        "settings_path": app.settings_dir.display().to_string(),
        "restart_required": true
    }))
    .into_response()
}

pub(crate) async fn get_playbook_storage(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({
        "path": app.playbook_dir.display().to_string(),
        "settings_path": app.settings_dir.display().to_string(),
        "configurable": app.playbook_storage_config.is_some()
    }))
}
pub(crate) async fn select_knowledge_folder(
    State(app): State<Shared>,
    Json(request): Json<StorageMoveRequest>,
) -> Response {
    select_shared_folder(
        &app.settings_dir,
        app.knowledge_storage_config.as_deref(),
        &app.knowledge_dir,
        "Knowledge Base",
        "knowledge-base.json",
        &request.path,
    )
}
pub(crate) async fn select_playbook_folder(
    State(app): State<Shared>,
    Json(request): Json<StorageMoveRequest>,
) -> Response {
    select_shared_folder(
        &app.settings_dir,
        app.playbook_storage_config.as_deref(),
        &app.playbook_dir,
        "Playbooks",
        PLAYBOOKS_FILE,
        &request.path,
    )
}
/// Records a shared folder to use after a restart. The current file is copied there unless the folder already has one.
fn select_shared_folder(
    settings_dir: &std::path::Path,
    config: Option<&std::path::Path>,
    current: &std::path::Path,
    name: &str,
    file: &str,
    requested: &str,
) -> Response {
    let Some(config) = config else {
        return (
            StatusCode::CONFLICT,
            format!("{name} storage is controlled by LOGLENS_DATA and cannot be changed."),
        )
            .into_response();
    };
    let requested = requested.trim();
    if requested.is_empty() || requested.len() > 32767 {
        return (StatusCode::BAD_REQUEST, "Choose a valid folder.").into_response();
    }
    let selected = match fs::canonicalize(requested) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("The selected folder must already exist and be accessible: {error}"),
            )
                .into_response()
        }
    };
    if !selected.is_dir() {
        return (StatusCode::BAD_REQUEST, "Choose a folder, not a file.").into_response();
    }
    let is_named_folder = selected
        .file_name()
        .and_then(|name| name.to_str())
        .map(|found| found.eq_ignore_ascii_case(name))
        .unwrap_or(false);
    let target = if is_named_folder {
        selected
    } else {
        selected.join(name)
    };
    if let Err(error) = fs::create_dir_all(&target) {
        return (
            StatusCode::BAD_REQUEST,
            format!("Could not create or access the shared {name} folder: {error}"),
        )
            .into_response();
    }
    let target = match fs::canonicalize(&target) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not resolve the shared {name} folder: {error}"),
            )
                .into_response()
        }
    };
    let source = match fs::canonicalize(current) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not resolve the current {name} folder: {error}"),
            )
                .into_response()
        }
    };
    if target == source {
        return Json(json!({
            "path": source.display().to_string(),
            "settings_path": settings_dir.display().to_string(),
            "restart_required": false
        }))
        .into_response();
    }
    let source_file = source.join(file);
    let target_file = target.join(file);
    if source_file.is_file() && !target_file.exists() {
        if let Err(error) = fs::copy(&source_file, &target_file) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not copy the existing {file}: {error}"),
            )
                .into_response();
        }
    }
    if let Err(error) = write_storage_location(config, &target, None) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "The shared folder is ready, but LogLens could not save the selection: {error}"
            ),
        )
            .into_response();
    }
    Json(json!({
        "path": target.display().to_string(),
        "settings_path": settings_dir.display().to_string(),
        "restart_required": true
    }))
    .into_response()
}

pub(crate) async fn merge_previous_cases(
    State(app): State<Shared>,
    Json(request): Json<StorageMergeRequest>,
) -> Response {
    let using_previous = request
        .path
        .as_ref()
        .map(|path| path.trim().is_empty())
        .unwrap_or(true);
    let source = match request
        .path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        Some(path) => PathBuf::from(path),
        _ => match app.previous_case_dir.read().unwrap().clone() {
            Some(path) => path,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    "No previous case folder is recorded. Choose a source folder.",
                )
                    .into_response()
            }
        },
    };
    match merge_case_folders(&source, &app.dir) {
        Ok((merged, already_present)) => {
            let loaded = load_all(&app.dir);
            let mut cases = app.cases.write().unwrap();
            for (id, case) in loaded {
                cases.entry(id).or_insert(case);
            }
            drop(cases);
            if using_previous {
                if let Some(config) = app.storage_config.as_ref() {
                    if let Err(error) = write_storage_location(config, &app.dir, None) {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Cases merged, but the merge reminder could not be cleared: {error}"),
                        )
                            .into_response();
                    }
                }
                *app.previous_case_dir.write().unwrap() = None;
            }
            Json(json!({"merged": merged, "already_present": already_present})).into_response()
        }
        Err(error) => {
            let status = if error.contains("already exists in the shared folder") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, error).into_response()
        }
    }
}

pub(crate) async fn put_intel_settings(
    State(app): State<Shared>,
    Json(update): Json<intel::SettingsUpdate>,
) -> Response {
    let mut settings = app.intel.write().unwrap();
    let mut next = settings.clone();
    if let Some(key) = update.virustotal_key {
        if key.len() > 4096 {
            return (StatusCode::BAD_REQUEST, "VirusTotal API key is too long").into_response();
        }
        next.virustotal_key = key.trim().to_string();
    }
    if let Some(key) = update.abuseipdb_key {
        if key.len() > 4096 {
            return (StatusCode::BAD_REQUEST, "AbuseIPDB API key is too long").into_response();
        }
        next.abuseipdb_key = key.trim().to_string();
    }
    if let Some(key) = update.otx_key {
        if key.len() > 4096 {
            return (StatusCode::BAD_REQUEST, "OTX API key is too long").into_response();
        }
        next.otx_key = key.trim().to_string();
    }
    match intel::save(&app.settings_dir, &next) {
        Ok(()) => {
            next.load_error = None;
            *settings = next;
            Json(intel::public_settings(&settings)).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct IntelCheckRequest {
    pub(crate) indicators: Vec<IntelIndicator>,
}

#[derive(Deserialize)]
pub(crate) struct IntelIndicator {
    pub(crate) kind: String,
    pub(crate) value: String,
}

pub(crate) async fn check_intel(
    State(app): State<Shared>,
    Json(request): Json<IntelCheckRequest>,
) -> Response {
    if request.indicators.is_empty() {
        return (StatusCode::BAD_REQUEST, "Select at least one indicator").into_response();
    }
    if request.indicators.len() > 25 {
        return (
            StatusCode::BAD_REQUEST,
            "Check no more than 25 indicators at a time",
        )
            .into_response();
    }
    if request
        .indicators
        .iter()
        .any(|ioc| ioc.value.len() > 2048 || ioc.kind.len() > 32)
    {
        return (StatusCode::BAD_REQUEST, "Indicator value is too long").into_response();
    }
    let settings = app.intel.read().unwrap().clone();
    if settings.virustotal_key.is_empty()
        && settings.abuseipdb_key.is_empty()
        && settings.otx_key.is_empty()
    {
        return (
            StatusCode::PRECONDITION_FAILED,
            "Configure at least one threat-intel API key first",
        )
            .into_response();
    }
    let indicators: Vec<(String, String)> = request
        .indicators
        .into_iter()
        .map(|ioc| (ioc.kind, ioc.value.trim().to_string()))
        .collect();
    Json(json!({"results": intel::check(&settings, &indicators).await})).into_response()
}
