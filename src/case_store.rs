//! Reading and writing case folders, log set indexes and event files.
use crate::*;

pub(crate) fn valid_case_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub(crate) fn case_folder_name(case: &Case) -> String {
    let mut slug = String::new();
    let mut separator = false;
    for character in case.title.trim().chars() {
        if character.is_alphanumeric() {
            if separator && !slug.is_empty() {
                slug.push('-');
            }
            separator = false;
            slug.push(character);
        } else {
            separator = true;
        }
    }
    let slug: String = slug.chars().take(80).collect();
    let slug = if slug.is_empty() {
        "Untitled-Case"
    } else {
        &slug
    };
    format!("{slug} - {}", case.id)
}

/// Saves a case and records what changed in it.
pub(crate) fn save_case(
    root: &std::path::Path,
    current_folder: Option<&std::path::Path>,
    case: &Case,
) -> Result<PathBuf, String> {
    save_case_as(root, current_folder, case, audit::Record::Changes)
}
pub(crate) fn save_case_as(
    root: &std::path::Path,
    current_folder: Option<&std::path::Path>,
    case: &Case,
    record: audit::Record,
) -> Result<PathBuf, String> {
    if !valid_case_id(&case.id) {
        return Err("Case has an invalid ID; it was not saved.".into());
    }
    let bytes = serde_json::to_vec_pretty(case)
        .map_err(|error| format!("Could not encode case '{}': {error}", case.title))?;
    let target = root.join(case_folder_name(case));
    let before = current_folder.and_then(audit::saved);
    let (folder, moved_from, created_new) = match current_folder {
        Some(current) if current != target => {
            if target.exists() {
                return Err(format!(
                    "Could not rename case folder to '{}': that folder already exists.",
                    target.display()
                ));
            }
            fs::rename(current, &target).map_err(|error| {
                format!(
                    "Could not rename case folder '{}' to '{}': {error}",
                    current.display(),
                    target.display()
                )
            })?;
            (target, Some(current.to_path_buf()), false)
        }
        Some(current) => (current.to_path_buf(), None, false),
        None => {
            fs::create_dir(&target).map_err(|error| {
                format!(
                    "Could not create case folder '{}': {error}",
                    target.display()
                )
            })?;
            (target, None, true)
        }
    };
    if let Err(error) = sync::write_atomic(&folder.join("case.json"), |file| file.write_all(&bytes))
    {
        let recovery = if let Some(previous) = moved_from {
            fs::rename(&folder, &previous)
                .err()
                .map(|recovery| {
                    format!(
                        " Could not restore the folder to '{}': {recovery}.",
                        previous.display()
                    )
                })
                .unwrap_or_default()
        } else if created_new {
            fs::remove_dir_all(&folder)
                .err()
                .map(|cleanup| format!(" Could not remove new folder: {cleanup}."))
                .unwrap_or_default()
        } else {
            String::new()
        };
        return Err(format!(
            "Could not save case '{}': {error}.{recovery}",
            case.title
        ));
    }
    audit::record_save(&folder, before, case, current_folder.is_none(), record);
    Ok(folder)
}

pub(crate) fn valid_log_repo_id(id: &str) -> bool {
    id == "default"
        || (id.len() <= 64
            && id.starts_with('r')
            && id[1..]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
}

pub(crate) fn repository_event_path(
    folder: &std::path::Path,
    repo_id: &str,
) -> Result<PathBuf, String> {
    if !valid_log_repo_id(repo_id) {
        return Err("Invalid log repository ID.".into());
    }
    if repo_id == "default" {
        Ok(folder.join("events.json"))
    } else {
        Ok(folder
            .join("repositories")
            .join(repo_id)
            .join("events.json"))
    }
}

pub(crate) fn save_repository_events(
    folder: &std::path::Path,
    repo_id: &str,
    events: &[Event],
) -> Result<(), String> {
    let path = repository_event_path(folder, repo_id)?;
    let repo_folder = path.parent().expect("repository event path has a parent");
    fs::create_dir_all(repo_folder).map_err(|error| {
        format!(
            "Could not create log repository folder '{}': {error}",
            repo_folder.display()
        )
    })?;
    sync::write_atomic(&path, |file| Ok(serde_json::to_writer(file, events)?))
        .map_err(|error| format!("Could not save log repository events: {error}"))
}

pub(crate) fn load_log_repositories(
    folder: &std::path::Path,
) -> Result<LogRepositoriesFile, String> {
    let manifest = folder.join("repositories.json");
    let mut repositories = if manifest.exists() {
        let bytes = fs::read(&manifest)
            .map_err(|error| format!("Could not read log repositories: {error}"))?;
        serde_json::from_slice::<LogRepositoriesFile>(&bytes)
            .map_err(|error| format!("Could not parse log repositories: {error}"))?
    } else {
        let has_logs = fs::metadata(folder.join("events.json"))
            .map(|metadata| metadata.len() > 2)
            .unwrap_or(false);
        LogRepositoriesFile {
            repositories: vec![LogRepository {
                id: "default".into(),
                name: "Default".into(),
                description: String::new(),
                event_count: if has_logs { None } else { Some(0) },
                has_logs,
            }],
            next_event_id: 0,
        }
    };
    let mut seen = std::collections::HashSet::new();
    if repositories.repositories.len() > 100 {
        return Err("A case cannot contain more than 100 log repositories.".into());
    }
    for repository in &mut repositories.repositories {
        repository.name = repository.name.trim().to_string();
        repository.description = repository.description.trim().to_string();
        if !valid_log_repo_id(&repository.id)
            || repository.name.is_empty()
            || repository.name.len() > 80
            || repository.description.len() > 2_000
            || !seen.insert(repository.id.clone())
        {
            return Err("The case contains invalid or duplicate log repository metadata.".into());
        }
    }
    if !seen.contains("default") {
        repositories.repositories.insert(
            0,
            LogRepository {
                id: "default".into(),
                name: "Default".into(),
                description: String::new(),
                event_count: Some(0),
                has_logs: false,
            },
        );
    }
    Ok(repositories)
}

pub(crate) fn save_log_repositories(
    folder: &std::path::Path,
    repositories: &[LogRepository],
    next_event_id: u64,
) -> Result<(), String> {
    let manifest = LogRepositoriesFile {
        repositories: repositories.to_vec(),
        next_event_id,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| format!("Could not encode log repositories: {error}"))?;
    sync::write_atomic(&folder.join("repositories.json"), |file| {
        file.write_all(&bytes)
    })
    .map_err(|error| format!("Could not save log repositories: {error}"))
}

pub(crate) fn read_repository_events(
    folder: &std::path::Path,
    repo_id: &str,
) -> Result<Vec<Event>, String> {
    let path = repository_event_path(folder, repo_id)?;
    match fs::File::open(&path) {
        Ok(file) => serde_json::from_reader(std::io::BufReader::new(file))
            .map_err(|error| format!("Could not load log repository '{}': {error}", repo_id)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!(
            "Could not open log repository '{}': {error}",
            repo_id
        )),
    }
}

pub(crate) fn load_all(dir: &PathBuf) -> HashMap<String, CaseData> {
    let mut m = HashMap::new();
    for ent in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let Ok(raw) = fs::read(p.join("case.json")) else {
            continue;
        };
        let Ok(case) = serde_json::from_slice::<Case>(&raw) else {
            eprintln!("skipping unreadable {}", p.display());
            continue;
        };
        if !valid_case_id(&case.id) {
            eprintln!("skipping case with invalid ID in {}", p.display());
            continue;
        }
        let folder_name = case_folder_name(&case);
        let target = dir.join(folder_name);
        let folder = if p == target || target.exists() {
            p
        } else {
            match fs::rename(&p, &target) {
                Ok(()) => target,
                Err(error) => {
                    eprintln!(
                        "could not rename case folder '{}' to '{}': {error}",
                        p.display(),
                        target.display()
                    );
                    p
                }
            }
        };
        let stamp = sync::file_stamp(&folder.join("case.json"));
        m.insert(case.id.clone(), sync::load_case_data(folder, case, stamp));
    }
    m
}

pub(crate) fn evict_case_event_cache(cases: &mut HashMap<String, CaseData>, keep_id: Option<&str>) {
    for (case_id, case) in cases.iter_mut() {
        if Some(case_id.as_str()) != keep_id && case.events_loaded {
            case.events = Vec::new();
            case.events_loaded = false;
            case.loaded_repo_id = None;
            case.next_id = 0;
        }
    }
}

pub(crate) fn ensure_case_events_loaded<'a>(
    cases: &'a mut HashMap<String, CaseData>,
    id: &str,
) -> Result<&'a mut CaseData, String> {
    ensure_repository_events_loaded(cases, id, "default")
}

pub(crate) fn ensure_repository_events_loaded<'a>(
    cases: &'a mut HashMap<String, CaseData>,
    id: &str,
    repo_id: &str,
) -> Result<&'a mut CaseData, String> {
    let Some(root) = cases
        .get(id)
        .and_then(|data| data.folder.parent())
        .map(PathBuf::from)
    else {
        return Err("Case not found".into());
    };
    sync::sync_case(&root, cases, id)?;
    let Some(target) = cases.get(id) else {
        return Err("Case not found".into());
    };
    if let Some(error) = &target.repository_load_error {
        return Err(error.clone());
    }
    if !target
        .repositories
        .iter()
        .any(|repository| repository.id == repo_id)
    {
        return Err("Log repository not found".into());
    }
    let stamp = sync::file_stamp(&repository_event_path(&target.folder, repo_id)?);
    if !target.events_loaded
        || target.loaded_repo_id.as_deref() != Some(repo_id)
        || target.events_stamp != stamp
    {
        evict_case_event_cache(cases, Some(id));
        let target = cases.get_mut(id).expect("case checked above");
        target.events.clear();
        target.events_loaded = false;
        target.loaded_repo_id = None;
        let mut events = read_repository_events(&target.folder, repo_id)?;
        parse::intern_event_strings(&mut events);
        let previous_index = (target.repositories.clone(), target.repository_next_event_id);
        let maximum_id = events.iter().map(|event| event.id).max().unwrap_or(0);
        target.repository_next_event_id = target.repository_next_event_id.max(maximum_id);
        target.next_id = target.repository_next_event_id;
        if let Some(repository) = target
            .repositories
            .iter_mut()
            .find(|repository| repository.id == repo_id)
        {
            repository.event_count = Some(events.len());
            repository.has_logs = !events.is_empty();
        }
        target.event_count = if target
            .repositories
            .iter()
            .any(|repository| repository.event_count.is_none())
        {
            None
        } else {
            Some(
                target
                    .repositories
                    .iter()
                    .filter_map(|repository| repository.event_count)
                    .sum(),
            )
        };
        target.has_logs = target
            .repositories
            .iter()
            .any(|repository| repository.has_logs);
        // Only write when something changed, so that viewing logs never causes a sync conflict.
        if previous_index != (target.repositories.clone(), target.repository_next_event_id) {
            save_log_repositories(
                &target.folder,
                &target.repositories,
                target.repository_next_event_id,
            )?;
        }
        target.events = events;
        target.events_loaded = true;
        target.events_stamp = stamp;
        target.loaded_repo_id = Some(repo_id.to_string());
    }
    Ok(cases.get_mut(id).expect("case checked above"))
}

/// Another copy may have changed the case, so a caller must see this before it can act on it.
pub(crate) fn sync_failed(error: String) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, error).into_response()
}

/// Brings one case up to date before a handler reads it. Returns the error response, if any.
pub(crate) fn refresh_case(app: &App, id: &str) -> Option<Response> {
    let mut cases = app.cases.write().unwrap();
    sync::sync_case(&app.dir, &mut cases, id)
        .err()
        .map(sync_failed)
}

pub(crate) fn mark_events_saved(data: &mut CaseData, repo_id: &str) {
    data.events_stamp = repository_event_path(&data.folder, repo_id)
        .ok()
        .and_then(|path| sync::file_stamp(&path));
}
