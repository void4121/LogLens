//! Named log sets inside a case.
use crate::*;

pub(crate) async fn list_log_repositories(
    State(app): State<Shared>,
    Path(id): Path<String>,
) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    let cases = app.cases.read().unwrap();
    let Some(data) = cases.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(error) = &data.repository_load_error {
        return (StatusCode::INTERNAL_SERVER_ERROR, error.clone()).into_response();
    }
    Json(json!({"repositories": data.repositories})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct NewLogRepository {
    pub(crate) name: String,
}

pub(crate) async fn create_log_repository(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(request): Json<NewLogRepository>,
) -> Response {
    let name = request.name.trim();
    if name.is_empty() || name.len() > 80 {
        return (
            StatusCode::BAD_REQUEST,
            "Repository names must be between 1 and 80 characters.",
        )
            .into_response();
    }
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        return sync_failed(error);
    }
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(error) = &data.repository_load_error {
        return (StatusCode::INTERNAL_SERVER_ERROR, error.clone()).into_response();
    }
    if data.repositories.len() >= 100 {
        return (
            StatusCode::BAD_REQUEST,
            "A case cannot contain more than 100 log repositories.",
        )
            .into_response();
    }
    if data
        .repositories
        .iter()
        .any(|repository| repository.name.eq_ignore_ascii_case(name))
    {
        return (
            StatusCode::CONFLICT,
            "A log repository with that name already exists.",
        )
            .into_response();
    }

    let mut next_event_id = data.repository_next_event_id;
    if next_event_id == 0 {
        for repository in &data.repositories {
            match read_repository_events(&data.folder, &repository.id) {
                Ok(events) => {
                    next_event_id =
                        next_event_id.max(events.iter().map(|event| event.id).max().unwrap_or(0))
                }
                Err(error) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
                }
            }
        }
    }
    let repo_id = (0..100)
        .map(|attempt| format!("r{}{}", now(), attempt))
        .find(|candidate| {
            valid_log_repo_id(candidate)
                && !data
                    .repositories
                    .iter()
                    .any(|repository| repository.id == *candidate)
        });
    let Some(repo_id) = repo_id else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not allocate a unique log repository ID.",
        )
            .into_response();
    };
    let repository = LogRepository {
        id: repo_id,
        name: name.to_string(),
        description: String::new(),
        event_count: Some(0),
        has_logs: false,
    };
    let mut repositories = data.repositories.clone();
    repositories.push(repository.clone());
    if let Err(error) = save_log_repositories(&data.folder, &repositories, next_event_id) {
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    data.repositories = repositories;
    data.repository_next_event_id = next_event_id;
    let change = audit::Change::new("added", "log_sets", &repository.id, name);
    audit::record(&data.folder, vec![change]);
    Json(repository).into_response()
}

#[derive(Deserialize)]
pub(crate) struct SaveCurrentLogRepository {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) description: String,
}

pub(crate) fn save_current_log_repository(
    data: &mut CaseData,
    name: &str,
    description: &str,
) -> Result<LogRepository, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err("Repository names must be between 1 and 80 characters.".into());
    }
    if description.len() > 2_000 {
        return Err("Repository descriptions must be 2,000 characters or fewer.".into());
    }
    if data.repositories.len() >= 100 {
        return Err("A case cannot contain more than 100 log repositories.".into());
    }
    if data
        .repositories
        .iter()
        .any(|repository| repository.name.eq_ignore_ascii_case(name))
    {
        return Err("A log repository with that name already exists.".into());
    }

    let events = read_repository_events(&data.folder, "default")?;
    if events.is_empty() {
        return Err("There are no logs in the current working set to save.".into());
    }
    let mut next_event_id = data.repository_next_event_id;
    if next_event_id == 0 {
        next_event_id = data
            .repositories
            .iter()
            .map(|repository| read_repository_events(&data.folder, &repository.id))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .flatten()
            .map(|event| event.id)
            .max()
            .unwrap_or(0);
    }
    let repo_id = (0..100)
        .map(|attempt| format!("r{}{}", now(), attempt))
        .find(|candidate| {
            valid_log_repo_id(candidate)
                && !data
                    .repositories
                    .iter()
                    .any(|repository| repository.id == *candidate)
        })
        .ok_or_else(|| "Could not allocate a unique log repository ID.".to_string())?;
    let repository = LogRepository {
        id: repo_id,
        name: name.to_string(),
        description: description.trim().to_string(),
        event_count: Some(events.len()),
        has_logs: true,
    };
    let mut repositories = data.repositories.clone();
    let working = repositories
        .iter_mut()
        .find(|repository| repository.id == "default")
        .ok_or_else(|| "The new log set is missing.".to_string())?;
    working.name = "New log set".into();
    working.event_count = Some(0);
    working.has_logs = false;
    repositories.push(repository.clone());

    let mut case = data.case.clone();
    case.updated = now();
    let event_ids: HashSet<u64> = events.iter().map(|event| event.id).collect();
    for pin in &mut case.timeline {
        if pin.repo.is_empty() || pin.repo == "default" {
            if pin.ev.is_some_and(|event_id| event_ids.contains(&event_id)) {
                pin.repo = repository.id.clone();
            }
        }
    }
    for origin in case.log_origins() {
        if (origin.repo.is_empty() || origin.repo == "default")
            && origin.ev.is_some_and(|id| event_ids.contains(&id))
        {
            origin.repo = repository.id.clone();
        }
    }

    let result = (|| {
        save_repository_events(&data.folder, &repository.id, &events)?;
        save_repository_events(&data.folder, "default", &[])?;
        save_log_repositories(&data.folder, &repositories, next_event_id)?;
        let root = data
            .folder
            .parent()
            .ok_or_else(|| "The case folder has no parent directory.".to_string())?;
        let folder = save_case(root, Some(&data.folder), &case)?;
        Ok::<PathBuf, String>(folder)
    })();
    let folder = match result {
        Ok(folder) => folder,
        Err(error) => {
            let restore_events = save_repository_events(&data.folder, "default", &events);
            let restore_manifest = save_log_repositories(
                &data.folder,
                &data.repositories,
                data.repository_next_event_id,
            );
            let remove_new_repo =
                fs::remove_dir_all(data.folder.join("repositories").join(&repository.id))
                    .err()
                    .filter(|error| error.kind() != std::io::ErrorKind::NotFound);
            let recovery = [
                restore_events
                    .err()
                    .map(|error| format!(" Could not restore logs: {error}.")),
                restore_manifest
                    .err()
                    .map(|error| format!(" Could not restore repository metadata: {error}.")),
                remove_new_repo
                    .map(|error| format!(" Could not remove the incomplete repository: {error}.")),
            ]
            .into_iter()
            .flatten()
            .collect::<String>();
            return Err(format!("{error}.{recovery}"));
        }
    };

    data.case = case;
    data.folder = folder;
    data.repositories = repositories;
    data.repository_next_event_id = next_event_id;
    let change = audit::Change::new("added", "log_sets", &repository.id, name);
    audit::record(&data.folder, vec![change.count(events.len())]);
    if data.loaded_repo_id.as_deref() == Some("default") {
        data.events.clear();
    }
    data.event_count = if data
        .repositories
        .iter()
        .any(|repository| repository.event_count.is_none())
    {
        None
    } else {
        Some(
            data.repositories
                .iter()
                .filter_map(|repository| repository.event_count)
                .sum(),
        )
    };
    data.has_logs = data
        .repositories
        .iter()
        .any(|repository| repository.has_logs);
    Ok(repository)
}

pub(crate) async fn save_current_log_repository_handler(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(request): Json<SaveCurrentLogRepository>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        return sync_failed(error);
    }
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(error) = &data.repository_load_error {
        return (StatusCode::INTERNAL_SERVER_ERROR, error.clone()).into_response();
    }
    match save_current_log_repository(data, &request.name, &request.description) {
        Ok(repository) => Json(json!({
            "repository": repository,
            "case": data.case,
            "revision": sync::revision(&data.case),
        }))
        .into_response(),
        Err(error) => {
            let status = if error.starts_with("A log repository with that name") {
                StatusCode::CONFLICT
            } else if error.starts_with("Repository names must")
                || error.starts_with("Repository descriptions must")
                || error.starts_with("A case cannot contain")
                || error.starts_with("There are no logs")
            {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, error).into_response()
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct UpdateLogRepository {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) description: String,
}

pub(crate) fn update_log_repository(
    data: &mut CaseData,
    repo_id: &str,
    name: &str,
    description: &str,
) -> Result<LogRepository, String> {
    if repo_id == "default" {
        return Err("The new log set cannot be renamed.".into());
    }
    let name = name.trim();
    let description = description.trim();
    if name.is_empty() || name.len() > 80 {
        return Err("Repository names must be between 1 and 80 characters.".into());
    }
    if description.len() > 2_000 {
        return Err("Repository descriptions must be 2,000 characters or fewer.".into());
    }
    if data
        .repositories
        .iter()
        .any(|repository| repository.id != repo_id && repository.name.eq_ignore_ascii_case(name))
    {
        return Err("A log repository with that name already exists.".into());
    }
    let mut repositories = data.repositories.clone();
    let repository = repositories
        .iter_mut()
        .find(|repository| repository.id == repo_id)
        .ok_or_else(|| "Log repository not found.".to_string())?;
    repository.name = name.to_string();
    repository.description = description.to_string();
    let updated = repository.clone();
    let change = |field, before: &str, after: &str| {
        audit::Change::new("changed", "log_sets", repo_id, name).field(field, before, after)
    };
    let old = data.repositories.iter().find(|set| set.id == repo_id);
    let old = old.cloned().unwrap_or_else(|| updated.clone());
    let changes = [
        change("name", &old.name, name),
        change("description", &old.description, description),
    ];
    let changes = changes.into_iter().filter(|one| one.before != one.after);
    let changes = changes.collect();
    save_log_repositories(&data.folder, &repositories, data.repository_next_event_id)?;
    data.repositories = repositories;
    audit::record(&data.folder, changes);
    Ok(updated)
}

pub(crate) fn delete_log_repository(
    data: &mut CaseData,
    repo_id: &str,
) -> Result<(LogRepository, usize, Option<String>), String> {
    if repo_id == "default" {
        return Err("The new log set cannot be deleted.".into());
    }
    let root = data
        .folder
        .parent()
        .ok_or_else(|| "The case folder has no parent directory.".to_string())?;
    let mut repositories = data.repositories.clone();
    let position = repositories
        .iter()
        .position(|repository| repository.id == repo_id)
        .ok_or_else(|| "Log repository not found.".to_string())?;
    let removed = repositories.remove(position);
    let repository_root = data.folder.join("repositories");
    let repository_path = repository_root.join(repo_id);
    let staged_path = if repository_path.exists() {
        if !repository_path.is_dir() {
            return Err("The repository data path is not a directory.".into());
        }
        let staging = (0..100)
            .map(|attempt| repository_root.join(format!(".deleting-{repo_id}-{}{attempt}", now())))
            .find(|path| !path.exists())
            .ok_or_else(|| "Could not allocate a temporary repository path.".to_string())?;
        fs::rename(&repository_path, &staging)
            .map_err(|error| format!("Could not stage repository deletion: {error}"))?;
        Some(staging)
    } else {
        None
    };

    let mut case = data.case.clone();
    let mut unlinked_pins = 0;
    for pin in &mut case.timeline {
        if pin.repo == repo_id {
            pin.ev = None;
            pin.repo.clear();
            unlinked_pins += 1;
        }
    }
    for origin in case.log_origins().filter(|origin| origin.repo == repo_id) {
        origin.ev = None;
        origin.repo.clear();
    }
    case.updated = now();
    let persist = (|| {
        save_log_repositories(&data.folder, &repositories, data.repository_next_event_id)?;
        save_case(root, Some(&data.folder), &case)
    })();
    let folder = match persist {
        Ok(folder) => folder,
        Err(error) => {
            let restore_manifest = save_log_repositories(
                &data.folder,
                &data.repositories,
                data.repository_next_event_id,
            );
            let restore_data = staged_path.as_ref().map(|staging| {
                fs::rename(staging, &repository_path)
                    .map_err(|error| format!("Could not restore repository files: {error}"))
            });
            let recovery = [
                restore_manifest
                    .err()
                    .map(|error| format!(" Could not restore repository metadata: {error}.")),
                restore_data
                    .and_then(Result::err)
                    .map(|error| format!(" {error}.")),
            ]
            .into_iter()
            .flatten()
            .collect::<String>();
            return Err(format!("{error}.{recovery}"));
        }
    };

    data.case = case;
    data.folder = folder;
    data.repositories = repositories;
    let mut change = audit::Change::new("removed", "log_sets", repo_id, &removed.name);
    change.count = removed.event_count;
    audit::record(&data.folder, vec![change]);
    if data.loaded_repo_id.as_deref() == Some(repo_id) {
        data.events.clear();
        data.events_loaded = false;
        data.loaded_repo_id = None;
        data.next_id = 0;
    }
    data.event_count = if data
        .repositories
        .iter()
        .any(|repository| repository.event_count.is_none())
    {
        None
    } else {
        Some(
            data.repositories
                .iter()
                .filter_map(|repository| repository.event_count)
                .sum(),
        )
    };
    data.has_logs = data
        .repositories
        .iter()
        .any(|repository| repository.has_logs);
    let cleanup_warning = staged_path.and_then(|path| {
        fs::remove_dir_all(path)
            .err()
            .map(|error| format!("Repository removed from this case, but its files could not be fully deleted: {error}"))
    });
    Ok((removed, unlinked_pins, cleanup_warning))
}

pub(crate) async fn update_log_repository_handler(
    State(app): State<Shared>,
    Path((id, repo_id)): Path<(String, String)>,
    Json(request): Json<UpdateLogRepository>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        return sync_failed(error);
    }
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(error) = &data.repository_load_error {
        return (StatusCode::INTERNAL_SERVER_ERROR, error.clone()).into_response();
    }
    match update_log_repository(data, &repo_id, &request.name, &request.description) {
        Ok(repository) => Json(repository).into_response(),
        Err(error) => {
            let status = if error == "Log repository not found." {
                StatusCode::NOT_FOUND
            } else if error.starts_with("A log repository with that name") {
                StatusCode::CONFLICT
            } else if error.starts_with("Repository names must")
                || error.starts_with("Repository descriptions must")
                || error.starts_with("The new log set")
            {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, error).into_response()
        }
    }
}

pub(crate) async fn delete_log_repository_handler(
    State(app): State<Shared>,
    Path((id, repo_id)): Path<(String, String)>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
        return sync_failed(error);
    }
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(error) = &data.repository_load_error {
        return (StatusCode::INTERNAL_SERVER_ERROR, error.clone()).into_response();
    }
    match delete_log_repository(data, &repo_id) {
        Ok((repository, unlinked_pins, cleanup_warning)) => Json(json!({
            "repository": repository,
            "case": data.case,
            "revision": sync::revision(&data.case),
            "unlinked_pins": unlinked_pins,
            "cleanup_warning": cleanup_warning,
        }))
        .into_response(),
        Err(error) => {
            let status = if error == "Log repository not found." {
                StatusCode::NOT_FOUND
            } else if error.starts_with("The new log set") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, error).into_response()
        }
    }
}

#[cfg(test)]
mod log_repository_tests {
    use super::*;

    fn test_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "loglens-repositories-{label}-{}-{}",
            std::process::id(),
            now()
        ))
    }

    fn event(id: u64, source: &str) -> Event {
        Event {
            id,
            file: Arc::from("test.json"),
            source: Arc::from(source),
            log_type: Arc::from("Test"),
            ts: None,
            actor: String::new(),
            event: String::new(),
            ip: String::new(),
            summary: String::new(),
            fields: BTreeMap::new(),
            attack_techniques: Vec::new(),
        }
    }

    fn case_data(folder: &std::path::Path, repositories: Vec<LogRepository>) -> CaseData {
        CaseData {
            case: Case::default(),
            case_stamp: None,
            events: Vec::new(),
            events_loaded: false,
            events_stamp: None,
            loaded_repo_id: None,
            event_count: None,
            has_logs: true,
            next_id: 0,
            repositories,
            repository_next_event_id: 0,
            repository_load_error: None,
            folder: folder.to_path_buf(),
        }
    }

    fn ioc_from_log(ev: u64, repo: &str) -> Ioc {
        Ioc {
            kind: "ip".into(),
            value: format!("203.0.113.{ev}"),
            origin: Some(Origin {
                from: "logs".into(),
                name: "signins.csv".into(),
                ev: Some(ev),
                repo: repo.into(),
                ..Origin::default()
            }),
            ..Ioc::default()
        }
    }

    fn working_case(label: &str) -> (PathBuf, CaseData) {
        let root = test_dir(label);
        let mut case = Case {
            id: "case-1".into(),
            title: "Test case".into(),
            ..Case::default()
        };
        let folder = root.join(case_folder_name(&case));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("case.json"), serde_json::to_vec(&case).unwrap()).unwrap();
        let repositories = vec![LogRepository {
            id: "default".into(),
            name: "Default".into(),
            description: String::new(),
            event_count: Some(2),
            has_logs: true,
        }];
        save_log_repositories(&folder, &repositories, 12).unwrap();
        let events = vec![event(11, "source-a"), event(12, "source-b")];
        save_repository_events(&folder, "default", &events).unwrap();
        let mut data = case_data(&folder, repositories);
        data.repository_next_event_id = 12;
        data.event_count = Some(2);
        case.timeline = vec![
            Tl {
                id: "pin-1".into(),
                ev: Some(11),
                repo: "default".into(),
                ..Tl::default()
            },
            Tl {
                id: "pin-2".into(),
                ev: Some(99),
                repo: "default".into(),
                ..Tl::default()
            },
        ];
        case.iocs = vec![ioc_from_log(11, "default"), ioc_from_log(99, "default")];
        data.case = case;
        (root, data)
    }

    #[test]
    fn saving_current_logs_creates_named_repo_clears_working_set_and_moves_matching_pins() {
        let (root, mut data) = working_case("save-current");
        data.events = vec![event(11, "source-a"), event(12, "source-b")];
        data.events_loaded = true;
        data.loaded_repo_id = Some("default".into());

        let repository =
            save_current_log_repository(&mut data, "Endpoint logs", "Endpoint security events")
                .unwrap();

        assert_eq!(repository.name, "Endpoint logs");
        assert_eq!(repository.description, "Endpoint security events");
        assert_eq!(repository.event_count, Some(2));
        assert_eq!(
            read_repository_events(&data.folder, &repository.id)
                .unwrap()
                .iter()
                .map(|event| event.id)
                .collect::<Vec<_>>(),
            vec![11, 12]
        );
        assert!(read_repository_events(&data.folder, "default")
            .unwrap()
            .is_empty());
        assert_eq!(data.repositories[0].name, "New log set");
        assert_eq!(data.repositories[0].event_count, Some(0));
        assert_eq!(data.case.timeline[0].repo, repository.id);
        assert_eq!(data.case.timeline[1].repo, "default");
        let origin = |index: usize| data.case.iocs[index].origin.as_ref().unwrap();
        assert_eq!(origin(0).repo, repository.id);
        assert_eq!(origin(1).repo, "default");
        assert!(data.events.is_empty());
        assert_eq!(data.event_count, Some(2));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saving_current_logs_restores_working_set_when_case_save_fails() {
        let (root, mut data) = working_case("save-current-rollback");
        let case_path = data.folder.join("case.json");
        fs::remove_file(&case_path).unwrap();
        fs::create_dir(&case_path).unwrap();

        let error = match save_current_log_repository(&mut data, "Endpoint logs", "") {
            Ok(_) => panic!("saving should fail when case.json is a directory"),
            Err(error) => error,
        };

        assert!(error.contains("Could not save case"));
        assert_eq!(
            read_repository_events(&data.folder, "default")
                .unwrap()
                .iter()
                .map(|event| event.id)
                .collect::<Vec<_>>(),
            vec![11, 12]
        );
        assert_eq!(data.repositories.len(), 1);
        assert_eq!(data.case.timeline[0].repo, "default");
        assert_eq!(
            fs::read(data.folder.join("repositories.json")).unwrap(),
            serde_json::to_vec_pretty(&LogRepositoriesFile {
                repositories: data.repositories.clone(),
                next_event_id: data.repository_next_event_id,
            })
            .unwrap()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repository_details_update_without_loading_event_files() {
        let (root, mut data) = working_case("repository-details");
        let repository = LogRepository {
            id: "r-details".into(),
            name: "Old name".into(),
            description: String::new(),
            event_count: Some(5),
            has_logs: true,
        };
        data.repositories.push(repository);
        save_log_repositories(&data.folder, &data.repositories, 12).unwrap();
        let event_path = repository_event_path(&data.folder, "r-details").unwrap();
        fs::create_dir_all(event_path.parent().unwrap()).unwrap();
        fs::write(&event_path, b"not valid event data").unwrap();

        let updated = update_log_repository(
            &mut data,
            "r-details",
            "Google Workspace",
            "Admin audit exports",
        )
        .unwrap();

        assert_eq!(updated.name, "Google Workspace");
        assert_eq!(updated.description, "Admin audit exports");
        assert_eq!(updated.event_count, Some(5));
        assert_eq!(fs::read(event_path).unwrap(), b"not valid event data");
        assert!(!data.events_loaded);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deleting_repository_preserves_timeline_entries_and_unlinks_its_event_refs() {
        let (root, mut data) = working_case("repository-delete");
        data.repositories.push(LogRepository {
            id: "r-delete".into(),
            name: "Obsolete export".into(),
            description: "Old source data".into(),
            event_count: Some(1),
            has_logs: true,
        });
        data.event_count = Some(3);
        data.case.timeline.push(Tl {
            id: "pin-delete".into(),
            title: "Pinned event".into(),
            ev: Some(13),
            repo: "r-delete".into(),
            ..Tl::default()
        });
        data.case.iocs.push(ioc_from_log(13, "r-delete"));
        save_log_repositories(&data.folder, &data.repositories, 13).unwrap();
        let event_path = repository_event_path(&data.folder, "r-delete").unwrap();
        fs::create_dir_all(event_path.parent().unwrap()).unwrap();
        fs::write(&event_path, b"not valid event data").unwrap();

        let (deleted, unlinked, warning) = delete_log_repository(&mut data, "r-delete").unwrap();

        assert_eq!(deleted.name, "Obsolete export");
        assert_eq!(unlinked, 1);
        assert!(warning.is_none());
        assert_eq!(data.repositories.len(), 1);
        assert_eq!(data.event_count, Some(2));
        assert_eq!(data.case.timeline.last().unwrap().id, "pin-delete");
        assert_eq!(data.case.timeline.last().unwrap().ev, None);
        assert!(data.case.timeline.last().unwrap().repo.is_empty());
        let origin = data.case.iocs.last().unwrap().origin.as_ref().unwrap();
        assert_eq!((origin.ev, origin.repo.as_str()), (None, ""));
        assert_eq!(origin.name, "signins.csv");
        assert!(!event_path.parent().unwrap().exists());
        assert!(delete_log_repository(&mut data, "default").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_case_logs_migrate_to_default_repository() {
        let folder = test_dir("legacy");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("case.json"), br#"{"id":"case-1"}"#).unwrap();
        let events = vec![event(11, "legacy-source")];
        fs::write(
            folder.join("events.json"),
            serde_json::to_vec(&events).unwrap(),
        )
        .unwrap();

        let index = load_log_repositories(&folder).unwrap();
        assert_eq!(index.repositories.len(), 1);
        assert_eq!(index.repositories[0].id, "default");
        assert_eq!(index.repositories[0].event_count, None);

        let mut cases = HashMap::from([("case-1".into(), case_data(&folder, index.repositories))]);
        let loaded = ensure_repository_events_loaded(&mut cases, "case-1", "default").unwrap();
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.events[0].id, 11);
        assert_eq!(loaded.repository_next_event_id, 11);
        assert!(folder.join("repositories.json").exists());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn logs_added_by_another_copy_are_reloaded_and_not_overwritten() {
        let root = test_dir("two-copies");
        let case = Case {
            id: "case-1".into(),
            title: "Shared".into(),
            ..Case::default()
        };
        fs::create_dir_all(&root).unwrap();
        let folder = save_case(&root, None, &case).unwrap();
        save_repository_events(&folder, "default", &[event(1, "mine")]).unwrap();
        let mut cases = HashMap::new();
        sync::sync_all(&root, &mut cases);
        let loaded = ensure_case_events_loaded(&mut cases, "case-1").unwrap();
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.repository_next_event_id, 1);

        // Another copy imports a file and advances the shared event counter.
        let index = load_log_repositories(&folder).unwrap();
        save_repository_events(&folder, "default", &[event(1, "mine"), event(2, "theirs")])
            .unwrap();
        save_log_repositories(&folder, &index.repositories, 2).unwrap();

        let loaded = ensure_case_events_loaded(&mut cases, "case-1").unwrap();
        assert_eq!(loaded.events.len(), 2);
        assert_eq!(loaded.repository_next_event_id, 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn search_covers_saved_log_sets_and_reports_unreadable_ones() {
        let (root, mut data) = working_case("search-sets");
        let mut hit = event(50, "saved");
        hit.fields
            .insert("path".into(), "C:\\Temp\\Payload.exe".into());
        data.repositories.push(LogRepository {
            id: "r-saved".into(),
            name: "Firewall".into(),
            description: String::new(),
            event_count: Some(1),
            has_logs: true,
        });
        save_repository_events(&data.folder, "r-saved", &[hit]).unwrap();
        for query in ["payload", "temp\\payload"] {
            let hits = search_log_sets(&data, query);
            assert_eq!(hits.len(), 1, "{query}");
            assert_eq!(hits[0]["repo"], "r-saved");
        }
        assert!(search_log_sets(&data, "absent").is_empty());
        fs::write(
            repository_event_path(&data.folder, "r-saved").unwrap(),
            b"[{\"payload\"",
        )
        .unwrap();
        assert_eq!(search_log_sets(&data, "payload")[0]["k"], "warning");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn switching_repositories_isolates_events_and_keeps_case_wide_ids() {
        let folder = test_dir("switching");
        let repositories = vec![
            LogRepository {
                id: "default".into(),
                name: "Default".into(),
                description: String::new(),
                event_count: None,
                has_logs: true,
            },
            LogRepository {
                id: "r-one".into(),
                name: "Second".into(),
                description: String::new(),
                event_count: None,
                has_logs: true,
            },
        ];
        save_repository_events(&folder, "default", &[event(4, "first")]).unwrap();
        fs::write(folder.join("case.json"), br#"{"id":"case-1"}"#).unwrap();
        save_repository_events(&folder, "r-one", &[event(9, "second")]).unwrap();
        save_log_repositories(&folder, &repositories, 9).unwrap();
        let mut cases = HashMap::from([("case-1".into(), case_data(&folder, repositories))]);

        let default = ensure_repository_events_loaded(&mut cases, "case-1", "default").unwrap();
        assert_eq!(default.events[0].source.as_ref(), "first");
        let second = ensure_repository_events_loaded(&mut cases, "case-1", "r-one").unwrap();
        assert_eq!(second.events[0].source.as_ref(), "second");
        assert_eq!(second.repository_next_event_id, 9);
        let default = ensure_repository_events_loaded(&mut cases, "case-1", "default").unwrap();
        assert_eq!(default.events[0].id, 4);
        assert_eq!(
            repository_event_path(&folder, "../outside").unwrap_err(),
            "Invalid log repository ID."
        );
        fs::remove_dir_all(folder).unwrap();
    }
}
