//! Exporting and importing whole cases as ZIP packages.
use crate::*;

/// Slow for large evidence, so it runs off the async threads and only holds the case list while
/// it copies the case.
pub(crate) fn case_package_bytes(app: &App, id: &str) -> Result<Vec<u8>, String> {
    let mut cases = app.cases.write().unwrap();
    ensure_case_events_loaded(&mut cases, id)?;
    let data = cases.get(id).expect("case checked above");
    let case = data.case.clone();
    let folder = data.folder.clone();
    let restore_repo_id = data
        .loaded_repo_id
        .clone()
        .unwrap_or_else(|| "default".into());
    let repository_ids = data
        .repositories
        .iter()
        .map(|repository| repository.id.clone())
        .collect::<Vec<_>>();
    let mut events = Vec::new();
    let mut repository_events = HashMap::new();
    for repo_id in repository_ids {
        let data = ensure_repository_events_loaded(&mut cases, id, &repo_id)?;
        if repo_id == "default" {
            events = data.events.clone();
        } else {
            repository_events.insert(repo_id, data.events.clone());
        }
    }
    ensure_repository_events_loaded(&mut cases, id, &restore_repo_id)?;
    let data = cases.get(id).expect("case checked above");
    let repositories = data.repositories.clone();
    let repository_next_event_id = data.repository_next_event_id;
    drop(cases);
    let package = CasePackage {
        format: CASE_PACKAGE_FORMAT.into(),
        version: CASE_PACKAGE_VERSION,
        case,
        events,
        repositories,
        repository_events,
        repository_next_event_id,
        history: audit::read(&folder).0,
    };
    let manifest =
        serde_json::to_vec(&package).map_err(|error| format!("Could not encode case: {error}"))?;
    if manifest.len() > MAX_CASE_PACKAGE_BYTES {
        return Err("Case data is too large to export as a package.".into());
    }

    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    archive
        .start_file("manifest.json", SimpleFileOptions::default())
        .map_err(|error| format!("Could not create case package: {error}"))?;
    archive
        .write_all(&manifest)
        .map_err(|error| format!("Could not write case package: {error}"))?;

    let evidence_dir = folder.join("evidence");
    let mut total_size = manifest.len();
    for (index, evidence) in package.case.evidence.iter().enumerate() {
        if evidence.id.is_empty()
            || evidence.id.len() > 128
            || !evidence
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err("Case contains an invalid evidence identifier.".into());
        }
        let bytes = fs::read(evidence_dir.join(&evidence.id)).map_err(|_| {
            format!(
                "Could not read evidence file '{}' for export.",
                evidence.name
            )
        })?;
        if bytes.len() as u64 != evidence.size
            || format!("{:x}", Sha256::digest(&bytes)) != evidence.sha256
        {
            return Err(format!(
                "Evidence file '{}' no longer matches its recorded size or hash.",
                evidence.name
            ));
        }
        total_size = total_size
            .checked_add(bytes.len())
            .filter(|size| *size <= MAX_CASE_PACKAGE_BYTES)
            .ok_or_else(|| "Case package exceeds the 1 GiB size limit.".to_string())?;
        archive
            .start_file(
                format!("evidence/{index}.bin"),
                SimpleFileOptions::default(),
            )
            .map_err(|error| format!("Could not add evidence to package: {error}"))?;
        archive
            .write_all(&bytes)
            .map_err(|error| format!("Could not write evidence to package: {error}"))?;
    }
    let bytes = archive
        .finish()
        .map(|writer| writer.into_inner())
        .map_err(|error| format!("Could not finish case package: {error}"))?;
    if bytes.len() > MAX_CASE_PACKAGE_BYTES {
        return Err("Case package exceeds the 1 GiB size limit.".into());
    }
    Ok(bytes)
}

/// A manifest is held in memory, so one that expands far more than real case data is refused.
const LARGE_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_EXPANSION: u64 = 200;

/// Reads and checks a package. Evidence is hashed as it streams past and never held in memory;
/// `save_package_evidence` writes it out once the whole package has passed.
pub(crate) fn read_case_package(bytes: &[u8]) -> Result<CasePackage, String> {
    if bytes.len() > MAX_CASE_PACKAGE_BYTES {
        return Err("Case packages are limited to 1 GiB.".into());
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| format!("Could not open case package: {error}"))?;
    let manifest_bytes = {
        let file = archive
            .by_name("manifest.json")
            .map_err(|_| "Case package is missing manifest.json".to_string())?;
        if file.size() > MAX_CASE_PACKAGE_BYTES as u64 {
            return Err("Case package manifest exceeds the 1 GiB size limit.".into());
        }
        if file.size() > LARGE_MANIFEST_BYTES
            && file.size() / file.compressed_size().max(1) > MAX_MANIFEST_EXPANSION
        {
            return Err("Case package manifest expands to a suspicious size.".into());
        }
        // The declared size can be false, so reading stops just past it.
        let declared = file.size();
        let mut manifest = Vec::new();
        file.take(declared + 1)
            .read_to_end(&mut manifest)
            .map_err(|error| format!("Could not read case package manifest: {error}"))?;
        if manifest.len() as u64 != declared {
            return Err("Case package manifest has an unexpected size.".into());
        }
        manifest
    };
    let mut package: CasePackage = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("Invalid case package manifest: {error}"))?;
    if package.format != CASE_PACKAGE_FORMAT
        || !(1..=CASE_PACKAGE_VERSION).contains(&package.version)
    {
        return Err("Unsupported LogLens case package format or version.".into());
    }
    if package.version == 1 {
        let has_logs = !package.events.is_empty();
        package.repository_next_event_id = package
            .events
            .iter()
            .map(|event| event.id)
            .max()
            .unwrap_or(0);
        package.repositories = vec![LogRepository {
            id: "default".into(),
            name: "Default".into(),
            description: String::new(),
            event_count: Some(package.events.len()),
            has_logs,
        }];
        package.version = CASE_PACKAGE_VERSION;
    }
    if !package
        .case
        .links
        .iter()
        .all(|link| valid_case_id(&link.id))
    {
        return Err("Case package contains an invalid linked case ID.".into());
    }
    let mut repo_ids = HashSet::new();
    if package.repositories.is_empty() || package.repositories.len() > 100 {
        return Err("Case package has an invalid number of log repositories.".into());
    }
    for repository in &mut package.repositories {
        repository.name = repository.name.trim().to_string();
        if !valid_log_repo_id(&repository.id)
            || repository.name.is_empty()
            || repository.name.len() > 80
            || !repo_ids.insert(repository.id.clone())
        {
            return Err(
                "Case package contains invalid or duplicate log repository metadata.".into(),
            );
        }
        let events = if repository.id == "default" {
            &package.events
        } else {
            package
                .repository_events
                .get(&repository.id)
                .ok_or_else(|| {
                    format!(
                        "Case package is missing logs for repository '{}'.",
                        repository.name
                    )
                })?
        };
        repository.event_count = Some(events.len());
        repository.has_logs = !events.is_empty();
    }
    if !repo_ids.contains("default")
        || package
            .repository_events
            .keys()
            .any(|repo_id| repo_id == "default" || !repo_ids.contains(repo_id))
    {
        return Err("Case package contains logs for an unknown repository.".into());
    }
    let mut event_ids = HashSet::new();
    for event in package
        .events
        .iter()
        .chain(package.repository_events.values().flatten())
    {
        if !event_ids.insert(event.id) {
            return Err("Case package contains duplicate event IDs across repositories.".into());
        }
        package.repository_next_event_id = package.repository_next_event_id.max(event.id);
    }

    let mut total_size = manifest_bytes.len();
    for (index, evidence) in package.case.evidence.iter_mut().enumerate() {
        if evidence.size > MAX_CASE_PACKAGE_BYTES as u64 {
            return Err(format!(
                "Evidence file '{}' exceeds the package size limit.",
                evidence.name
            ));
        }
        let name = format!("evidence/{index}.bin");
        let file = archive
            .by_name(&name)
            .map_err(|_| format!("Case package is missing evidence file '{}'.", evidence.name))?;
        if file.size() != evidence.size {
            return Err(format!(
                "Evidence file '{}' has an unexpected size.",
                evidence.name
            ));
        }
        total_size = total_size
            .checked_add(evidence.size as usize)
            .filter(|size| *size <= MAX_CASE_PACKAGE_BYTES)
            .ok_or_else(|| "Case package exceeds the 1 GiB uncompressed size limit.".to_string())?;
        let mut hasher = Sha256::new();
        let read =
            std::io::copy(&mut file.take(evidence.size + 1), &mut hasher).map_err(|error| {
                format!("Could not read evidence file '{}': {error}", evidence.name)
            })?;
        if read != evidence.size {
            return Err(format!(
                "Evidence file '{}' has an unexpected size.",
                evidence.name
            ));
        }
        let hash = format!("{:x}", hasher.finalize());
        if !evidence.sha256.is_empty() && hash != evidence.sha256 {
            return Err(format!(
                "Evidence file '{}' failed its SHA-256 integrity check.",
                evidence.name
            ));
        }
        evidence.sha256 = hash;
    }
    Ok(package)
}

/// Keeps the evidence IDs of an imported case, because report reviews cover them: new IDs would mark the
/// evidence as changed since review. IDs become file names, so if any is a duplicate or is not in the form
/// LogLens gives them ("e" and digits), all of them are replaced.
fn replace_unsafe_evidence_ids(evidence: &mut [Evidence]) {
    let mut seen = HashSet::new();
    let safe = evidence.iter().all(|item| {
        let digits = item.id.strip_prefix('e').unwrap_or_default();
        (1..=64).contains(&digits.len())
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && seen.insert(item.id.as_str())
    });
    if safe {
        return;
    }
    let time = now();
    for (index, item) in evidence.iter_mut().enumerate() {
        item.id = format!("e{time}{index}");
    }
}

/// Writes the evidence of a package that `read_case_package` accepted.
fn save_package_evidence(
    bytes: &[u8],
    evidence: &[Evidence],
    folder: &std::path::Path,
) -> Result<(), String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| format!("Could not open case package: {error}"))?;
    for (index, item) in evidence.iter().enumerate() {
        let failed = |error: String| format!("Could not save evidence '{}': {error}", item.name);
        let file = archive
            .by_name(&format!("evidence/{index}.bin"))
            .map_err(|error| failed(error.to_string()))?;
        let mut target =
            fs::File::create(folder.join(&item.id)).map_err(|error| failed(error.to_string()))?;
        std::io::copy(&mut file.take(item.size), &mut target)
            .map_err(|error| failed(error.to_string()))?;
    }
    Ok(())
}

pub(crate) async fn export_case_package(
    State(app): State<Shared>,
    Path(id): Path<String>,
) -> Response {
    let packaged = tokio::task::spawn_blocking(move || case_package_bytes(&app, &id))
        .await
        .unwrap_or_else(|_| Err("Could not create the case package.".into()));
    match packaged {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/zip"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"LogLens_case.zip\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(error) if error == "Case not found" => StatusCode::NOT_FOUND.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

pub(crate) async fn import_case_package(
    State(app): State<Shared>,
    mut multipart: Multipart,
) -> Response {
    let mut package_bytes = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("Could not read upload: {error}"),
                )
                    .into_response()
            }
        };
        let is_package = field.name() == Some("package") || field.file_name().is_some();
        if is_package {
            let mut field = field;
            let mut bytes = Vec::new();
            loop {
                match field.chunk().await {
                    Ok(Some(chunk)) => {
                        let Some(next_size) = bytes.len().checked_add(chunk.len()) else {
                            return (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "Case packages are limited to 1 GiB.",
                            )
                                .into_response();
                        };
                        if next_size > MAX_CASE_PACKAGE_BYTES {
                            return (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "Case packages are limited to 1 GiB.",
                            )
                                .into_response();
                        }
                        bytes.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(error) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            format!("Could not read upload: {error}"),
                        )
                            .into_response()
                    }
                }
            }
            package_bytes = Some(bytes);
            break;
        }
    }
    let Some(package_bytes) = package_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            "Upload a LogLens case package (.zip).",
        )
            .into_response();
    };
    {
        let mut cases = app.cases.write().unwrap();
        evict_case_event_cache(&mut cases, None);
    }
    let mut package = match read_case_package(&package_bytes) {
        Ok(package) => package,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    parse::intern_event_strings(&mut package.events);
    for events in package.repository_events.values_mut() {
        parse::intern_event_strings(events);
    }

    let original_title = package.case.title.clone();
    let (id, case_dir) = {
        let mut created = None;
        for attempt in 0..100 {
            let id = format!("c{}-import-{attempt}", now());
            package.case.id = id.clone();
            package.case.updated = now();
            let path = app.dir.join(case_folder_name(&package.case));
            match fs::create_dir(&path) {
                Ok(()) => {
                    created = Some((id, path));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Could not create imported case: {error}"),
                    )
                        .into_response()
                }
            }
        }
        let Some(created) = created else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not allocate a unique ID for the imported case.",
            )
                .into_response();
        };
        created
    };

    package.case.id = id.clone();
    package.case.updated = now();
    replace_unsafe_evidence_ids(&mut package.case.evidence);
    let evidence_dir = case_dir.join("evidence");
    let persist_result = (|| -> Result<(), String> {
        fs::create_dir_all(&evidence_dir)
            .map_err(|error| format!("Could not create evidence folder: {error}"))?;
        save_package_evidence(&package_bytes, &package.case.evidence, &evidence_dir)?;
        let case_json = serde_json::to_vec_pretty(&package.case)
            .map_err(|error| format!("Could not encode imported case: {error}"))?;
        fs::write(case_dir.join("case.json"), case_json)
            .map_err(|error| format!("Could not save imported case: {error}"))?;
        let events_json = serde_json::to_vec(&package.events)
            .map_err(|error| format!("Could not encode imported logs: {error}"))?;
        fs::write(case_dir.join("events.json"), events_json)
            .map_err(|error| format!("Could not save imported logs: {error}"))?;
        for (repo_id, events) in &package.repository_events {
            save_repository_events(&case_dir, repo_id, events)?;
        }
        save_log_repositories(
            &case_dir,
            &package.repositories,
            package.repository_next_event_id,
        )?;
        Ok(())
    })();
    if let Err(error) = persist_result {
        let _ = fs::remove_dir_all(&case_dir);
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    audit::record_import(&case_dir, package.history, &original_title);
    let next_id = package
        .events
        .iter()
        .map(|event| event.id)
        .max()
        .unwrap_or(0);
    let imported_repositories = package.repositories;
    let imported_next_event_id = package.repository_next_event_id;
    let total_event_count = imported_repositories
        .iter()
        .filter_map(|repository| repository.event_count)
        .sum();
    let has_any_logs = imported_repositories
        .iter()
        .any(|repository| repository.has_logs);
    let events_stamp = sync::file_stamp(&case_dir.join("events.json"));
    let mut cases = app.cases.write().unwrap();
    cases.insert(
        id.clone(),
        CaseData {
            case: package.case,
            event_count: Some(total_event_count),
            has_logs: has_any_logs,
            case_stamp: None,
            events: package.events,
            events_loaded: true,
            events_stamp,
            loaded_repo_id: Some("default".into()),
            next_id: imported_next_event_id.max(next_id),
            repositories: imported_repositories,
            repository_next_event_id: imported_next_event_id.max(next_id),
            repository_load_error: None,
            folder: case_dir,
        },
    );
    Json(json!({"id": id, "title": original_title})).into_response()
}

#[cfg(test)]
mod case_package_tests {
    use super::*;

    fn event(id: u64) -> Event {
        Event {
            id,
            file: Arc::from("logs.json"),
            source: Arc::from("test"),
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

    fn package_bytes(package: &CasePackage, evidence: &[u8]) -> Vec<u8> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        archive
            .write_all(&serde_json::to_vec(package).unwrap())
            .unwrap();
        if !package.case.evidence.is_empty() {
            archive
                .start_file("evidence/0.bin", SimpleFileOptions::default())
                .unwrap();
            archive.write_all(evidence).unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    fn package_with_evidence(contents: &[u8], sha256: String) -> CasePackage {
        CasePackage {
            format: CASE_PACKAGE_FORMAT.into(),
            version: CASE_PACKAGE_VERSION,
            case: Case {
                title: "Package test".into(),
                timeline: vec![Tl {
                    id: "timeline-1".into(),
                    title: "Test event".into(),
                    ..Default::default()
                }],
                evidence: vec![Evidence {
                    id: "evidence-1".into(),
                    name: "test.txt".into(),
                    size: contents.len() as u64,
                    sha256,
                    ..Default::default()
                }],
                ..Default::default()
            },
            events: vec![],
            repositories: vec![LogRepository {
                id: "default".into(),
                name: "Default".into(),
                description: String::new(),
                event_count: Some(0),
                has_logs: false,
            }],
            repository_events: HashMap::new(),
            repository_next_event_id: 0,
            history: Vec::new(),
        }
    }

    #[test]
    fn case_package_preserves_case_data_and_verifies_evidence() {
        let contents = b"evidence contents";
        let hash = format!("{:x}", Sha256::digest(contents));
        let package = package_with_evidence(contents, hash);
        let bytes = package_bytes(&package, contents);

        let imported = read_case_package(&bytes).unwrap();

        assert_eq!(imported.case.title, "Package test");
        assert_eq!(imported.case.timeline.len(), 1);
        assert_eq!(imported.case.evidence[0].name, "test.txt");
        let folder =
            std::env::temp_dir().join(format!("loglens-package-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&folder).unwrap();
        save_package_evidence(&bytes, &imported.case.evidence, &folder).unwrap();
        assert_eq!(fs::read(folder.join("evidence-1")).unwrap(), contents);
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn imported_evidence_keeps_its_ids_unless_they_are_unsafe_file_names() {
        let import = |ids: &[&str]| {
            let mut evidence: Vec<Evidence> = ids
                .iter()
                .map(|id| Evidence {
                    id: id.to_string(),
                    ..Default::default()
                })
                .collect();
            replace_unsafe_evidence_ids(&mut evidence);
            evidence.into_iter().map(|item| item.id).collect::<Vec<_>>()
        };
        assert_eq!(
            import(&["e17980866107020", "e17980866114500"]),
            ["e17980866107020", "e17980866114500"]
        );
        for unsafe_id in ["../case.json", "/etc/passwd", "C:\\x", "con", "e", "", "e1"] {
            let ids = import(&["e1", unsafe_id]);
            assert_ne!(ids[0], ids[1]);
            for id in ids {
                assert!(id.len() > 10 && id[1..].bytes().all(|byte| byte.is_ascii_digit()));
            }
        }
    }

    #[test]
    fn case_package_rejects_modified_evidence() {
        let contents = b"evidence contents";
        let package = package_with_evidence(contents, "incorrect-hash".into());
        let bytes = package_bytes(&package, contents);

        assert!(
            matches!(read_case_package(&bytes), Err(error) if error.contains("SHA-256 integrity check"))
        );
    }

    #[test]
    fn case_package_rejects_manifests_that_expand_enormously_or_lie_about_their_size() {
        let package = |size: usize| {
            let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
            archive
                .start_file("manifest.json", SimpleFileOptions::default())
                .unwrap();
            archive.write_all(&vec![b' '; size]).unwrap();
            archive.finish().unwrap().into_inner()
        };
        let bomb = package(LARGE_MANIFEST_BYTES as usize + 1);
        assert!(matches!(
            read_case_package(&bomb),
            Err(error) if error.contains("suspicious size")
        ));

        let mut lying = package(1024 * 1024);
        let directory = lying
            .windows(4)
            .rposition(|bytes| bytes == b"PK\x01\x02")
            .unwrap();
        lying[directory + 24..directory + 28].copy_from_slice(&1000u32.to_le_bytes());
        assert!(read_case_package(&lying).is_err());
    }

    #[test]
    fn case_package_rejects_linked_case_ids_that_are_not_ids() {
        let mut package = package_with_evidence(b"", String::new());
        package.case.evidence.clear();
        package.case.links = vec![Link {
            id: "\"><img src=x onerror=alert(1)>".into(),
            note: String::new(),
        }];

        assert!(matches!(
            read_case_package(&package_bytes(&package, &[])),
            Err(error) if error.contains("linked case ID")
        ));

        package.case.links[0].id = "c1797999053058-import-0".into();
        assert!(read_case_package(&package_bytes(&package, &[])).is_ok());
    }

    #[test]
    fn legacy_case_packages_migrate_to_the_default_repository() {
        let package = CasePackage {
            format: CASE_PACKAGE_FORMAT.into(),
            version: 1,
            case: Case::default(),
            events: vec![event(4)],
            repositories: Vec::new(),
            repository_events: HashMap::new(),
            repository_next_event_id: 0,
            history: Vec::new(),
        };
        let bytes = package_bytes(&package, &[]);

        let imported = read_case_package(&bytes).unwrap();

        assert_eq!(imported.version, CASE_PACKAGE_VERSION);
        assert_eq!(imported.repositories.len(), 1);
        assert_eq!(imported.repositories[0].id, "default");
        assert_eq!(imported.events[0].id, 4);
        assert_eq!(imported.repository_next_event_id, 4);
    }

    #[test]
    fn case_packages_preserve_separate_repository_logs() {
        let mut package = package_with_evidence(b"", String::new());
        package.case.evidence.clear();
        package.events = vec![event(4)];
        package.repositories.push(LogRepository {
            id: "r-one".into(),
            name: "Second".into(),
            description: String::new(),
            event_count: Some(1),
            has_logs: true,
        });
        package
            .repository_events
            .insert("r-one".into(), vec![event(9)]);
        package.repository_next_event_id = 9;
        let bytes = package_bytes(&package, &[]);

        let imported = read_case_package(&bytes).unwrap();

        assert_eq!(imported.repositories.len(), 2);
        assert_eq!(imported.repository_events["r-one"][0].id, 9);
        assert_eq!(imported.repository_next_event_id, 9);
    }
}
