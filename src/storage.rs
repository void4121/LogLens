//! Where data lives: choosing, moving and merging case folders.
use crate::*;

pub(crate) fn resolve_data_dirs(
) -> Result<(PathBuf, PathBuf, Option<PathBuf>, Option<PathBuf>), String> {
    if let Ok(path) = std::env::var("LOGLENS_DATA") {
        let path = PathBuf::from(path);
        fs::create_dir_all(&path).map_err(|e| format!("could not create data directory: {e}"))?;
        let path = fs::canonicalize(&path)
            .map_err(|e| format!("could not resolve data directory: {e}"))?;
        return Ok((path.clone(), path, None, None));
    }

    let default = std::env::var("APPDATA")
        .map(|appdata| PathBuf::from(appdata).join("LogLens"))
        .unwrap_or_else(|_| PathBuf::from("data"));
    fs::create_dir_all(&default)
        .map_err(|e| format!("could not create default data directory: {e}"))?;
    let default = fs::canonicalize(&default)
        .map_err(|e| format!("could not resolve default data directory: {e}"))?;
    let config = default.join(STORAGE_LOCATION_FILE);
    match fs::read(&config) {
        Ok(bytes) => {
            let location: StorageLocation = serde_json::from_slice(&bytes)
                .map_err(|e| format!("could not read storage location setting: {e}"))?;
            if !location.path.is_absolute() {
                return Err("configured data directory must be an absolute path".into());
            }
            let path = fs::canonicalize(&location.path)
                .map_err(|e| format!("configured data directory is unavailable: {e}"))?;
            copy_legacy_settings(&path, &default)?;
            Ok((default, path, Some(config), location.previous_path))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let cases = default.join("Cases");
            fs::create_dir_all(&cases)
                .map_err(|e| format!("could not create local cases directory: {e}"))?;
            for entry in fs::read_dir(&default)
                .map_err(|e| format!("could not inspect local data directory: {e}"))?
            {
                let entry = entry.map_err(|e| format!("could not read local data entry: {e}"))?;
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
                if path == cases || !file_type.is_dir() {
                    continue;
                }
                if !path.join("case.json").is_file() {
                    continue;
                }
                let destination = cases.join(entry.file_name());
                if destination.exists() {
                    return Err(format!(
                        "cannot separate legacy case '{}' because it already exists in the local Cases folder",
                        entry.file_name().to_string_lossy()
                    ));
                }
                fs::rename(&path, &destination).map_err(|e| {
                    format!(
                        "could not move legacy case '{}' into the local Cases folder: {e}",
                        entry.file_name().to_string_lossy()
                    )
                })?;
            }
            Ok((default, cases, Some(config), None))
        }
        Err(e) => Err(format!("could not read storage location setting: {e}")),
    }
}

pub(crate) fn resolve_knowledge_dir(settings_dir: &std::path::Path) -> Result<PathBuf, String> {
    resolve_shared_dir(settings_dir, KNOWLEDGE_LOCATION_FILE, "Knowledge Base")
}
pub(crate) fn resolve_playbook_dir(settings_dir: &std::path::Path) -> Result<PathBuf, String> {
    resolve_shared_dir(settings_dir, PLAYBOOK_LOCATION_FILE, "Playbooks")
}
/// The folder chosen for shared content, or the settings folder when none was chosen.
fn resolve_shared_dir(
    settings_dir: &std::path::Path,
    location_file: &str,
    name: &str,
) -> Result<PathBuf, String> {
    let config = settings_dir.join(location_file);
    let path = match fs::read(&config) {
        Ok(bytes) => {
            let location: StorageLocation = serde_json::from_slice(&bytes)
                .map_err(|e| format!("could not read {name} storage setting: {e}"))?;
            if !location.path.is_absolute() {
                return Err(format!("configured {name} folder must be an absolute path"));
            }
            fs::canonicalize(&location.path)
                .map_err(|e| format!("configured {name} folder is unavailable: {e}"))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => settings_dir.to_path_buf(),
        Err(error) => return Err(format!("could not read {name} storage setting: {error}")),
    };
    fs::create_dir_all(&path).map_err(|e| format!("could not create {name} folder: {e}"))?;
    Ok(path)
}

pub(crate) fn copy_legacy_settings(
    source: &std::path::Path,
    settings: &std::path::Path,
) -> Result<(), String> {
    let known = [
        "intel-settings.json",
        "playbooks.json",
        "ioc-registry.json",
        "knowledge-base.json",
        ".loglens-geolocation.json",
        "ir_template.docx",
    ];
    for name in known {
        let from = source.join(name);
        let to = settings.join(name);
        if from.is_file() && !to.exists() {
            fs::copy(&from, &to)
                .map_err(|e| format!("could not keep local setting '{name}': {e}"))?;
        }
    }
    for entry in
        fs::read_dir(source).map_err(|e| format!("could not inspect previous data folder: {e}"))?
    {
        let entry = entry.map_err(|e| format!("could not read previous data entry: {e}"))?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("GeoLite2-City-")
            && entry
                .file_type()
                .map_err(|e| format!("could not inspect previous setting file: {e}"))?
                .is_file()
        {
            let to = settings.join(&name);
            if !to.exists() {
                fs::copy(entry.path(), &to).map_err(|e| {
                    format!(
                        "could not keep local geolocation database '{}': {e}",
                        name.to_string_lossy()
                    )
                })?;
            }
        }
    }
    Ok(())
}

pub(crate) fn copy_tree(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> Result<(), String> {
    for entry in fs::read_dir(source).map_err(|e| format!("could not list source data: {e}"))? {
        let entry = entry.map_err(|e| format!("could not read source entry: {e}"))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("could not inspect {}: {e}", entry.path().display()))?;
        let dest = destination.join(entry.file_name());
        if file_type.is_symlink() {
            return Err(format!(
                "data migration does not follow symbolic links: {}",
                entry.path().display()
            ));
        } else if file_type.is_dir() {
            fs::create_dir(&dest)
                .map_err(|e| format!("could not create migration subfolder: {e}"))?;
            copy_tree(&entry.path(), &dest)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &dest)
                .map_err(|e| format!("could not copy {}: {e}", entry.path().display()))?;
        } else {
            return Err(format!(
                "unsupported file in data folder: {}",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn file_manifest(root: &std::path::Path) -> Result<BTreeMap<PathBuf, u64>, String> {
    fn collect(
        root: &std::path::Path,
        current: &std::path::Path,
        result: &mut BTreeMap<PathBuf, u64>,
    ) -> Result<(), String> {
        for entry in fs::read_dir(current).map_err(|e| format!("could not verify data: {e}"))? {
            let entry = entry.map_err(|e| format!("could not verify data entry: {e}"))?;
            let file_type = entry
                .file_type()
                .map_err(|e| format!("could not inspect copied data: {e}"))?;
            if file_type.is_symlink() {
                return Err(format!(
                    "data migration does not follow symbolic links: {}",
                    entry.path().display()
                ));
            }
            if file_type.is_dir() {
                collect(root, &entry.path(), result)?;
            } else if file_type.is_file() {
                let relative = entry
                    .path()
                    .strip_prefix(root)
                    .map_err(|e| format!("could not verify relative path: {e}"))?
                    .to_path_buf();
                let size = entry
                    .metadata()
                    .map_err(|e| format!("could not inspect copied file: {e}"))?
                    .len();
                result.insert(relative, size);
            } else {
                return Err(format!(
                    "unsupported file in data folder: {}",
                    entry.path().display()
                ));
            }
        }
        Ok(())
    }
    let mut result = BTreeMap::new();
    collect(root, root, &mut result)?;
    Ok(result)
}

pub(crate) fn file_digest(path: &std::path::Path) -> Result<[u8; 32], String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("could not verify {}: {e}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|e| format!("could not verify {}: {e}", path.display()))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(digest.finalize().into())
}

pub(crate) fn case_folders(dir: &std::path::Path) -> Result<Vec<(PathBuf, Case)>, String> {
    let mut cases = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("could not list case folder: {e}"))? {
        let entry = entry.map_err(|e| format!("could not read case-folder entry: {e}"))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("could not inspect {}: {e}", entry.path().display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "case merge does not follow symbolic links: {}",
                entry.path().display()
            ));
        }
        if !file_type.is_dir() || !entry.path().join("case.json").is_file() {
            continue;
        }
        let raw = fs::read(entry.path().join("case.json"))
            .map_err(|e| format!("could not read case in {}: {e}", entry.path().display()))?;
        let case: Case = serde_json::from_slice(&raw)
            .map_err(|e| format!("invalid case data in {}: {e}", entry.path().display()))?;
        if !valid_case_id(&case.id) {
            return Err(format!(
                "case in '{}' has an invalid ID",
                entry.path().display()
            ));
        }
        if !ids.insert(case.id.clone()) {
            return Err(format!("case ID '{}' appears more than once", case.id));
        }
        cases.push((entry.path(), case));
    }
    Ok(cases)
}

/// Compares two copies of a case. LogLens fills in event counts in `repositories.json` when the
/// logs are first viewed, so only the names and descriptions in that file count as differences.
pub(crate) fn cases_identical(a: &std::path::Path, b: &std::path::Path) -> Result<bool, String> {
    let index = std::path::Path::new("repositories.json");
    let files = |root| {
        let mut manifest = file_manifest(root)?;
        manifest.remove(index);
        Ok::<_, String>(manifest)
    };
    let log_sets = |root| {
        let sets = load_log_repositories(root)?.repositories;
        Ok::<_, String>(
            sets.into_iter()
                .map(|set| (set.id, set.name, set.description))
                .collect::<Vec<_>>(),
        )
    };
    let files_a = files(a)?;
    if files_a != files(b)? || log_sets(a)? != log_sets(b)? {
        return Ok(false);
    }
    for relative in files_a.keys() {
        if file_digest(&a.join(relative))? != file_digest(&b.join(relative))? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn merge_case_folders(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> Result<(usize, usize), String> {
    let source = fs::canonicalize(source).map_err(|e| format!("source folder unavailable: {e}"))?;
    let destination = fs::canonicalize(destination)
        .map_err(|e| format!("shared Cases folder unavailable: {e}"))?;
    if source == destination || source.starts_with(&destination) || destination.starts_with(&source)
    {
        return Err("The source and shared Cases folders must be separate.".into());
    }
    let cases = case_folders(&source)?;
    let existing_cases: HashMap<String, PathBuf> = case_folders(&destination)?
        .into_iter()
        .map(|(path, case)| (case.id, path))
        .collect();
    let mut incoming = Vec::new();
    let mut already_present = 0;
    for (path, case) in cases {
        let id = case.id.clone();
        if let Some(existing) = existing_cases.get(&id) {
            if !cases_identical(&path, existing)? {
                return Err(format!(
                    "Case ID '{}' already exists in the shared folder with different data. No cases were merged.",
                    id
                ));
            }
            already_present += 1;
        } else {
            let folder_name = case_folder_name(&case);
            if destination.join(&folder_name).exists() {
                return Err(format!(
                    "Could not merge case '{}': destination folder '{}' already exists.",
                    id, folder_name
                ));
            }
            incoming.push((path, case));
        }
    }
    let staging = destination.join(format!(".loglens-merge-{}-{}", std::process::id(), now()));
    fs::create_dir(&staging).map_err(|e| format!("could not create merge staging folder: {e}"))?;
    for (source_case, case) in &incoming {
        let id = &case.id;
        let staged_case = staging.join(id);
        if let Err(error) = fs::create_dir(&staged_case)
            .map_err(|e| format!("could not stage case '{id}': {e}"))
            .and_then(|_| copy_tree(source_case, &staged_case))
        {
            let cleanup = cleanup_stage(&staging);
            return Err(format!("case merge failed: {error}.{cleanup}"));
        }
        let source_manifest = match file_manifest(source_case) {
            Ok(manifest) => manifest,
            Err(error) => {
                let cleanup = cleanup_stage(&staging);
                return Err(format!("{error}{cleanup}"));
            }
        };
        let staged_manifest = match file_manifest(&staged_case) {
            Ok(manifest) => manifest,
            Err(error) => {
                let cleanup = cleanup_stage(&staging);
                return Err(format!("{error}{cleanup}"));
            }
        };
        if source_manifest != staged_manifest {
            let cleanup = cleanup_stage(&staging);
            return Err(format!(
                "case '{id}' failed copy verification; no staged cases were moved.{cleanup}"
            ));
        }
        for relative in source_manifest.keys() {
            let source_hash = match file_digest(&source_case.join(relative)) {
                Ok(hash) => hash,
                Err(error) => {
                    let cleanup = cleanup_stage(&staging);
                    return Err(format!("{error}{cleanup}"));
                }
            };
            let staged_hash = match file_digest(&staged_case.join(relative)) {
                Ok(hash) => hash,
                Err(error) => {
                    let cleanup = cleanup_stage(&staging);
                    return Err(format!("{error}{cleanup}"));
                }
            };
            if source_hash != staged_hash {
                let cleanup = cleanup_stage(&staging);
                return Err(format!(
                    "case '{id}' failed content verification; no staged cases were moved.{cleanup}"
                ));
            }
        }
    }
    let mut merged = 0;
    for (_, case) in &incoming {
        let id = &case.id;
        let from = staging.join(id);
        let to = destination.join(case_folder_name(case));
        if to.exists() {
            let cleanup = cleanup_stage(&staging);
            return Err(format!(
                "case '{id}' destination folder appeared during merge; {merged} case(s) were merged.{cleanup}"
            ));
        }
        if let Err(error) = fs::rename(&from, &to) {
            let cleanup = cleanup_stage(&staging);
            return Err(format!(
                "could not place case '{id}' in the shared folder; {merged} case(s) were merged: {error}.{cleanup}"
            ));
        }
        merged += 1;
    }
    let cleanup = cleanup_stage(&staging);
    if !cleanup.is_empty() {
        return Err(format!(
            "cases merged, but staging cleanup failed.{cleanup}"
        ));
    }
    Ok((merged, already_present))
}

pub(crate) fn cleanup_file(path: &std::path::Path) -> String {
    match fs::remove_file(path) {
        Ok(()) => String::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(" Could not remove temporary file {}: {e}", path.display()),
    }
}

pub(crate) fn cleanup_stage(path: &std::path::Path) -> String {
    match fs::remove_dir_all(path) {
        Ok(()) => String::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(
            " Incomplete staging data remains at {}: {e}",
            path.display()
        ),
    }
}

pub(crate) fn write_storage_location(
    config: &std::path::Path,
    path: &std::path::Path,
    previous_path: Option<&std::path::Path>,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(&StorageLocation {
        path: path.to_path_buf(),
        previous_path: previous_path.map(std::path::Path::to_path_buf),
    })
    .map_err(|e| format!("could not encode storage location: {e}"))?;
    let suffix = format!("{}.{}", std::process::id(), now());
    let temporary = config.with_file_name(format!(".loglens-storage-{suffix}.tmp"));
    let backup = config.with_file_name(format!(".loglens-storage-{suffix}.bak"));
    fs::write(&temporary, bytes)
        .map_err(|e| format!("could not stage storage location setting: {e}"))?;
    let had_config = config.exists();
    if had_config {
        if let Err(e) = fs::rename(config, &backup) {
            let cleanup = cleanup_file(&temporary);
            return Err(format!(
                "could not preserve previous storage setting: {e}.{cleanup}"
            ));
        }
    }
    if let Err(e) = fs::rename(&temporary, config) {
        let restore = if had_config {
            fs::rename(&backup, config)
                .err()
                .map(|error| format!(" Could not restore the previous setting: {error}."))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let cleanup = cleanup_file(&temporary);
        return Err(format!(
            "could not activate new storage setting: {e}.{restore}{cleanup}"
        ));
    }
    if had_config {
        fs::remove_file(&backup)
            .map_err(|e| format!("new storage is active but backup cleanup failed: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod storage_merge_tests {
    use super::*;

    fn test_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("loglens-{label}-{}-{}", std::process::id(), now()))
    }

    fn write_case(root: &std::path::Path, id: &str, title: &str) {
        let dir = root.join(id);
        fs::create_dir_all(&dir).unwrap();
        let case = Case {
            id: id.into(),
            title: title.into(),
            ..Case::default()
        };
        fs::write(
            dir.join("case.json"),
            serde_json::to_vec_pretty(&case).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("events.json"), b"[]").unwrap();
    }

    #[test]
    fn playbooks_stay_in_settings_until_a_shared_folder_is_chosen() {
        let root = test_dir("playbook-storage");
        let settings = root.join("settings");
        let shared = root.join("Playbooks");
        fs::create_dir_all(&settings).unwrap();
        fs::create_dir_all(&shared).unwrap();

        assert_eq!(resolve_playbook_dir(&settings).unwrap(), settings);
        write_storage_location(&settings.join(PLAYBOOK_LOCATION_FILE), &shared, None).unwrap();
        assert_eq!(
            resolve_playbook_dir(&settings).unwrap(),
            fs::canonicalize(&shared).unwrap()
        );
        assert_eq!(resolve_knowledge_dir(&settings).unwrap(), settings);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn knowledge_storage_location_defaults_to_settings_and_round_trips() {
        let root = test_dir("knowledge-storage");
        let settings = root.join("settings");
        let shared = root.join("Knowledge Base");
        fs::create_dir_all(&settings).unwrap();
        fs::create_dir_all(&shared).unwrap();

        assert_eq!(resolve_knowledge_dir(&settings).unwrap(), settings);
        write_storage_location(&settings.join(KNOWLEDGE_LOCATION_FILE), &shared, None).unwrap();
        assert_eq!(
            resolve_knowledge_dir(&settings).unwrap(),
            fs::canonicalize(&shared).unwrap()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn knowledge_folder_normalization_breaks_cycles_and_keeps_valid_parents() {
        let mut folders = vec![
            KnowledgeFolder {
                id: "a".into(),
                name: "A".into(),
                parent_id: "b".into(),
                ..KnowledgeFolder::default()
            },
            KnowledgeFolder {
                id: "b".into(),
                name: "B".into(),
                parent_id: "a".into(),
                ..KnowledgeFolder::default()
            },
            KnowledgeFolder {
                id: "c".into(),
                name: "C".into(),
                parent_id: "b".into(),
                ..KnowledgeFolder::default()
            },
        ];
        normalize_knowledge_folders(&mut folders);
        assert!(folders.iter().all(|folder| folder.parent_id.is_empty()));

        let mut valid = vec![
            KnowledgeFolder {
                id: "root".into(),
                name: "Root".into(),
                ..KnowledgeFolder::default()
            },
            KnowledgeFolder {
                id: "child".into(),
                name: "Child".into(),
                parent_id: "root".into(),
                ..KnowledgeFolder::default()
            },
        ];
        normalize_knowledge_folders(&mut valid);
        assert_eq!(valid[1].parent_id, "root");
    }

    #[test]
    fn merges_new_cases_keeps_settings_separate_and_is_idempotent() {
        let root = test_dir("storage-merge");
        let source = root.join("source");
        let destination = root.join("destination");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&destination).unwrap();
        write_case(&source, "case-a", "Source case");
        write_case(&destination, "case-b", "Existing case");
        fs::write(source.join("playbooks.json"), b"local settings").unwrap();

        assert_eq!(merge_case_folders(&source, &destination).unwrap(), (1, 0));
        assert!(destination.join("Source-case - case-a/case.json").is_file());
        assert!(!destination.join("playbooks.json").exists());
        assert_eq!(merge_case_folders(&source, &destination).unwrap(), (0, 1));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case_folders_use_readable_names_and_migrate_legacy_ids() {
        let root = test_dir("case-folder-names");
        fs::create_dir_all(&root).unwrap();
        write_case(&root, "c12345", "Phishing / payroll: July");

        let cases = load_all(&root);
        let data = cases.get("c12345").unwrap();
        let expected = root.join("Phishing-payroll-July - c12345");
        assert_eq!(data.folder, expected);
        assert!(expected.join("case.json").is_file());
        assert!(!root.join("c12345").exists());

        let mut renamed = data.case.clone();
        renamed.title = "Incident: finance team".into();
        let updated_folder = save_case(&root, Some(&data.folder), &renamed).unwrap();
        assert_eq!(updated_folder, root.join("Incident-finance-team - c12345"));
        assert!(updated_folder.join("case.json").is_file());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case_logs_load_on_demand_and_only_one_cases_logs_stay_resident() {
        let root = test_dir("lazy-case-events");
        fs::create_dir_all(&root).unwrap();
        write_case(&root, "case-a", "Case A");
        write_case(&root, "case-b", "Case B");
        let event = Event {
            id: 7,
            file: "events.csv".into(),
            source: "events.csv".into(),
            log_type: "windows-evtx".into(),
            ts: Some(1_700_000_000_000),
            actor: "analyst".into(),
            event: "4624".into(),
            ip: String::new(),
            summary: String::new(),
            fields: BTreeMap::from([(Arc::<str>::from("EventID"), "4624".into())]),
            attack_techniques: Vec::new(),
        };
        let event_path = root.join("case-a").join("events.json");
        fs::write(event_path, serde_json::to_vec(&[event]).unwrap()).unwrap();

        let mut cases = load_all(&root);
        assert!(!cases["case-a"].events_loaded);
        assert!(cases["case-a"].events.is_empty());
        assert!(cases["case-a"].event_count.is_none());

        let loaded = ensure_case_events_loaded(&mut cases, "case-a").unwrap();
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.next_id, 7);
        assert_eq!(loaded.event_count, Some(1));

        let loaded = ensure_case_events_loaded(&mut cases, "case-b").unwrap();
        assert!(loaded.events.is_empty());
        assert!(cases["case-b"].events_loaded);
        assert!(!cases["case-a"].events_loaded);
        assert!(cases["case-a"].events.is_empty());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn viewing_logs_does_not_make_a_merged_case_conflict() {
        let root = test_dir("storage-viewed");
        let source = root.join("source");
        let destination = root.join("destination");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&destination).unwrap();
        write_case(&source, "case-a", "Case A");
        let event = json!([{"id": 7, "file": "a", "source": "a", "log_type": "a", "ts": null,
            "actor": "", "event": "", "ip": "", "summary": "", "fields": {}}]);
        fs::write(source.join("case-a/events.json"), event.to_string()).unwrap();
        merge_case_folders(&source, &destination).unwrap();

        let mut cases = load_all(&destination);
        ensure_case_events_loaded(&mut cases, "case-a").unwrap();
        let folder = cases["case-a"].folder.clone();
        assert!(folder.join("repositories.json").exists());
        assert_eq!(merge_case_folders(&source, &destination).unwrap(), (0, 1));

        let mut sets = load_log_repositories(&folder).unwrap().repositories;
        sets[0].name = "Renamed".into();
        save_log_repositories(&folder, &sets, 7).unwrap();
        assert!(merge_case_folders(&source, &destination).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn conflicting_case_id_stops_merge_without_overwriting_either_case() {
        let root = test_dir("storage-conflict");
        let source = root.join("source");
        let destination = root.join("destination");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&destination).unwrap();
        write_case(&source, "case-a", "Source case");
        write_case(&destination, "case-a", "Different destination case");

        let error = merge_case_folders(&source, &destination).unwrap_err();
        assert!(error.contains("already exists in the shared folder"));
        let source_case: Case =
            serde_json::from_slice(&fs::read(source.join("case-a/case.json")).unwrap()).unwrap();
        let destination_case: Case =
            serde_json::from_slice(&fs::read(destination.join("case-a/case.json")).unwrap())
                .unwrap();
        assert_eq!(source_case.title, "Source case");
        assert_eq!(destination_case.title, "Different destination case");

        fs::remove_dir_all(root).unwrap();
    }
}
