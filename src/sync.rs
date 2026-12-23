//! Keeps several LogLens copies that share one case folder from erasing each other's work.
//!
//! The files on disk are the truth. Every change re-reads the case first, a save names the
//! revision it started from, and files are replaced whole so no copy ever reads half a file.
use crate::*;
use std::{path::Path as FsPath, time::SystemTime};

/// Modified time and size: a cheap way to tell that another copy replaced a file.
pub type FileStamp = (SystemTime, u64);

pub fn file_stamp(path: &FsPath) -> Option<FileStamp> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

/// Writes to a temporary file beside `path`, then swaps it in.
pub fn write_atomic<F>(path: &FsPath, write: F) -> std::io::Result<()>
where
    F: FnOnce(&mut dyn Write) -> std::io::Result<()>,
{
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = path.with_file_name(format!(
        ".{name}.{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| {
        let mut writer = std::io::BufWriter::new(fs::File::create(&temporary)?);
        write(&mut writer)?;
        writer
            .into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        replace_file(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Sync clients and virus scanners briefly lock files on Windows, so a refused swap is retried.
fn replace_file(from: &FsPath, to: &FsPath) -> std::io::Result<()> {
    let mut attempt = 0;
    loop {
        match fs::rename(from, to) {
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied && attempt < 5 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 * attempt));
            }
            result => return result,
        }
    }
}

/// Identifies the exact content of a value, whichever LogLens copy wrote it.
pub fn revision<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    format!("{:x}", Sha256::digest(bytes))
}

/// Reads the revision a client sent, with or without ETag quotes.
pub fn header_revision(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    Some(value.trim().trim_matches('"').to_string())
}

pub fn etag(revision: &str) -> [(header::HeaderName, String); 1] {
    [(header::ETAG, format!("\"{revision}\""))]
}

/// Files a sync client leaves behind when two PCs saved the same file, such as `case-PC2.json`.
pub fn conflict_copies(folder: &FsPath) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.ends_with(".json")
                && ["case", "events", "repositories"].iter().any(|stem| {
                    name.strip_prefix(stem).is_some_and(|rest| {
                        rest != ".json" && rest.starts_with(['-', ' ', '(', '.'])
                    })
                })
        })
        .collect();
    names.sort();
    names
}

fn read_case(folder: &FsPath) -> Result<Option<(Case, Option<FileStamp>)>, String> {
    let path = folder.join("case.json");
    let stamp = file_stamp(&path);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Could not read this case from disk: {error}")),
    };
    let case = serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "This case could not be read. It may still be syncing, so try again shortly. ({error})"
        )
    })?;
    Ok(Some((case, stamp)))
}

/// Builds the in-memory entry for a case folder. Its events are read when first needed.
pub fn load_case_data(folder: PathBuf, case: Case, case_stamp: Option<FileStamp>) -> CaseData {
    let mut data = CaseData {
        case,
        case_stamp,
        events: Vec::new(),
        events_loaded: false,
        events_stamp: None,
        loaded_repo_id: None,
        event_count: None,
        has_logs: false,
        next_id: 0,
        repositories: Vec::new(),
        repository_next_event_id: 0,
        repository_load_error: None,
        folder,
    };
    refresh_repositories(&mut data);
    data
}

fn refresh_repositories(data: &mut CaseData) {
    match load_log_repositories(&data.folder) {
        Ok(index) => {
            data.repositories = index.repositories;
            data.repository_next_event_id = data.repository_next_event_id.max(index.next_event_id);
            data.repository_load_error = None;
        }
        Err(error) => {
            eprintln!(
                "Could not load log repositories for '{}': {error}",
                data.case.id
            );
            data.repository_load_error = Some(error);
        }
    }
    data.has_logs = data
        .repositories
        .iter()
        .any(|repository| repository.has_logs);
    data.event_count = data
        .repositories
        .iter()
        .map(|repository| repository.event_count)
        .sum();
}

/// Brings one case up to date with the disk. A case that no longer exists is dropped.
pub fn sync_case(
    root: &FsPath,
    cases: &mut HashMap<String, CaseData>,
    id: &str,
) -> Result<(), String> {
    if let Some(data) = cases.get_mut(id) {
        if let Some((case, stamp)) = read_case(&data.folder)? {
            if case.id == id {
                data.case = case;
                data.case_stamp = stamp;
                refresh_repositories(data);
                return Ok(());
            }
        }
    }
    // Unknown here, or its folder moved: another copy may have created or renamed it.
    sync_all(root, cases);
    Ok(())
}

/// Brings every case up to date, reading only the files that changed.
pub fn sync_all(root: &FsPath, cases: &mut HashMap<String, CaseData>) {
    // An unreachable folder must not look like every case was deleted.
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let known: HashMap<PathBuf, String> = cases
        .iter()
        .map(|(id, data)| (data.folder.clone(), id.clone()))
        .collect();
    let mut complete = true;
    let mut seen = HashSet::new();
    let mut found: HashMap<String, (PathBuf, Case, Option<FileStamp>)> = HashMap::new();
    for entry in entries {
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let folder = entry.path();
        if !folder.is_dir() {
            continue;
        }
        let known_id = known.get(&folder);
        let stamp = file_stamp(&folder.join("case.json"));
        if let Some(data) = known_id.and_then(|id| cases.get_mut(id)) {
            if stamp.is_some() && data.case_stamp == stamp {
                refresh_repositories(data);
                seen.insert(data.case.id.clone());
                continue;
            }
        }
        match read_case(&folder) {
            Ok(Some((case, stamp))) if valid_case_id(&case.id) => {
                let newer = found
                    .get(&case.id)
                    .is_none_or(|(_, other, _)| case.updated > other.updated);
                if newer {
                    found.insert(case.id.clone(), (folder, case, stamp));
                }
            }
            Ok(Some(_)) => eprintln!("skipping case with invalid ID in {}", folder.display()),
            Ok(None) => {}
            Err(error) => {
                eprintln!("skipping unreadable {}: {error}", folder.display());
                if let Some(id) = known_id {
                    seen.insert(id.clone());
                }
            }
        }
    }
    for (id, (folder, case, stamp)) in found {
        // An unchanged folder already claimed this ID; keep it unless the other one is newer.
        if seen.contains(&id)
            && cases
                .get(&id)
                .is_some_and(|d| d.case.updated >= case.updated)
        {
            continue;
        }
        seen.insert(id.clone());
        match cases.get_mut(&id) {
            Some(data) => {
                data.folder = folder;
                data.case = case;
                data.case_stamp = stamp;
                refresh_repositories(data);
            }
            None => {
                cases.insert(id, load_case_data(folder, case, stamp));
            }
        }
    }
    if complete {
        cases.retain(|id, _| seen.contains(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "loglens-sync-{name}-{}-{}",
                std::process::id(),
                now()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn case(id: &str, title: &str) -> Case {
        Case {
            id: id.into(),
            title: title.into(),
            ..Case::default()
        }
    }

    #[test]
    fn a_running_copy_sees_cases_created_changed_renamed_and_deleted_by_another() {
        let root = TempRoot::new("copies");
        let mut mine = HashMap::new();
        let folder = save_case(&root.0, None, &case("c1", "First")).unwrap();
        sync_all(&root.0, &mut mine);
        assert_eq!(mine["c1"].case.title, "First");

        let mut changed = case("c1", "Renamed by a coworker");
        changed.updated = 5;
        let renamed = save_case(&root.0, Some(&folder), &changed).unwrap();
        sync_case(&root.0, &mut mine, "c1").unwrap();
        assert_eq!(mine["c1"].case.title, "Renamed by a coworker");
        assert_eq!(mine["c1"].folder, renamed);

        fs::remove_dir_all(&renamed).unwrap();
        sync_case(&root.0, &mut mine, "c1").unwrap();
        assert!(!mine.contains_key("c1"));
    }

    #[test]
    fn a_half_synced_case_is_an_error_and_is_not_dropped() {
        let root = TempRoot::new("partial");
        let folder = save_case(&root.0, None, &case("c1", "First")).unwrap();
        let mut mine = HashMap::new();
        sync_all(&root.0, &mut mine);
        fs::write(folder.join("case.json"), b"{\"id\":\"c1\",").unwrap();
        assert!(sync_case(&root.0, &mut mine, "c1").is_err());
        sync_all(&root.0, &mut mine);
        assert!(mine.contains_key("c1"));
    }

    #[test]
    fn an_unreachable_folder_keeps_the_cases_in_memory() {
        let root = TempRoot::new("offline");
        save_case(&root.0, None, &case("c1", "First")).unwrap();
        let mut mine = HashMap::new();
        sync_all(&root.0, &mut mine);
        sync_all(&root.0.join("missing"), &mut mine);
        assert!(mine.contains_key("c1"));
    }

    #[test]
    fn sync_conflict_copies_are_reported() {
        let root = TempRoot::new("conflicts");
        for name in [
            "case.json",
            "case-PC2.json",
            "events-PC2.json",
            "case.sync-conflict-20260308-143000-ABC.json",
            "notes.json",
        ] {
            fs::write(root.0.join(name), b"{}").unwrap();
        }
        assert_eq!(
            conflict_copies(&root.0),
            [
                "case-PC2.json",
                "case.sync-conflict-20260308-143000-ABC.json",
                "events-PC2.json"
            ]
        );
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_and_no_leftovers() {
        let root = TempRoot::new("atomic");
        let path = root.0.join("case.json");
        fs::write(&path, b"old").unwrap();
        assert!(write_atomic(&path, |_| Err(std::io::Error::other("disk full"))).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }
}
