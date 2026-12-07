mod geolocation;
mod intel;
mod parse;
mod report;
use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use parse::Event;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{Cursor, Read, Write},
    path::PathBuf,
    sync::{Arc, RwLock},
};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

// ---------- case model (stored as <data>/<case name - id>/case.json) ----------
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Check {
    pub text: String,
    #[serde(default)]
    pub done: bool,
    #[serde(default)]
    pub level: u8,
    #[serde(default)]
    pub bold: bool,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub due: String,
    #[serde(default)]
    pub note: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Note {
    pub id: String,
    pub ts: i64,
    #[serde(default)]
    pub by: String,
    pub text: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Evidence {
    #[serde(default)]
    pub skip: bool,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub title: String,
    pub size: u64,
    pub sha256: String,
    pub added: i64,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub note: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Link {
    pub id: String,
    #[serde(default)]
    pub note: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Edge {
    pub a: String,
    pub b: String,
    #[serde(default)]
    pub label: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Tl {
    pub id: String,
    pub ts: Option<i64>,
    pub title: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub ev: Option<u64>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Ioc {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Intake {
    pub key: String,
    pub label: String,
}
fn default_response_mode() -> String {
    "manual".into()
}
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CaseMode {
    Incident,
    Investigation,
}
impl Default for CaseMode {
    fn default() -> Self {
        Self::Incident
    }
}
#[cfg(test)]
mod case_metadata_tests {
    use super::*;

    #[test]
    fn case_mode_and_archive_state_default_and_round_trip() {
        let legacy: Case =
            serde_json::from_str(r#"{"title":"Legacy case"}"#).expect("legacy case should load");
        assert!(matches!(legacy.mode, CaseMode::Incident));
        assert!(!legacy.archived);
        assert!(legacy.report_workflow.qa.is_empty());
        assert!(legacy.report_workflow.finalized_at.is_none());
        assert!(legacy.short_reports.is_empty());

        let archived: Case = serde_json::from_str(
            r#"{"mode":"investigation","archived":true,"title":"Investigation","report_workflow":{"qa":{"timeline":{"state":"approved","content_hash":"abc","reviewed_at":123,"reviewed_by":"Analyst"}},"finalized_at":456,"finalized_by":"Analyst","finalized_hash":"def"}}"#,
        )
        .expect("case metadata should deserialize");
        assert!(matches!(archived.mode, CaseMode::Investigation));
        assert!(archived.archived);
        let encoded = serde_json::to_vec(&archived).expect("case metadata should serialize");
        let archived: Case =
            serde_json::from_slice(&encoded).expect("case metadata should round-trip");
        assert_eq!(archived.report_workflow.qa["timeline"].content_hash, "abc");
        assert_eq!(archived.report_workflow.finalized_at, Some(456));
    }
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Case {
    #[serde(default)]
    pub mode: CaseMode,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub category_label: String,
    #[serde(default)]
    pub intake: Vec<Intake>,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub updated: i64,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default = "default_response_mode")]
    pub response_mode: String,
    #[serde(default)]
    pub response_attributes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub report_workflow: ReportWorkflow,
    #[serde(default)]
    pub short_reports: BTreeMap<String, ShortReportInput>,
    #[serde(default)]
    pub checklist: Vec<Check>,
    #[serde(default)]
    pub timeline: Vec<Tl>,
    #[serde(default)]
    pub iocs: Vec<Ioc>,
    #[serde(default)]
    pub notes_log: Vec<Note>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ShortReportInput {
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub accounts: Vec<ShortReportAccount>,
    #[serde(default)]
    pub systems: Vec<ShortReportSystem>,
    #[serde(default)]
    pub actions: Vec<ShortReportAction>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ShortReportAccount {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub account_type: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ShortReportSystem {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub data_types: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ShortReportAction {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub timestamp: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ReportWorkflow {
    #[serde(default)]
    pub qa: BTreeMap<String, ReportSectionReview>,
    #[serde(default)]
    pub finalized_at: Option<i64>,
    #[serde(default)]
    pub finalized_by: String,
    #[serde(default)]
    pub finalized_hash: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ReportSectionReview {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub reviewed_at: Option<i64>,
    #[serde(default)]
    pub reviewed_by: String,
}
struct CaseData {
    case: Case,
    events: Vec<Event>,
    next_id: u64,
    folder: PathBuf,
}
#[derive(Serialize, Deserialize)]
struct CasePackage {
    format: String,
    version: u8,
    case: Case,
    events: Vec<Event>,
}

const CASE_PACKAGE_FORMAT: &str = "LogLensCasePackage";
const CASE_PACKAGE_VERSION: u8 = 1;
const MAX_CASE_PACKAGE_BYTES: usize = 1024 * 1024 * 1024;

struct App {
    dir: PathBuf,
    settings_dir: PathBuf,
    storage_config: Option<PathBuf>,
    previous_case_dir: RwLock<Option<PathBuf>>,
    cases: RwLock<HashMap<String, CaseData>>,
    intel: RwLock<intel::Settings>,
    geolocation: RwLock<geolocation::DatabaseState>,
}
type Shared = Arc<App>;

#[derive(Serialize, Deserialize)]
struct StorageLocation {
    path: PathBuf,
    #[serde(default)]
    previous_path: Option<PathBuf>,
}

#[derive(Deserialize)]
struct StorageMoveRequest {
    path: String,
}

#[derive(Deserialize)]
struct StorageMergeRequest {
    #[serde(default)]
    path: Option<String>,
}

const STORAGE_LOCATION_FILE: &str = ".loglens-storage.json";
const MAX_GEOLOCATION_DATABASE_BYTES: usize = 256 * 1024 * 1024;
static GEOLOCATION_UPLOAD_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn default_checklist() -> Vec<Check> {
    let c = |t: &str, level: u8, bold: bool| Check {
        text: t.into(),
        level,
        bold,
        ..Default::default()
    };
    vec![
        c(
            "Checked forwarding rules, filters, vacation responder and email signature.",
            0,
            false,
        ),
        c(
            "Revoked tokens and reset credentials for account(s) associated with [IP address(es)].",
            0,
            false,
        ),
        c("Checked Conditional Access.", 1, false),
        c("Checked Risky users.", 1, false),
        c(
            "Searched for that IP from anywhere else in Google/O365.",
            0,
            false,
        ),
        c("URL was blocked in Google/O365/Lightspeed.", 0, false),
        c("Malicious domains blocked.", 0, false),
        c("Malicious emails pulled.", 0, false),
        c("Verified MFA.", 0, false),
        c("Connected Applications created?", 0, true),
        c("Best Practices were confirmed to be enabled.", 0, true),
        c("DMARC, DKIM, SPF", 1, false),
        c("Geo blocking", 1, false),
        c(
            "Attachment compliance which disabled html and htm as email attachments.",
            1,
            false,
        ),
        c("Checked mail from other accounts.", 0, false),
        c("Checked unusual share permission grants.", 0, false),
        c("Checked any recently created addons.", 0, false),
        c("Reviewed cloud storage events.", 0, false),
        c("Removed untrusted devices.", 0, false),
    ]
}

fn resolve_data_dirs() -> Result<(PathBuf, PathBuf, Option<PathBuf>, Option<PathBuf>), String> {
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

fn copy_legacy_settings(
    source: &std::path::Path,
    settings: &std::path::Path,
) -> Result<(), String> {
    let known = [
        "intel-settings.json",
        "playbooks.json",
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

fn copy_tree(source: &std::path::Path, destination: &std::path::Path) -> Result<(), String> {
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

fn file_manifest(root: &std::path::Path) -> Result<BTreeMap<PathBuf, u64>, String> {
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

fn file_digest(path: &std::path::Path) -> Result<[u8; 32], String> {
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

fn case_folders(dir: &std::path::Path) -> Result<Vec<(PathBuf, Case)>, String> {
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

fn trees_identical(a: &std::path::Path, b: &std::path::Path) -> Result<bool, String> {
    let manifest_a = file_manifest(a)?;
    if manifest_a != file_manifest(b)? {
        return Ok(false);
    }
    for relative in manifest_a.keys() {
        if file_digest(&a.join(relative))? != file_digest(&b.join(relative))? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn merge_case_folders(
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
            if !trees_identical(&path, existing)? {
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

fn cleanup_file(path: &std::path::Path) -> String {
    match fs::remove_file(path) {
        Ok(()) => String::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(" Could not remove temporary file {}: {e}", path.display()),
    }
}

fn cleanup_stage(path: &std::path::Path) -> String {
    match fs::remove_dir_all(path) {
        Ok(()) => String::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(
            " Incomplete staging data remains at {}: {e}",
            path.display()
        ),
    }
}

fn write_storage_location(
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

fn valid_case_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn case_folder_name(case: &Case) -> String {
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

fn save_case(
    root: &std::path::Path,
    current_folder: Option<&std::path::Path>,
    case: &Case,
) -> Result<PathBuf, String> {
    if !valid_case_id(&case.id) {
        return Err("Case has an invalid ID; it was not saved.".into());
    }
    let bytes = serde_json::to_vec_pretty(case)
        .map_err(|error| format!("Could not encode case '{}': {error}", case.title))?;
    let target = root.join(case_folder_name(case));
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
    if let Err(error) = fs::write(folder.join("case.json"), bytes) {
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
    Ok(folder)
}

fn save_events(folder: &std::path::Path, events: &[Event]) -> Result<(), String> {
    fs::create_dir_all(folder).map_err(|error| {
        format!(
            "Could not create case folder '{}': {error}",
            folder.display()
        )
    })?;
    let file = fs::File::create(folder.join("events.json"))
        .map_err(|error| format!("Could not open case events file: {error}"))?;
    serde_json::to_writer(std::io::BufWriter::new(file), events)
        .map_err(|error| format!("Could not save case events: {error}"))
}

fn load_all(dir: &PathBuf) -> HashMap<String, CaseData> {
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
        let events: Vec<Event> = fs::read(folder.join("events.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let next_id = events.iter().map(|e| e.id).max().unwrap_or(0);
        m.insert(
            case.id.clone(),
            CaseData {
                case,
                events,
                next_id,
                folder,
            },
        );
    }
    m
}

// ---------- case endpoints ----------
async fn list_cases(State(app): State<Shared>) -> Json<serde_json::Value> {
    let g = app.cases.read().unwrap();
    let mut v: Vec<_> = g.values().map(|d| {
        let f = |k: &str| d.case.fields.get(k).cloned().unwrap_or_default();
        json!({"id": d.case.id, "title": d.case.title, "mode": d.case.mode, "archived": d.case.archived,
               "status": f("status"), "severity": f("severity"), "district": f("district"), "snow": f("snow"), "reference": f("reference"),
               "category": d.case.category_label, "owner": f("owner"), "updated": d.case.updated, "events": d.events.len(), "timeline": d.case.timeline.len(), "iocs": d.case.iocs.len()})
    }).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x["updated"].as_i64()));
    Json(json!(v))
}
#[derive(Deserialize)]
struct NewCase {
    title: String,
    #[serde(default)]
    mode: CaseMode,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    reference: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    category_label: String,
    #[serde(default)]
    intake: Vec<Intake>,
    #[serde(default)]
    checklist: Vec<Check>,
}
async fn create_case(State(app): State<Shared>, Json(n): Json<NewCase>) -> Response {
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
    app.cases.write().unwrap().insert(
        case.id.clone(),
        CaseData {
            case: case.clone(),
            events: vec![],
            next_id: 0,
            folder,
        },
    );
    Json(case).into_response()
}
async fn get_case(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    match app.cases.read().unwrap().get(&id) {
        Some(d) => Json(&d.case).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn put_case(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(mut c): Json<Case>,
) -> StatusCode {
    let mut g = app.cases.write().unwrap();
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND;
    };
    c.id = id;
    c.created = d.case.created;
    c.updated = now();
    c.evidence = d.case.evidence.clone(); // evidence is only changed via its own endpoints
    let folder = match save_case(&app.dir, Some(&d.folder), &c) {
        Ok(folder) => folder,
        Err(error) => {
            eprintln!("{error}");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    };
    d.case = c;
    d.folder = folder;
    StatusCode::NO_CONTENT
}
#[derive(Deserialize)]
struct ArchiveCaseRequest {
    archived: bool,
}
async fn set_case_archived(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(update): Json<ArchiveCaseRequest>,
) -> StatusCode {
    let mut cases = app.cases.write().unwrap();
    let Some(data) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND;
    };
    let mut case = data.case.clone();
    case.archived = update.archived;
    case.updated = now();
    let folder = match save_case(&app.dir, Some(&data.folder), &case) {
        Ok(folder) => folder,
        Err(error) => {
            eprintln!("{error}");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    };
    data.case = case;
    data.folder = folder;
    StatusCode::NO_CONTENT
}
async fn delete_case(State(app): State<Shared>, Path(id): Path<String>) -> StatusCode {
    if let Some(data) = app.cases.write().unwrap().remove(&id) {
        if let Err(error) = fs::remove_dir_all(&data.folder) {
            eprintln!(
                "Could not remove case folder '{}': {error}",
                data.folder.display()
            );
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    }
    StatusCode::NO_CONTENT
}
async fn report_docx(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    let g = app.cases.read().unwrap();
    let Some(d) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tpl = fs::read(app.settings_dir.join("ir_template.docx"))
        .unwrap_or_else(|_| include_bytes!("../assets/ir_template.docx").to_vec());
    match report::build(&d.case, &tpl, &d.folder.join("evidence")) {
        Ok(bytes) => {
            let base = d
                .case
                .fields
                .get("snow")
                .filter(|s| !s.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| d.case.title.clone());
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
async fn short_report_docx(
    State(app): State<Shared>,
    Path((id, kind)): Path<(String, String)>,
) -> Response {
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
    match report::build_short(&d.case, &tpl, &kind) {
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

fn case_package_bytes(app: &App, id: &str) -> Result<Vec<u8>, String> {
    let g = app.cases.read().unwrap();
    let Some(data) = g.get(id) else {
        return Err("Case not found".into());
    };
    let package = CasePackage {
        format: CASE_PACKAGE_FORMAT.into(),
        version: CASE_PACKAGE_VERSION,
        case: data.case.clone(),
        events: data.events.clone(),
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

    let evidence_dir = data.folder.join("evidence");
    let mut total_size = manifest.len();
    for (index, evidence) in data.case.evidence.iter().enumerate() {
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

fn read_case_package(bytes: &[u8]) -> Result<(CasePackage, Vec<Vec<u8>>), String> {
    if bytes.len() > MAX_CASE_PACKAGE_BYTES {
        return Err("Case packages are limited to 1 GiB.".into());
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| format!("Could not open case package: {error}"))?;
    let manifest_bytes = {
        let mut file = archive
            .by_name("manifest.json")
            .map_err(|_| "Case package is missing manifest.json".to_string())?;
        if file.size() > MAX_CASE_PACKAGE_BYTES as u64 {
            return Err("Case package manifest exceeds the 1 GiB size limit.".into());
        }
        let mut manifest = Vec::new();
        file.read_to_end(&mut manifest)
            .map_err(|error| format!("Could not read case package manifest: {error}"))?;
        manifest
    };
    let mut package: CasePackage = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("Invalid case package manifest: {error}"))?;
    if package.format != CASE_PACKAGE_FORMAT || package.version != CASE_PACKAGE_VERSION {
        return Err("Unsupported LogLens case package format or version.".into());
    }

    let mut total_size = manifest_bytes.len();
    let mut evidence_files = Vec::with_capacity(package.case.evidence.len());
    for (index, evidence) in package.case.evidence.iter_mut().enumerate() {
        if evidence.size > MAX_CASE_PACKAGE_BYTES as u64 {
            return Err(format!(
                "Evidence file '{}' exceeds the package size limit.",
                evidence.name
            ));
        }
        let name = format!("evidence/{index}.bin");
        let mut file = archive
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
        let mut contents = Vec::with_capacity(evidence.size as usize);
        file.read_to_end(&mut contents).map_err(|error| {
            format!("Could not read evidence file '{}': {error}", evidence.name)
        })?;
        let hash = format!("{:x}", Sha256::digest(&contents));
        if !evidence.sha256.is_empty() && hash != evidence.sha256 {
            return Err(format!(
                "Evidence file '{}' failed its SHA-256 integrity check.",
                evidence.name
            ));
        }
        evidence.size = contents.len() as u64;
        evidence.sha256 = hash;
        evidence_files.push(contents);
    }
    Ok((package, evidence_files))
}

async fn export_case_package(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    match case_package_bytes(&app, &id) {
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

async fn import_case_package(State(app): State<Shared>, mut multipart: Multipart) -> Response {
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
    let (mut package, evidence_files) = match read_case_package(&package_bytes) {
        Ok(package) => package,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };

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
    for (index, evidence) in package.case.evidence.iter_mut().enumerate() {
        evidence.id = format!("e{}{}", now(), index);
    }
    let evidence_dir = case_dir.join("evidence");
    let persist_result = (|| -> Result<(), String> {
        fs::create_dir_all(&evidence_dir)
            .map_err(|error| format!("Could not create evidence folder: {error}"))?;
        for (evidence, contents) in package.case.evidence.iter().zip(&evidence_files) {
            fs::write(evidence_dir.join(&evidence.id), contents)
                .map_err(|error| format!("Could not save evidence '{}': {error}", evidence.name))?;
        }
        let case_json = serde_json::to_vec_pretty(&package.case)
            .map_err(|error| format!("Could not encode imported case: {error}"))?;
        fs::write(case_dir.join("case.json"), case_json)
            .map_err(|error| format!("Could not save imported case: {error}"))?;
        let events_json = serde_json::to_vec(&package.events)
            .map_err(|error| format!("Could not encode imported logs: {error}"))?;
        fs::write(case_dir.join("events.json"), events_json)
            .map_err(|error| format!("Could not save imported logs: {error}"))?;
        Ok(())
    })();
    if let Err(error) = persist_result {
        let _ = fs::remove_dir_all(&case_dir);
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    let next_id = package
        .events
        .iter()
        .map(|event| event.id)
        .max()
        .unwrap_or(0);
    app.cases.write().unwrap().insert(
        id.clone(),
        CaseData {
            case: package.case,
            events: package.events,
            next_id,
            folder: case_dir,
        },
    );
    Json(json!({"id": id, "title": original_title})).into_response()
}

// ---------- per-case log investigation (LogLens) ----------
#[derive(Deserialize, Default, Clone)]
struct Filter {
    types: Option<String>,
    sources: Option<String>,
    q: Option<String>,
    actor: Option<String>,
    ip: Option<String>,
    event: Option<String>,
    exclude_patterns: Option<String>,
    find_actor: Option<String>,
    find_ip: Option<String>,
    find_event: Option<String>,
    facet_all: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<usize>,
    offset: Option<usize>,
    desc: Option<bool>,
    all_facets: Option<bool>,
}
fn set(s: &Option<String>) -> Vec<String> {
    s.as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

fn split_filter_values(value: Option<&str>, split_whitespace: bool) -> Vec<String> {
    value
        .unwrap_or("")
        .split(|c: char| {
            c == ';'
                || c == '\n'
                || c == '\r'
                || (split_whitespace && (c == ',' || c.is_whitespace()))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

fn wildcard_match(value: &[u8], pattern: &[u8]) -> bool {
    let (mut value_index, mut pattern_index) = (0, 0);
    let (mut star_index, mut retry_index) = (None, 0);

    while value_index < value.len() {
        if pattern_index < pattern.len()
            && pattern[pattern_index] != b'*'
            && pattern[pattern_index] == value[value_index]
        {
            value_index += 1;
            pattern_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            retry_index = value_index;
        } else if let Some(star) = star_index {
            retry_index += 1;
            value_index = retry_index;
            pattern_index = star + 1;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn event_matches_exclusion(e: &Event, patterns: &[Vec<u8>]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let timestamp =
        e.ts.and_then(chrono::DateTime::from_timestamp_millis)
            .map(|timestamp| timestamp.format("%Y-%m-%d %H:%M:%S").to_string());
    let displayed_values = [
        e.file.as_str(),
        e.log_type.as_str(),
        e.source.as_str(),
        e.actor.as_str(),
        e.event.as_str(),
        e.ip.as_str(),
        e.summary.as_str(),
    ];
    let matches_value = |value: &str| {
        let value = value.to_lowercase();
        patterns
            .iter()
            .any(|pattern| wildcard_match(value.as_bytes(), pattern))
    };
    timestamp.as_deref().is_some_and(matches_value)
        || displayed_values.iter().any(|value| matches_value(value))
        || e.fields.values().any(|value| matches_value(value))
}

fn matches(
    e: &Event,
    f: &Filter,
    types: &[String],
    sources: &[String],
    q: &str,
    excluded_event_ids: &HashSet<u64>,
) -> bool {
    if !types.is_empty() && !types.contains(&e.log_type) {
        return false;
    }
    if !sources.is_empty() && !sources.contains(&e.source) {
        return false;
    }
    if let Some(a) = &f.actor {
        let actors = split_filter_values(Some(a), false);
        if !actors.is_empty()
            && !actors
                .iter()
                .any(|actor| e.actor.eq_ignore_ascii_case(actor))
        {
            return false;
        }
    }
    if let Some(i) = &f.ip {
        let ips = split_filter_values(Some(i), true);
        if !ips.is_empty() && !ips.iter().any(|ip| e.ip.eq_ignore_ascii_case(ip)) {
            return false;
        }
    }
    if let Some(v) = &f.event {
        let v = v.trim();
        if !v.is_empty() && !e.event.eq_ignore_ascii_case(v) {
            return false;
        }
    }
    if excluded_event_ids.contains(&e.id) {
        return false;
    }
    if let Some(from) = f.from {
        if e.ts.is_none_or(|t| t < from) {
            return false;
        }
    }
    if let Some(to) = f.to {
        if e.ts.is_none_or(|t| t > to) {
            return false;
        }
    }
    let q = q.trim();
    if !q.is_empty()
        && !(e.fields.values().any(|v| v.to_lowercase().contains(q))
            || e.file.to_lowercase().contains(q)
            || e.log_type.to_lowercase().contains(q))
    {
        return false;
    }
    true
}

#[derive(Clone, Copy)]
enum Facet {
    Actor,
    Ip,
    Event,
}

#[derive(Clone, Copy)]
enum CategoryFacet {
    LogType,
    Source,
}

fn category_facet_values(
    events: &[Event],
    f: &Filter,
    facet: CategoryFacet,
    limit: usize,
    excluded_event_ids: &HashSet<u64>,
) -> (Vec<serde_json::Value>, usize) {
    let mut base = f.clone();
    match facet {
        CategoryFacet::LogType => base.types = None,
        CategoryFacet::Source => base.sources = None,
    }
    let types = set(&base.types);
    let sources = set(&base.sources);
    let q = base.q.clone().unwrap_or_default().to_lowercase();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if !matches(event, &base, &types, &sources, &q, excluded_event_ids) {
            continue;
        }
        let value = match facet {
            CategoryFacet::LogType => &event.log_type,
            CategoryFacet::Source => &event.source,
        };
        if !value.is_empty() {
            *counts.entry(value.clone()).or_default() += 1;
        }
    }
    let count = counts.len();
    (top(counts, limit), count)
}

fn facet_values(
    events: &[Event],
    f: &Filter,
    facet: Facet,
    search: Option<&str>,
    limit: usize,
    excluded_event_ids: &HashSet<u64>,
) -> (Vec<serde_json::Value>, usize) {
    let mut base = f.clone();
    match facet {
        Facet::Actor if f.facet_all.as_deref() == Some("actor") => base.actor = None,
        Facet::Ip if f.facet_all.as_deref() == Some("ip") => base.ip = None,
        Facet::Event if f.facet_all.as_deref() == Some("event") => base.event = None,
        _ => {}
    }
    let needle = search.unwrap_or("").trim().to_lowercase();
    let types = set(&base.types);
    let sources = set(&base.sources);
    let q = base.q.clone().unwrap_or_default().to_lowercase();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if !matches(event, &base, &types, &sources, &q, excluded_event_ids) {
            continue;
        }
        let value = match facet {
            Facet::Actor => &event.actor,
            Facet::Ip => &event.ip,
            Facet::Event => &event.event,
        };
        if !value.is_empty() && (needle.is_empty() || value.to_lowercase().contains(&needle)) {
            *counts.entry(value.clone()).or_default() += 1;
        }
    }
    let count = counts.len();
    (top(counts, limit), count)
}

fn top(m: HashMap<String, usize>, n: usize) -> Vec<serde_json::Value> {
    let mut v: Vec<_> = m.into_iter().filter(|(k, _)| !k.is_empty()).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.into_iter()
        .take(n)
        .map(|(k, c)| json!({"k": k, "n": c}))
        .collect()
}
#[cfg(test)]
mod log_facet_tests {
    use super::*;

    fn event(source: &str, log_type: &str, actor: &str, ip: &str) -> Event {
        Event {
            id: 1,
            file: "events.csv".into(),
            source: source.into(),
            log_type: log_type.into(),
            ts: Some(1_700_000_000_000),
            actor: actor.into(),
            event: "Sign-in".into(),
            ip: ip.into(),
            summary: String::new(),
            fields: BTreeMap::from([("Subject".into(), "Routine report".into())]),
        }
    }

    #[test]
    fn unbounded_facets_include_all_nonempty_values() {
        let facets = top(
            HashMap::from([
                ("alpha".to_string(), 1),
                ("beta".to_string(), 3),
                ("".to_string(), 8),
            ]),
            usize::MAX,
        );

        assert_eq!(facets.len(), 2);
        assert_eq!(facets[0]["k"], "beta");
        assert_eq!(facets[1]["k"], "alpha");
    }

    #[test]
    fn source_and_type_facets_follow_other_filters_in_both_directions() {
        let events = vec![
            event("mail-a.csv", "gmail", "alice", "203.0.113.1"),
            event("mail-a.csv", "gmail", "alice", "203.0.113.1"),
            event("mail-b.csv", "gmail", "bob", "203.0.113.2"),
            event("drive.csv", "drive", "carol", "203.0.113.3"),
        ];
        let mut events = events;
        events[0].ts = Some(1_000);
        events[1].ts = Some(2_000);
        events[2].ts = Some(3_000);
        events[3].ts = Some(3_000);

        let mut filter = Filter::default();
        filter.from = Some(2_000);
        let no_exclusions = HashSet::new();
        let (types, type_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::LogType,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(type_count, 2);
        assert_eq!(types[0]["k"], "gmail");
        assert_eq!(types[0]["n"], 2);
        assert_eq!(types[1]["k"], "drive");

        filter.types = Some("gmail".into());
        let (sources, source_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::Source,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(source_count, 2);
        assert_eq!(sources.len(), 2);
        assert!(sources.iter().all(|source| source["k"] != "drive.csv"));

        filter.types = None;
        filter.sources = Some("drive.csv".into());
        let (types, type_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::LogType,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(type_count, 1);
        assert_eq!(types[0]["k"], "drive");
        assert_eq!(types[0]["n"], 1);

        filter.sources = None;
        filter.q = Some("gmail".into());
        let (sources, source_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::Source,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(source_count, 2);
        assert!(sources.iter().all(|source| source["k"] != "drive.csv"));
    }

    #[test]
    fn filters_trim_values_and_accept_multiple_ip_addresses() {
        let target = event("mail.csv", "gmail", "Alice", "2001:db8::7");
        let mut filter = Filter::default();
        filter.actor = Some(" Alice ".into());
        filter.ip = Some("203.0.113.9,\n 2001:db8::7 ".into());

        assert!(matches(
            &target,
            &filter,
            &[],
            &[],
            "  routine  ",
            &HashSet::new()
        ));
    }

    #[test]
    fn actor_filter_accepts_multiple_exact_values() {
        let alice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        let bob = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        let mallory = event("mail.csv", "gmail", "Mallory", "203.0.113.3");
        let mut filter = Filter::default();
        filter.actor = Some("Alice\nBob".into());

        assert!(matches(&alice, &filter, &[], &[], "", &HashSet::new()));
        assert!(matches(&bob, &filter, &[], &[], "", &HashSet::new()));
        assert!(!matches(&mallory, &filter, &[], &[], "", &HashSet::new()));
    }

    #[test]
    fn facets_follow_active_filters_and_all_actor_picker_keeps_other_filters() {
        let events = vec![
            event("mail.csv", "gmail", "Alice", "203.0.113.1"),
            event("mail.csv", "gmail", "Bob", "203.0.113.1"),
            event("mail.csv", "gmail", "Bob", "203.0.113.2"),
        ];
        let mut filter = Filter::default();
        filter.ip = Some("203.0.113.1".into());
        filter.actor = Some("Alice".into());

        let no_exclusions = HashSet::new();
        let (_, selected_ip_count) = facet_values(
            &events,
            &filter,
            Facet::Ip,
            None,
            usize::MAX,
            &no_exclusions,
        );
        let (selected_actors, selected_actor_count) = facet_values(
            &events,
            &filter,
            Facet::Actor,
            None,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(selected_ip_count, 1);
        assert_eq!(selected_actor_count, 1);
        assert_eq!(selected_actors[0]["k"], "Alice");

        filter.facet_all = Some("actor".into());
        let (actor_candidates, candidate_count) = facet_values(
            &events,
            &filter,
            Facet::Actor,
            None,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(candidate_count, 2);
        assert_eq!(actor_candidates.len(), 2);
        assert_eq!(actor_candidates[0]["k"], "Alice");
        assert_eq!(actor_candidates[1]["k"], "Bob");
    }

    #[test]
    fn exclusions_support_multiple_case_insensitive_globs_across_event_values() {
        let target = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        let mut filter = Filter::default();
        filter.exclude_patterns = Some("missing\nPROD-*\n203.0.113.*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter);
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("*113.1".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter);
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        let mut target = target;
        target
            .fields
            .insert("Computer".into(), "Prod-Web-01".into());
        filter.exclude_patterns = Some("missing\nPROD-*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter);
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("Prod".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter);
        assert!(matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("*routine REPORT*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter);
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));
    }

    #[test]
    fn legacy_evidence_defaults_to_no_figure_title() {
        let evidence: Evidence = serde_json::from_str(
            r#"{"id":"image-1","name":"screenshot.png","size":10,"sha256":"abc","added":1}"#,
        )
        .expect("legacy evidence should deserialize");
        assert!(evidence.title.is_empty());
    }

    #[test]
    fn evidence_preview_serves_only_supported_raster_image_types() {
        assert_eq!(
            evidence_image_content_type("screenshot.PNG"),
            Some("image/png")
        );
        assert_eq!(
            evidence_image_content_type("capture.jpeg"),
            Some("image/jpeg")
        );
        assert_eq!(evidence_image_content_type("notes.txt"), None);
        assert_eq!(evidence_image_content_type("active.svg"), None);
    }
}
#[cfg(test)]
mod case_package_tests {
    use super::*;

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
        }
    }

    #[test]
    fn case_package_preserves_case_data_and_verifies_evidence() {
        let contents = b"evidence contents";
        let hash = format!("{:x}", Sha256::digest(contents));
        let package = package_with_evidence(contents, hash);
        let bytes = package_bytes(&package, contents);

        let (imported, evidence) = read_case_package(&bytes).unwrap();

        assert_eq!(imported.case.title, "Package test");
        assert_eq!(imported.case.timeline.len(), 1);
        assert_eq!(imported.case.evidence[0].name, "test.txt");
        assert_eq!(evidence, vec![contents.to_vec()]);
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
}
fn exclusion_patterns(f: &Filter) -> Vec<Vec<u8>> {
    f.exclude_patterns
        .as_deref()
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(|pattern| pattern.to_lowercase().into_bytes())
        .collect()
}

fn excluded_event_ids(events: &[Event], f: &Filter) -> HashSet<u64> {
    let patterns = exclusion_patterns(f);
    if patterns.is_empty() {
        return HashSet::new();
    }
    events
        .iter()
        .filter(|event| event_matches_exclusion(event, &patterns))
        .map(|event| event.id)
        .collect()
}

fn filtered<'a>(evs: &'a [Event], f: &Filter, excluded_event_ids: &HashSet<u64>) -> Vec<&'a Event> {
    let (types, sources) = (set(&f.types), set(&f.sources));
    let q = f.q.clone().unwrap_or_default().to_lowercase();
    let mut hits: Vec<&Event> = evs
        .iter()
        .filter(|e| matches(e, f, &types, &sources, &q, excluded_event_ids))
        .collect();
    hits.sort_by_key(|e| (e.ts.unwrap_or(i64::MIN), e.id));
    if f.desc.unwrap_or(false) {
        hits.reverse();
    }
    hits
}

async fn query(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(f): Query<Filter>,
) -> Response {
    let g = app.cases.read().unwrap();
    let Some(d) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let excluded_event_ids = excluded_event_ids(&d.events, &f);
    let hits = filtered(&d.events, &f, &excluded_event_ids);
    let all_facets = f.all_facets.unwrap_or(false);
    let common_facet_limit = if all_facets { usize::MAX } else { 50 };
    let (types, type_count) = category_facet_values(
        &d.events,
        &f,
        CategoryFacet::LogType,
        common_facet_limit,
        &excluded_event_ids,
    );
    let (sources, source_count) = category_facet_values(
        &d.events,
        &f,
        CategoryFacet::Source,
        common_facet_limit,
        &excluded_event_ids,
    );
    let (actors, actor_count) = facet_values(
        &d.events,
        &f,
        Facet::Actor,
        f.find_actor.as_deref(),
        if f.facet_all.as_deref() == Some("actor") {
            usize::MAX
        } else if f.find_actor.as_deref().unwrap_or("").trim().is_empty() {
            8
        } else {
            50
        },
        &excluded_event_ids,
    );
    let (ips, ip_count) = facet_values(
        &d.events,
        &f,
        Facet::Ip,
        f.find_ip.as_deref(),
        if f.facet_all.as_deref() == Some("ip") {
            usize::MAX
        } else if f.find_ip.as_deref().unwrap_or("").trim().is_empty() {
            8
        } else {
            50
        },
        &excluded_event_ids,
    );
    let (names, name_count) = facet_values(
        &d.events,
        &f,
        Facet::Event,
        f.find_event.as_deref(),
        if f.facet_all.as_deref() == Some("event") {
            usize::MAX
        } else if f.find_event.as_deref().unwrap_or("").trim().is_empty() {
            8
        } else {
            50
        },
        &excluded_event_ids,
    );
    let stamped: Vec<(i64, &str)> = hits
        .iter()
        .filter_map(|e| e.ts.map(|t| (t, e.log_type.as_str())))
        .collect();
    let (mut lo, mut hi) = (i64::MAX, i64::MIN);
    for (t, _) in &stamped {
        lo = lo.min(*t);
        hi = hi.max(*t);
    }
    let (mut buckets, mut width) = (vec![], 0);
    if !stamped.is_empty() {
        width = ((hi - lo) / 80).max(1000);
        let mut m: BTreeMap<i64, BTreeMap<&str, usize>> = BTreeMap::new();
        for (t, ty) in &stamped {
            *m.entry(lo + (t - lo) / width * width)
                .or_default()
                .entry(ty)
                .or_default() += 1;
        }
        buckets = m
            .into_iter()
            .map(|(t, c)| json!({"t": t, "c": c}))
            .collect();
    }
    let page: Vec<&&Event> = hits
        .iter()
        .skip(f.offset.unwrap_or(0))
        .take(f.limit.unwrap_or(200).min(2000))
        .collect();
    let facet_counts = json!({
        "types": type_count, "sources": source_count, "actors": actor_count,
        "ips": ip_count, "names": name_count
    });
    Json(json!({"total": hits.len(), "all": d.events.len(), "no_ts": hits.len() - stamped.len(), "events": page,
        "buckets": buckets, "bucket_ms": width, "facet_counts": facet_counts,
        "types": types, "sources": sources,
        "actors": actors, "ips": ips, "names": names})).into_response()
}

async fn upload(State(app): State<Shared>, Path(id): Path<String>, mut mp: Multipart) -> Response {
    let (mut ltype, mut source) = ("auto".to_string(), String::new());
    let mut results = vec![];
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(String::from) {
            let data = match field.bytes().await {
                Ok(d) => d,
                Err(e) => {
                    results.push(json!({"file": fname, "error": e.to_string()}));
                    continue;
                }
            };
            let src = if source.is_empty() {
                fname.clone()
            } else {
                source.clone()
            };
            let mut g = app.cases.write().unwrap();
            let Some(d) = g.get_mut(&id) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let mut nid = d.next_id;
            match parse::parse_file(&fname, &data, &ltype, &src, &mut nid) {
                Ok(evs) => {
                    let n = evs.len();
                    let kind = evs.first().map(|e| e.log_type.clone()).unwrap_or_default();
                    let undated = evs.iter().filter(|e| e.ts.is_none()).count();
                    let old_len = d.events.len();
                    let old_next_id = d.next_id;
                    d.next_id = nid;
                    d.events.extend(evs);
                    if let Err(error) = save_events(&d.folder, &d.events) {
                        d.events.truncate(old_len);
                        d.next_id = old_next_id;
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    results.push(
                        json!({"file": fname, "events": n, "log_type": kind, "undated": undated}),
                    );
                }
                Err(e) => results.push(json!({"file": fname, "error": e})),
            }
        } else {
            let v = field.text().await.unwrap_or_default();
            match name.as_str() {
                "log_type" => ltype = v,
                "source" => source = v.trim().to_string(),
                _ => {}
            }
        }
    }
    Json(json!({"results": results})).into_response()
}

#[derive(Deserialize)]
struct ClearQ {
    source: Option<String>,
}
async fn clear(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(c): Query<ClearQ>,
) -> Response {
    let mut g = app.cases.write().unwrap();
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let old_events = d.events.clone();
    match c.source {
        Some(s) => d.events.retain(|e| e.source != s),
        None => d.events.clear(),
    }
    if let Err(error) = save_events(&d.folder, &d.events) {
        d.events = old_events;
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}
async fn export(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(f): Query<Filter>,
) -> Response {
    let g = app.cases.read().unwrap();
    let Some(d) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut w = csv::Writer::from_writer(vec![]);
    let _ = w.write_record([
        "time_utc", "log_type", "source", "file", "actor", "event", "ip", "summary",
    ]);
    let excluded_event_ids = excluded_event_ids(&d.events, &f);
    for e in filtered(&d.events, &f, &excluded_event_ids) {
        let t =
            e.ts.and_then(chrono::DateTime::from_timestamp_millis)
                .map(|d| d.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                .unwrap_or_default();
        let _ = w.write_record([
            &t,
            &e.log_type,
            &e.source,
            &e.file,
            &e.actor,
            &e.event,
            &e.ip,
            &e.summary,
        ]);
    }

    (
        [
            (header::CONTENT_TYPE, "text/csv"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"loglens-export.csv\"",
            ),
        ],
        w.into_inner().unwrap_or_default(),
    )
        .into_response()
}

async fn get_intel_settings(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(intel::public_settings(&app.intel.read().unwrap()))
}

async fn get_storage(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({
        "path": app.dir.display().to_string(),
        "settings_path": app.settings_dir.display().to_string(),
        "previous_path": app.previous_case_dir.read().unwrap().as_ref().map(|path| path.display().to_string()),
        "configurable": app.storage_config.is_some()
    }))
}

#[derive(Deserialize)]
struct GeolocationLookupRequest {
    #[serde(default)]
    ips: Vec<String>,
}

fn geolocation_status(state: &geolocation::DatabaseState) -> serde_json::Value {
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

async fn get_geolocation(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(geolocation_status(&app.geolocation.read().unwrap()))
}

async fn lookup_geolocation(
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

async fn upload_geolocation(State(app): State<Shared>, mut multipart: Multipart) -> Response {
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

async fn remove_geolocation(State(app): State<Shared>) -> Response {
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

async fn pick_storage_folder() -> Response {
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

async fn select_case_folder(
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

async fn merge_previous_cases(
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

async fn put_intel_settings(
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
            *settings = next;
            Json(intel::public_settings(&settings)).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

#[derive(Deserialize)]
struct IntelCheckRequest {
    indicators: Vec<IntelIndicator>,
}

#[derive(Deserialize)]
struct IntelIndicator {
    kind: String,
    value: String,
}

async fn check_intel(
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

// ---------- evidence ----------
async fn ev_upload(
    State(app): State<Shared>,
    Path(id): Path<String>,
    mut mp: Multipart,
) -> Response {
    let (mut by, mut note) = (String::new(), String::new());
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
async fn ev_get(State(app): State<Shared>, Path((id, eid)): Path<(String, String)>) -> Response {
    let g = app.cases.read().unwrap();
    let Some(data) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(ev) = data.case.evidence.iter().find(|e| e.id == eid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match fs::read(data.folder.join("evidence").join(&ev.id)) {
        Ok(b) => {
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
fn evidence_image_content_type(name: &str) -> Option<&'static str> {
    let extension = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match extension.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}
async fn ev_preview(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
) -> Response {
    let g = app.cases.read().unwrap();
    let Some(data) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(ev) = data.case.evidence.iter().find(|e| e.id == eid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(content_type) = evidence_image_content_type(&ev.name) else {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    };
    match fs::read(data.folder.join("evidence").join(&ev.id)) {
        Ok(bytes) => ([(header::CONTENT_TYPE, content_type)], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn ev_del(State(app): State<Shared>, Path((id, eid)): Path<(String, String)>) -> StatusCode {
    let mut g = app.cases.write().unwrap();
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND;
    };
    if let Some(i) = d.case.evidence.iter().position(|e| e.id == eid) {
        let evidence = d.case.evidence[i].clone();
        let mut case = d.case.clone();
        case.evidence.remove(i);
        let folder = match save_case(&app.dir, Some(&d.folder), &case) {
            Ok(folder) => folder,
            Err(error) => {
                eprintln!("{error}");
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
        };
        d.case = case;
        d.folder = folder;
        if let Err(error) = fs::remove_file(d.folder.join("evidence").join(&evidence.id)) {
            eprintln!(
                "Could not remove evidence file '{}': {error}",
                evidence.name
            );
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    }
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
struct EvPatch {
    title: Option<String>,
    note: Option<String>,
    skip: Option<bool>,
}

async fn ev_patch(
    State(app): State<Shared>,
    Path((id, eid)): Path<(String, String)>,
    Json(p): Json<EvPatch>,
) -> Response {
    let mut g = app.cases.write().unwrap();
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

// ---------- playbooks (category definitions edited in the UI) ----------
async fn get_playbooks(State(app): State<Shared>) -> Response {
    let v: serde_json::Value = fs::read(app.settings_dir.join("playbooks.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(json!({}));
    Json(v).into_response()
}
async fn put_playbooks(State(app): State<Shared>, Json(v): Json<serde_json::Value>) -> StatusCode {
    match fs::write(
        app.settings_dir.join("playbooks.json"),
        serde_json::to_vec_pretty(&v).unwrap_or_default(),
    ) {
        Ok(_) => StatusCode::NO_CONTENT,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

// ---------- cross-case search and relations ----------
#[derive(Deserialize)]
struct SQ {
    q: String,
}
async fn search(State(app): State<Shared>, Query(s): Query<SQ>) -> Json<serde_json::Value> {
    let q = s.q.trim().to_lowercase();
    if q.len() < 2 {
        return Json(json!([]));
    }
    let g = app.cases.read().unwrap();
    let mut out = vec![];
    for d in g.values() {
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
        let ev: Vec<&Event> = d
            .events
            .iter()
            .filter(|e| e.fields.values().any(|v| v.to_lowercase().contains(&q)))
            .collect();
        if !ev.is_empty() {
            hits.push(json!({"k": "events", "t": format!("{} matching log events", ev.len())}));
        }
        if !hits.is_empty() {
            hits.truncate(12);
            out.push(
                json!({"id": c.id, "title": c.title, "category": c.category_label, "hits": hits}),
            );
        }
    }
    Json(json!(out))
}
async fn related(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    let g = app.cases.read().unwrap();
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
    for (oid, o) in g.iter() {
        if *oid == id {
            continue;
        }
        if o.case.links.iter().any(|l| l.id == id) {
            linked_by.push(json!({"id": oid, "title": o.case.title}));
        }
        let shared: Vec<&str> = mine
            .iter()
            .filter(|(k, v)| {
                o.case
                    .iocs
                    .iter()
                    .any(|i| i.value.trim().eq_ignore_ascii_case(v))
                    || ((k == "ip" || k == "user")
                        && o.events.iter().any(|e| {
                            e.ip.eq_ignore_ascii_case(v) || e.actor.eq_ignore_ascii_case(v)
                        }))
            })
            .map(|(_, v)| v.as_str())
            .collect();
        if !shared.is_empty() {
            rel.push(json!({"id": oid, "title": o.case.title, "category": o.case.category_label, "shared": shared}));
        }
    }
    Json(json!({"related": rel, "linked_by": linked_by})).into_response()
}

// ---------- entity graph ----------
#[derive(Deserialize)]
struct GQ {
    all: Option<bool>,
    group: Option<bool>,
}
/// Network a non-IOC address belongs to: IPv4 /24, IPv6 /48.
fn net_of(ip: &str) -> Option<String> {
    if let Ok(a) = ip.parse::<std::net::Ipv4Addr>() {
        let o = a.octets();
        return Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]));
    }
    if let Ok(a) = ip.parse::<std::net::Ipv6Addr>() {
        let s = a.segments();
        return Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]));
    }
    None
}
async fn graph(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(gq): Query<GQ>,
) -> Response {
    let g = app.cases.read().unwrap();
    let Some(d) = g.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let all = gq.all.unwrap_or(false);
    let iocs: Vec<(String, String)> = d
        .case
        .iocs
        .iter()
        .map(|i| (i.kind.clone(), i.value.trim().to_lowercase()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let is_ioc = |k: &str, v: &str| iocs.iter().any(|(ik, iv)| ik == k && iv == v);
    let subs: Vec<&(String, String)> = iocs
        .iter()
        .filter(|(k, _)| k != "ip" && k != "user")
        .collect();
    let mut nodes: HashMap<String, (String, String, bool, usize)> = HashMap::new(); // id -> kind,value,ioc,count
    let mut edges: HashMap<(String, String), usize> = HashMap::new();
    for (k, v) in &iocs {
        nodes.insert(format!("{k}:{v}"), (k.clone(), v.clone(), true, 0));
    }
    for e in &d.events {
        let mut ents: Vec<(String, String, bool)> = vec![];
        let a = e.actor.trim().to_lowercase();
        let ip = e.ip.trim().to_lowercase();
        if !a.is_empty() {
            let i = is_ioc("user", &a);
            ents.push(("user".into(), a, i));
        }
        if !ip.is_empty() {
            let i = is_ioc("ip", &ip);
            ents.push(("ip".into(), ip, i));
        }
        if !subs.is_empty() {
            for (k, v) in &subs {
                if e.fields
                    .values()
                    .any(|f| f.to_lowercase().contains(v.as_str()))
                {
                    ents.push((k.clone(), v.clone(), true));
                }
            }
        }
        if !all && !ents.iter().any(|x| x.2) {
            continue;
        }
        for x in &ents {
            nodes
                .entry(format!("{}:{}", x.0, x.1))
                .or_insert((x.0.clone(), x.1.clone(), x.2, 0))
                .3 += 1;
        }
        for i in 0..ents.len() {
            for j in i + 1..ents.len() {
                let (p, q) = (
                    format!("{}:{}", ents[i].0, ents[i].1),
                    format!("{}:{}", ents[j].0, ents[j].1),
                );
                if p == q {
                    continue;
                }
                *edges
                    .entry(if p < q { (p, q) } else { (q, p) })
                    .or_default() += 1;
            }
        }
    }
    // collapse look-alike addresses (same network, not an IOC) into one node so shared infrastructure stays readable
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    if gq.group.unwrap_or(true) {
        for n in nodes.values() {
            if n.0 == "ip" && !n.2 {
                if let Some(p) = net_of(&n.1) {
                    members.entry(p).or_default().push(n.1.clone());
                }
            }
        }
        members.retain(|_, v| v.len() >= 2);
    }
    let mut remap: HashMap<String, String> = HashMap::new();
    for (nid, n) in &nodes {
        if n.0 == "ip" && !n.2 {
            if let Some(p) = net_of(&n.1) {
                if members.contains_key(&p) {
                    remap.insert(nid.clone(), format!("net:{p}"));
                }
            }
        }
    }
    if !remap.is_empty() {
        let mut n2: HashMap<String, (String, String, bool, usize)> = HashMap::new();
        for (nid, n) in nodes {
            match remap.get(&nid) {
                Some(g) => {
                    n2.entry(g.clone())
                        .or_insert(("net".into(), g[4..].to_string(), false, 0))
                        .3 += n.3;
                }
                None => {
                    n2.insert(nid, n);
                }
            }
        }
        nodes = n2;
        let mut e2: HashMap<(String, String), usize> = HashMap::new();
        for ((a, b), w) in edges {
            let (a, b) = (
                remap.get(&a).cloned().unwrap_or(a),
                remap.get(&b).cloned().unwrap_or(b),
            );
            if a == b {
                continue;
            }
            *e2.entry(if a < b { (a, b) } else { (b, a) }).or_default() += w;
        }
        edges = e2;
    }
    let mut nv: Vec<_> = nodes.into_iter().collect();
    nv.sort_by_key(|(_, n)| std::cmp::Reverse((n.2, n.3)));
    nv.truncate(250);
    let keep: std::collections::HashSet<&String> = nv.iter().map(|(i, _)| i).collect();
    let ev: Vec<_> = edges
        .iter()
        .filter(|((a, b), _)| keep.contains(a) && keep.contains(b))
        .map(|((a, b), w)| json!({"a": a, "b": b, "w": w}))
        .collect();
    let nj: Vec<_> = nv.iter().map(|(i, n)| json!({"id": i, "kind": n.0, "value": n.1, "ioc": n.2, "n": n.3, "members": members.get(&n.1).map(|v| v.iter().take(60).collect::<Vec<_>>())})).collect();
    Json(json!({"nodes": nj, "edges": ev})).into_response()
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("LOGLENS_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    let (settings_dir, dir, storage_config, previous_case_dir) = match resolve_data_dirs() {
        Ok(location) => location,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let intel_settings = match intel::load(&settings_dir) {
        Ok(settings) => settings,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let geolocation_database = geolocation::load_database(&settings_dir);
    let app = Arc::new(App {
        cases: RwLock::new(load_all(&dir)),
        dir: dir.clone(),
        settings_dir,
        storage_config,
        previous_case_dir: RwLock::new(previous_case_dir),
        intel: RwLock::new(intel_settings),
        geolocation: RwLock::new(geolocation_database),
    });
    let router = Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../static/index.html")) }),
        )
        .route(
            "/favicon.ico",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/x-icon")],
                    include_bytes!("../assets/favicon.ico").as_slice(),
                )
            }),
        )
        .route("/api/cases", get(list_cases).post(create_case))
        .route("/api/cases/import", post(import_case_package))
        .route(
            "/api/cases/:id",
            get(get_case)
                .put(put_case)
                .patch(set_case_archived)
                .delete(delete_case),
        )
        .route("/api/cases/:id/package", get(export_case_package))
        .route("/api/cases/:id/report.docx", get(report_docx))
        .route("/api/cases/:id/short-report/:kind", get(short_report_docx))
        .route("/api/cases/:id/evidence", post(ev_upload))
        .route(
            "/api/cases/:id/evidence/:eid",
            get(ev_get).delete(ev_del).patch(ev_patch),
        )
        .route("/api/cases/:id/evidence/:eid/preview", get(ev_preview))
        .route("/api/cases/:id/related", get(related))
        .route("/api/cases/:id/graph", get(graph))
        .route("/api/search", get(search))
        .route("/api/playbooks", get(get_playbooks).put(put_playbooks))
        .route(
            "/api/intel/settings",
            get(get_intel_settings).put(put_intel_settings),
        )
        .route("/api/storage", get(get_storage).post(select_case_folder))
        .route("/api/storage/pick", get(pick_storage_folder))
        .route("/api/storage/merge", post(merge_previous_cases))
        .route("/api/intel/check", post(check_intel))
        .route(
            "/api/geolocation",
            get(get_geolocation)
                .post(upload_geolocation)
                .delete(remove_geolocation),
        )
        .route("/api/geolocation/lookup", post(lookup_geolocation))
        .route("/api/cases/:id/query", get(query))
        .route("/api/cases/:id/export", get(export))
        .route("/api/cases/:id/upload", post(upload))
        .route("/api/cases/:id/clear", axum::routing::delete(clear))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024 * 1024))
        .with_state(app);
    // 127.0.0.1 only: case data never leaves this machine and nothing else on the network can reach the tool.
    let addr = format!("127.0.0.1:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Cannot bind {addr}: {e}. Set LOGLENS_PORT to use another port.");
            std::process::exit(1);
        }
    };
    let url = format!("http://{addr}");
    println!(
        "LogLens running at {url}\nCase data folder: {}\n(Ctrl+C to stop)",
        dir.display()
    );
    if !std::env::args().any(|a| a == "--no-browser") {
        #[cfg(windows)]
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn();
    }
    axum::serve(listener, router).await.unwrap();
}
