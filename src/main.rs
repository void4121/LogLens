mod geolocation;
mod guard;
mod integrity;
mod intel;
mod parse;
mod report;
mod sync;
use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use parse::Event;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    io::{Cursor, Read, Write},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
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
    #[serde(default)]
    pub repo: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Ioc {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub source_entities: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct RegistryCase {
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub added_at: i64,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct RegistryRecord {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_registry_classification")]
    pub classification: String,
    #[serde(default)]
    pub confidence: u8,
    #[serde(default)]
    pub tlp: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub cases: Vec<RegistryCase>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}
fn default_registry_classification() -> String {
    "unknown".into()
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct RegistryPayload {
    #[serde(default)]
    pub records: Vec<RegistryRecord>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct KnowledgeFolder {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub order: u32,
    #[serde(default)]
    pub parent_id: String,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct KnowledgePage {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub folder_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct KnowledgeBase {
    #[serde(default)]
    pub folders: Vec<KnowledgeFolder>,
    #[serde(default)]
    pub pages: Vec<KnowledgePage>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct CaseEntity {
    pub id: String,
    pub field: String,
    pub value: String,
    #[serde(default)]
    pub event_ids: Vec<u64>,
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
        assert!(legacy.response_dismissed_suggestions.is_empty());
        assert_eq!(legacy.response_mode, "manual");

        let manual: Case = serde_json::from_str(r#"{"response_mode":"manual"}"#)
            .expect("explicit manual mode should load");
        assert_eq!(manual.response_mode, "manual");

        let archived: Case = serde_json::from_str(
            r#"{"mode":"investigation","archived":true,"title":"Investigation","response_dismissed_suggestions":{"analysis":["Review authentication logs"]},"report_workflow":{"qa":{"timeline":{"state":"approved","content_hash":"abc","reviewed_at":123,"reviewed_by":"Analyst"}},"finalized_at":456,"finalized_by":"Analyst","finalized_hash":"def"}}"#,
        )
        .expect("case metadata should deserialize");
        assert!(matches!(archived.mode, CaseMode::Investigation));
        assert!(archived.archived);
        let encoded = serde_json::to_vec(&archived).expect("case metadata should serialize");
        let archived: Case =
            serde_json::from_slice(&encoded).expect("case metadata should round-trip");
        assert_eq!(archived.report_workflow.qa["timeline"].content_hash, "abc");
        assert_eq!(archived.report_workflow.finalized_at, Some(456));
        assert_eq!(
            archived.response_dismissed_suggestions["analysis"],
            ["Review authentication logs"]
        );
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
    pub response_dismissed_suggestions: BTreeMap<String, Vec<String>>,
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
    pub entities: Vec<CaseEntity>,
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
    case_stamp: Option<sync::FileStamp>,
    events: Vec<Event>,
    events_loaded: bool,
    /// The events file as it was when `events` last matched it.
    events_stamp: Option<sync::FileStamp>,
    loaded_repo_id: Option<String>,
    event_count: Option<usize>,
    has_logs: bool,
    next_id: u64,
    repositories: Vec<LogRepository>,
    repository_next_event_id: u64,
    repository_load_error: Option<String>,
    folder: PathBuf,
}
#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct LogRepository {
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    event_count: Option<usize>,
    #[serde(default)]
    has_logs: bool,
}
#[derive(Serialize, Deserialize)]
struct LogRepositoriesFile {
    repositories: Vec<LogRepository>,
    #[serde(default)]
    next_event_id: u64,
}
#[derive(Serialize, Deserialize)]
struct CasePackage {
    format: String,
    version: u8,
    case: Case,
    events: Vec<Event>,
    #[serde(default)]
    repositories: Vec<LogRepository>,
    #[serde(default)]
    repository_events: HashMap<String, Vec<Event>>,
    #[serde(default)]
    repository_next_event_id: u64,
}

const CASE_PACKAGE_FORMAT: &str = "LogLensCasePackage";
const CASE_PACKAGE_VERSION: u8 = 2;
const MAX_CASE_PACKAGE_BYTES: usize = 1024 * 1024 * 1024;

struct App {
    dir: PathBuf,
    settings_dir: PathBuf,
    knowledge_dir: PathBuf,
    storage_config: Option<PathBuf>,
    knowledge_storage_config: Option<PathBuf>,
    previous_case_dir: RwLock<Option<PathBuf>>,
    cases: RwLock<HashMap<String, CaseData>>,
    intel: RwLock<intel::Settings>,
    geolocation: RwLock<geolocation::DatabaseState>,
    /// Held while the Knowledge Base file is compared and replaced.
    knowledge_write: Mutex<()>,
    /// Held while the playbooks or IOC Registry file is checked and replaced.
    settings_write: Mutex<()>,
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
const KNOWLEDGE_LOCATION_FILE: &str = ".loglens-knowledge-storage.json";
const MAX_GEOLOCATION_DATABASE_BYTES: usize = 256 * 1024 * 1024;
static GEOLOCATION_UPLOAD_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn default_checklist() -> Vec<Check> {
    let c = |t: &str, level: u8| Check {
        text: t.into(),
        level,
        ..Default::default()
    };
    vec![
        c(
            "Collected the original message, headers, links and attachments.",
            0,
        ),
        c("Identified everyone who received the message.", 0),
        c("Confirmed who clicked, replied or entered credentials.", 0),
        c("Removed the message from affected mailboxes.", 0),
        c("Blocked the sender, domain and links.", 0),
        c("Reviewed sign-in activity for affected accounts.", 0),
        c("Reset credentials and revoked sessions where needed.", 1),
        c("Verified MFA methods.", 1),
        c("Reviewed mailbox rules, forwarding and connected apps.", 0),
        c("Searched for related messages and indicators.", 0),
        c("Affected accounts and hosts identified and scoped.", 0),
        c("IOCs recorded and blocked where possible.", 0),
        c("Customer / stakeholders notified.", 0),
        c("Lessons learned documented.", 0),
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

fn resolve_knowledge_dir(settings_dir: &std::path::Path) -> Result<PathBuf, String> {
    let config = settings_dir.join(KNOWLEDGE_LOCATION_FILE);
    let path = match fs::read(&config) {
        Ok(bytes) => {
            let location: StorageLocation = serde_json::from_slice(&bytes)
                .map_err(|e| format!("could not read Knowledge Base storage setting: {e}"))?;
            if !location.path.is_absolute() {
                return Err("configured Knowledge Base folder must be an absolute path".into());
            }
            fs::canonicalize(&location.path)
                .map_err(|e| format!("configured Knowledge Base folder is unavailable: {e}"))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => settings_dir.to_path_buf(),
        Err(error) => {
            return Err(format!(
                "could not read Knowledge Base storage setting: {error}"
            ))
        }
    };
    fs::create_dir_all(&path)
        .map_err(|e| format!("could not create Knowledge Base folder: {e}"))?;
    Ok(path)
}

fn copy_legacy_settings(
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
    Ok(folder)
}

fn valid_log_repo_id(id: &str) -> bool {
    id == "default"
        || (id.len() <= 64
            && id.starts_with('r')
            && id[1..]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
}

fn repository_event_path(folder: &std::path::Path, repo_id: &str) -> Result<PathBuf, String> {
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

fn save_repository_events(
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

fn load_log_repositories(folder: &std::path::Path) -> Result<LogRepositoriesFile, String> {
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

fn save_log_repositories(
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

fn read_repository_events(folder: &std::path::Path, repo_id: &str) -> Result<Vec<Event>, String> {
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
        let stamp = sync::file_stamp(&folder.join("case.json"));
        m.insert(case.id.clone(), sync::load_case_data(folder, case, stamp));
    }
    m
}

fn evict_case_event_cache(cases: &mut HashMap<String, CaseData>, keep_id: Option<&str>) {
    for (case_id, case) in cases.iter_mut() {
        if Some(case_id.as_str()) != keep_id && case.events_loaded {
            case.events = Vec::new();
            case.events_loaded = false;
            case.loaded_repo_id = None;
            case.next_id = 0;
        }
    }
}

fn ensure_case_events_loaded<'a>(
    cases: &'a mut HashMap<String, CaseData>,
    id: &str,
) -> Result<&'a mut CaseData, String> {
    ensure_repository_events_loaded(cases, id, "default")
}

fn ensure_repository_events_loaded<'a>(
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
fn sync_failed(error: String) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, error).into_response()
}

/// Brings one case up to date before a handler reads it. Returns the error response, if any.
fn refresh_case(app: &App, id: &str) -> Option<Response> {
    let mut cases = app.cases.write().unwrap();
    sync::sync_case(&app.dir, &mut cases, id)
        .err()
        .map(sync_failed)
}

fn mark_events_saved(data: &mut CaseData, repo_id: &str) {
    data.events_stamp = repository_event_path(&data.folder, repo_id)
        .ok()
        .and_then(|path| sync::file_stamp(&path));
}

// ---------- case endpoints ----------
async fn list_cases(State(app): State<Shared>) -> Json<serde_json::Value> {
    let mut g = app.cases.write().unwrap();
    sync::sync_all(&app.dir, &mut g);
    let mut v: Vec<_> = g.values().map(|d| {
        let f = |k: &str| d.case.fields.get(k).cloned().unwrap_or_default();
        json!({"id": d.case.id, "title": d.case.title, "mode": d.case.mode, "archived": d.case.archived,
               "status": f("status"), "severity": f("severity"), "district": f("district"), "snow": f("snow"), "reference": f("reference"),
               "category": d.case.category_label, "owner": f("owner"), "updated": d.case.updated, "events": d.event_count, "has_logs": d.has_logs, "timeline": d.case.timeline.len(), "iocs": d.case.iocs.len(),
               "conflict_copies": sync::conflict_copies(&d.folder)})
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
async fn get_case(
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

async fn list_log_repositories(State(app): State<Shared>, Path(id): Path<String>) -> Response {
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
struct NewLogRepository {
    name: String,
}

async fn create_log_repository(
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
    Json(repository).into_response()
}

#[derive(Deserialize)]
struct SaveCurrentLogRepository {
    name: String,
    #[serde(default)]
    description: String,
}

fn save_current_log_repository(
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

async fn save_current_log_repository_handler(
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
struct UpdateLogRepository {
    name: String,
    #[serde(default)]
    description: String,
}

fn update_log_repository(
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
    save_log_repositories(&data.folder, &repositories, data.repository_next_event_id)?;
    data.repositories = repositories;
    Ok(updated)
}

fn delete_log_repository(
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

async fn update_log_repository_handler(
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

async fn delete_log_repository_handler(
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
async fn put_case(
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
struct ArchiveCaseRequest {
    archived: bool,
}
async fn set_case_archived(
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
async fn delete_case(State(app): State<Shared>, Path(id): Path<String>) -> StatusCode {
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
    }
    StatusCode::NO_CONTENT
}
async fn report_docx(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    if let Some(error) = refresh_case(&app, &id) {
        return error;
    }
    // Evidence is hashed for the report, so the case list is released first.
    let found = {
        let cases = app.cases.read().unwrap();
        cases
            .get(&id)
            .map(|data| (data.case.clone(), data.folder.join("evidence")))
    };
    let Some((case, evidence_dir)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tpl = fs::read(app.settings_dir.join("ir_template.docx"))
        .unwrap_or_else(|_| include_bytes!("../assets/ir_template.docx").to_vec());
    let built = tokio::task::spawn_blocking(move || {
        let built = report::build(&case, &tpl, &evidence_dir);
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
async fn short_report_docx(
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
    let package = CasePackage {
        format: CASE_PACKAGE_FORMAT.into(),
        version: CASE_PACKAGE_VERSION,
        case,
        events,
        repositories,
        repository_events,
        repository_next_event_id,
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
    {
        let mut cases = app.cases.write().unwrap();
        evict_case_event_cache(&mut cases, None);
    }
    let (mut package, evidence_files) = match read_case_package(&package_bytes) {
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

// ---------- per-case log investigation (LogLens) ----------
#[derive(Deserialize, Default, Clone)]
struct Filter {
    repo: Option<String>,
    event_id: Option<u64>,
    types: Option<String>,
    sources: Option<String>,
    q: Option<String>,
    actor: Option<String>,
    ip: Option<String>,
    event: Option<String>,
    include_patterns: Option<String>,
    exclude_patterns: Option<String>,
    filter_rules: Option<String>,
    find_actor: Option<String>,
    find_ip: Option<String>,
    find_event: Option<String>,
    find_field: Option<String>,
    facet_all: Option<String>,
    facet_field: Option<String>,
    facet_fields: Option<String>,
    facet_searches: Option<String>,
    filter_suggest_field: Option<String>,
    filter_suggest_search: Option<String>,
    field_filters: Option<String>,
    #[serde(skip)]
    parsed_field_filters: Vec<FieldFacetFilter>,
    #[serde(skip)]
    parsed_field_filter_groups: HashMap<String, Vec<String>>,
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<usize>,
    offset: Option<usize>,
    desc: Option<bool>,
    all_facets: Option<bool>,
    column_metadata: Option<bool>,
}

#[derive(Deserialize)]
struct FilterRuleSet {
    logic: String,
    rules: Vec<FilterRule>,
}

#[derive(Deserialize)]
struct FilterRule {
    field: String,
    operator: String,
    value: String,
}

#[derive(Deserialize, Clone)]
struct FieldFacetFilter {
    field: String,
    value: String,
}

fn group_field_filters(filters: &[FieldFacetFilter]) -> HashMap<String, Vec<String>> {
    let mut groups = HashMap::<String, Vec<String>>::new();
    for filter in filters {
        groups
            .entry(filter.field.clone())
            .or_default()
            .push(filter.value.trim().to_string());
    }
    groups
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

fn event_matches_patterns(e: &Event, patterns: &[Vec<u8>]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let timestamp =
        e.ts.and_then(chrono::DateTime::from_timestamp_millis)
            .map(|timestamp| timestamp.format("%Y-%m-%d %H:%M:%S").to_string());
    let displayed_values = [
        e.file.as_ref(),
        e.log_type.as_ref(),
        e.source.as_ref(),
        e.actor.as_str(),
        e.event.as_str(),
        e.ip.as_str(),
        e.summary.as_str(),
    ];
    let matches_value = |value: &str| {
        let value = value.to_lowercase();
        patterns.iter().any(|pattern| {
            if let Some(exact) = pattern.strip_prefix(b"=") {
                !exact.is_empty() && value.as_bytes() == exact
            } else if pattern.contains(&b'*') {
                wildcard_match(value.as_bytes(), pattern)
            } else {
                value
                    .as_bytes()
                    .windows(pattern.len())
                    .any(|part| part == pattern)
            }
        })
    };
    timestamp.as_deref().is_some_and(matches_value)
        || displayed_values.iter().any(|value| matches_value(value))
        || e.fields.values().any(|value| matches_value(value))
}

fn filter_field_value(e: &Event, field: &str) -> Option<String> {
    let value = match field {
        "time" => {
            e.ts.and_then(chrono::DateTime::from_timestamp_millis)
                .map(|timestamp| timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
        }
        "type" => Some(e.log_type.to_string()),
        "actor" => Some(e.actor.clone()),
        "event" => Some(e.event.clone()),
        "ip" => Some(e.ip.clone()),
        "detail" => Some(e.summary.clone()),
        "source" => Some(e.source.to_string()),
        "file" => Some(e.file.to_string()),
        _ => field
            .strip_prefix("field:")
            .and_then(|name| e.fields.get(name))
            .cloned(),
    }?;
    (!value.trim().is_empty()).then_some(value)
}

fn matches_filter_value(
    values: &str,
    target: &str,
    split_semicolon: bool,
    split_whitespace: bool,
) -> bool {
    values
        .split(|character: char| {
            character == '\n'
                || character == '\r'
                || (split_semicolon && character == ';')
                || (split_whitespace && (character == ',' || character.is_whitespace()))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .any(|value| target.eq_ignore_ascii_case(value))
}

fn parse_filter_rules(f: &Filter) -> Result<Option<FilterRuleSet>, String> {
    let Some(serialized) = f.filter_rules.as_deref() else {
        return Ok(None);
    };
    let rules: FilterRuleSet = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid assisted filter rules: {error}"))?;
    if !matches!(rules.logic.as_str(), "all" | "any") {
        return Err("Assisted filter logic must be 'all' or 'any'.".into());
    }
    if rules.rules.len() > 25 {
        return Err("Use no more than 25 assisted filter conditions.".into());
    }
    for rule in &rules.rules {
        if rule.field.len() > 512 || rule.value.len() > 4096 || rule.value.trim().is_empty() {
            return Err(
                "Assisted filter fields and values must be non-empty and within size limits."
                    .into(),
            );
        }
        if !matches!(
            rule.operator.as_str(),
            "contains" | "not_contains" | "equals" | "not_equals"
        ) {
            return Err(format!(
                "Unsupported assisted filter operator: {}",
                rule.operator
            ));
        }
        let known_field = matches!(
            rule.field.as_str(),
            "time" | "type" | "actor" | "event" | "ip" | "detail" | "source" | "file"
        );
        if !known_field
            && !rule
                .field
                .strip_prefix("field:")
                .is_some_and(|name| !name.is_empty())
        {
            return Err(format!("Unsupported assisted filter field: {}", rule.field));
        }
    }
    if rules.rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(rules))
}

fn parse_field_facet_filters(f: &Filter) -> Result<Vec<FieldFacetFilter>, String> {
    let Some(serialized) = f.field_filters.as_deref() else {
        return Ok(Vec::new());
    };
    let filters: Vec<FieldFacetFilter> = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid field filters: {error}"))?;
    if filters.len() > 100
        || filters
            .iter()
            .any(|filter| filter.field.trim().is_empty() || filter.value.trim().is_empty())
    {
        return Err("Field filters must contain at most 100 non-empty field/value pairs.".into());
    }
    Ok(filters)
}

fn parse_requested_field_facets(f: &Filter) -> Result<Vec<String>, String> {
    let Some(serialized) = f.facet_fields.as_deref() else {
        return Ok(Vec::new());
    };
    let fields: Vec<String> = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid field facets: {error}"))?;
    if fields.len() > 50
        || fields
            .iter()
            .any(|field| field.trim().is_empty() || field.len() > 200)
    {
        return Err("Field facets must contain at most 50 valid field names.".into());
    }
    Ok(fields)
}

fn column_samples(events: &[Event]) -> serde_json::Value {
    let mut samples: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for event in events {
        let standard = [
            ("time", event.ts.map(|value| value.to_string())),
            ("type", Some(event.log_type.to_string())),
            ("actor", Some(event.actor.clone())),
            ("event", Some(event.event.clone())),
            ("ip", Some(event.ip.clone())),
            ("detail", Some(event.summary.clone())),
            ("source", Some(event.source.to_string())),
            ("file", Some(event.file.to_string())),
        ];
        for (key, value) in standard {
            if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                let entry = samples.entry(key.to_string()).or_default();
                entry.0 += 1;
                if entry.1.is_empty() {
                    entry.1 = value.chars().take(240).collect();
                }
            }
        }
        for (name, value) in &event.fields {
            if !value.trim().is_empty() {
                let entry = samples.entry(format!("field:{name}")).or_default();
                entry.0 += 1;
                if entry.1.is_empty() {
                    entry.1 = value.chars().take(240).collect();
                }
            }
        }
    }

    serde_json::Value::Object(
        samples
            .into_iter()
            .map(|(key, (count, example))| (key, json!({"count": count, "example": example})))
            .collect(),
    )
}

fn log_field_names_and_examples<'a>(
    events: &'a [Event],
) -> (BTreeSet<&'a str>, BTreeMap<String, String>) {
    let mut field_names = BTreeSet::new();
    let mut examples = BTreeMap::new();
    for event in events {
        if let Some(timestamp) = event.ts {
            examples
                .entry("time".to_string())
                .or_insert_with(|| timestamp.to_string());
        }
        for (key, value) in [
            ("type", event.log_type.as_ref()),
            ("actor", event.actor.as_str()),
            ("event", event.event.as_str()),
            ("ip", event.ip.as_str()),
            ("detail", event.summary.as_str()),
            ("source", event.source.as_ref()),
            ("file", event.file.as_ref()),
        ] {
            if !value.trim().is_empty() {
                examples
                    .entry(key.to_string())
                    .or_insert_with(|| value.chars().take(160).collect());
            }
        }
        for (name, value) in &event.fields {
            field_names.insert(name.as_ref());
            if !value.trim().is_empty() {
                examples
                    .entry(format!("field:{name}"))
                    .or_insert_with(|| value.chars().take(160).collect());
            }
        }
    }
    (field_names, examples)
}

#[derive(Deserialize)]
struct AttackTechniqueUpdate {
    technique: String,
    add: bool,
}

fn normalize_attack_technique(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_uppercase();
    let (technique, subtechnique) = value.split_once('.').unwrap_or((&value, ""));
    if technique.len() != 5
        || !technique.starts_with('T')
        || !technique[1..].bytes().all(|byte| byte.is_ascii_digit())
        || (value.contains('.') && subtechnique.is_empty())
        || (!subtechnique.is_empty()
            && (subtechnique.len() != 3 || !subtechnique.bytes().all(|byte| byte.is_ascii_digit())))
    {
        return None;
    }
    Some(value)
}

fn set_event_attack_technique(event: &mut Event, technique: &str, add: bool) -> Result<bool, ()> {
    let Some(technique) = normalize_attack_technique(technique) else {
        return Err(());
    };
    if add {
        if event
            .attack_techniques
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&technique))
        {
            return Ok(false);
        }
        event.attack_techniques.push(technique);
        event.attack_techniques.sort();
    } else {
        let previous_len = event.attack_techniques.len();
        event
            .attack_techniques
            .retain(|existing| !existing.eq_ignore_ascii_case(&technique));
        if previous_len == event.attack_techniques.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn update_event_attack_techniques(
    State(app): State<Shared>,
    Path((id, event_id)): Path<(String, u64)>,
    Query(repository): Query<RepoSelection>,
    Json(update): Json<AttackTechniqueUpdate>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    let repo_id = repository.repo.as_deref().unwrap_or("default");
    if let Err(error) = ensure_repository_events_loaded(&mut cases, &id, repo_id) {
        return if error == "Case not found" || error == "Log repository not found" {
            StatusCode::NOT_FOUND.into_response()
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
        };
    }
    let Some(case) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (previous, changed, techniques) = {
        let Some(event) = case.events.iter_mut().find(|event| event.id == event_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let previous = event.attack_techniques.clone();
        let changed = match set_event_attack_technique(event, &update.technique, update.add) {
            Ok(changed) => changed,
            Err(()) => {
                return (
                    StatusCode::BAD_REQUEST,
                    "Use an ATT&CK technique ID such as T1059 or T1059.001.",
                )
                    .into_response()
            }
        };
        (previous, changed, event.attack_techniques.clone())
    };
    if changed {
        if let Err(error) = save_repository_events(&case.folder, repo_id, &case.events) {
            if let Some(event) = case.events.iter_mut().find(|event| event.id == event_id) {
                event.attack_techniques = previous;
            }
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        mark_events_saved(case, repo_id);
    }
    Json(techniques).into_response()
}

fn parse_field_facet_searches(f: &Filter) -> Result<HashMap<String, String>, String> {
    let Some(serialized) = f.facet_searches.as_deref() else {
        return Ok(HashMap::new());
    };
    let searches: HashMap<String, String> = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid field facet searches: {error}"))?;
    if searches.len() > 50 || searches.values().any(|search| search.len() > 200) {
        return Err(
            "Field facet searches must contain at most 50 values of 200 characters or fewer."
                .into(),
        );
    }
    Ok(searches)
}

fn filter_rule_matches(e: &Event, rule: &FilterRule) -> bool {
    let Some(value) = filter_field_value(e, &rule.field) else {
        return false;
    };
    let value = value.to_lowercase();
    let query = rule.value.trim().to_lowercase();
    match rule.operator.as_str() {
        "contains" => value.contains(&query),
        "not_contains" => !query.is_empty() && !value.contains(&query),
        "equals" => value == query,
        "not_equals" => value != query,
        _ => false,
    }
}

fn filter_rule_set_matches(e: &Event, rules: &FilterRuleSet) -> bool {
    match rules.logic.as_str() {
        "all" => rules.rules.iter().all(|rule| filter_rule_matches(e, rule)),
        "any" => rules.rules.iter().any(|rule| filter_rule_matches(e, rule)),
        _ => false,
    }
}

fn matches(
    e: &Event,
    f: &Filter,
    types: &[String],
    sources: &[String],
    q: &str,
    excluded_event_ids: &HashSet<u64>,
) -> bool {
    if !types.is_empty() && !types.iter().any(|value| value == e.log_type.as_ref()) {
        return false;
    }
    if !sources.is_empty() && !sources.iter().any(|value| value == e.source.as_ref()) {
        return false;
    }
    if let Some(a) = &f.actor {
        if !a.trim().is_empty() && !matches_filter_value(a, &e.actor, true, false) {
            return false;
        }
    }
    if let Some(i) = &f.ip {
        if !i.trim().is_empty() && !matches_filter_value(i, &e.ip, true, true) {
            return false;
        }
    }
    if let Some(v) = &f.event {
        if !v.trim().is_empty() && !matches_filter_value(v, &e.event, false, false) {
            return false;
        }
    }
    if !f.parsed_field_filters.is_empty() {
        let fallback_groups;
        let groups = if f.parsed_field_filter_groups.is_empty() {
            fallback_groups = group_field_filters(&f.parsed_field_filters);
            &fallback_groups
        } else {
            &f.parsed_field_filter_groups
        };
        if groups.iter().any(|(field, selected_values)| {
            filter_field_value(e, field).is_none_or(|value| {
                !selected_values
                    .iter()
                    .any(|selected| value.eq_ignore_ascii_case(selected))
            })
        }) {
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
            *counts.entry(value.to_string()).or_default() += 1;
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
    let selected_values = match facet {
        Facet::Actor => {
            base.actor = None;
            split_filter_values(f.actor.as_deref(), false)
        }
        Facet::Ip => {
            base.ip = None;
            split_filter_values(f.ip.as_deref(), true)
        }
        Facet::Event => {
            base.event = None;
            f.event
                .as_deref()
                .unwrap_or("")
                .split(|character| character == '\n' || character == '\r')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        }
    };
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
    let mut values = top(counts.clone(), limit);
    for selected in selected_values {
        if values.iter().any(|value| {
            value["k"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(&selected))
        }) {
            continue;
        }
        if let Some((value, count)) = counts
            .iter()
            .find(|(value, _)| value.eq_ignore_ascii_case(&selected))
        {
            values.push(json!({"k": value, "n": count}));
        } else {
            values.push(json!({"k": selected, "n": 0}));
        }
    }
    (values, count)
}

fn field_facet_values(
    events: &[Event],
    f: &Filter,
    field: &str,
    search: Option<&str>,
    limit: usize,
    excluded_event_ids: &HashSet<u64>,
) -> (Vec<serde_json::Value>, usize) {
    let mut base = f.clone();
    let selected_values = f
        .parsed_field_filters
        .iter()
        .filter(|filter| filter.field == field)
        .map(|filter| filter.value.as_str())
        .collect::<Vec<_>>();
    base.parsed_field_filters
        .retain(|filter| filter.field != field);
    base.parsed_field_filter_groups.remove(field);
    let types = set(&base.types);
    let sources = set(&base.sources);
    let q = base.q.clone().unwrap_or_default().to_lowercase();
    let needle = search.unwrap_or("").trim().to_lowercase();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if !matches(event, &base, &types, &sources, &q, excluded_event_ids) {
            continue;
        }
        if let Some(value) = filter_field_value(event, field) {
            if needle.is_empty() || value.to_lowercase().contains(&needle) {
                *counts.entry(value).or_default() += 1;
            }
        }
    }
    let count = counts.len();
    let mut values = top(counts.clone(), limit);
    for selected in selected_values {
        if values.iter().any(|value| {
            value["k"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(selected))
        }) {
            continue;
        }
        if let Some((value, count)) = counts
            .iter()
            .find(|(value, _)| value.eq_ignore_ascii_case(selected))
        {
            values.push(json!({"k": value, "n": count}));
        } else {
            values.push(json!({"k": selected, "n": 0}));
        }
    }
    (values, count)
}

fn filter_suggestions(
    events: &[Event],
    f: &Filter,
    field: &str,
    search: Option<&str>,
) -> Vec<serde_json::Value> {
    let mut base = f.clone();
    base.filter_rules = None;
    base.include_patterns = None;
    base.exclude_patterns = None;
    let excluded = HashSet::new();
    field_facet_values(events, &base, field, search, 50, &excluded).0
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
            fields: BTreeMap::from([(Arc::<str>::from("Subject"), "Routine report".into())]),
            attack_techniques: Vec::new(),
        }
    }

    #[test]
    fn column_metadata_counts_populated_values_and_keeps_a_representative_example() {
        let mut first = event("edr", "endpoint", "analyst@example.test", "192.0.2.10");
        first.fields.insert(
            "process.command_line".into(),
            "powershell.exe -File scan.ps1".into(),
        );
        let mut second = event("edr", "endpoint", "", "");
        second
            .fields
            .insert("process.command_line".into(), String::new());
        second
            .fields
            .insert("host.name".into(), "workstation-02".into());

        let events = [first, second];
        let samples = column_samples(&events);
        let (field_names, examples) = log_field_names_and_examples(&events);

        assert_eq!(samples["field:process.command_line"]["count"], 1);
        assert_eq!(
            samples["field:process.command_line"]["example"],
            "powershell.exe -File scan.ps1"
        );
        assert_eq!(samples["field:host.name"]["count"], 1);
        assert_eq!(samples["actor"]["count"], 1);
        assert_eq!(samples["ip"]["count"], 1);
        assert!(field_names.contains("process.command_line"));
        assert!(field_names.contains("host.name"));
        assert_eq!(
            examples["field:process.command_line"],
            "powershell.exe -File scan.ps1"
        );
        assert_eq!(examples["field:host.name"], "workstation-02");
        assert_eq!(examples["event"], "Sign-in");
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
    fn imported_field_facets_count_and_filter_values() {
        let mut first = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        first
            .fields
            .insert("Recipient".into(), "analyst@example.test".into());
        let mut second = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        second
            .fields
            .insert("Recipient".into(), "team@example.test".into());
        let events = vec![first, second];
        let mut filter = Filter::default();
        let (values, count) = field_facet_values(
            &events,
            &filter,
            "field:Recipient",
            None,
            8,
            &HashSet::new(),
        );
        assert_eq!(count, 2);
        assert_eq!(values.len(), 2);
        assert_eq!(values[0]["k"], "analyst@example.test");

        filter.field_filters =
            Some(r#"[{"field":"field:Recipient","value":"team@example.test"}]"#.into());
        filter.parsed_field_filters = parse_field_facet_filters(&filter).unwrap();
        assert!(!matches(&events[0], &filter, &[], &[], "", &HashSet::new()));
        assert!(matches(&events[1], &filter, &[], &[], "", &HashSet::new()));
        filter.facet_all = Some("field".into());
        let (_, available_count) = field_facet_values(
            &events,
            &filter,
            "field:Recipient",
            None,
            usize::MAX,
            &HashSet::new(),
        );
        assert_eq!(available_count, 2);
    }

    #[test]
    fn imported_field_facet_values_use_or_within_a_field_and_and_between_fields() {
        let make_event = |recipient: &str, subject: &str| {
            let mut event = event("mail.csv", "gmail", "Alice", "203.0.113.1");
            event.fields.insert("Recipient".into(), recipient.into());
            event.fields.insert("Subject".into(), subject.into());
            event
        };
        let mut events = vec![
            make_event("analyst@example.test", "Incident"),
            make_event("team@example.test", "Incident"),
            make_event("analyst@example.test", "Routine"),
            make_event("other@example.test", "Incident"),
        ];
        for (index, event) in events.iter_mut().enumerate() {
            event.id = index as u64 + 1;
        }
        let mut filter = Filter {
            field_filters: Some(
                r#"[{"field":"field:Recipient","value":"analyst@example.test"},{"field":"field:Recipient","value":"team@example.test"},{"field":"field:Subject","value":"Incident"}]"#
                    .into(),
            ),
            ..Filter::default()
        };
        filter.parsed_field_filters = parse_field_facet_filters(&filter).unwrap();

        assert!(matches(&events[0], &filter, &[], &[], "", &HashSet::new()));
        assert!(matches(&events[1], &filter, &[], &[], "", &HashSet::new()));
        assert!(!matches(&events[2], &filter, &[], &[], "", &HashSet::new()));
        assert!(!matches(&events[3], &filter, &[], &[], "", &HashSet::new()));

        let (values, count) = field_facet_values(
            &events,
            &filter,
            "field:Recipient",
            None,
            1,
            &HashSet::new(),
        );
        assert_eq!(count, 3);
        assert!(values.iter().any(|value| value["k"] == "team@example.test"));

        let mut combined_filters = Filter {
            field_filters: Some(
                r#"[{"field":"field:Recipient","value":"analyst@example.test"},{"field":"field:Recipient","value":"team@example.test"}]"#
                    .into(),
            ),
            filter_rules: Some(
                serde_json::json!({
                    "logic": "all",
                    "rules": [{
                        "field": "field:Subject",
                        "operator": "equals",
                        "value": "Incident"
                    }]
                })
                .to_string(),
            ),
            ..Filter::default()
        };
        combined_filters.parsed_field_filters =
            parse_field_facet_filters(&combined_filters).unwrap();
        let excluded = excluded_event_ids(&events, &combined_filters).unwrap();
        assert_eq!(filtered(&events, &combined_filters, &excluded).len(), 2);
    }

    #[test]
    fn facets_keep_other_values_while_respecting_other_active_filters() {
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
        assert_eq!(selected_actor_count, 2);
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
    fn ip_and_event_facets_support_multiple_selections_without_hiding_options() {
        let make_event = |actor: &str, ip: &str, event_name: &str| {
            let mut event = event("mail.csv", "gmail", actor, ip);
            event.event = event_name.into();
            event
        };
        let events = vec![
            make_event("Alice", "203.0.113.1", "Login"),
            make_event("Bob", "203.0.113.2", "Login"),
            make_event("Carol", "203.0.113.3", "Email"),
            make_event("Dave", "203.0.113.3", "Routine"),
        ];
        let mut filter = Filter {
            ip: Some("203.0.113.2\n203.0.113.3".into()),
            event: Some("Login\nEmail".into()),
            ..Filter::default()
        };
        let excluded = HashSet::new();
        let types = set(&filter.types);
        let sources = set(&filter.sources);

        assert!(!matches(
            &events[0], &filter, &types, &sources, "", &excluded
        ));
        assert!(matches(
            &events[1], &filter, &types, &sources, "", &excluded
        ));
        assert!(matches(
            &events[2], &filter, &types, &sources, "", &excluded
        ));
        assert!(!matches(
            &events[3], &filter, &types, &sources, "", &excluded
        ));

        let (ips, ip_count) = facet_values(&events, &filter, Facet::Ip, None, 1, &excluded);
        assert_eq!(ip_count, 3);
        assert!(ips.iter().any(|value| value["k"] == "203.0.113.2"));
        assert!(ips.iter().any(|value| value["k"] == "203.0.113.3"));

        let (event_names, event_count) =
            facet_values(&events, &filter, Facet::Event, None, 1, &excluded);
        assert_eq!(event_count, 3);
        assert!(event_names.iter().any(|value| value["k"] == "Login"));
        assert!(event_names.iter().any(|value| value["k"] == "Email"));

        filter.actor = Some("Bob\nCarol".into());
        let (actors, actor_count) =
            facet_values(&events, &filter, Facet::Actor, None, 1, &excluded);
        assert_eq!(actor_count, 2);
        assert!(actors.iter().any(|value| value["k"] == "Bob"));
        assert!(actors.iter().any(|value| value["k"] == "Carol"));

        filter.event = Some("Missing\nEmail".into());
        let (event_names, event_count) =
            facet_values(&events, &filter, Facet::Event, None, 1, &excluded);
        assert_eq!(event_count, 2);
        assert!(event_names
            .iter()
            .any(|value| value["k"] == "Missing" && value["n"] == 0));
    }

    #[test]
    fn exclusions_support_case_insensitive_literals_and_globs_across_event_values() {
        let target = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        let mut filter = Filter::default();
        filter.exclude_patterns = Some("missing\nPROD-*\n203.0.113.*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("*113.1".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        let mut target = target;
        target
            .fields
            .insert("Computer".into(), "Prod-Web-01".into());
        filter.exclude_patterns = Some("missing\nPROD-*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("Prod".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("=Prod".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(matches(&target, &filter, &[], &[], "", &excluded));

        target
            .fields
            .insert("attribute".into(), "Ninja endpoint process".into());
        filter.exclude_patterns = Some("Ninja".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("*routine REPORT*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));
    }

    #[test]
    fn assisted_filter_suggestions_ignore_the_unfinished_rule_and_match_search() {
        let mut first = event("edr", "endpoint", "Alice", "192.0.2.1");
        first
            .fields
            .insert("attribute".into(), "NinjaOne alert".into());
        let mut second = event("edr", "endpoint", "Bob", "192.0.2.2");
        second.id = 2;
        second
            .fields
            .insert("attribute".into(), "Windows Defender".into());
        let events = [first, second];
        let mut filter = Filter::default();
        filter.filter_rules = Some(
            r#"{"logic":"all","rules":[{"field":"field:attribute","operator":"equals","value":"no-match"}]}"#
                .into(),
        );
        filter.exclude_patterns = Some("exclude everything".into());

        let suggestions = filter_suggestions(&events, &filter, "field:attribute", Some("ninja"));

        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0]["k"], "NinjaOne alert");
    }

    #[test]
    fn attack_technique_tags_validate_normalize_and_deduplicate() {
        let mut target = event("edr", "endpoint", "Alice", "192.0.2.1");

        let mut legacy = serde_json::to_value(&target).unwrap();
        legacy.as_object_mut().unwrap().remove("attack_techniques");
        let legacy: Event = serde_json::from_value(legacy).unwrap();
        assert!(legacy.attack_techniques.is_empty());

        assert!(set_event_attack_technique(&mut target, " t1059.001 ", true).unwrap());
        assert!(!set_event_attack_technique(&mut target, "T1059.001", true).unwrap());
        assert_eq!(target.attack_techniques, ["T1059.001"]);
        assert!(set_event_attack_technique(&mut target, "T1059.001", false).unwrap());
        assert!(target.attack_techniques.is_empty());
        assert!(set_event_attack_technique(&mut target, "T1059.", true).is_err());
    }

    #[test]
    fn include_patterns_match_any_imported_field_or_ip_case_insensitively() {
        let mut invoice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        invoice
            .fields
            .insert("Subject".into(), "Quarterly Invoice".into());
        let mut routine = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        routine.id = 2;
        routine
            .fields
            .insert("Subject".into(), "Routine update".into());
        let events = [invoice, routine];
        let mut filter = Filter::default();
        filter.include_patterns = Some("203.0.113.1\n*INVOICE*".into());

        let excluded = excluded_event_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));

        filter.include_patterns = Some(" ".into());
        assert!(excluded_event_ids(&events, &filter).unwrap().is_empty());
    }

    #[test]
    fn assisted_filter_rules_support_and_or_exact_and_missing_fields() {
        let mut invoice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        invoice
            .fields
            .insert("Subject".into(), "Quarterly Invoice".into());
        invoice
            .fields
            .insert("Recipients".into(), "a@example.com".into());
        let mut routine = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        routine.id = 2;
        routine
            .fields
            .insert("Subject".into(), "Routine update".into());
        routine
            .fields
            .insert("Recipients".into(), "b@example.com".into());
        let events = [invoice, routine];
        let mut filter = Filter::default();
        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "all",
                "rules": [
                    {"field":"field:Subject", "operator":"contains", "value":"invoice"},
                    {"field":"ip", "operator":"equals", "value":"203.0.113.1"}
                ]
            })
            .to_string(),
        );
        let excluded = excluded_event_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));

        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "any",
                "rules": [
                    {"field":"field:Subject", "operator":"equals", "value":"quarterly invoice"},
                    {"field":"field:Recipients", "operator":"not_contains", "value":"a@example.com"}
                ]
            })
            .to_string(),
        );
        let excluded = excluded_event_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(!excluded.contains(&events[1].id));

        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "any",
                "rules": [
                    {"field":"field:Missing", "operator":"not_contains", "value":"anything"}
                ]
            })
            .to_string(),
        );
        let excluded = excluded_event_ids(&events, &filter).unwrap();
        assert!(excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));
    }

    #[test]
    fn assisted_filter_rules_reject_invalid_operators() {
        let events = [event("mail.csv", "gmail", "Alice", "203.0.113.1")];
        let mut filter = Filter::default();
        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "all",
                "rules": [
                    {"field":"ip", "operator":"matches_regex", "value":"203.*"}
                ]
            })
            .to_string(),
        );
        assert!(excluded_event_ids(&events, &filter).is_err());
    }

    #[test]
    fn related_iocs_use_metadata_and_only_scan_events_already_loaded() {
        let mine = vec![
            ("ip".into(), "203.0.113.1".into()),
            ("domain".into(), "example.test".into()),
        ];
        let other = Case {
            iocs: vec![Ioc {
                kind: "domain".into(),
                value: "EXAMPLE.TEST".into(),
                ..Ioc::default()
            }],
            ..Case::default()
        };
        assert_eq!(
            shared_ioc_values(&mine, &other, None),
            vec!["example.test".to_string()]
        );

        let tracked = Case {
            entities: vec![CaseEntity {
                value: "203.0.113.1".into(),
                ..CaseEntity::default()
            }],
            ..Case::default()
        };
        assert_eq!(
            shared_ioc_values(&mine, &tracked, None),
            vec!["203.0.113.1".to_string()]
        );

        let events = [event("mail.csv", "gmail", "Alice", "203.0.113.1")];
        assert_eq!(
            shared_ioc_values(&mine, &other, Some(&events)),
            vec!["203.0.113.1".to_string(), "example.test".to_string()]
        );
    }

    #[test]
    fn tracked_entities_are_event_scoped_and_deduplicate_values_for_graphing() {
        let entities = vec![
            CaseEntity {
                id: "one".into(),
                field: "Sender".into(),
                value: "Alice@example.com".into(),
                event_ids: vec![7, 8],
                note: String::new(),
            },
            CaseEntity {
                id: "two".into(),
                field: "Recipients".into(),
                value: "alice@example.com".into(),
                event_ids: vec![7],
                note: String::new(),
            },
            CaseEntity {
                id: "three".into(),
                field: "Subject".into(),
                value: "Invoice".into(),
                event_ids: vec![9],
                note: String::new(),
            },
        ];

        let values_by_event = case_entity_values_by_event(&entities);
        assert_eq!(
            values_by_event.get(&7),
            Some(&vec!["alice@example.com".to_string()])
        );
        assert!(!values_by_event.contains_key(&10));
    }

    #[test]
    fn graph_reuses_existing_nodes_for_tracked_entity_values() {
        let events = vec![event(
            "mailbox",
            "gmail",
            "alice@example.test",
            "203.0.113.8",
        )];
        let iocs = vec![
            ("user".into(), "recipient@example.test".into()),
            ("domain".into(), "example.test".into()),
        ];
        let known_kinds = graph_entity_node_kinds(&events, &iocs);

        assert_eq!(
            graph_entity_node_kind("alice@example.test", &known_kinds),
            "user"
        );
        assert_eq!(graph_entity_node_kind("203.0.113.8", &known_kinds), "ip");
        assert_eq!(
            graph_entity_node_kind("recipient@example.test", &known_kinds),
            "user"
        );
        assert_eq!(
            graph_entity_node_kind("example.test", &known_kinds),
            "domain"
        );
        assert_eq!(
            graph_entity_node_kind("subject text", &known_kinds),
            "entity"
        );
    }

    #[test]
    fn old_cases_and_iocs_default_new_entity_provenance_fields() {
        let case: Case =
            serde_json::from_str(r#"{"id":"case-1","iocs":[{"kind":"ip","value":"203.0.113.1"}]}"#)
                .expect("older cases should deserialize");

        assert!(case.entities.is_empty());
        assert!(case.iocs[0].source_entities.is_empty());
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
mod settings_file_tests {
    use super::*;

    #[test]
    fn a_damaged_settings_file_is_reported_and_never_replaced() {
        let dir =
            std::env::temp_dir().join(format!("loglens-settings-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&dir).unwrap();
        let lock = Mutex::new(());
        let empty: RegistryPayload = read_settings_file(&dir, IOC_REGISTRY_FILE).unwrap();
        assert!(empty.records.is_empty());

        let payload = RegistryPayload {
            records: vec![RegistryRecord {
                kind: "ip".into(),
                value: "8.8.8.8".into(),
                note: "Analyst note".into(),
                ..RegistryRecord::default()
            }],
        };
        write_settings_file(&dir, &lock, IOC_REGISTRY_FILE, &payload).unwrap();
        let saved: RegistryPayload = read_settings_file(&dir, IOC_REGISTRY_FILE).unwrap();
        assert_eq!(saved.records[0].note, "Analyst note");

        let damaged = b"{\"records\": [{\"note\": \"Analyst no";
        fs::write(dir.join(IOC_REGISTRY_FILE), damaged).unwrap();
        assert!(read_settings_file::<RegistryPayload>(&dir, IOC_REGISTRY_FILE).is_err());
        assert!(write_settings_file(&dir, &lock, IOC_REGISTRY_FILE, &payload).is_err());
        assert_eq!(fs::read(dir.join(IOC_REGISTRY_FILE)).unwrap(), damaged);
        fs::remove_dir_all(&dir).unwrap();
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
        };
        let bytes = package_bytes(&package, &[]);

        let (imported, _) = read_case_package(&bytes).unwrap();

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

        let (imported, _) = read_case_package(&bytes).unwrap();

        assert_eq!(imported.repositories.len(), 2);
        assert_eq!(imported.repository_events["r-one"][0].id, 9);
        assert_eq!(imported.repository_next_event_id, 9);
    }
}
fn exclusion_patterns(f: &Filter) -> Vec<Vec<u8>> {
    filter_patterns(f.exclude_patterns.as_deref())
}

fn inclusion_patterns(f: &Filter) -> Vec<Vec<u8>> {
    filter_patterns(f.include_patterns.as_deref())
}

fn filter_patterns(value: Option<&str>) -> Vec<Vec<u8>> {
    value
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(|pattern| pattern.to_lowercase().into_bytes())
        .collect()
}

fn excluded_event_ids(events: &[Event], f: &Filter) -> Result<HashSet<u64>, String> {
    let assisted_rules = parse_filter_rules(f)?;
    let inclusions = inclusion_patterns(f);
    let exclusions = exclusion_patterns(f);
    if inclusions.is_empty() && exclusions.is_empty() {
        if assisted_rules.is_none() {
            return Ok(HashSet::new());
        }
    }
    Ok(events
        .iter()
        .filter(|event| {
            (!inclusions.is_empty() && !event_matches_patterns(event, &inclusions))
                || event_matches_patterns(event, &exclusions)
                || assisted_rules
                    .as_ref()
                    .is_some_and(|rules| !filter_rule_set_matches(event, rules))
        })
        .map(|event| event.id)
        .collect())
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
    Query(mut f): Query<Filter>,
) -> Response {
    let cases = loop {
        let loaded = {
            let mut cases = app.cases.write().unwrap();
            ensure_repository_events_loaded(&mut cases, &id, f.repo.as_deref().unwrap_or("default"))
                .map(|_| ())
        };
        if let Err(error) = loaded {
            return if error == "Case not found" || error == "Log repository not found" {
                StatusCode::NOT_FOUND.into_response()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
            };
        }
        let cases = app.cases.read().unwrap();
        if !cases.contains_key(&id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if cases.get(&id).map_or(false, |data| {
            data.events_loaded
                && data.loaded_repo_id.as_deref() == Some(f.repo.as_deref().unwrap_or("default"))
        }) {
            break cases;
        }
    };
    let Some(d) = cases.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    f.parsed_field_filters = match parse_field_facet_filters(&f) {
        Ok(filters) => filters,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    f.parsed_field_filter_groups = group_field_filters(&f.parsed_field_filters);
    let requested_field_facets = match parse_requested_field_facets(&f) {
        Ok(fields) => fields,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    if f.filter_suggest_field
        .as_deref()
        .is_some_and(|field| field.trim().is_empty() || field.len() > 200)
        || f.filter_suggest_search
            .as_deref()
            .is_some_and(|search| search.len() > 200)
    {
        return (
            StatusCode::BAD_REQUEST,
            "Filter suggestion field and search must be 200 characters or fewer.",
        )
            .into_response();
    }
    let field_facet_searches = match parse_field_facet_searches(&f) {
        Ok(searches) => searches,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    if let Some(field) = f.filter_suggest_field.as_deref() {
        let suggestions =
            filter_suggestions(&d.events, &f, field, f.filter_suggest_search.as_deref());
        return Json(json!({"filter_suggestions": suggestions})).into_response();
    }
    let excluded_event_ids = match excluded_event_ids(&d.events, &f) {
        Ok(ids) => ids,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    let hits = if let Some(event_id) = f.event_id {
        d.events
            .iter()
            .filter(|event| event.id == event_id)
            .collect::<Vec<_>>()
    } else {
        filtered(&d.events, &f, &excluded_event_ids)
    };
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
    let (field_values, field_count) = f.facet_field.as_deref().map_or_else(
        || (Vec::new(), 0),
        |field| {
            let limit = if f.facet_all.as_deref() == Some("field") {
                usize::MAX
            } else if f.find_field.as_deref().unwrap_or("").trim().is_empty() {
                8
            } else {
                50
            };
            field_facet_values(
                &d.events,
                &f,
                field,
                f.find_field.as_deref(),
                limit,
                &excluded_event_ids,
            )
        },
    );
    let mut field_facets = serde_json::Map::new();
    for field in requested_field_facets {
        let (values, count) = field_facet_values(
            &d.events,
            &f,
            &field,
            field_facet_searches.get(&field).map(String::as_str),
            8,
            &excluded_event_ids,
        );
        field_facets.insert(field, json!({"values": values, "count": count}));
    }
    let stamped: Vec<(i64, &str)> = hits
        .iter()
        .filter_map(|e| e.ts.map(|t| (t, e.log_type.as_ref())))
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
    let (field_names, field_examples) = log_field_names_and_examples(&d.events);
    let facet_counts = json!({
        "types": type_count, "sources": source_count, "actors": actor_count,
        "ips": ip_count, "names": name_count
    });
    let column_samples = f
        .column_metadata
        .unwrap_or(false)
        .then(|| column_samples(&d.events))
        .unwrap_or_else(|| json!({}));
    Json(json!({"total": hits.len(), "all": d.events.len(), "no_ts": hits.len() - stamped.len(), "events": page,
        "buckets": buckets, "bucket_ms": width, "facet_counts": facet_counts,
        "types": types, "sources": sources, "field_names": field_names, "field_examples": field_examples,
        "actors": actors, "ips": ips, "names": names,
        "field_values": field_values, "field_count": field_count, "field_facets": field_facets,
        "column_samples": column_samples})).into_response()
}

#[derive(Deserialize, Default)]
struct RepoSelection {
    repo: Option<String>,
}

async fn upload(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(repository): Query<RepoSelection>,
    mut mp: Multipart,
) -> Response {
    let repo_id = repository.repo.as_deref().unwrap_or("default");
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
            let mut parsed_next_id = 0;
            match parse::parse_file(&fname, &data, &ltype, &src, &mut parsed_next_id) {
                Ok(mut evs) => {
                    let n = evs.len();
                    let kind = evs.first().map(|e| e.log_type.clone()).unwrap_or_default();
                    let undated = evs.iter().filter(|e| e.ts.is_none()).count();
                    let mut g = app.cases.write().unwrap();
                    if let Err(error) = ensure_repository_events_loaded(&mut g, &id, repo_id) {
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    let Some(d) = g.get_mut(&id) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    let old_next_id = d.repository_next_event_id;
                    let Some(nid) = old_next_id.checked_add(n as u64) else {
                        results
                            .push(json!({"file": fname, "error": "event ID range is exhausted"}));
                        continue;
                    };
                    for (index, event) in evs.iter_mut().enumerate() {
                        event.id = old_next_id + index as u64 + 1;
                    }
                    let old_len = d.events.len();
                    if let Err(error) = save_log_repositories(&d.folder, &d.repositories, nid) {
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    d.next_id = nid;
                    d.repository_next_event_id = nid;
                    d.events.extend(evs);
                    if let Err(error) = save_repository_events(&d.folder, repo_id, &d.events) {
                        d.events.truncate(old_len);
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    mark_events_saved(d, repo_id);
                    d.event_count = Some(d.events.len());
                    d.has_logs = !d.events.is_empty();
                    if let Some(repo) = d.repositories.iter_mut().find(|repo| repo.id == repo_id) {
                        repo.event_count = Some(d.events.len());
                        repo.has_logs = !d.events.is_empty();
                    }
                    d.event_count = if d.repositories.iter().any(|repo| repo.event_count.is_none())
                    {
                        None
                    } else {
                        Some(
                            d.repositories
                                .iter()
                                .filter_map(|repo| repo.event_count)
                                .sum(),
                        )
                    };
                    d.has_logs = d.repositories.iter().any(|repo| repo.has_logs);
                    if let Err(error) = save_log_repositories(
                        &d.folder,
                        &d.repositories,
                        d.repository_next_event_id,
                    ) {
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
    repo: Option<String>,
}
async fn clear(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(c): Query<ClearQ>,
) -> Response {
    let repo_id = c.repo.as_deref().unwrap_or("default");
    let mut g = app.cases.write().unwrap();
    if let Err(error) = ensure_repository_events_loaded(&mut g, &id, repo_id) {
        return if error == "Case not found" || error == "Log repository not found" {
            StatusCode::NOT_FOUND.into_response()
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
        };
    }
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if c.source.is_none() {
        if let Err(error) = save_repository_events(&d.folder, repo_id, &[]) {
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        d.events = Vec::new();
        mark_events_saved(d, repo_id);
        if let Some(repo) = d.repositories.iter_mut().find(|repo| repo.id == repo_id) {
            repo.event_count = Some(0);
            repo.has_logs = false;
        }
        d.event_count = if d.repositories.iter().any(|repo| repo.event_count.is_none()) {
            None
        } else {
            Some(
                d.repositories
                    .iter()
                    .filter_map(|repo| repo.event_count)
                    .sum(),
            )
        };
        d.has_logs = d.repositories.iter().any(|repo| repo.has_logs);
        if let Err(error) =
            save_log_repositories(&d.folder, &d.repositories, d.repository_next_event_id)
        {
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        return StatusCode::NO_CONTENT.into_response();
    }
    let old_events = d.events.clone();
    match c.source {
        Some(s) => d.events.retain(|e| e.source.as_ref() != s),
        None => d.events.clear(),
    }
    if let Err(error) = save_repository_events(&d.folder, repo_id, &d.events) {
        d.events = old_events;
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    mark_events_saved(d, repo_id);
    d.event_count = Some(d.events.len());
    d.has_logs = !d.events.is_empty();
    if let Some(repo) = d.repositories.iter_mut().find(|repo| repo.id == repo_id) {
        repo.event_count = Some(d.events.len());
        repo.has_logs = !d.events.is_empty();
    }
    d.event_count = if d.repositories.iter().any(|repo| repo.event_count.is_none()) {
        None
    } else {
        Some(
            d.repositories
                .iter()
                .filter_map(|repo| repo.event_count)
                .sum(),
        )
    };
    d.has_logs = d.repositories.iter().any(|repo| repo.has_logs);
    if let Err(error) =
        save_log_repositories(&d.folder, &d.repositories, d.repository_next_event_id)
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}
async fn export(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(mut f): Query<Filter>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    let repo_id = f.repo.as_deref().unwrap_or("default");
    let d = match ensure_repository_events_loaded(&mut cases, &id, repo_id) {
        Ok(data) => data,
        Err(error) if error == "Case not found" || error == "Log repository not found" => {
            return StatusCode::NOT_FOUND.into_response()
        }
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    };
    f.parsed_field_filters = match parse_field_facet_filters(&f) {
        Ok(filters) => filters,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    f.parsed_field_filter_groups = group_field_filters(&f.parsed_field_filters);
    let mut w = csv::Writer::from_writer(vec![]);
    let _ = w.write_record([
        "time_utc", "log_type", "source", "file", "actor", "event", "ip", "summary",
    ]);
    let excluded_event_ids = match excluded_event_ids(&d.events, &f) {
        Ok(ids) => ids,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    for e in filtered(&d.events, &f, &excluded_event_ids) {
        let t =
            e.ts.and_then(chrono::DateTime::from_timestamp_millis)
                .map(|d| d.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                .unwrap_or_default();
        let _ = w.write_record([
            &t,
            e.log_type.as_ref(),
            e.source.as_ref(),
            e.file.as_ref(),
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

async fn get_knowledge_storage(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({
        "path": app.knowledge_dir.display().to_string(),
        "settings_path": app.settings_dir.display().to_string(),
        "configurable": app.knowledge_storage_config.is_some()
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

async fn select_knowledge_folder(
    State(app): State<Shared>,
    Json(request): Json<StorageMoveRequest>,
) -> Response {
    let Some(config) = app.knowledge_storage_config.as_ref() else {
        return (
            StatusCode::CONFLICT,
            "Knowledge Base storage is controlled by LOGLENS_DATA and cannot be changed.",
        )
            .into_response();
    };
    let requested = request.path.trim();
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
    let is_knowledge_folder = selected
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.eq_ignore_ascii_case("Knowledge Base"))
        .unwrap_or(false);
    let target = if is_knowledge_folder {
        selected
    } else {
        selected.join("Knowledge Base")
    };
    if let Err(error) = fs::create_dir_all(&target) {
        return (
            StatusCode::BAD_REQUEST,
            format!("Could not create or access the shared Knowledge Base folder: {error}"),
        )
            .into_response();
    }
    let target = match fs::canonicalize(&target) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not resolve the shared Knowledge Base folder: {error}"),
            )
                .into_response()
        }
    };
    let source = match fs::canonicalize(&app.knowledge_dir) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not resolve the current Knowledge Base folder: {error}"),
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
    let source_file = source.join("knowledge-base.json");
    let target_file = target.join("knowledge-base.json");
    if source_file.is_file() && !target_file.exists() {
        if let Err(error) = fs::copy(&source_file, &target_file) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not copy existing Knowledge Base articles: {error}"),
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
            next.load_error = None;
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
/// Finds one evidence item and its folder, without holding the case list while the file is read.
#[allow(clippy::result_large_err)]
fn find_evidence(app: &App, id: &str, eid: &str) -> Result<(Evidence, PathBuf), Response> {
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

fn evidence_changed(name: &str) -> Response {
    (
        StatusCode::CONFLICT,
        format!("'{name}' no longer matches the SHA-256 recorded when it was added."),
    )
        .into_response()
}

async fn ev_check(State(app): State<Shared>, Path((id, eid)): Path<(String, String)>) -> Response {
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
struct EvidenceDownload {
    /// Set by the page after it has warned that the file changed.
    #[serde(default)]
    allow_changed: bool,
}

async fn ev_get(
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
async fn ev_del(State(app): State<Shared>, Path((id, eid)): Path<(String, String)>) -> Response {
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

// ---------- playbooks (category definitions edited in the UI) ----------
const PLAYBOOKS_FILE: &str = "playbooks.json";
const IOC_REGISTRY_FILE: &str = "ioc-registry.json";

/// Reads a per-PC settings file. A missing file is empty, but a damaged one is an error, so
/// nobody mistakes it for an empty list and saves over it.
fn read_settings_file<T: serde::de::DeserializeOwned + Default>(
    dir: &std::path::Path,
    name: &str,
) -> Result<T, String> {
    let path = dir.join(name);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
            format!(
                "{} is damaged, so LogLens left it unchanged. Restore a backup of it, or rename it to start again. ({error})",
                path.display()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(format!("Could not read {}: {error}", path.display())),
    }
}

/// Replaces a settings file whole, and refuses if the current one is damaged.
fn write_settings_file<T>(
    dir: &std::path::Path,
    lock: &Mutex<()>,
    name: &str,
    value: &T,
) -> Result<(), String>
where
    T: Serialize + serde::de::DeserializeOwned + Default,
{
    let _guard = lock.lock().unwrap();
    read_settings_file::<T>(dir, name)?;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("Could not encode {name}: {error}"))?;
    sync::write_atomic(&dir.join(name), |writer| writer.write_all(&bytes))
        .map_err(|error| format!("Could not save {name}: {error}"))
}

async fn get_playbooks(State(app): State<Shared>) -> Response {
    match read_settings_file::<serde_json::Map<String, serde_json::Value>>(
        &app.settings_dir,
        PLAYBOOKS_FILE,
    ) {
        Ok(playbooks) => Json(playbooks).into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}
async fn put_playbooks(
    State(app): State<Shared>,
    Json(playbooks): Json<serde_json::Map<String, serde_json::Value>>,
) -> Response {
    match write_settings_file(
        &app.settings_dir,
        &app.settings_write,
        PLAYBOOKS_FILE,
        &playbooks,
    ) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

fn registry_key(kind: &str, value: &str) -> String {
    format!(
        "{}\0{}",
        kind.trim().to_lowercase(),
        value.trim().to_lowercase()
    )
}

async fn get_ioc_registry(State(app): State<Shared>) -> Response {
    let mut records: RegistryPayload =
        match read_settings_file(&app.settings_dir, IOC_REGISTRY_FILE) {
            Ok(records) => records,
            Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        };
    let mut by_key: HashMap<String, RegistryRecord> = HashMap::new();
    for mut record in records.records.drain(..) {
        record.kind = record.kind.trim().to_lowercase();
        record.value = record.value.trim().to_string();
        record.tlp = record.tlp.trim().to_lowercase();
        record.tags = record
            .tags
            .iter()
            .map(|tag| tag.trim().to_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect();
        record.cases.clear();
        if record.kind.is_empty() || record.value.is_empty() {
            continue;
        }
        if record.id.is_empty() {
            record.id = registry_key(&record.kind, &record.value);
        }
        by_key.insert(registry_key(&record.kind, &record.value), record);
    }
    let cases = app.cases.read().unwrap();
    for data in cases.values() {
        for ioc in &data.case.iocs {
            let kind = ioc.kind.trim().to_lowercase();
            let value = ioc.value.trim();
            if kind.is_empty() || value.is_empty() {
                continue;
            }
            let key = registry_key(&kind, value);
            let record = by_key.entry(key.clone()).or_insert_with(|| RegistryRecord {
                id: key,
                kind,
                value: value.to_string(),
                classification: "unknown".into(),
                created_at: data.case.updated,
                updated_at: data.case.updated,
                ..RegistryRecord::default()
            });
            if !record.cases.iter().any(|case| case.case_id == data.case.id) {
                record.cases.push(RegistryCase {
                    case_id: data.case.id.clone(),
                    title: data.case.title.clone(),
                    added_at: data.case.updated,
                });
            }
        }
    }
    let mut records = by_key.into_values().collect::<Vec<_>>();
    records.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(a.value.to_lowercase().cmp(&b.value.to_lowercase()))
    });
    Json(RegistryPayload { records }).into_response()
}

async fn put_ioc_registry(
    State(app): State<Shared>,
    Json(mut payload): Json<RegistryPayload>,
) -> Response {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    let mut seen = HashSet::new();
    payload.records.retain_mut(|record| {
        record.kind = record.kind.trim().to_lowercase();
        record.value = record.value.trim().to_string();
        record.cases.clear();
        if record.kind.is_empty() || record.value.is_empty() {
            return false;
        }
        let key = registry_key(&record.kind, &record.value);
        if !seen.insert(key.clone()) {
            return false;
        }
        if record.id.is_empty() {
            record.id = key;
        }
        if record.classification.is_empty() {
            record.classification = "unknown".into();
        }
        record.updated_at = now;
        record.tlp = record.tlp.trim().to_lowercase();
        if record.tlp.is_empty() {
            record.tlp = "amber".into();
        }
        record.tags = record
            .tags
            .iter()
            .map(|tag| tag.trim().to_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect();
        if record.created_at == 0 {
            record.created_at = now;
        }
        true
    });
    match write_settings_file(
        &app.settings_dir,
        &app.settings_write,
        IOC_REGISTRY_FILE,
        &payload,
    ) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

fn read_knowledge_base(app: &App) -> Result<KnowledgeBase, String> {
    match fs::read(app.knowledge_dir.join("knowledge-base.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
            format!("The Knowledge Base could not be read. It may still be syncing, so try again shortly. ({error})")
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(KnowledgeBase::default()),
        Err(error) => Err(format!("Could not read the Knowledge Base: {error}")),
    }
}

async fn get_knowledge_base(State(app): State<Shared>) -> Response {
    match read_knowledge_base(&app) {
        Ok(base) => (sync::etag(&sync::revision(&base)), Json(base)).into_response(),
        Err(error) => sync_failed(error),
    }
}

#[derive(Deserialize)]
struct KnowledgeWordExport {
    title: String,
    content: String,
}

fn xml_text(value: &str) -> String {
    value
        .chars()
        .filter(|c| report::valid_xml_char(*c))
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn export_knowledge_word(Json(document): Json<KnowledgeWordExport>) -> Response {
    if document.title.trim().is_empty()
        || document.title.len() > 200
        || document.content.len() > 2 * 1024 * 1024
    {
        return (
            StatusCode::BAD_REQUEST,
            "The page needs a title and must be smaller than 2 MiB.",
        )
            .into_response();
    }
    let paragraphs = document
        .content
        .lines()
        .map(|line| {
            format!(
                "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                xml_text(line)
            )
        })
        .collect::<String>();
    let document_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:rPr><w:b/><w:sz w:val=\"32\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>{}<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\"/></w:sectPr></w:body></w:document>",
        xml_text(document.title.trim()),
        paragraphs
    );
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let parts = [
        (
            "[Content_Types].xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
        ),
        (
            "_rels/.rels",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
        ),
    ];
    for (name, content) in parts {
        if let Err(error) = archive.start_file(name, SimpleFileOptions::default()) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not create Word document: {error}"),
            )
                .into_response();
        }
        if let Err(error) = archive.write_all(content.as_bytes()) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not create Word document: {error}"),
            )
                .into_response();
        }
    }
    if let Err(error) = archive.start_file("word/document.xml", SimpleFileOptions::default()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not write Word document: {error}"),
        )
            .into_response();
    }
    if let Err(error) = archive.write_all(document_xml.as_bytes()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not write Word document: {error}"),
        )
            .into_response();
    }
    match archive.finish() {
        Ok(writer) => (
            [
                (
                    header::CONTENT_TYPE,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                ),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"LogLens_Knowledge_Base.docx\"",
                ),
            ],
            writer.into_inner(),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not finish Word document: {error}"),
        )
            .into_response(),
    }
}

fn normalize_knowledge_folders(folders: &mut Vec<KnowledgeFolder>) {
    let ids: HashSet<String> = folders
        .iter()
        .map(|folder| folder.id.trim().to_string())
        .filter(|id| !id.is_empty())
        .collect();
    for folder in folders.iter_mut() {
        folder.id = folder.id.trim().to_string();
        folder.name = folder.name.trim().to_string();
        folder.parent_id = folder.parent_id.trim().to_string();
        if folder.parent_id == folder.id || !ids.contains(&folder.parent_id) {
            folder.parent_id.clear();
        }
    }
    let parents: HashMap<String, String> = folders
        .iter()
        .map(|folder| (folder.id.clone(), folder.parent_id.clone()))
        .collect();
    for folder in folders.iter_mut() {
        let mut seen = HashSet::new();
        let mut parent = folder.parent_id.clone();
        let mut cycle = false;
        while !parent.is_empty() {
            if !seen.insert(parent.clone()) {
                cycle = true;
                break;
            }
            let Some(next) = parents.get(&parent) else {
                cycle = true;
                break;
            };
            parent = next.clone();
        }
        if cycle {
            folder.parent_id.clear();
        }
    }
}

async fn put_knowledge_base(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(mut base): Json<KnowledgeBase>,
) -> Response {
    let Some(expected) = sync::header_revision(&headers, header::IF_MATCH) else {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            "This page is out of date. Reload LogLens, then make the change again.",
        )
            .into_response();
    };
    let _guard = app.knowledge_write.lock().unwrap();
    let saved = match read_knowledge_base(&app) {
        Ok(saved) => saved,
        Err(error) => return sync_failed(error),
    };
    let current = sync::revision(&saved);
    if expected != current {
        return (
            StatusCode::CONFLICT,
            Json(json!({"base": saved, "revision": current})),
        )
            .into_response();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    base.folders.retain(|folder| !folder.id.trim().is_empty());
    normalize_knowledge_folders(&mut base.folders);
    base.pages.retain_mut(|page| {
        if page.id.trim().is_empty() || page.title.trim().is_empty() {
            return false;
        }
        page.updated_at = now;
        if page.created_at == 0 {
            page.created_at = now;
        }
        true
    });
    match serde_json::to_vec_pretty(&base) {
        Ok(bytes) => {
            match sync::write_atomic(&app.knowledge_dir.join("knowledge-base.json"), |file| {
                file.write_all(&bytes)
            }) {
                Ok(_) => {
                    (StatusCode::NO_CONTENT, sync::etag(&sync::revision(&base))).into_response()
                }
                Err(error) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Could not save Knowledge Base: {error}"),
                )
                    .into_response(),
            }
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not encode Knowledge Base: {error}"),
        )
            .into_response(),
    }
}

// ---------- cross-case search and relations ----------
#[derive(Deserialize)]
struct SQ {
    q: String,
}
/// Counts matching events in every log set of a case, saved or not.
fn search_log_sets(data: &CaseData, query: &str) -> Vec<serde_json::Value> {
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

fn count_matching_events(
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

async fn search(State(app): State<Shared>, Query(s): Query<SQ>) -> Response {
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
fn shared_ioc_values(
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

async fn related(State(app): State<Shared>, Path(id): Path<String>) -> Response {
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

// ---------- entity graph ----------
#[derive(Deserialize)]
struct GQ {
    all: Option<bool>,
    group: Option<bool>,
    repo: Option<String>,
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

fn case_entity_values_by_event(entities: &[CaseEntity]) -> HashMap<u64, Vec<String>> {
    let mut values_by_event: HashMap<u64, Vec<String>> = HashMap::new();
    let mut seen_by_event: HashMap<u64, std::collections::HashSet<String>> = HashMap::new();
    for entity in entities {
        let value = entity.value.trim().to_lowercase();
        if value.is_empty() {
            continue;
        }
        for &event_id in &entity.event_ids {
            if seen_by_event
                .entry(event_id)
                .or_default()
                .insert(value.clone())
            {
                values_by_event
                    .entry(event_id)
                    .or_default()
                    .push(value.clone());
            }
        }
    }
    values_by_event
}

fn graph_entity_node_kinds(events: &[Event], iocs: &[(String, String)]) -> HashMap<String, String> {
    let mut kinds = HashMap::new();
    for event in events {
        let actor = event.actor.trim().to_lowercase();
        if !actor.is_empty() {
            kinds.entry(actor).or_insert_with(|| "user".into());
        }
        let ip = event.ip.trim().to_lowercase();
        if !ip.is_empty() {
            kinds.entry(ip).or_insert_with(|| "ip".into());
        }
    }
    for (kind, value) in iocs {
        let value = value.trim().to_lowercase();
        if !value.is_empty() {
            kinds.entry(value).or_insert_with(|| kind.clone());
        }
    }
    kinds
}

fn graph_entity_node_kind(value: &str, known_kinds: &HashMap<String, String>) -> String {
    known_kinds
        .get(value)
        .cloned()
        .unwrap_or_else(|| "entity".into())
}

async fn graph(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(gq): Query<GQ>,
) -> Response {
    let cases = loop {
        let loaded = {
            let mut cases = app.cases.write().unwrap();
            ensure_repository_events_loaded(
                &mut cases,
                &id,
                gq.repo.as_deref().unwrap_or("default"),
            )
            .map(|_| ())
        };
        if let Err(error) = loaded {
            return if error == "Case not found" || error == "Log repository not found" {
                StatusCode::NOT_FOUND.into_response()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
            };
        }
        let cases = app.cases.read().unwrap();
        if !cases.contains_key(&id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if cases.get(&id).map_or(false, |data| {
            data.events_loaded
                && data.loaded_repo_id.as_deref() == Some(gq.repo.as_deref().unwrap_or("default"))
        }) {
            break cases;
        }
    };
    let Some(d) = cases.get(&id) else {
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
    let mut ioc_values = HashMap::<&str, std::collections::HashSet<&str>>::new();
    for (kind, value) in &iocs {
        ioc_values
            .entry(kind.as_str())
            .or_default()
            .insert(value.as_str());
    }
    let is_ioc = |kind: &str, value: &str| {
        ioc_values
            .get(kind)
            .map_or(false, |values| values.contains(value))
    };
    let subs: Vec<&(String, String)> = iocs
        .iter()
        .filter(|(k, _)| k != "ip" && k != "user")
        .collect();
    let mut entity_fields: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
    for entity in &d.case.entities {
        let value = entity.value.trim().to_lowercase();
        if !value.is_empty() {
            entity_fields
                .entry(value)
                .or_default()
                .insert(entity.field.clone());
        }
    }
    let entity_node_kinds = graph_entity_node_kinds(&d.events, &iocs);
    let entity_values_by_event = case_entity_values_by_event(&d.case.entities);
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
        let entity_values = entity_values_by_event
            .get(&e.id)
            .cloned()
            .unwrap_or_default();
        let has_tracked_entity = !entity_values.is_empty();
        ents.extend(entity_values.into_iter().map(|value| {
            let kind = graph_entity_node_kind(&value, &entity_node_kinds);
            let ioc = is_ioc(&kind, &value);
            (kind, value, ioc)
        }));
        if !subs.is_empty() {
            let fields: Vec<String> = e
                .fields
                .values()
                .map(|field| field.to_lowercase())
                .collect();
            for (k, v) in &subs {
                if fields.iter().any(|field| field.contains(v.as_str())) {
                    ents.push((k.clone(), v.clone(), true));
                }
            }
        }
        let mut seen_entities = std::collections::HashSet::new();
        ents.retain(|(kind, value, _)| seen_entities.insert((kind.clone(), value.clone())));
        if !all && !ents.iter().any(|x| x.2) && !has_tracked_entity {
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
    let nj: Vec<_> = nv
        .iter()
        .map(|(i, n)| {
            let fields: Vec<_> = entity_fields
                .get(&n.1)
                .map(|fields| fields.iter().cloned().collect())
                .unwrap_or_default();
            json!({"id": i, "kind": n.0, "value": n.1, "ioc": n.2, "n": n.3, "members": members.get(&n.1).map(|v| v.iter().take(60).collect::<Vec<_>>()), "fields": fields})
        })
        .collect();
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
    let intel_settings = intel::load(&settings_dir);
    if let Some(error) = &intel_settings.load_error {
        eprintln!("Starting without the saved API keys: {error}");
    }
    let geolocation_database = geolocation::load_database(&settings_dir);
    let knowledge_dir = match resolve_knowledge_dir(&settings_dir) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let knowledge_storage_config = storage_config
        .as_ref()
        .map(|_| settings_dir.join(KNOWLEDGE_LOCATION_FILE));
    let app = Arc::new(App {
        cases: RwLock::new(load_all(&dir)),
        dir: dir.clone(),
        settings_dir,
        knowledge_dir,
        storage_config,
        knowledge_storage_config,
        previous_case_dir: RwLock::new(previous_case_dir),
        intel: RwLock::new(intel_settings),
        geolocation: RwLock::new(geolocation_database),
        knowledge_write: Mutex::new(()),
        settings_write: Mutex::new(()),
    });
    let router = Router::new()
        .route(
            "/",
            get(|| async {
                (
                    [
                        (
                            header::CONTENT_SECURITY_POLICY,
                            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                        ),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                    Html(include_str!("../static/index.html")),
                )
            }),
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
        .route(
            "/loglens-logo.svg",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/svg+xml")],
                    include_bytes!("../assets/loglens-logo.svg").as_slice(),
                )
            }),
        )
        .route(
            "/merge.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/merge.js"),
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
        .route(
            "/api/cases/:id/log-repositories",
            get(list_log_repositories).post(create_log_repository),
        )
        .route(
            "/api/cases/:id/log-repositories/save-current",
            post(save_current_log_repository_handler),
        )
        .route(
            "/api/cases/:id/log-repositories/:repo_id",
            patch(update_log_repository_handler).delete(delete_log_repository_handler),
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
        .route("/api/cases/:id/evidence/:eid/check", get(ev_check))
        .route("/api/cases/:id/related", get(related))
        .route("/api/cases/:id/graph", get(graph))
        .route("/api/search", get(search))
        .route("/api/playbooks", get(get_playbooks).put(put_playbooks))
        .route(
            "/api/ioc-registry",
            get(get_ioc_registry).put(put_ioc_registry),
        )
        .route(
            "/api/knowledge-base",
            get(get_knowledge_base).put(put_knowledge_base),
        )
        .route(
            "/api/knowledge-base/export.docx",
            post(export_knowledge_word),
        )
        .route(
            "/api/intel/settings",
            get(get_intel_settings).put(put_intel_settings),
        )
        .route("/api/storage", get(get_storage).post(select_case_folder))
        .route("/api/storage/pick", get(pick_storage_folder))
        .route(
            "/api/knowledge-storage",
            get(get_knowledge_storage).post(select_knowledge_folder),
        )
        .route("/api/knowledge-storage/pick", get(pick_storage_folder))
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
        .route(
            "/api/cases/:id/events/:event_id/attack-techniques",
            axum::routing::patch(update_event_attack_techniques),
        )
        .route("/api/cases/:id/export", get(export))
        .route("/api/cases/:id/upload", post(upload))
        .route("/api/cases/:id/clear", axum::routing::delete(clear))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            guard::local_hosts(port),
            guard::local_only,
        ))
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
    axum::serve(listener, router).await.unwrap();
}
