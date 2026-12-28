//! The case data model and the shared application state.
use crate::*;

/// Where something in the case was added from, so that the analyst can go back to it.
/// Written and read by `static/origins.js`.
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Origin {
    /// `finding`, `trace`, `logs`, `graph`, `note`, `ai`, `details`, `playbook` or `person`.
    /// Some log requests have `suggested`, from a test build.
    pub from: String,
    /// What to call it on screen, such as the title of the finding or the name of the log file.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// What to open there, such as the finding, the note or the view of the graph.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// The kind and value that were traced.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// The log event, and the log set that holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ev: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// When it was added, in Unix milliseconds.
    pub at: i64,
}
/// The origin of one line of a text field, or of one bullet of the write-up.
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct LineOrigin {
    pub field: String,
    /// The line as it is now. Lines have no ID, so this is how it is found.
    pub text: String,
    pub origin: Origin,
    /// Text in the line that is from elsewhere, such as what someone added to it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<LinePart>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct LinePart {
    /// Positions in the line, as JavaScript counts them.
    pub start: usize,
    pub end: usize,
    pub origin: Origin,
}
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
    /// Where it was added from, when that was another part of the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Note {
    pub id: String,
    pub ts: i64,
    #[serde(default)]
    pub by: String,
    pub text: String,
    /// The same text with its formatting, when it has any. See `static/notes.js`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub html: String,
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
    /// Where it was added from, when that was another part of the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Link {
    pub id: String,
    #[serde(default)]
    pub note: String,
    /// The analyst took the two cases apart, so they don't show in each other even when they share an indicator.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlinked: bool,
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
    /// Where it was added from, when that was another part of the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Ioc {
    /// Set when a saved indicator is corrected, so coworkers' versions of it can be matched.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub source_entities: Vec<String>,
    /// Results of finished threat intelligence lookups, the newest from each provider.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lookups: Vec<SavedLookup>,
    /// Where it was added from, when that was another part of the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct SavedLookup {
    pub provider: String,
    pub kind: String,
    /// The value that was looked up, which may since have been corrected.
    pub indicator: String,
    pub verdict: String,
    pub summary: String,
    pub abuse_confidence: Option<u64>,
    pub details: Vec<String>,
    pub reference: String,
    /// When it was looked up, in Unix milliseconds.
    pub at: i64,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lookups: Vec<SavedLookup>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}
pub(crate) fn default_registry_classification() -> String {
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
    /// Where it was added from, when that was another part of the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Intake {
    pub key: String,
    pub label: String,
}
pub(crate) fn default_response_mode() -> String {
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
    /// Form answers saved by version 0.5.0 and earlier. Nothing shows them now, but saving a case keeps them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub short_reports: BTreeMap<String, serde_json::Value>,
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
    #[serde(default)]
    pub log_guide: LogGuide,
    /// Pairs of alike entries that the analyst chose to keep, so nobody is asked about them again.
    /// Written and read by `static/duplicates.js`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_duplicates: Vec<String>,
    /// What the analyst decided about findings. Written and read by `static/findings.js`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<FindingReview>,
    /// Where lines of `fields` and `response_attributes` were added from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line_origins: Vec<LineOrigin>,
    /// What this case leaves out of its findings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_exclusions: Vec<exclusions::Exclusion>,
}
impl Case {
    /// Every origin in the case that points at a log event.
    pub(crate) fn log_origins(&mut self) -> impl Iterator<Item = &mut Origin> {
        let timeline = self.timeline.iter_mut().filter_map(|x| x.origin.as_mut());
        let iocs = self.iocs.iter_mut().filter_map(|x| x.origin.as_mut());
        let entities = self.entities.iter_mut().filter_map(|x| x.origin.as_mut());
        timeline
            .chain(iocs)
            .chain(entities)
            .filter(|origin| origin.ev.is_some())
    }
}
/// A decision about one account, address or computer in one finding, or about all of it.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FindingReview {
    /// The rule and whom it is about, such as `rule-id|user:name@example.com`, or `rule-id|*` for the whole finding.
    pub id: String,
    /// The finding's name, for the audit trail.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    /// `kept`, `dismissed`, or `open` for one that stays while the rest of the finding is dismissed.
    pub state: String,
    #[serde(default)]
    pub at: i64,
    /// How many events it had then. A dismissed finding is shown again when more arrive.
    #[serde(default)]
    pub events: usize,
}
/// Which tools the customer uses, and the logs asked for in this case. The guide itself is in `static/log-guide.js`.
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct LogGuide {
    /// Ids of the tools that are ticked.
    pub tools: Vec<String>,
    /// Tools the analyst added.
    pub custom: Vec<GuideTool>,
    pub requests: Vec<LogRequest>,
    /// Suggestions that the analyst marked as not needed. Written and read by `static/log-suggestions.js`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_needed: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct GuideTool {
    pub id: String,
    pub name: String,
    pub logs: Vec<String>,
}
/// One request for one log. Asking again for more people or dates makes another.
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct LogRequest {
    pub id: String,
    pub tool: String,
    pub log: String,
    /// The tool and log by name, for when the guide no longer has them.
    pub title: String,
    pub targets: String,
    /// The first and last day, such as "2026-11-05".
    pub from: String,
    pub to: String,
    /// "todo", "requested" or "received".
    pub status: String,
    pub note: String,
    /// When someone asked for this log.
    /// Missing in requests from before 0.9.0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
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
pub(crate) struct CaseData {
    pub(crate) case: Case,
    pub(crate) case_stamp: Option<sync::FileStamp>,
    pub(crate) events: Vec<Event>,
    pub(crate) events_loaded: bool,
    /// The events file as it was when `events` last matched it.
    pub(crate) events_stamp: Option<sync::FileStamp>,
    pub(crate) loaded_repo_id: Option<String>,
    pub(crate) event_count: Option<usize>,
    pub(crate) has_logs: bool,
    pub(crate) next_id: u64,
    pub(crate) repositories: Vec<LogRepository>,
    pub(crate) repository_next_event_id: u64,
    pub(crate) repository_load_error: Option<String>,
    pub(crate) folder: PathBuf,
}
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub(crate) struct LogRepository {
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) event_count: Option<usize>,
    #[serde(default)]
    pub(crate) has_logs: bool,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct LogRepositoriesFile {
    pub(crate) repositories: Vec<LogRepository>,
    #[serde(default)]
    pub(crate) next_event_id: u64,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct CasePackage {
    pub(crate) format: String,
    pub(crate) version: u8,
    pub(crate) case: Case,
    pub(crate) events: Vec<Event>,
    #[serde(default)]
    pub(crate) repositories: Vec<LogRepository>,
    #[serde(default)]
    pub(crate) repository_events: HashMap<String, Vec<Event>>,
    #[serde(default)]
    pub(crate) repository_next_event_id: u64,
    /// The audit trail, which is not part of `case`.
    #[serde(default)]
    pub(crate) history: Vec<audit::Entry>,
}

pub(crate) const CASE_PACKAGE_FORMAT: &str = "LogLensCasePackage";
pub(crate) const CASE_PACKAGE_VERSION: u8 = 2;
pub(crate) const MAX_CASE_PACKAGE_BYTES: usize = 1024 * 1024 * 1024;

pub(crate) struct App {
    pub(crate) dir: PathBuf,
    pub(crate) settings_dir: PathBuf,
    pub(crate) knowledge_dir: PathBuf,
    pub(crate) playbook_dir: PathBuf,
    pub(crate) storage_config: Option<PathBuf>,
    pub(crate) knowledge_storage_config: Option<PathBuf>,
    pub(crate) playbook_storage_config: Option<PathBuf>,
    pub(crate) previous_case_dir: RwLock<Option<PathBuf>>,
    pub(crate) cases: RwLock<HashMap<String, CaseData>>,
    pub(crate) intel: RwLock<intel::Settings>,
    pub(crate) geolocation: RwLock<geolocation::DatabaseState>,
    /// Held while the Knowledge Base file is compared and replaced.
    pub(crate) knowledge_write: Mutex<()>,
    /// Held while the playbooks or IOC Registry file is checked and replaced.
    pub(crate) settings_write: Mutex<()>,
}
pub(crate) type Shared = Arc<App>;

#[derive(Serialize, Deserialize)]
pub(crate) struct StorageLocation {
    pub(crate) path: PathBuf,
    #[serde(default)]
    pub(crate) previous_path: Option<PathBuf>,
}

#[derive(Deserialize)]
pub(crate) struct StorageMoveRequest {
    pub(crate) path: String,
}

#[derive(Deserialize)]
pub(crate) struct StorageMergeRequest {
    #[serde(default)]
    pub(crate) path: Option<String>,
}

pub(crate) const STORAGE_LOCATION_FILE: &str = ".loglens-storage.json";
pub(crate) const KNOWLEDGE_LOCATION_FILE: &str = ".loglens-knowledge-storage.json";
pub(crate) const PLAYBOOK_LOCATION_FILE: &str = ".loglens-playbook-storage.json";
pub(crate) const MAX_GEOLOCATION_DATABASE_BYTES: usize = 256 * 1024 * 1024;
pub(crate) static GEOLOCATION_UPLOAD_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(crate) fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub(crate) fn default_checklist() -> Vec<Check> {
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

#[cfg(test)]
mod case_metadata_tests {
    use super::*;

    #[test]
    fn form_answers_from_older_versions_survive_a_save() {
        let saved = serde_json::json!({"example": {"fields": {"observed": "Suspicious sign-in"},
            "accounts": [{"username": "alex", "email": "alex@example.com"}]}});
        let old = serde_json::json!({"title": "Older case", "short_reports": saved});
        let case: Case = serde_json::from_value(old).expect("older case should load");
        assert_eq!(serde_json::to_value(&case).unwrap()["short_reports"], saved);
        let new = serde_json::to_value(Case::default()).unwrap();
        assert!(new.get("short_reports").is_none());
    }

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
        assert!(legacy.log_guide.tools.is_empty());

        let manual: Case = serde_json::from_str(r#"{"response_mode":"manual"}"#)
            .expect("explicit manual mode should load");
        assert_eq!(manual.response_mode, "manual");

        let archived: Case = serde_json::from_str(
            r#"{"mode":"investigation","archived":true,"title":"Investigation","response_dismissed_suggestions":{"analysis":["Review authentication logs"]},"report_workflow":{"qa":{"timeline":{"state":"approved","content_hash":"abc","reviewed_at":123,"reviewed_by":"Analyst"}},"finalized_at":456,"finalized_by":"Analyst","finalized_hash":"def"},"log_guide":{"tools":["okta"],"requests":[{"id":"r1","tool":"okta","log":"signins","status":"requested"}],"not_needed":["okta|signins|ip:203.0.113.9"]},"kept_duplicates":["tl:a|tl:b"]}"#,
        )
        .expect("case metadata should deserialize");
        assert!(matches!(archived.mode, CaseMode::Investigation));
        assert!(archived.archived);
        let encoded = serde_json::to_vec(&archived).expect("case metadata should serialize");
        let archived: Case =
            serde_json::from_slice(&encoded).expect("case metadata should round-trip");
        assert_eq!(archived.report_workflow.qa["timeline"].content_hash, "abc");
        assert_eq!(archived.report_workflow.finalized_at, Some(456));
        assert_eq!(archived.log_guide.tools, ["okta"]);
        assert_eq!(archived.log_guide.requests[0].status, "requested");
        assert_eq!(archived.log_guide.not_needed.len(), 1);
        assert_eq!(archived.kept_duplicates, ["tl:a|tl:b"]);
        assert_eq!(
            archived.response_dismissed_suggestions["analysis"],
            ["Review authentication logs"]
        );
    }
}
