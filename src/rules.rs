//! The Sigma rules that findings come from: the ones in `rules/`, and the ones an analyst added on this PC.
//! `rsigma-eval` compares a rule with an event. This file decides which rules apply to which logs (docs/adr/0007).
use crate::{seen::View, *};
use rsigma_eval::Engine;
use rsigma_parser::{parse_sigma_yaml, Detection, LogSource, SigmaRule};

const BUILT_IN: &[(&str, &str)] = &[
    ("google.yml", include_str!("../rules/google.yml")),
    (
        "microsoft-365.yml",
        include_str!("../rules/microsoft-365.yml"),
    ),
    ("sign-in.yml", include_str!("../rules/sign-in.yml")),
    ("aws.yml", include_str!("../rules/aws.yml")),
    (
        "email-security.yml",
        include_str!("../rules/email-security.yml"),
    ),
    (
        "security-products.yml",
        include_str!("../rules/security-products.yml"),
    ),
    ("windows.yml", include_str!("../rules/windows.yml")),
    ("commands.yml", include_str!("../rules/commands.yml")),
    ("web.yml", include_str!("../rules/web.yml")),
];
const RULES_FOLDER: &str = "rules";
const MAX_FILE: usize = 1024 * 1024;
const MAX_FILES: usize = 5_000;

/// How far along an attack an event is. Trace back uses this to tell a start from what followed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Step {
    Deliver,
    Click,
    Entry,
    SignIn,
    Run,
    Persist,
    Act,
    /// A product's own alert, which can be about any of the others.
    Alert,
}

/// The logs that a rule is for.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Logs {
    Any,
    Products(Vec<String>),
    /// Windows events of some channels. An event without a channel counts as the Security log.
    Windows(&'static [&'static str]),
    /// One kind of activity on a computer, such as a started program.
    Activity(&'static Activity),
}

/// Sigma's name for an activity, its Windows event IDs, and words in the event names of CrowdStrike and Defender.
#[derive(PartialEq, Eq, Hash, Debug)]
struct Activity {
    name: &'static str,
    ids: &'static [&'static str],
    words: &'static [&'static str],
}
const fn activity(
    name: &'static str,
    ids: &'static [&'static str],
    words: &'static [&'static str],
) -> Activity {
    Activity { name, ids, words }
}
static ACTIVITIES: &[Activity] = &[
    activity(
        "process_creation",
        &["1", "4688"],
        &["processcreated", "processrollup", "process creation"],
    ),
    activity(
        "network_connection",
        &["3", "5156"],
        &["networkconnect", "connectionsuccess", "ip connect"],
    ),
    activity(
        "file_event",
        &["11"],
        &["filecreated", "filewritten", "file creation"],
    ),
    activity(
        "registry_set",
        &["13", "4657"],
        &["registryvalueset", "regvalue", "asepvalue"],
    ),
    activity("registry_add", &["12"], &["registrykeycreated"]),
    activity(
        "registry_event",
        &["12", "13", "14", "4657"],
        &["registry", "regvalue", "asepvalue"],
    ),
    activity("image_load", &["7"], &["imageload", "classifiedmoduleload"]),
    activity("dns_query", &["22"], &["dnsrequest", "dnsquery"]),
    activity("create_remote_thread", &["8"], &["createremotethread"]),
    activity("driver_load", &["6"], &["driverload"]),
];
/// Sigma's names for the Windows logs, and what the logs call themselves.
const CHANNELS: &[(&str, &[&str])] = &[
    ("security", &["security"]),
    ("system", &["system"]),
    ("application", &["application"]),
    ("sysmon", &["microsoft-windows-sysmon/operational"]),
    (
        "powershell",
        &[
            "microsoft-windows-powershell/operational",
            "powershellcore/operational",
        ],
    ),
    ("powershell-classic", &["windows powershell"]),
    (
        "windefend",
        &["microsoft-windows-windows defender/operational"],
    ),
    (
        "taskscheduler",
        &["microsoft-windows-taskscheduler/operational"],
    ),
    (
        "terminalservices-localsessionmanager",
        &["microsoft-windows-terminalservices-localsessionmanager/operational"],
    ),
    ("wmi", &["microsoft-windows-wmi-activity/operational"]),
    (
        "bits-client",
        &["microsoft-windows-bits-client/operational"],
    ),
    (
        "firewall-as",
        &["microsoft-windows-windows firewall with advanced security/firewall"],
    ),
];

impl Logs {
    /// Reads Sigma's `logsource`, or says why LogLens can't use the rule.
    fn of(source: &LogSource) -> Result<Self, String> {
        let text = |value: &Option<String>| value.as_deref().unwrap_or("").trim().to_lowercase();
        let (product, service, category) = (
            text(&source.product),
            text(&source.service),
            text(&source.category),
        );
        let products = |ids: &[&str]| Self::Products(ids.iter().map(|id| id.to_string()).collect());
        if product == "loglens" {
            if service == "any" || service.is_empty() {
                return Ok(Self::Any);
            }
            let ids: Vec<&str> = service.split(',').map(str::trim).collect();
            return Ok(products(&ids));
        }
        let computer = matches!(product.as_str(), "" | "windows" | "linux" | "macos");
        if computer && !category.is_empty() {
            if let Some(activity) = ACTIVITIES.iter().find(|known| known.name == category) {
                return Ok(Self::Activity(activity));
            }
        }
        if product == "windows" {
            let service = match category.as_str() {
                "ps_script" | "ps_module" => "powershell",
                "ps_classic_start" | "ps_classic_provider_start" => "powershell-classic",
                "" => service.as_str(),
                _ => "",
            };
            return CHANNELS
                .iter()
                .find(|(name, _)| *name == service)
                .map(|(_, channels)| Self::Windows(channels))
                .ok_or_else(|| "LogLens can't match this Windows log yet.".into());
        }
        Ok(match (product.as_str(), category.as_str()) {
            ("m365", _) => products(&["purview"]),
            ("azure", _) => products(&["entra-id", "entra-csv"]),
            ("aws", _) => products(&["cloudtrail", "cloudtrail-csv"]),
            ("okta", _) => products(&["okta"]),
            ("gcp", _) => {
                return Err("It is written for Google Cloud's own export, which names things differently from the Admin console.".into())
            }
            ("", "firewall") => products(&["fortinet", "paloalto", "cisco-firewall"]),
            ("", "webserver") => products(&["web", "unknown"]),
            ("", "antivirus") => products(&["checkpoint-harmony", "sentinelone", "defender"]),
            ("linux", "") => products(&["unknown", "splunk"]),
            ("", "") if service.is_empty() => Self::Any,
            _ => {
                let name = [product, category, service].into_iter().find(|name| !name.is_empty());
                return Err(format!("LogLens has no logs of the kind \"{}\".", name.unwrap_or_default()));
            }
        })
    }

    fn include(&self, view: &View) -> bool {
        let one = |names: &[&str]| {
            names
                .iter()
                .find_map(|name| view.values(name).into_iter().next())
        };
        match self {
            Self::Any => true,
            Self::Products(ids) => ids.iter().any(|id| id == view.product.id),
            Self::Windows(channels) => {
                view.product.id == "windows-evtx"
                    && match one(&["Channel", "LogName", "Log Name"]) {
                        Some(channel) => channels.contains(&channel.to_lowercase().as_str()),
                        None => channels.contains(&"security"),
                    }
            }
            Self::Activity(activity) => match view.product.id {
                "windows-evtx" => {
                    one(&["EventID", "Id"]).is_some_and(|id| activity.ids.contains(&id.trim()))
                }
                "crowdstrike" | "defender" | "sentinelone" => {
                    let event = one(&["ActionType", "event_simpleName", "event.type"])
                        .unwrap_or_default()
                        .to_lowercase();
                    activity.words.iter().any(|word| event.contains(word))
                }
                _ => false,
            },
        }
    }
}

/// A rule, without what is only needed to compare it with an event.
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) description: String,
    pub(crate) normal: Vec<String>,
    pub(crate) level: &'static str,
    pub(crate) author: String,
    pub(crate) techniques: Vec<String>,
    pub(crate) references: Vec<String>,
    pub(crate) step: Option<Step>,
    pub(crate) own: bool,
    logs: Logs,
    /// The fields it looks at, and whether it also looks for words anywhere in the event.
    fields: Vec<String>,
    keywords: bool,
}
impl Rule {
    /// Whether it is written for named products, and not for logs in general.
    pub(crate) fn is_for_a_product(&self) -> bool {
        self.logs != Logs::Any
    }

    /// Whether this rule can say anything about a log, going by one of its events.
    pub(crate) fn can_check(&self, view: &View) -> bool {
        let common = |field: &String| field.starts_with("LogLens.");
        self.logs.include(view)
            && (self.keywords
                || self
                    .fields
                    .iter()
                    .any(|field| !common(field) && view.has(field))
                || self.logs != Logs::Any && self.fields.iter().any(common))
    }
}

#[derive(Serialize, Clone)]
pub(crate) struct Skipped {
    pub(crate) file: String,
    pub(crate) title: String,
    pub(crate) reason: String,
}

pub(crate) struct Rules {
    pub(crate) all: Vec<Rule>,
    pub(crate) skipped: Vec<Skipped>,
    engines: Vec<(Logs, Engine)>,
}

fn level_of(rule: &SigmaRule) -> &'static str {
    use rsigma_parser::Level::*;
    match rule.level {
        Some(Critical) => "critical",
        Some(High) => "high",
        Some(Low) => "low",
        Some(Informational) => "informational",
        _ => "medium",
    }
}

fn step_of(tags: &[String]) -> Option<Step> {
    let tagged = tags.iter().find_map(|tag| {
        Some(match tag.strip_prefix("loglens.")? {
            "deliver" => Step::Deliver,
            "click" => Step::Click,
            "entry" => Step::Entry,
            "signin" => Step::SignIn,
            "run" => Step::Run,
            "persist" => Step::Persist,
            "act" => Step::Act,
            "alert" => Step::Alert,
            _ => return None,
        })
    });
    // Public rules name a MITRE ATT&CK tactic instead.
    tagged.or_else(|| {
        tags.iter().find_map(|tag| {
            Some(
                match tag.strip_prefix("attack.")?.replace('_', "-").as_str() {
                    "initial-access" => Step::Entry,
                    "execution" => Step::Run,
                    "persistence" | "privilege-escalation" => Step::Persist,
                    "credential-access"
                    | "discovery"
                    | "lateral-movement"
                    | "collection"
                    | "exfiltration"
                    | "impact"
                    | "command-and-control" => Step::Act,
                    _ => return None,
                },
            )
        })
    })
}

fn collect_fields(detection: &Detection, fields: &mut Vec<String>, keywords: &mut bool) {
    match detection {
        Detection::AllOf(items) => {
            for item in items {
                match &item.field.name {
                    Some(name) if !fields.contains(name) => fields.push(name.clone()),
                    Some(_) => {}
                    None => *keywords = true,
                }
            }
        }
        Detection::AnyOf(parts) => {
            for part in parts {
                collect_fields(part, fields, keywords);
            }
        }
        Detection::Keywords(_) => *keywords = true,
        _ => {}
    }
}

impl Rules {
    fn new() -> Self {
        Self {
            all: vec![],
            skipped: vec![],
            engines: vec![],
        }
    }

    /// Adds the rules of one file. What can't be used is listed with the reason, and never dropped silently.
    fn add_file(&mut self, file: &str, text: &str, own: bool) {
        let mut skip = |title: &str, reason: String| {
            self.skipped.push(Skipped {
                file: file.into(),
                title: title.into(),
                reason,
            })
        };
        let collection = match parse_sigma_yaml(text) {
            Ok(collection) => collection,
            Err(error) => return skip("", format!("This is not a Sigma rule: {error}")),
        };
        let nothing = collection.rules.is_empty() && collection.correlations.is_empty();
        if nothing || collection.has_errors() {
            let why = collection
                .diagnostics
                .first()
                .map(|found| found.to_string());
            skip(
                "",
                format!(
                    "LogLens found no complete Sigma rule in it. {}",
                    why.unwrap_or_default()
                )
                .trim()
                .into(),
            );
        }
        for correlation in &collection.correlations {
            skip(
                &correlation.title,
                "Rules that count or combine other rules are not supported.".into(),
            );
        }
        for mut rule in collection.rules {
            let logs = match Logs::of(&rule.logsource) {
                Ok(logs) => logs,
                Err(reason) => {
                    self.skipped.push(Skipped {
                        file: file.into(),
                        title: rule.title,
                        reason,
                    });
                    continue;
                }
            };
            let id = rule
                .id
                .clone()
                .unwrap_or_else(|| format!("{file}:{}", rule.title));
            // The same rule can be in two files, or be one that LogLens already has.
            if self.all.iter().any(|known| known.id == id) {
                continue;
            }
            // The answer names a rule by its ID, so its place in the list is used as one.
            rule.id = Some(self.all.len().to_string());
            let at = match self.engines.iter().position(|(known, _)| *known == logs) {
                Some(at) => at,
                None => {
                    self.engines.push((logs.clone(), Engine::new()));
                    self.engines.len() - 1
                }
            };
            if let Err(error) = self.engines[at].1.add_rule(&rule) {
                self.skipped.push(Skipped {
                    file: file.into(),
                    title: rule.title,
                    reason: format!("LogLens can't run it: {error}"),
                });
                continue;
            }
            let (mut fields, mut keywords) = (vec![], false);
            for detection in rule.detection.named.values() {
                collect_fields(detection, &mut fields, &mut keywords);
            }
            let techniques = rule
                .tags
                .iter()
                .filter_map(|tag| normalize_attack_technique(tag.strip_prefix("attack.")?))
                .collect();
            self.all.push(Rule {
                id,
                level: level_of(&rule),
                description: rule.description.unwrap_or_default().trim().to_string(),
                normal: rule.falsepositives,
                author: rule.author.unwrap_or_default(),
                techniques,
                references: rule.references,
                step: step_of(&rule.tags),
                title: rule.title,
                own,
                logs,
                fields,
                keywords,
            });
        }
    }

    /// The places in `all` of the rules that match an event.
    pub(crate) fn matching(&self, view: &View) -> Vec<u32> {
        let mut found: Vec<u32> = self
            .engines
            .iter()
            .filter(|(logs, _)| logs.include(view))
            .flat_map(|(_, engine)| engine.evaluate(view))
            .filter_map(|result| result.header.rule_id?.parse().ok())
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }
}

/// The names and times of an analyst's rule files, to see when they changed.
type FolderStamp = Vec<(String, u64, Option<std::time::SystemTime>)>;
/// The rules last read, by folder.
type Loaded = (PathBuf, FolderStamp, Arc<Rules>);
static LAST_RULES: Mutex<Option<Loaded>> = Mutex::new(None);

fn folder_stamp(folder: &std::path::Path) -> Result<FolderStamp, String> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => return Err(format!("Could not read the rules folder: {error}")),
    };
    let mut files = vec![];
    for entry in entries {
        let entry = entry.map_err(|error| format!("Could not read the rules folder: {error}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if valid_rule_file(&name) {
            let details = entry.metadata().map_err(|error| error.to_string())?;
            files.push((name, details.len(), details.modified().ok()));
        }
    }
    files.sort();
    Ok(files)
}

/// All rules, read again only when a file in the folder changed.
pub(crate) fn load_rules(settings_dir: &std::path::Path) -> Result<Arc<Rules>, String> {
    let folder = settings_dir.join(RULES_FOLDER);
    let stamp = folder_stamp(&folder)?;
    let mut last = LAST_RULES.lock().unwrap();
    if let Some((known, seen, rules)) = last.as_ref() {
        if *known == folder && *seen == stamp {
            return Ok(rules.clone());
        }
    }
    let mut rules = Rules::new();
    for (file, text) in BUILT_IN {
        rules.add_file(file, text, false);
    }
    for (name, _, _) in &stamp {
        match fs::read_to_string(folder.join(name)) {
            Ok(text) => rules.add_file(name, &text, true),
            Err(error) => rules.skipped.push(Skipped {
                file: name.clone(),
                title: String::new(),
                reason: format!("Could not be read: {error}"),
            }),
        }
    }
    let rules = Arc::new(rules);
    *last = Some((folder, stamp, rules.clone()));
    Ok(rules)
}

/// Only plain names, so that a name from a request can never point outside the folder.
fn valid_rule_file(name: &str) -> bool {
    let stem = name.strip_suffix(".yml").or(name.strip_suffix(".yaml"));
    name.len() <= 150
        && stem.is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn describe_rules(app: &App) -> Result<serde_json::Value, String> {
    let rules = load_rules(&app.settings_dir)?;
    let files: Vec<String> = folder_stamp(&app.settings_dir.join(RULES_FOLDER))?
        .into_iter()
        .map(|(name, _, _)| name)
        .collect();
    let all: Vec<_> = rules
        .all
        .iter()
        .filter(|rule| rule.level != "informational")
        .map(|rule| {
            json!({"title": rule.title, "level": rule.level, "description": rule.description,
                "author": rule.author, "own": rule.own})
        })
        .collect();
    Ok(json!({"rules": all, "files": files, "skipped": rules.skipped}))
}
fn answer(app: &App) -> Response {
    match describe_rules(app) {
        Ok(answer) => Json(answer).into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

pub(crate) async fn list_rules(State(app): State<Shared>) -> Response {
    answer(&app)
}

/// Adds Sigma files. Each is checked first, and one that can't be read as Sigma is refused with the reason.
pub(crate) async fn add_rules(State(app): State<Shared>, mut form: Multipart) -> Response {
    let folder = app.settings_dir.join(RULES_FOLDER);
    let mut refused = vec![];
    let mut files: Vec<(String, String)> = vec![];
    loop {
        let field = match form.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
        };
        let Some(given) = field.file_name().map(str::to_string) else {
            continue;
        };
        let Ok(data) = field.bytes().await else {
            return (StatusCode::BAD_REQUEST, "The upload was cut off.").into_response();
        };
        let stem = given.rsplit(['/', '\\']).next().unwrap_or(&given);
        let stem = stem.trim_end_matches(".yaml").trim_end_matches(".yml");
        let name: String = stem
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(120)
            .collect::<String>()
            + ".yml";
        let reason = if data.len() > MAX_FILE {
            Some("It is larger than 1 MB.".to_string())
        } else if !valid_rule_file(&name) {
            Some("Its name can't be used.".into())
        } else {
            match std::str::from_utf8(&data) {
                Ok(text) => {
                    let mut check = Rules::new();
                    check.add_file(&name, text, true);
                    if check.all.is_empty() {
                        Some(
                            check
                                .skipped
                                .first()
                                .map_or("It holds no rule.".into(), |skipped| {
                                    skipped.reason.clone()
                                }),
                        )
                    } else {
                        files.push((name, text.to_string()));
                        None
                    }
                }
                Err(_) => Some("It is not a text file.".into()),
            }
        };
        if let Some(reason) = reason {
            refused.push(json!({"file": given, "reason": reason}));
        }
    }
    {
        let _guard = app.settings_write.lock().unwrap();
        let known = match folder_stamp(&folder) {
            Ok(known) => known.len(),
            Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        };
        if known + files.len() > MAX_FILES {
            return (
                StatusCode::BAD_REQUEST,
                format!("LogLens holds up to {MAX_FILES} rule files."),
            )
                .into_response();
        }
        let saved = fs::create_dir_all(&folder).and_then(|_| {
            files.iter().try_for_each(|(name, text)| {
                sync::write_atomic(&folder.join(name), |file| file.write_all(text.as_bytes()))
            })
        });
        if let Err(error) = saved {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not save the rules: {error}"),
            )
                .into_response();
        }
    }
    match describe_rules(&app) {
        Ok(mut answer) => {
            answer["added"] = files.len().into();
            answer["refused"] = refused.into();
            Json(answer).into_response()
        }
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

/// Removes one of the analyst's own files. The rules that come with LogLens are part of the program.
pub(crate) async fn delete_rules(State(app): State<Shared>, Path(name): Path<String>) -> Response {
    if !valid_rule_file(&name) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let _guard = app.settings_write.lock().unwrap();
    match fs::remove_file(app.settings_dir.join(RULES_FOLDER).join(&name)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not remove {name}: {error}"),
        )
            .into_response(),
        _ => answer(&app),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::seen::{tests::import, Names};

    pub(crate) fn built_in() -> Rules {
        let mut rules = Rules::new();
        for (file, text) in BUILT_IN {
            rules.add_file(file, text, false);
        }
        rules
    }
    fn titles(rules: &Rules, name: &str, text: &str) -> Vec<String> {
        let events = import(name, text);
        let mut names = Names::default();
        let mut found: Vec<String> = events
            .iter()
            .flat_map(|event| rules.matching(&View::new(event, &mut names)))
            .map(|rule| rules.all[rule as usize].title.clone())
            .collect();
        found.sort();
        found.dedup();
        found
    }

    #[test]
    fn every_built_in_rule_loads_and_is_complete() {
        let rules = built_in();
        let problems: Vec<_> = rules
            .skipped
            .iter()
            .map(|s| format!("{} {}: {}", s.file, s.title, s.reason))
            .collect();
        assert!(problems.is_empty(), "{problems:#?}");
        let documents: usize = BUILT_IN
            .iter()
            .map(|(_, text)| text.matches("\ntitle: ").count() + 1)
            .sum();
        assert_eq!(rules.all.len(), documents);
        for rule in &rules.all {
            assert!(rule.step.is_some(), "{} has no step", rule.title);
            assert!(
                !rule.description.is_empty() && !rule.normal.is_empty(),
                "{}",
                rule.title
            );
            if let Logs::Products(ids) = &rule.logs {
                for id in ids {
                    assert!(
                        id == "unknown" || seen::find_product(id).id == id,
                        "{} names {id}",
                        rule.title
                    );
                }
            }
        }
    }

    /// One made-up event for the rules of every product, and one like it that must stay quiet.
    #[test]
    fn rules_match_the_exports_they_are_written_for() {
        let rules = built_in();
        let google = "Date,Event,Actor,IP address,Login type,Is suspicious\n2026-11-05T09:15:00Z,Successful login,a@example.org,203.0.113.9,Google Password,";
        let purview = |operation: &str, more: &str| {
            format!("RecordId,CreationDate,RecordType,Operation,UserId,AuditData\n1,2026-11-05T14:15:00Z,1,{operation},a@example.org,\"{{\"\"Operation\"\":\"\"{operation}\"\",\"\"Workload\"\":\"\"Exchange\"\",\"\"ClientIP\"\":\"\"203.0.113.9\"\"{more}}}\"")
        };
        let cases: Vec<(&str, String, Option<&str>)> = vec![
            ("g.csv", format!("{google}true"), Some("Google marked a sign-in as suspicious")),
            ("g.csv", format!("{google}false"), None),
            ("o.csv", "Date,Event,User,Application name,Application ID,Scope,Client type,IP address\n2026-11-05T09:15:00Z,Grant,a@example.org,Example,123.apps,https://mail.google.com/,WEB,203.0.113.9".into(), Some("An app was given access to mail, files or the directory")),
            ("m.csv", "Date,Event,Message ID,Owner,From (Envelope),Target attachment malware family,IP address\n2026-11-05T09:15:00Z,Attachment download,<1@example.net>,a@example.org,b@example.net,Example family,203.0.113.9".into(), Some("A message with malware was opened, clicked or downloaded")),
            ("p.csv", purview("New-InboxRule", ",\"\"Parameters\"\":[{\"\"Name\"\":\"\"DeleteMessage\"\",\"\"Value\"\":\"\"True\"\"}]"), Some("An inbox rule hides, deletes or forwards mail")),
            ("p.csv", purview("Set-Mailbox", ",\"\"Parameters\"\":[{\"\"Name\"\":\"\"ForwardingSmtpAddress\"\",\"\"Value\"\":\"\"smtp:b@example.net\"\"}]"), Some("A mailbox forwards all its mail")),
            ("p.csv", purview("Set-Mailbox", ""), None),
            ("p.csv", purview("MailItemsAccessed", ""), None),
            ("e.json", r#"[{"createdDateTime":"2026-11-05T14:15:00Z","userPrincipalName":"a@example.org","appDisplayName":"Mail","ipAddress":"203.0.113.9","riskLevelDuringSignIn":"high","status":{"errorCode":0}}]"#.into(), Some("Microsoft rated the sign-in as risky")),
            ("d.json", r#"[{"access_device":{"ip":"203.0.113.9"},"email":"a@example.org","factor":"duo_push","isotimestamp":"2026-11-05T14:15:00Z","result":"fraud","txid":"t"}]"#.into(), Some("A sign-in was reported as fraud")),
            ("t.json", r#"[{"eventTime":"2026-11-05T14:15:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9"}]"#.into(), Some("AWS logging was stopped or changed")),
            ("pp.json", r#"{"clicksPermitted":[{"clickIP":"203.0.113.9","clickTime":"2026-11-05T14:20:00Z","recipient":"a@example.org","url":"http://example.net/x","classification":"phish"}]}"#.into(), Some("Someone clicked a dangerous link and wasn't stopped")),
            ("pp.json", r#"{"clicksBlocked":[{"clickIP":"203.0.113.9","clickTime":"2026-11-05T14:20:00Z","recipient":"a@example.org","url":"http://example.net/x","classification":"phish"}]}"#.into(), None),
            ("h.csv", "Timestamp,NetworkMessageId,RecipientEmailAddress,DeliveryAction,ThreatTypes\n2026-11-05T14:15:00Z,n1,a@example.org,Delivered,Phish".into(), Some("A dangerous message was delivered")),
            ("cp.csv", "Date & Time,State,Severity,SaaS,Threat Type,Details,User\n2026-11-05 09:15:00,New,High,Office 365 Mail,Phishing,x,a@example.org".into(), Some("Check Point raised a serious alert")),
            ("w.jsonl", r#"{"TimeCreated":"2026-11-05T14:15:00Z","EventID":"1102","Channel":"Security","Computer":"host1","SubjectUserName":"a"}"#.into(), Some("A Windows event log was cleared")),
            ("cs.csv", "@timestamp,#event_simpleName,ComputerName,UserName,CommandLine,aid\n1793888100000,ProcessRollup2,HOST1,a,powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA,x".into(), Some("PowerShell ran a hidden command")),
            ("cs.csv", "@timestamp,#event_simpleName,ComputerName,UserName,CommandLine,aid\n1793888100000,ProcessRollup2,HOST1,a,powershell.exe -ExecutionPolicy Bypass -File C:\\Tools\\backup.ps1,x".into(), None),
            ("s1.csv", "event.time,event.type,endpoint.name,src.process.user,src.process.name,src.process.cmdline\n1793888100000,Process Creation,HOST1,a,vssadmin.exe,vssadmin delete shadows /all".into(), Some("Backups or recovery points were deleted")),
            ("okta.json", r#"[{"published":"2026-11-05T14:15:00Z","eventType":"user.mfa.factor.reset_all","displayMessage":"Reset","actor":{"alternateId":"a@example.org"},"outcome":{"result":"SUCCESS"}}]"#.into(), Some("Okta sign-in methods were removed or reset")),
            ("forti.log", "date=2026-11-05 time=09:15:00 tz=\"-0500\" logid=\"0419016384\" type=\"utm\" subtype=\"ips\" level=\"alert\" srcip=203.0.113.9".into(), Some("The firewall found an attack or malware")),
            ("pan.csv", "Receive Time,Serial #,Type,Threat/Content Type,Source address,Severity,Action\n2026/11/05 09:15:00,1,THREAT,vulnerability,203.0.113.9,critical,alert".into(), Some("The firewall found an attack or malware")),
            ("stellar.json", r#"[{"timestamp_utc":"2026-11-05T14:15:00Z","srcip":"203.0.113.9","srcip_username":"a@example.org","event_name":"x","event_score":80}]"#.into(), Some("Stellar Cyber scored this event as serious")),
            ("access.log", "203.0.113.9 - - [05/Nov/2026:14:00:01 +0000] \"GET /up.php?cmd=whoami HTTP/1.1\" 200 12".into(), Some("A web request ran a command on the server")),
            ("access.log", "203.0.113.9 - - [05/Nov/2026:14:00:01 +0000] \"GET /index.html HTTP/1.1\" 200 12".into(), None),
            ("vpn.jsonl", r#"{"timestamp":"2026-11-05T09:15:00Z","user":"a@example.org","event":"vpn_connected","ip":"203.0.113.9"}"#.into(), None),
        ];
        for (name, text, expected) in cases {
            let found: Vec<String> = titles(&rules, name, &text)
                .into_iter()
                .filter(|title| {
                    rules
                        .all
                        .iter()
                        .any(|rule| rule.title == *title && rule.level != "informational")
                })
                .collect();
            match expected {
                Some(title) => assert!(
                    found.iter().any(|found| found == title),
                    "{title}: {found:?} from {text}"
                ),
                None => assert!(found.is_empty(), "{found:?} from {text}"),
            }
        }
    }

    #[test]
    fn public_rules_run_on_the_logs_they_name_and_others_are_listed() {
        let mut rules = Rules::new();
        let rule = |title: &str, source: &str, detection: &str| {
            format!("title: {title}\nstatus: test\nauthor: Example Author\nlogsource:\n{source}\ndetection:\n  selection:\n{detection}\n  condition: selection\nlevel: high\ntags:\n  - attack.execution\n")
        };
        rules.add_file(
            "a.yml",
            &rule(
                "Program",
                "  category: process_creation\n  product: windows",
                "    Image|endswith: '\\\\whoami.exe'",
            ),
            true,
        );
        rules.add_file(
            "b.yml",
            &rule(
                "Mailbox",
                "  product: m365\n  service: exchange",
                "    eventSource: Exchange\n    eventName: New-InboxRule",
            ),
            true,
        );
        rules.add_file(
            "c.yml",
            &rule(
                "Cloud",
                "  product: gcp\n  service: google_workspace.admin",
                "    eventName: X",
            ),
            true,
        );
        rules.add_file("d.yml", "not: a rule", true);
        assert_eq!(
            rules.all.len(),
            2,
            "{:?}",
            rules.skipped.iter().map(|s| &s.reason).collect::<Vec<_>>()
        );
        assert_eq!(rules.skipped.len(), 2);
        assert_eq!(rules.all[0].author, "Example Author");
        assert_eq!(rules.all[0].step, Some(Step::Run));

        let created = "Timestamp,DeviceId,DeviceName,ActionType,FileName,ProcessCommandLine,ReportId\n2026-11-05T14:15:00Z,d,host1,ProcessCreated,whoami.exe,whoami,7";
        assert_eq!(titles(&rules, "hunt.csv", created), ["Program"]);
        assert!(titles(
            &rules,
            "hunt.csv",
            &created.replace("ProcessCreated", "FileRenamed")
        )
        .is_empty());
        let purview = "RecordId,CreationDate,RecordType,Operation,UserId,AuditData\n1,2026-11-05T14:15:00Z,1,New-InboxRule,a@example.org,\"{\"\"Workload\"\":\"\"Exchange\"\"}\"";
        assert_eq!(titles(&rules, "p.csv", purview), ["Mailbox"]);
    }

    #[test]
    fn rule_file_names_stay_in_their_folder() {
        for name in ["proc_creation_win-1.yml", "a.yaml"] {
            assert!(valid_rule_file(name), "{name}");
        }
        for name in [
            "../a.yml", "a/b.yml", "a\\b.yml", ".yml", "a.json", "a.b.yml", "",
        ] {
            assert!(!valid_rule_file(name), "{name}");
        }
    }
}
