//! Log ingestion: CSV / Excel / JSON / JSONL / XML / text -> normalized events.
use crate::{
    sources::{describe, profile, recognise},
    times::{counted, DateOrder, TimeReader},
};
use quick_xml::{events::Event as XmlEvent, Reader};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, OnceLock, Weak},
};
#[cfg(windows)]
use std::{
    fs::{self, OpenOptions},
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
};

#[derive(Serialize, Deserialize, Clone)]
pub struct Event {
    pub id: u64,
    pub file: Arc<str>,
    pub source: Arc<str>,
    pub log_type: Arc<str>,
    pub ts: Option<i64>, // unix millis, UTC
    pub actor: String,
    pub event: String,
    pub ip: String,
    pub summary: String,
    pub fields: BTreeMap<Arc<str>, String>,
    #[serde(default)]
    pub attack_techniques: Vec<String>,
}

pub fn intern_event_strings(events: &mut [Event]) {
    static INTERNED: OnceLock<Mutex<BTreeMap<String, Weak<str>>>> = OnceLock::new();
    let mut pool = INTERNED
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .expect("event string pool lock poisoned");
    pool.retain(|_, value| value.strong_count() > 0);
    let intern = |value: &mut Arc<str>, pool: &mut BTreeMap<String, Weak<str>>| {
        if let Some(shared) = pool.get(value.as_ref()).and_then(Weak::upgrade) {
            *value = shared;
        } else {
            pool.insert(value.to_string(), Arc::downgrade(value));
        }
    };

    for event in events {
        intern(&mut event.file, &mut pool);
        intern(&mut event.source, &mut pool);
        intern(&mut event.log_type, &mut pool);
        let fields = std::mem::take(&mut event.fields);
        event.fields = fields
            .into_iter()
            .map(|(mut key, value)| {
                intern(&mut key, &mut pool);
                (key, value)
            })
            .collect();
    }
}

/// Which list of the file an event was in, for exports that hold several.
pub const LIST_FIELD: &str = "LogLens list";

const ACTOR_KEYS: &[&str] = &[
    "actor.email",
    "actor",
    "actor.profileid",
    "user",
    "user email",
    "email",
    "owner",
    "userid",
    "userids",
    "useridentity",
    "account",
    "username",
    "user name",
    "primary email",
    "subjectusername",
    "targetusername",
    "samaccountname",
    "userprincipalname",
    "logonuser",
    "logonaccount",
    // Okta: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/SystemLog/
    "actor.alternateid",
];
const WINDOWS_SIGN_IN_EVENTS: &[&str] = &[
    "4624", "4625", "4634", "4647", "4768", "4769", "4770", "4771", "4776",
];
const EVENT_KEYS: &[&str] = &[
    "event name",
    "event_name",
    // Before the ID, or AWS events would be named by a random one.
    "eventname",
    "event id",
    "event_id",
    "eventid",
    "events.name",
    "operation",
    "operations",
    "name",
    "event",
    "action",
    "operation",
    "event type",
    "eventtype",
    "activity",
    "message",
];
const IP_KEYS: &[&str] = &[
    "clientipaddress",
    "clientip",
    "actoripaddress",
    "ip address",
    "ip_address",
    "ipaddress",
    "ipaddr",
    "ip",
    "source ip",
    // Next to it, some firewalls write the translated address as "NAT Source IP".
    "source address",
    "client ip",
    "src_ip",
    "sourceip",
    "sourceipaddress",
    "targetserverip",
    "ipaddress",
    "ipv4address",
    "ipv6address",
];

/// Works out the log type from columns that only one product writes, then the file name, then other columns.
pub fn detect_type(file: &str, columns: &[String]) -> String {
    if Path::new(file)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
    {
        return "windows-evtx".into();
    }
    if let Some(known) = recognise(columns) {
        return known.into();
    }

    // Google adds these to every log, so they say nothing about which one it is.
    let telling: Vec<String> = columns
        .iter()
        .map(|column| column.to_lowercase())
        .filter(|column| {
            !matches!(
                column.as_str(),
                "actor organizational unit" | "actor group name"
            )
        })
        .collect();
    let hay = telling.join(" ");
    let table: &[(&str, &[&str])] = &[
        ("crowdstrike", &["crowdstrike"]),
        (
            "checkpoint-harmony",
            &["checkpoint", "check point", "harmony"],
        ),
        ("purview", &["purview", "auditdata", "recordtype"]),
        (
            "drive",
            &[
                "drive",
                "doc type",
                "visibility",
                "doc title",
                "document id",
            ],
        ),
        (
            "login",
            &[
                "login",
                "login type",
                "login challenge",
                "sign-in",
                "signin",
            ],
        ),
        (
            "admin",
            &[
                "admin",
                "admin console",
                "setting name",
                "organizational unit",
            ],
        ),
        (
            "token",
            &["token", "oauth", "client id", "scope", "app name"],
        ),
        (
            "gmail",
            &[
                "gmail",
                "message id",
                "subject",
                "message_id",
                "sender",
                "recipient",
            ],
        ),
        ("saml", &["saml", "idp"]),
        ("groups", &["groups", "group email", "group name"]),
        ("calendar", &["calendar", "event title"]),
        ("chat", &["chat", "space name", "room"]),
        ("meet", &["meet", "meeting code", "conference"]),
        ("rules", &["rule", "rules"]),
        ("devices", &["device", "device id", "serial number"]),
        (
            "user-accounts",
            &["user accounts", "user account", "recovery"],
        ),
        ("windows-evtx", &["evtx", "eventlog"]),
    ];
    let has = |names: &[&str]| {
        columns
            .iter()
            .any(|column| names.contains(&column.to_lowercase().as_str()))
    };
    // Words such as "device", "rule" and "login" are in many products' logs, so a log is only called a
    // Google one when it also has the columns that Google writes.
    let google = has(&["id.applicationname"])
        || has(&["date", "id.time"])
            && has(&[
                "event",
                "event name",
                "actor",
                "actor.email",
                "actor organizational unit",
                "actor group name",
            ]);
    let possible = |log_type: &str| google || profile(log_type).vendor != "Google";
    // file name has priority, so check it alone first
    let f = file.to_lowercase();
    // Google calls its sign-in log "User log events", which has none of the words below.
    if google && f.replace(['_', '-'], " ").contains("user log event") {
        return "login".into();
    }
    for (t, keys) in table {
        if possible(t) && keys.iter().any(|k| f.contains(k)) {
            return t.to_string();
        }
    }
    if has(&["eventid", "event id", "event_id"])
        && has(&[
            "channel",
            "computer",
            "machinename",
            "providername",
            "logname",
            "subjectusername",
            "targetusername",
            "task category",
        ])
        || has(&["systemtime", "timecreated", "timecreated.systemtime"])
    {
        return "windows-evtx".into();
    }
    for (t, keys) in table {
        if *t != "windows-evtx" && possible(t) && keys.iter().any(|k| hay.contains(k)) {
            return t.to_string();
        }
    }
    "unknown".into()
}

fn is_evtx_file(name: &str, data: &[u8]) -> bool {
    data.starts_with(b"ElfFile\0")
        || Path::new(name)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
}

/// Decodes UTF-8 or UTF-16 text. Windows tools often write UTF-16, with or without a byte order mark.
fn decode_text(bytes: &[u8]) -> Result<String, String> {
    let looks_utf16_le = bytes.len() >= 4 && bytes[0] != 0 && bytes[1] == 0 && bytes[3] == 0;
    let (body, read): (&[u8], fn([u8; 2]) -> u16) = if bytes.starts_with(&[0xFF, 0xFE]) {
        (&bytes[2..], u16::from_le_bytes)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (&bytes[2..], u16::from_be_bytes)
    } else if looks_utf16_le {
        (bytes, u16::from_le_bytes)
    } else {
        return Ok(String::from_utf8_lossy(bytes).into_owned());
    };
    let (pairs, remainder) = body.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("The file is UTF-16 text that was cut off.".into());
    }
    let words: Vec<u16> = pairs.iter().map(|pair| read(*pair)).collect();
    String::from_utf16(&words).map_err(|e| format!("The file is not valid UTF-16 text: {e}"))
}

#[cfg(windows)]
fn convert_evtx_to_xml(data: &[u8]) -> Result<String, String> {
    use std::process::Command;

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
    let mut created = None;
    for _ in 0..100 {
        let path = std::env::temp_dir().join(format!(
            "loglens-{}-{}.evtx",
            std::process::id(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                created = Some((path, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("could not create temporary EVTX file: {e}")),
        }
    }
    let Some((path, mut file)) = created else {
        return Err("could not create a unique temporary EVTX file".into());
    };

    if let Err(e) = file.write_all(data) {
        let _ = fs::remove_file(&path);
        return Err(format!("could not write temporary EVTX file: {e}"));
    }
    drop(file);

    let result = Command::new("wevtutil.exe")
        .arg("qe")
        .arg(&path)
        .args(["/lf:true", "/f:xml", "/e:Events"])
        .output();
    let _ = fs::remove_file(&path);

    let output = result.map_err(|e| format!("could not run wevtutil.exe: {e}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            format!("wevtutil.exe failed with {}", output.status)
        } else {
            format!("wevtutil.exe failed: {detail}")
        });
    }

    decode_text(&output.stdout)
}

#[cfg(not(windows))]
fn convert_evtx_to_xml(_data: &[u8]) -> Result<String, String> {
    Err("EVTX conversion requires Windows and wevtutil.exe".into())
}

fn flatten(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, x, out);
            }
        }
        Value::Array(a) => {
            // Workspace Reports API: events[].parameters[] = {name, value}
            for (i, x) in a.iter().enumerate() {
                if let (Some(n), Some(val)) = (
                    x.get("name")
                        .or_else(|| x.get("Name"))
                        .and_then(|n| n.as_str()),
                    x.get("value")
                        .or_else(|| x.get("Value"))
                        .or_else(|| x.get("boolValue"))
                        .or_else(|| x.get("multiValue"))
                        .or_else(|| x.get("intValue")),
                ) {
                    let key = if prefix.is_empty() {
                        n.to_string()
                    } else {
                        format!("{prefix}.{n}")
                    };
                    flatten(&key, val, out);
                } else {
                    flatten(&format!("{prefix}[{i}]"), x, out);
                }
            }
        }
        Value::Null => {}
        Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        other => {
            out.insert(prefix.to_string(), other.to_string());
        }
    }
}

/// "1.2.3.4:5678" -> "1.2.3.4", "[2600::1]:443" -> "2600::1"
pub fn clean_ip(s: &str) -> String {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('[') {
        if let Some((ip, _)) = r.split_once(']') {
            return ip.to_string();
        }
    }
    if s.matches(':').count() == 1 && s.contains('.') {
        return s.split(':').next().unwrap_or(s).to_string();
    }
    s.to_string()
}

fn pick_named<'a>(fields: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a String> {
    keys.iter().find_map(|key| {
        fields
            .iter()
            .find(|(name, value)| is_filled(value) && name.to_lowercase() == *key)
            .map(|(_, value)| value)
    })
}

/// Windows writes "-" where it has no value.
fn is_filled(value: &str) -> bool {
    !value.is_empty() && value != "-"
}

fn pick(fields: &BTreeMap<String, String>, keys: &[&str]) -> String {
    pick_named(fields, keys)
        .or_else(|| {
            // fall back to suffix match, e.g. "id.time" or "actor.email"
            keys.iter().find_map(|key| {
                fields
                    .iter()
                    .find(|(name, value)| {
                        is_filled(value) && ends_with_key(&name.to_lowercase(), key)
                    })
                    .map(|(_, value)| value)
            })
        })
        .cloned()
        .unwrap_or_default()
}

/// These must follow a dot, or "ComputerName" would count as the event's name and "Last activity", which
/// is a time, as the event.
fn ends_with_key(name: &str, key: &str) -> bool {
    match name.strip_suffix(key) {
        Some(before) => !matches!(key, "name" | "activity") || before.ends_with('.'),
        None => false,
    }
}

/// Finds a common value: the source's own column first, then the usual names.
fn pick_for(fields: &BTreeMap<String, String>, own: &[&str], usual: &[&str]) -> String {
    pick_named(fields, own)
        .cloned()
        .unwrap_or_else(|| pick(fields, usual))
}

fn is_address(value: &str) -> bool {
    let first = clean_ip(value.split(',').next().unwrap_or_default());
    let address = first.split('%').next().unwrap_or_default();
    address.parse::<std::net::IpAddr>().is_ok()
}

/// Finds the event's IP address. A column named exactly like an IP column is trusted as it is.
/// One that only ends that way must hold an address, or "Membership" would count as an IP column.
fn pick_ip(fields: &BTreeMap<String, String>) -> String {
    let columns = || {
        IP_KEYS.iter().flat_map(|key| {
            fields
                .iter()
                .filter(|(_, value)| !value.is_empty())
                .map(move |(name, value)| (key, name.to_lowercase(), value))
        })
    };
    if let Some((_, _, value)) = columns().find(|(key, name, _)| name == *key) {
        return clean_ip(value);
    }
    // The source is where the event came from, so a destination is only used when there is nothing else.
    let is_destination = |name: &str| {
        name.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word.starts_with("dst") || word.starts_with("dest"))
    };
    let mut found: Vec<_> = columns()
        .filter(|(key, name, _)| name.ends_with(*key))
        .map(|(_, name, value)| (is_destination(&name), clean_ip(value)))
        .filter(|(_, value)| is_address(value))
        .collect();
    found.sort_by_key(|(destination, _)| *destination);
    found
        .into_iter()
        .next()
        .map(|(_, value)| value)
        .unwrap_or_default()
}

#[derive(Default, Clone, Debug)]
struct XmlNode {
    name: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
}

/// Adds a field. Repeated names are numbered, because Windows events may hold several unnamed values.
fn add_field(out: &mut BTreeMap<String, String>, name: String, value: &str) {
    let mut key = name.clone();
    let mut copy = 2;
    while out.contains_key(&key) {
        key = format!("{name} ({copy})");
        copy += 1;
    }
    out.insert(key, value.to_string());
}

fn flatten_xml_node(node: &XmlNode, out: &mut BTreeMap<String, String>, prefix: &str) {
    let path = if prefix.is_empty() {
        node.name.clone()
    } else {
        format!("{prefix}.{}", node.name)
    };

    if node.name.eq_ignore_ascii_case("Data") {
        if let Some(name) = node.attrs.get("Name").or_else(|| node.attrs.get("name")) {
            let val = node.text.trim();
            if !val.is_empty() {
                add_field(out, format!("EventData.{name}"), val);
            }
            return;
        }
    }

    if node.name.eq_ignore_ascii_case("TimeCreated") {
        if let Some(ts) = node
            .attrs
            .get("SystemTime")
            .or_else(|| node.attrs.get("systemtime"))
        {
            let ts = ts.trim();
            if !ts.is_empty() {
                out.insert("timecreated.systemtime".to_string(), ts.to_string());
            }
        }
    }

    if !node.text.trim().is_empty() && node.children.is_empty() {
        add_field(out, path.clone(), node.text.trim());
    }

    for (k, v) in &node.attrs {
        let key = if k.eq_ignore_ascii_case("Name") {
            if node.name.eq_ignore_ascii_case("Data") {
                continue;
            }
            format!("{path}.Name")
        } else {
            format!("{path}.{k}")
        };
        let v = v.trim();
        if !v.is_empty() {
            out.insert(key, v.to_string());
        }
    }

    for child in &node.children {
        flatten_xml_node(child, out, &path);
    }
}

fn parse_xml_events(text: &str) -> Result<Vec<BTreeMap<String, String>>, String> {
    let mut reader = Reader::from_str(text);
    reader.trim_text(true);
    let mut buf = Vec::new();
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut out = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(XmlEvent::Start(e)) => {
                let name = e.name().as_ref().to_vec();
                let name = String::from_utf8_lossy(&name).to_string();
                let attrs: BTreeMap<String, String> = e
                    .attributes()
                    .filter_map(|a| a.ok())
                    .filter_map(|a| {
                        let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
                        let v = a
                            .decode_and_unescape_value(&reader)
                            .map(|s| s.to_string())
                            .unwrap_or_default();
                        if k.is_empty() {
                            None
                        } else {
                            Some((k, v))
                        }
                    })
                    .collect();
                stack.push(XmlNode {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(XmlEvent::Empty(e)) => {
                let name = e.name().as_ref().to_vec();
                let name = String::from_utf8_lossy(&name).to_string();
                let attrs: BTreeMap<String, String> = e
                    .attributes()
                    .filter_map(|a| a.ok())
                    .filter_map(|a| {
                        let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
                        let v = a
                            .decode_and_unescape_value(&reader)
                            .map(|s| s.to_string())
                            .unwrap_or_default();
                        if k.is_empty() {
                            None
                        } else {
                            Some((k, v))
                        }
                    })
                    .collect();
                let node = XmlNode {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                }
            }
            Ok(XmlEvent::Text(t)) => {
                let text = t.unescape().map_err(|e| e.to_string())?;
                if let Some(parent) = stack.last_mut() {
                    parent.text.push_str(&text);
                }
            }
            Ok(XmlEvent::CData(c)) => {
                let text = String::from_utf8_lossy(c.as_ref()).to_string();
                if let Some(parent) = stack.last_mut() {
                    parent.text.push_str(&text);
                }
            }
            Ok(XmlEvent::End(_)) => {
                let node = stack.pop().ok_or_else(|| "malformed XML".to_string())?;
                if node.name.eq_ignore_ascii_case("Event") {
                    let mut fields = BTreeMap::new();
                    flatten_xml_node(&node, &mut fields, "");
                    out.push(fields);
                } else if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                }
            }
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("bad XML: {e}")),
        }
        buf.clear();
    }

    Ok(out)
}

/// The values LogLens shows for every event, whatever product it came from.
pub struct Common {
    pub actor: String,
    pub event: String,
    pub ip: String,
    pub summary: String,
}

/// Works out who did what, from where, from a record's own columns.
pub fn common_values(fields: &BTreeMap<String, String>, log_type: &str) -> Common {
    let known = profile(log_type);
    // In Windows sign-in events the subject is the PC that reported it, and the target is who signed in.
    let windows_event = pick_named(fields, &["eventid", "event id", "event_id"]);
    let mut actor = String::new();
    if windows_event.is_some_and(|id| WINDOWS_SIGN_IN_EVENTS.contains(&id.trim())) {
        actor = pick(fields, &["targetusername"]);
    }
    if actor.is_empty() {
        actor = pick_for(fields, known.actor, ACTOR_KEYS);
    }
    let event =
        describe(log_type, fields).unwrap_or_else(|| pick_for(fields, known.event, EVENT_KEYS));
    let ip = known
        .ip
        .iter()
        .filter_map(|key| pick_named(fields, &[*key]))
        .map(|value| clean_ip(value))
        .find(|value| is_address(value))
        .unwrap_or_else(|| pick_ip(fields));
    let summary = {
        let cands = [
            "document title",
            "doc title",
            "title",
            "subject",
            "sourcefilename",
            "objectid",
            "itemname",
            "app name",
            "setting name",
            "description",
            "target",
            "resource",
            "sitefullurl",
            "path",
            "message",
        ];
        known
            .summary
            .iter()
            .chain(&cands)
            .find_map(|k| {
                fields
                    .iter()
                    .find(|(fk, v)| {
                        !v.is_empty() && {
                            let l = fk.to_lowercase();
                            l == *k || l.ends_with(&format!(".{k}"))
                        }
                    })
                    .map(|(_, v)| v.clone())
            })
            .unwrap_or_default()
    };
    Common {
        actor,
        event,
        ip,
        summary,
    }
}

fn build(
    id: u64,
    file: &str,
    source: &str,
    ltype: &str,
    fields: BTreeMap<String, String>,
    times: &mut TimeReader,
) -> Event {
    let timed = times.event_time(&fields);
    let common = common_values(&fields, ltype);
    Event {
        id,
        file: Arc::from(file),
        source: Arc::from(source),
        log_type: Arc::from(ltype),
        ts: timed.as_ref().map(|timed| timed.ts),
        actor: common.actor,
        event: common.event,
        ip: common.ip,
        summary: common.summary,
        fields: fields
            .into_iter()
            .map(|(key, value)| (Arc::from(key), value))
            .chain(
                timed
                    .iter()
                    .flat_map(|timed| timed.fields())
                    .map(|(key, value)| (Arc::from(key), value)),
            )
            .collect(),
        attack_techniques: Vec::new(),
    }
}

/// A parsed file, with anything about it that the analyst should check.
pub struct ParsedFile {
    pub events: Vec<Event>,
    pub warnings: Vec<String>,
    /// Events whose time zone the log does not state.
    pub unknown_zone: usize,
}

/// What the analyst chose for an import.
#[derive(Clone, Default)]
pub struct ImportOptions {
    /// A fixed log type, or `None` to work it out.
    pub log_type: Option<String>,
    pub date_order: Option<DateOrder>,
    /// The zone of times that do not state one.
    pub zone: Option<chrono_tz::Tz>,
}

/// The separator used most in the header row, outside quotes.
fn delimiter(text: &str) -> u8 {
    let mut counts = [(b',', 0), (b';', 0), (b'\t', 0), (b'|', 0)];
    let mut quoted = false;
    for byte in text.lines().next().unwrap_or_default().bytes() {
        quoted ^= byte == b'"';
        if let Some((_, count)) = counts.iter_mut().find(|(c, _)| !quoted && *c == byte) {
            *count += 1;
        }
    }
    // `max_by_key` keeps the last of equals, so the list is reversed to prefer the comma.
    counts
        .into_iter()
        .rev()
        .max_by_key(|(_, count)| *count)
        .map_or(b',', |(byte, _)| byte)
}

/// Names for CSV columns. Blank and repeated headers get their own name, so that no cell is lost.
fn column_names<'a>(headers: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut names: Vec<String> = vec![];
    for (index, header) in headers.into_iter().enumerate() {
        let base = match header.trim() {
            "" => format!("column {}", index + 1),
            name => name.to_string(),
        };
        let mut name = base.clone();
        let mut copy = 2;
        while names.contains(&name) {
            name = format!("{base} ({copy})");
            copy += 1;
        }
        names.push(name);
    }
    names
}

/// Turns the cells of one row into fields. Empty cells are left out.
fn table_row<'a>(
    headers: &[String],
    cells: impl IntoIterator<Item = &'a str>,
) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for (index, v) in cells.into_iter().enumerate() {
        if v.is_empty() {
            continue;
        }
        let extra;
        let h = match headers.get(index) {
            Some(header) => header,
            None => {
                extra = format!("extra column {}", index + 1);
                &extra
            }
        };
        let t = v.trim();
        // JSON in a cell (Purview "AuditData") is expanded into one field per key instead of a wall of text
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(j) = serde_json::from_str::<Value>(t) {
                flatten(
                    if h.eq_ignore_ascii_case("auditdata") {
                        ""
                    } else {
                        h
                    },
                    &j,
                    &mut m,
                );
                continue;
            }
        }
        m.entry(h.clone()).or_insert_with(|| v.to_string());
    }
    m
}

/// The lists in a Proofpoint TAP response.
const PROOFPOINT_LISTS: [&str; 4] = [
    "messagesDelivered",
    "messagesBlocked",
    "clicksPermitted",
    "clicksBlocked",
];

/// Takes the events out of an object that wraps them in a list, or returns the object as one event.
/// `whole` is true when the object is the whole file, so that it can be judged by looser signs.
fn unwrap_events(mut object: serde_json::Map<String, Value>, whole: bool) -> Vec<Value> {
    if PROOFPOINT_LISTS
        .iter()
        .any(|name| object.get(*name).is_some_and(Value::is_array))
    {
        let mut events = vec![];
        for name in PROOFPOINT_LISTS {
            let Some(Value::Array(list)) = object.remove(name) else {
                continue;
            };
            events.extend(list.into_iter().map(|mut event| {
                if let Some(event) = event.as_object_mut() {
                    event.insert(LIST_FIELD.into(), name.into());
                }
                event
            }));
        }
        return events;
    }
    let is_list = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|list| list.iter().all(Value::is_object))
    };
    // "Records" is AWS CloudTrail and "value" is Microsoft Graph. One Google event also has "events", next
    // to who did them.
    let sure: &[&str] = if whole {
        &["items", "events", "records", "Records", "value"]
    } else {
        &["Records"]
    };
    // These may also be details of a single event, which has its own time.
    let has_time = object.iter().any(|(key, value)| {
        let key = key.to_lowercase();
        !value.is_object() && !value.is_array() && (key.contains("time") || key.contains("date"))
    });
    let likely: &[&str] = if whole && !has_time {
        &["data", "results", "logs", "alerts", "incidents", "entries"]
    } else {
        &[]
    };
    let wrapper = sure
        .iter()
        .chain(likely)
        .find(|key| is_list(key) && !(**key == "events" && object.contains_key("actor")));
    match wrapper.and_then(|key| object.remove(*key)) {
        Some(Value::Array(list)) => list,
        _ => vec![Value::Object(object)],
    }
}

/// Parses an uploaded file.
pub fn parse_file(
    name: &str,
    data: &[u8],
    options: &ImportOptions,
    source: &str,
    next_id: &mut u64,
) -> Result<ParsedFile, String> {
    let is_workbook = crate::excel::is_workbook(data);
    if !is_workbook {
        crate::excel::refuse_packed(data)?;
    }
    let text = if is_workbook {
        String::new()
    } else if is_evtx_file(name, data) {
        convert_evtx_to_xml(data)?
    } else {
        decode_text(data)?
    };
    let text = text.trim_start_matches('\u{feff}');
    let trimmed = text.trim_start();
    let mut warnings = vec![];
    let mut rows: Vec<BTreeMap<String, String>> = vec![];
    let ltype;

    if is_workbook {
        let sheet = crate::excel::read(data)?;
        let mut cells = sheet.rows.iter();
        let headers = column_names(cells.next().into_iter().flatten().map(String::as_str));
        ltype = options
            .log_type
            .clone()
            .unwrap_or_else(|| detect_type(name, &headers));
        rows = cells
            .map(|row| table_row(&headers, row.iter().map(String::as_str)))
            .collect();
        if !sheet.unread.is_empty() {
            warnings.push(format!(
                "Only the first sheet with data was read. Not read: {}. Save those as their own files to import them.",
                sheet.unread.join(", ")
            ));
        }
    } else if trimmed.starts_with('<') && trimmed.contains("<Event") {
        let records = parse_xml_events(trimmed)?;
        ltype = options
            .log_type
            .clone()
            .unwrap_or_else(|| "windows-evtx".to_string());
        for mut m in records {
            if let Some(n) = m
                .iter()
                .filter_map(|(k, v)| {
                    if k.to_lowercase().ends_with("eventid") {
                        Some(v.clone())
                    } else {
                        None
                    }
                })
                .next()
            {
                m.entry("eventid".into()).or_insert(n.clone());
                m.entry("event".into()).or_insert(n);
            }
            if let Some(n) = m
                .iter()
                .filter_map(|(k, v)| {
                    if k.to_lowercase().ends_with("channel") {
                        Some(v.clone())
                    } else {
                        None
                    }
                })
                .next()
            {
                m.entry("channel".into()).or_insert(n);
            }
            if let Some(n) = m
                .iter()
                .filter_map(|(k, v)| {
                    if k.to_lowercase().ends_with("computer") {
                        Some(v.clone())
                    } else {
                        None
                    }
                })
                .next()
            {
                m.entry("computer".into()).or_insert(n);
            }
            rows.push(m);
        }
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let mut records: Vec<Value> = vec![];
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(a)) => records = a,
            Ok(Value::Object(m)) => {
                records = unwrap_events(m, true);
                let list = match &records[..] {
                    [Value::Object(only)] => only.iter().find_map(|(key, value)| {
                        let list = value.as_array()?;
                        let pair = |x: &Value| x.get("name").or_else(|| x.get("Name")).is_some();
                        (list.len() > 1 && list.iter().all(|x| x.is_object() && !pair(x)))
                            .then_some((key, list.len()))
                    }),
                    _ => None,
                };
                if let Some((key, count)) = list {
                    warnings.push(format!(
                        "This file was read as 1 event, but it holds a list of {count} items called \"{key}\". If those are the events, save only that list to a file and import it again."
                    ));
                }
            }
            _ => {
                for line in trimmed.lines().filter(|l| !l.trim().is_empty()) {
                    match serde_json::from_str(line)
                        .map_err(|e| format!("{name}: bad JSON line: {e}"))?
                    {
                        Value::Object(m) => records.extend(unwrap_events(m, false)),
                        other => records.push(other),
                    }
                }
            }
        }
        let ltype_auto = records
            .first()
            .map(|r| {
                let mut m = BTreeMap::new();
                flatten("", r, &mut m);
                detect_type(name, &m.keys().cloned().collect::<Vec<_>>())
            })
            .unwrap_or_else(|| "unknown".into());
        ltype = options.log_type.clone().unwrap_or_else(|| ltype_auto);
        for r in records {
            let mut m = BTreeMap::new();
            flatten("", &r, &mut m);
            // Reports API puts the event name under events[0].name
            if let Some(n) = m.get("events[0].name").cloned() {
                m.entry("event".into()).or_insert(n);
            }
            rows.push(m);
        }
    } else if let Some(pairs) = crate::lines::read_pairs(trimmed) {
        ltype = options.log_type.clone().unwrap_or_else(|| {
            let columns: Vec<String> = pairs[0].keys().cloned().collect();
            detect_type(name, &columns)
        });
        rows = pairs;
    } else if let Some(lines) = crate::lines::read(trimmed) {
        ltype = options
            .log_type
            .clone()
            .unwrap_or_else(|| detect_type(name, &["timestamp".into(), "message".into()]));
        if lines.no_year > 0 {
            warnings.push(format!(
                "The time in {} has no year, so it was kept as text and not placed on the timeline. Export the log with full dates if you can.",
                counted(lines.no_year, "line")
            ));
        }
        rows = lines.rows;
    } else {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .delimiter(delimiter(trimmed))
            .from_reader(trimmed.as_bytes());
        let headers = column_names(rdr.headers().map_err(|e| format!("{name}: {e}"))?);
        ltype = options
            .log_type
            .clone()
            .unwrap_or_else(|| detect_type(name, &headers));
        let (mut unreadable, mut uneven) = (0, 0);
        for rec in rdr.records() {
            let Ok(rec) = rec else {
                unreadable += 1;
                continue;
            };
            if rec.len() != headers.len() && rec.iter().skip(headers.len()).any(|v| !v.is_empty())
                || rec.len() < headers.len()
            {
                uneven += 1;
            }
            rows.push(table_row(&headers, &rec));
        }
        if unreadable > 0 {
            warnings.push(format!(
                "{} could not be read and left out.",
                counted(unreadable, "row")
            ));
        }
        if uneven > 0 {
            warnings.push(format!(
                "Column count differs from the header in {}. Extra values were kept as \"extra column\" fields. Check against the original file.",
                counted(uneven, "row")
            ));
        }
        if trimmed.matches('"').count() % 2 == 1 {
            warnings.push(
                "A quotation mark is never closed, so several rows may have been joined into one. Check the file near the last imported event.".into(),
            );
        }
    }
    let known = profile(&ltype);
    let mut times = TimeReader::new(known, options.date_order, options.zone, &rows);
    let mut events = Vec::with_capacity(rows.len());
    for fields in rows {
        *next_id += 1;
        events.push(build(*next_id, name, source, &ltype, fields, &mut times));
    }
    warnings.extend(times.warnings());
    if events.is_empty() {
        warnings.push("No events were found in this file.".into());
    }
    intern_event_strings(&mut events);
    Ok(ParsedFile {
        events,
        warnings,
        unknown_zone: times.unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_column_ignores_names_that_only_end_in_ip() {
        let ip = |pairs: &[(&str, &str)]| {
            pick_ip(
                &pairs
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect(),
            )
        };
        assert_eq!(ip(&[("Membership", "gold")]), "");
        assert_eq!(
            ip(&[("Membership", "gold"), ("remote_ip", "203.0.113.7:443")]),
            "203.0.113.7"
        );
        assert_eq!(ip(&[("source.ip", "2001:db8::1")]), "2001:db8::1");
        assert_eq!(ip(&[("LocalIP", "[2001:db8::1]:443")]), "2001:db8::1");
        assert_eq!(ip(&[("ClientIP", "unknown host")]), "unknown host");
    }

    /// The moment of a time written as UTC, or as a wall clock that is shown as if it were UTC.
    fn at(text: &str) -> Option<i64> {
        let text = if text.contains(':') {
            text.replace(' ', "T")
        } else {
            format!("{text}T00:00:00")
        };
        let time = chrono::NaiveDateTime::parse_from_str(&text, "%Y-%m-%dT%H:%M:%S").unwrap();
        Some(time.and_utc().timestamp_millis())
    }

    /// The warnings that are not about an unknown time zone.
    fn other_warnings(parsed: &ParsedFile) -> Vec<&String> {
        parsed
            .warnings
            .iter()
            .filter(|warning| !warning.starts_with("Time zone unknown"))
            .collect()
    }

    fn import(text: &str, order: Option<DateOrder>) -> ParsedFile {
        let options = ImportOptions {
            date_order: order,
            ..ImportOptions::default()
        };
        parse_file("log.csv", text.as_bytes(), &options, "src", &mut 0).unwrap()
    }

    fn times(parsed: &ParsedFile) -> Vec<Option<i64>> {
        parsed.events.iter().map(|event| event.ts).collect()
    }

    #[test]
    fn one_file_uses_one_date_order() {
        // The second row proves day first, so the first row must not be read as March 4.
        let day_first = import(
            "Date,User\n03/04/2026 10:00:00,ana\n25/04/2026 10:00:00,sam\n",
            None,
        );
        assert_eq!(
            times(&day_first),
            [at("2026-04-03 10:00:00"), at("2026-04-25 10:00:00")]
        );
        assert!(other_warnings(&day_first).is_empty());

        let month_first = import(
            "Date,User\n3/4/2026 2:05:00 PM,ana\n3/25/2026 14:05,sam\n",
            None,
        );
        assert_eq!(
            times(&month_first),
            [at("2026-03-04 14:05:00"), at("2026-03-25 14:05:00")]
        );
        assert!(other_warnings(&month_first).is_empty());
    }

    #[test]
    fn unclear_date_order_is_reported_and_can_be_chosen() {
        let text = "Date,User\n03/04/2026 10:00:00,ana\n05/05/2026 10:00:00,sam\n";
        let guessed = import(text, None);
        assert_eq!(times(&guessed)[0], at("2026-03-04 10:00:00"));
        assert_eq!(other_warnings(&guessed).len(), 1);
        assert!(other_warnings(&guessed)[0].contains("for 1 event."));
        let chosen = import(text, Some(DateOrder::DayFirst));
        assert_eq!(times(&chosen)[0], at("2026-04-03 10:00:00"));
        assert!(other_warnings(&chosen).is_empty());

        // One column holding both orders cannot be settled, so its unclear dates are reported.
        let mixed = import(
            "Date,User\n25/04/2026 10:00:00,a\n04/25/2026 10:00:00,b\n03/04/2026 10:00:00,c\n",
            None,
        );
        assert_eq!(times(&mixed)[0], times(&mixed)[1]);
        assert_eq!(other_warnings(&mixed).len(), 1);
    }

    #[test]
    fn csv_cells_are_never_dropped_silently() {
        let parsed = import(
            "Time,User,,User\n2026-01-01 10:00,ana,x,second\n2026-01-02 10:00,sam,y,z,overflow\n2026-01-03 10:00,kim\n",
            None,
        );
        assert_eq!(parsed.events.len(), 3);
        assert_eq!(parsed.events[0].fields["column 3"], "x");
        assert_eq!(parsed.events[0].fields["User (2)"], "second");
        assert_eq!(parsed.events[1].fields["extra column 5"], "overflow");
        assert_eq!(other_warnings(&parsed).len(), 1);
        assert!(other_warnings(&parsed)[0].contains("in 2 rows."));

        let unclosed = import("Time,Note\n2026-01-01,\"open\n2026-01-02,lost\n", None);
        assert_eq!(unclosed.events.len(), 1);
        assert!(unclosed.warnings.iter().any(|w| w.contains("never closed")));
        let quoted = import("Time,Note\n2026-01-01 10:00,\"a\nb\"\n", None);
        assert!(other_warnings(&quoted).is_empty());
    }

    #[test]
    fn dates_and_times_in_separate_columns_are_joined() {
        let parsed = import(
            "Date,Time,User\n2026-01-02,10:30:00,ana\n1/25/2026,2:05 PM,sam\n",
            None,
        );
        assert_eq!(
            times(&parsed),
            [at("2026-01-02 10:30:00"), at("2026-01-25 14:05:00")]
        );
        assert!(other_warnings(&parsed).is_empty());
        let date_only = import("Date,User\n2026-01-02,ana\n", None);
        assert_eq!(times(&date_only), [at("2026-01-02")]);
        assert_eq!(other_warnings(&date_only).len(), 1);
    }

    #[test]
    fn durations_are_not_timestamps() {
        let parsed = import("ResponseTimeMs,User\n532,ana\n", None);
        assert_eq!(times(&parsed), [None]);
    }

    #[test]
    fn reads_other_separators_and_utf16() {
        let semicolons = import("Time;User;Note\n2026-01-02;ana;\"a;b\"\n", None);
        assert_eq!(semicolons.events[0].fields["Note"], "a;b");
        let tabs = import("Time\tUser\n2026-01-02\tana\n", None);
        assert_eq!(tabs.events[0].actor, "ana");

        let text = "Time,User\n2026-01-02,zoë\n";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let marked = [&[0xFF, 0xFE][..], &utf16].concat();
        for bytes in [utf16, marked] {
            let parsed =
                parse_file("log.csv", &bytes, &ImportOptions::default(), "src", &mut 0).unwrap();
            assert_eq!(parsed.events[0].actor, "zoë");
        }
    }

    #[test]
    fn unwraps_cloudtrail_and_graph_exports() {
        for wrapper in ["Records", "value"] {
            let text = format!(
                r#"{{"next":"x","{wrapper}":[{{"time":"2026-01-02"}},{{"time":"2026-01-03"}}]}}"#
            );
            let parsed = parse_file(
                "e.json",
                text.as_bytes(),
                &ImportOptions::default(),
                "src",
                &mut 0,
            )
            .unwrap();
            assert_eq!(parsed.events.len(), 2, "{wrapper}");
        }
    }

    #[test]
    fn windows_events_keep_every_value_and_name_who_signed_in() {
        let xml = r#"<Events><Event><System><EventID>4625</EventID></System><EventData>
            <Data Name="SubjectUserName">PC$</Data><Data Name="TargetUserName">ana</Data>
            <Data>first</Data><Data>second</Data></EventData></Event></Events>"#;
        let parsed = parse_file(
            "e.xml",
            xml.as_bytes(),
            &ImportOptions::default(),
            "src",
            &mut 0,
        )
        .unwrap();
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].actor, "ana");
        let values: Vec<_> = parsed.events[0].fields.values().collect();
        for value in ["first", "second", "PC$"] {
            assert!(values.iter().any(|found| *found == value), "{value}");
        }
        let columns = ["EventID", "Computer", "SubjectUserName"].map(String::from);
        assert_eq!(detect_type("export.csv", &columns), "windows-evtx");
    }

    #[test]
    fn detects_evtx_files_by_extension_and_signature() {
        assert_eq!(detect_type("security.EVTX", &[]), "windows-evtx");
        assert!(is_evtx_file("renamed.log", b"ElfFile\0rest of header"));
    }

    #[test]
    fn parses_windows_event_xml() {
        let xml = r#"<?xml version="1.0"?>
<EventList>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4624</EventID>
      <TimeCreated SystemTime="2024-05-08T12:34:56.789Z" />
      <Channel>Security</Channel>
      <Computer>DC01.corp.example</Computer>
    </System>
    <EventData>
      <Data Name="SubjectUserName">alice</Data>
      <Data Name="IpAddress">10.0.0.15</Data>
    </EventData>
  </Event>
</EventList>"#;

        let mut next = 0u64;
        let events = parse_file(
            "windows.xml",
            xml.as_bytes(),
            &ImportOptions::default(),
            "EVTX",
            &mut next,
        )
        .unwrap()
        .events;
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.log_type.as_ref(), "windows-evtx");
        assert_eq!(ev.event, "4624");
        assert_eq!(ev.actor, "alice");
        assert_eq!(ev.ip, "10.0.0.15");
        assert_eq!(ev.ts, Some(1715171696789));
        assert!(ev.fields.contains_key("System.EventID") || ev.fields.contains_key("eventid"));
    }

    #[test]
    fn parses_wevtutil_xml_with_invalid_utf8_in_event_data() {
        let xml = b"<Events><Event><EventData><Data Name=\"Message\">bad\xFFvalue</Data></EventData></Event></Events>";
        let decoded = decode_text(xml).unwrap();
        let events = parse_xml_events(&decoded).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["EventData.Message"], "bad\u{FFFD}value");
    }

    #[test]
    fn json_windows_event_keeps_event_id() {
        let mut next = 0u64;
        let js = r#"[{"EventID":4624,"Channel":"Security","Computer":"DC01","TimeCreated":"2024-05-08T12:34:56Z","EventData":[{"Name":"TargetUserName","Value":"bob"},{"Name":"IpAddress","Value":"10.9.8.7"}]}]"#;
        let events = parse_file(
            "events.json",
            js.as_bytes(),
            &ImportOptions::default(),
            "src",
            &mut next,
        )
        .unwrap()
        .events;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "4624");
        assert_eq!(events[0].actor, "bob");
        assert_eq!(events[0].ip, "10.9.8.7");
    }

    /// Made-up exports of the same minute from each source, with the layout each vendor documents.
    #[test]
    fn exports_from_different_vendors_line_up() {
        let moment = |text: &str| {
            Some(
                chrono::DateTime::parse_from_rfc3339(text)
                    .unwrap()
                    .timestamp_millis(),
            )
        };
        let google = "Actor organizational unit,Actor group name";
        // name, text, log type, time, actor, event, IP address, summary
        let cases = [
            (
                "a.csv",
                "@timestamp,_time,#event_simpleName,ComputerName,UserName,aid,aip,LocalAddressIP4,RemoteAddressIP4,FileName,CommandLine\n1791554591123,2026-10-09 10:03:11.123,ProcessRollup2,LAB-PC-01,alice,0a1b,203.0.113.7,192.0.2.15,198.51.100.44,powershell.exe,powershell.exe -nop\n".to_string(),
                ["crowdstrike", "2026-10-09T14:03:11.123Z", "alice", "ProcessRollup2", "198.51.100.44", "powershell.exe -nop"],
            ),
            (
                "b.csv",
                "Time,Account,Product Family,Blade/Practice Type,Action,Severity,User,Machine Name,Source,Destination,Protection Name,Rule Name\n\"Oct 9, 2026 10:03:12 AM\",Example,Harmony,Anti-Malware,Detect,High,alice,LAB-PC-01,192.0.2.15,198.51.100.44,Trojan.Sample,Default\n".into(),
                ["checkpoint-harmony", "2026-10-09T14:03:12Z", "alice", "Detect", "192.0.2.15", "Trojan.Sample"],
            ),
            (
                "c.csv",
                "RecordId,CreationDate,RecordType,Operation,UserId,AuditData\n1,10/9/2026 2:03:13 PM,ExchangeItem,MailItemsAccessed,alice@example.com,\"{\"\"CreationTime\"\":\"\"2026-10-09T14:03:13\"\",\"\"ClientIP\"\":\"\"192.0.2.15:443\"\"}\"\n".into(),
                ["purview", "2026-10-09T14:03:13Z", "alice@example.com", "MailItemsAccessed", "192.0.2.15", ""],
            ),
            (
                "d.csv",
                format!("Date,Event,Description,User,{google},IP address,Application name,Scope,Client type\n2026-10-09T10:03:14-04:00,Authorize,x,alice@example.com,/Staff,g,192.0.2.15,Sample App,mail,WEB\n"),
                ["token", "2026-10-09T14:03:14Z", "alice@example.com", "Authorize", "192.0.2.15", "Sample App"],
            ),
            (
                "e.csv",
                format!("Date,Event,Description,User,{google},IP address,Login type,Is suspicious\n2026-10-09 10:03:15,Failed login,x,alice@example.com,/Staff,g,192.0.2.15,Google password,FALSE\n"),
                ["login", "2026-10-09T14:03:15Z", "alice@example.com", "Failed login", "192.0.2.15", "x"],
            ),
            (
                "f.csv",
                format!("Date,Event,Subject,Message ID,From (Header address),Owner,{google},IP address\n\"Oct 9, 2026, 10:03:16 AM EDT\",Receive,Invoice,<1@example.net>,mallory@example.net,alice@example.com,/Staff,g,192.0.2.15\n"),
                ["gmail", "2026-10-09T14:03:16Z", "alice@example.com", "Receive", "192.0.2.15", "Invoice"],
            ),
            (
                "g.csv",
                format!("Date,Document ID,Document type,Title,Visibility,Event,Actor,{google},IP address\n2026-10-09 10:03:17,1a,Google Doc,Budget,Private,Download,alice@example.com,/Staff,g,192.0.2.15\n"),
                ["drive", "2026-10-09T14:03:17Z", "alice@example.com", "Download", "192.0.2.15", "Budget"],
            ),
        ];
        let options = ImportOptions {
            zone: Some(chrono_tz::America::New_York),
            ..ImportOptions::default()
        };
        for (name, text, [log_type, time, actor, event, ip, summary]) in cases {
            let parsed = parse_file(name, text.as_bytes(), &options, "src", &mut 0).unwrap();
            let found = &parsed.events[0];
            assert_eq!(found.log_type.as_ref(), log_type, "{name}");
            assert_eq!(found.ts, moment(time), "{log_type}");
            assert_eq!(found.actor, actor, "{log_type}");
            assert_eq!(found.event, event, "{log_type}");
            assert_eq!(found.ip, ip, "{log_type}");
            assert_eq!(found.summary, summary, "{log_type}");
            assert_eq!(parsed.unknown_zone, 0, "{log_type}");
            assert!(found.fields.contains_key(crate::times::ZONE_FIELD));
        }
    }

    #[test]
    fn unknown_zones_are_counted_and_explained_for_the_source() {
        let parsed = import(
            "Date,Event,User,Login type\n2026-10-09 10:03:15,Login,ana,x\n2026-10-09T10:03:15Z,Login,ana,x\n",
            None,
        );
        assert_eq!(parsed.unknown_zone, 1);
        assert!(parsed.warnings[0].contains("for 1 event."));
        assert!(parsed.warnings[0].contains("Google Admin console"));
    }

    /// Made-up events in the layouts that these products document, plus the general fixes for others.
    #[test]
    fn products_with_nested_or_wrapped_events_are_read_in_full() {
        // name, text, log type, number of events, then the first event's actor, event, IP address, summary
        let cases = [
            (
                "okta.json",
                r#"[{"published":"2026-11-05T14:15:00Z","eventType":"user.session.start","displayMessage":"User login to Okta","actor":{"alternateId":"ana@example.org","displayName":"Ana"},"client":{"ipAddress":"203.0.113.9"},"outcome":{"result":"FAILURE"}}]"#,
                "unknown", 1, ["ana@example.org", "user.session.start", "203.0.113.9", ""],
            ),
            (
                "a.json",
                r#"[{"createdDateTime":"2026-11-05T14:15:00Z","userDisplayName":"Ana","userPrincipalName":"ana@example.org","userId":"u1","appDisplayName":"Mail","ipAddress":"203.0.113.9","status":{"errorCode":50126,"failureReason":"Wrong password"},"deviceDetail":{"browser":"x"}}]"#,
                "entra-id",
                1,
                ["ana@example.org", "Sign-in error 50126: Wrong password", "203.0.113.9", "Mail"],
            ),
            (
                "b.json",
                r#"{"value":[{"activityDateTime":"2026-11-05T14:15:00Z","activityDisplayName":"Add member to role","initiatedBy":{"user":{"userPrincipalName":"admin@example.org","ipAddress":"203.0.113.9"}},"targetResources":[{"userPrincipalName":"ana@example.org"}]}]}"#,
                "entra-id",
                1,
                ["admin@example.org", "Add member to role", "203.0.113.9", "ana@example.org"],
            ),
            (
                "c.csv",
                "Timestamp,DeviceId,DeviceName,ActionType,LocalIP,RemoteIP,RemoteUrl,InitiatingProcessAccountUpn,ReportId\n2026-11-05T14:15:00Z,d,pc,ConnectionSuccess,192.0.2.5,203.0.113.9,example.com,ana@example.org,1\n",
                "defender",
                1,
                ["ana@example.org", "ConnectionSuccess", "203.0.113.9", "example.com"],
            ),
            (
                "d.csv",
                "Timestamp,NetworkMessageId,SenderFromAddress,SenderIPv4,RecipientEmailAddress,Subject,DeliveryAction\n2026-11-05T14:15:00Z,n,x@example.com,203.0.113.9,ana@example.org,Invoice,Delivered\n",
                "defender",
                1,
                ["ana@example.org", "Delivered", "203.0.113.9", "Invoice"],
            ),
            (
                "e.json",
                r#"[{"access_device":{"ip":"203.0.113.9"},"application":{"name":"VPN"},"auth_device":{"ip":"198.51.100.7"},"email":"ana@example.org","event_type":"authentication","factor":"duo_push","isotimestamp":"2026-11-05T14:15:00+00:00","result":"fraud","user":{"name":"ana"}}]"#,
                "duo",
                1,
                ["ana@example.org", "authentication: fraud", "203.0.113.9", "VPN"],
            ),
            (
                "f.json",
                r#"{"Records":[{"eventTime":"2026-11-05T14:15:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9","eventID":"0a1b","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111122223333:assumed-role/Admin/ana","sessionContext":{"sessionIssuer":{"userName":"Admin"}}}}]}"#,
                "cloudtrail",
                1,
                [
                    "arn:aws:sts::111122223333:assumed-role/Admin/ana",
                    "GetObject",
                    "203.0.113.9",
                    "s3.amazonaws.com",
                ],
            ),
            (
                "g.json",
                r#"{"queryEndTime":"2026-11-05T15:00:00Z","messagesDelivered":[],"clicksPermitted":[{"clickTime":"2026-11-05T14:15:00Z","clickIP":"203.0.113.9","senderIP":"198.51.100.4","recipient":"ana@example.org","url":"http://example.com"}],"messagesBlocked":[{"messageTime":"2026-11-05T14:16:00Z","recipient":["ana@example.org"],"subject":"Hi"}]}"#,
                "proofpoint",
                2,
                ["ana@example.org", "Message blocked", "", "Hi"],
            ),
            (
                "h.csv",
                "Date & Time,State,Severity,SaaS,Threat Type,Details,User,Action Taken\n2026-11-05T14:15:00Z,New,High,Mail,Phishing,Bad link,ana@example.org,Quarantined\n",
                "checkpoint-harmony",
                1,
                ["ana@example.org", "Phishing", "", "Bad link"],
            ),
            (
                "i.log",
                "date=2026-11-05 time=09:15:00 tz=\"-0500\" action=\"tunnel-up\" dstip=198.51.100.4 srcip=203.0.113.9 user=\"ana\" msg=\"two words\"\ndate=2026-11-05 time=09:16:00 action=deny user=sam\n",
                "unknown",
                2,
                ["ana", "tunnel-up", "203.0.113.9", ""],
            ),
            (
                "j.json",
                r#"{"data":[{"createdAt":"2026-11-05T14:15:00Z","user":"ana"},{"createdAt":"2026-11-05T14:16:00Z","user":"sam"}],"pagination":{}}"#,
                "unknown",
                2,
                ["ana", "", "", ""],
            ),
            (
                "k.csv",
                "Receive Time,Source address,Destination address,NAT Source IP,NAT Destination IP,Source User,Action\n2026/11/05 09:15:00,192.0.2.5,203.0.113.9,198.51.100.4,203.0.113.9,ana,allow\n",
                "unknown",
                1,
                ["ana", "allow", "192.0.2.5", ""],
            ),
        ];
        for (name, text, log_type, count, [actor, event, ip, summary]) in cases {
            let options = ImportOptions::default();
            let parsed = parse_file(name, text.as_bytes(), &options, "src", &mut 0).unwrap();
            assert_eq!(parsed.events.len(), count, "{name}");
            assert!(parsed.events[0].ts.is_some(), "{name}");
            let found = &parsed.events[0];
            assert_eq!(found.log_type.as_ref(), log_type, "{name}");
            assert_eq!(found.actor, actor, "{name}");
            assert_eq!(found.event, event, "{name}");
            assert_eq!(found.ip, ip, "{name}");
            assert_eq!(found.summary, summary, "{name}");
        }
    }

    #[test]
    fn one_event_with_a_list_inside_is_not_split_and_an_unknown_wrapper_is_reported() {
        let read = |text: &str| {
            parse_file(
                "e.json",
                text.as_bytes(),
                &ImportOptions::default(),
                "src",
                &mut 0,
            )
            .unwrap()
        };
        let google = read(
            r#"{"id":{"time":"2026-11-05T14:15:00Z"},"actor":{"email":"ana@example.org"},"events":[{"name":"login_success"}]}"#,
        );
        assert_eq!(google.events[0].actor, "ana@example.org");
        assert!(google.events[0].ts.is_some());
        let timed = read(r#"{"time":"2026-11-05T14:15:00Z","data":[{"a":1},{"a":2}]}"#);
        assert_eq!(timed.events.len(), 1);
        let unknown = read(r#"{"things":[{"a":1},{"a":2}]}"#);
        assert_eq!(unknown.events.len(), 1);
        assert!(unknown.warnings.iter().any(|w| w.contains("\"things\"")));
    }

    #[test]
    fn other_products_are_not_called_google_logs() {
        for columns in [
            ["Receive Time", "Rule", "Action"],
            ["Start Time", "Device ID", "Sign-in error code"],
        ] {
            assert_eq!(
                detect_type("export.csv", &columns.map(String::from)),
                "unknown"
            );
        }
        let google = ["Date", "Event", "Device ID"].map(String::from);
        assert_eq!(detect_type("export.csv", &google), "devices");
        let user_log = ["Date", "Event", "Description", "User", "IP address"].map(String::from);
        for name in ["User log events.csv", "user-log-events_2026-11-05.csv"] {
            assert_eq!(detect_type(name, &user_log), "login");
        }
        let other = ["Time", "Message"].map(String::from);
        assert_eq!(detect_type("User log events.csv", &other), "unknown");
    }
}
