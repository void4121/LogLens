//! Log ingestion: CSV / JSON / JSONL -> normalized events.
use chrono::{DateTime, NaiveDateTime};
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

const TS_KEYS: &[&str] = &[
    "id.time",
    "creationtime",
    "creationdate",
    "timestamp",
    "date",
    "time",
    "event time",
    "event_time",
    "datetime",
    "_time",
    "@timestamp",
    "created",
    "creationtime",
    "timecreated",
    "time created",
    "systemtime",
    "timecreated.systemtime",
];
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
];
const EVENT_KEYS: &[&str] = &[
    "event name",
    "event_name",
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
    "client ip",
    "src_ip",
    "sourceip",
    "sourceipaddress",
    "targetserverip",
    "ipaddress",
    "ipv4address",
    "ipv6address",
];

/// Guess the Workspace log type from file name, then from the column names.
pub fn detect_type(file: &str, columns: &[String]) -> String {
    if Path::new(file)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
    {
        return "windows-evtx".into();
    }

    let hay = format!(
        "{} {}",
        file.to_lowercase(),
        columns.join(" ").to_lowercase()
    );
    let table: &[(&str, &[&str])] = &[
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
        (
            "windows-evtx",
            &[
                "evtx",
                "eventlog",
                "eventid",
                "event id",
                "channel",
                "computer",
                "provider",
                "systemtime",
            ],
        ),
    ];
    // file name has priority, so check it alone first
    let f = file.to_lowercase();
    for (t, keys) in table {
        if keys.iter().any(|k| f.contains(k)) {
            return t.to_string();
        }
    }
    for (t, keys) in table {
        if keys.iter().any(|k| hay.contains(k)) {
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

fn decode_wevtutil_xml(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (pairs, remainder) = bytes[2..].as_chunks::<2>();
        if !remainder.is_empty() {
            return Err("wevtutil.exe returned truncated UTF-16 XML".into());
        }
        let words: Vec<u16> = pairs
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&words).map_err(|e| format!("wevtutil.exe returned invalid XML: {e}"))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let (pairs, remainder) = bytes[2..].as_chunks::<2>();
        if !remainder.is_empty() {
            return Err("wevtutil.exe returned truncated UTF-16 XML".into());
        }
        let words: Vec<u16> = pairs
            .iter()
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&words).map_err(|e| format!("wevtutil.exe returned invalid XML: {e}"))
    } else {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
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

    decode_wevtutil_xml(&output.stdout)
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

pub fn parse_ts(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches(" UTC").trim_end_matches(" GMT");
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<f64>() {
        if !n.is_finite() || n.abs() > i64::MAX as f64 {
            return None;
        }
        let magnitude = n.abs();
        let millis = if magnitude < 1e11 {
            n * 1_000.0
        } else if magnitude < 1e14 {
            n
        } else if magnitude < 1e17 {
            n / 1_000.0
        } else {
            n / 1_000_000.0
        };
        return Some(millis as i64);
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.timestamp_millis());
    }
    if let Ok(d) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f %z") {
        return Some(d.timestamp_millis());
    }
    for f in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
        "%Y/%m/%d %H:%M:%S",
        "%b %d, %Y, %I:%M:%S %p",
        "%d/%m/%Y %H:%M:%S",
    ] {
        if let Ok(d) = NaiveDateTime::parse_from_str(s, f) {
            return Some(d.and_utc().timestamp_millis());
        }
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return d
            .and_hms_opt(0, 0, 0)
            .map(|d| d.and_utc().timestamp_millis());
    }
    None
}

/// "1.2.3.4:5678" -> "1.2.3.4", "[2600::1]:443" -> "2600::1"
fn clean_ip(s: &str) -> String {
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

fn pick(fields: &BTreeMap<String, String>, keys: &[&str]) -> String {
    for k in keys {
        for (fk, fv) in fields {
            if !fv.is_empty() && fk.to_lowercase() == *k {
                return fv.clone();
            }
        }
    }
    // fall back to suffix match, e.g. "id.time" or "actor.email"
    for k in keys {
        for (fk, fv) in fields {
            if !fv.is_empty() && fk.to_lowercase().ends_with(k) {
                return fv.clone();
            }
        }
    }
    String::new()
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
    columns()
        .filter(|(key, name, _)| name.ends_with(*key))
        .map(|(_, _, value)| clean_ip(value))
        .find(|value| {
            let first = clean_ip(value.split(',').next().unwrap_or_default());
            let address = first.split('%').next().unwrap_or_default();
            address.parse::<std::net::IpAddr>().is_ok()
        })
        .unwrap_or_default()
}

#[derive(Default, Clone, Debug)]
struct XmlNode {
    name: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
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
                out.insert(format!("EventData.{name}"), val.to_string());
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
        out.insert(path.clone(), node.text.trim().to_string());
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
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node.clone());
                }
                if node.name.eq_ignore_ascii_case("Event") {
                    let mut fields = BTreeMap::new();
                    flatten_xml_node(&node, &mut fields, "");
                    out.push(fields);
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

fn build(
    id: u64,
    file: &str,
    source: &str,
    ltype: &str,
    fields: BTreeMap<String, String>,
) -> Event {
    let ts = TS_KEYS
        .iter()
        .find_map(|k| {
            fields
                .iter()
                .find(|(fk, fv)| fk.to_lowercase() == *k && !fv.is_empty())
                .and_then(|(_, v)| parse_ts(v))
        })
        .or_else(|| {
            fields
                .iter()
                .filter(|(k, _)| {
                    let k = k.to_lowercase();
                    k.contains("time") || k.contains("date")
                })
                .find_map(|(_, v)| parse_ts(v))
        });
    let actor = pick(&fields, ACTOR_KEYS);
    let event = pick(&fields, EVENT_KEYS);
    let ip = pick_ip(&fields);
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
        ];
        cands
            .iter()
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
    Event {
        id,
        file: Arc::from(file),
        source: Arc::from(source),
        log_type: Arc::from(ltype),
        ts,
        actor,
        event,
        ip,
        summary,
        fields: fields
            .into_iter()
            .map(|(key, value)| (Arc::from(key), value))
            .collect(),
        attack_techniques: Vec::new(),
    }
}

/// Parse an uploaded file. `type_override` = "auto" or a fixed type.
pub fn parse_file(
    name: &str,
    data: &[u8],
    type_override: &str,
    source: &str,
    next_id: &mut u64,
) -> Result<Vec<Event>, String> {
    let text = if is_evtx_file(name, data) {
        convert_evtx_to_xml(data)?
    } else {
        String::from_utf8_lossy(data).into_owned()
    };
    let text = text.trim_start_matches('\u{feff}');
    let trimmed = text.trim_start();
    let mut out = vec![];

    if trimmed.starts_with('<') && trimmed.contains("<Event") {
        let records = parse_xml_events(trimmed)?;
        let ltype = if type_override == "auto" {
            "windows-evtx".to_string()
        } else {
            type_override.to_string()
        };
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
            *next_id += 1;
            out.push(build(*next_id, name, source, &ltype, m));
        }
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let mut records: Vec<Value> = vec![];
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(a)) => records = a,
            Ok(Value::Object(m)) => {
                if let Some(Value::Array(a)) = m
                    .get("items")
                    .or_else(|| m.get("events"))
                    .or_else(|| m.get("records"))
                {
                    records = a.clone();
                } else {
                    records.push(Value::Object(m));
                }
            }
            _ => {
                for line in trimmed.lines().filter(|l| !l.trim().is_empty()) {
                    records.push(
                        serde_json::from_str(line)
                            .map_err(|e| format!("{name}: bad JSON line: {e}"))?,
                    );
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
        let ltype = if type_override == "auto" {
            ltype_auto
        } else {
            type_override.to_string()
        };
        for r in records {
            let mut m = BTreeMap::new();
            flatten("", &r, &mut m);
            // Reports API puts the event name under events[0].name
            if let Some(n) = m.get("events[0].name").cloned() {
                m.entry("event".into()).or_insert(n);
            }
            *next_id += 1;
            out.push(build(*next_id, name, source, &ltype, m));
        }
    } else {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .from_reader(trimmed.as_bytes());
        let headers: Vec<String> = rdr
            .headers()
            .map_err(|e| format!("{name}: {e}"))?
            .iter()
            .map(|h| h.trim().to_string())
            .collect();
        let ltype = if type_override == "auto" {
            detect_type(name, &headers)
        } else {
            type_override.to_string()
        };
        for rec in rdr.records() {
            let rec = match rec {
                Ok(r) => r,
                Err(_) => continue,
            };
            let mut m = BTreeMap::new();
            for (h, v) in headers.iter().zip(rec.iter()) {
                if v.is_empty() {
                    continue;
                }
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
            *next_id += 1;
            out.push(build(*next_id, name, source, &ltype, m));
        }
    }
    intern_event_strings(&mut out);
    Ok(out)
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

    #[test]
    fn normalizes_timestamp_units_and_timezones_to_utc_millis() {
        let expected = 1_704_164_645_000;
        for value in [
            "1704164645",
            "1704164645000",
            "1704164645000000",
            "1704164645000000000",
            "2024-01-02T03:04:05Z",
            "2024-01-02 03:04:05 UTC",
        ] {
            assert_eq!(parse_ts(value), Some(expected), "{value}");
        }
        assert_eq!(
            parse_ts("2024-01-02T03:04:05-05:00"),
            Some(1_704_182_645_000)
        );
        assert_eq!(parse_ts("2024-01-02"), Some(1_704_153_600_000));
        assert_eq!(parse_ts("not a timestamp"), None);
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
        let events = parse_file("windows.xml", xml.as_bytes(), "auto", "EVTX", &mut next).unwrap();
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
        let decoded = decode_wevtutil_xml(xml).unwrap();
        let events = parse_xml_events(&decoded).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["EventData.Message"], "bad\u{FFFD}value");
    }

    #[test]
    fn json_windows_event_keeps_event_id() {
        let mut next = 0u64;
        let js = r#"[{"EventID":4624,"Channel":"Security","Computer":"DC01","TimeCreated":"2024-05-08T12:34:56Z","EventData":[{"Name":"TargetUserName","Value":"bob"},{"Name":"IpAddress","Value":"10.9.8.7"}]}]"#;
        let events = parse_file("events.json", js.as_bytes(), "auto", "src", &mut next).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "4624");
        assert_eq!(events[0].actor, "bob");
        assert_eq!(events[0].ip, "10.9.8.7");
    }
}
