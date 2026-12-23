//! Log ingestion: CSV / JSON / JSONL -> normalized events.
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime};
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
/// Columns that may hold a time of day next to a separate date column.
const CLOCK_KEYS: &[&str] = &["time", "time utc", "time (utc)", "event time", "event_time"];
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
const WINDOWS_SIGN_IN_EVENTS: &[&str] = &[
    "4624", "4625", "4634", "4647", "4768", "4769", "4770", "4771", "4776",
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
    let has = |names: &[&str]| {
        columns
            .iter()
            .any(|column| names.contains(&column.to_lowercase().as_str()))
    };
    if has(&["eventid", "event id", "event_id"])
        && has(&[
            "channel",
            "computer",
            "machinename",
            "providername",
            "logname",
            "subjectusername",
            "targetusername",
        ])
    {
        return "windows-evtx".into();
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

/// 1990-01-01, in milliseconds.
const EARLIEST_NUMERIC_TIME: f64 = 631_152_000_000.0;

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
        // Small numbers are durations or counters, such as ResponseTimeMs=532, not dates in 1970.
        return (millis >= EARLIEST_NUMERIC_TIME).then_some(millis as i64);
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.timestamp_millis());
    }
    for format in ["%Y-%m-%d %H:%M:%S%.f %z", "%Y-%m-%dT%H:%M:%S%.f%z"] {
        if let Ok(d) = DateTime::parse_from_str(s, format) {
            return Some(d.timestamp_millis());
        }
    }
    if let Ok(d) = NaiveDateTime::parse_from_str(s, "%b %d, %Y, %I:%M:%S %p") {
        return Some(d.and_utc().timestamp_millis());
    }
    let (date, time) = s.split_once([' ', 'T']).unwrap_or((s, ""));
    let date = ["%Y-%m-%d", "%Y/%m/%d"]
        .iter()
        .find_map(|format| NaiveDate::parse_from_str(date, format).ok())?;
    at_clock(date, time)
}

/// Combines a date with a time of day. A date alone means midnight.
fn at_clock(date: NaiveDate, time: &str) -> Option<i64> {
    let time = if time.is_empty() {
        NaiveTime::MIN
    } else {
        parse_clock(time)?
    };
    Some(date.and_time(time).and_utc().timestamp_millis())
}

fn parse_clock(time: &str) -> Option<NaiveTime> {
    let time = time.trim();
    [
        "%H:%M:%S%.f",
        "%I:%M:%S %p",
        "%I:%M:%S%.f %p",
        "%H:%M",
        "%I:%M %p",
    ]
    .iter()
    .find_map(|format| NaiveTime::parse_from_str(time, format).ok())
}

/// Which number comes first in dates such as 03/04/2026.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DateOrder {
    MonthFirst,
    DayFirst,
}

/// Splits "3/4/2026 14:30" into its two leading numbers, year and time.
fn slash_date(text: &str) -> Option<(u32, u32, i32, &str)> {
    let text = text
        .trim()
        .trim_end_matches(" UTC")
        .trim_end_matches(" GMT");
    let (date, time) = text.split_once([' ', ',']).unwrap_or((text, ""));
    let mut parts = date.split('/');
    let (first, second, year) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || year.len() != 4 {
        return None;
    }
    Some((
        first.parse().ok()?,
        second.parse().ok()?,
        year.parse().ok()?,
        time.trim(),
    ))
}

/// The order a date proves by itself: only days go above 12.
fn proven_order(first: u32, second: u32) -> Option<DateOrder> {
    match (first > 12, second > 12) {
        (true, false) => Some(DateOrder::DayFirst),
        (false, true) => Some(DateOrder::MonthFirst),
        _ => None,
    }
}

fn parse_slash_date(text: &str, order: DateOrder) -> Option<i64> {
    let (first, second, year, time) = slash_date(text)?;
    // A date that only works one way is read that way, whatever the rest of the file uses.
    let (month, day) = match proven_order(first, second).unwrap_or(order) {
        DateOrder::MonthFirst => (first, second),
        DateOrder::DayFirst => (second, first),
    };
    at_clock(NaiveDate::from_ymd_opt(year, month, day)?, time)
}

/// True for values that hold a date without a time of day.
fn is_date_only(value: &str) -> bool {
    let value = value.trim();
    !value.contains([':', ' ', 'T'])
        && value.contains(['-', '/'])
        && value.len() <= 10
        && value.starts_with(|first: char| first.is_ascii_digit())
}

/// Decides how to read slash dates for one file, so that rows of the same log never use different orders.
struct DateReader {
    chosen: Option<DateOrder>,
    /// What each field's own dates prove: (month first, day first).
    fields: BTreeMap<String, (bool, bool)>,
    /// Events whose date could be read either way.
    unclear: usize,
    example: String,
    /// Events that have a date but no time of day.
    date_only: usize,
}

impl DateReader {
    fn new(chosen: Option<DateOrder>, records: &[BTreeMap<String, String>]) -> Self {
        let mut fields: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for (name, value) in records.iter().flatten() {
            let Some((first, second, _, _)) = slash_date(value) else {
                continue;
            };
            let proof = match proven_order(first, second) {
                Some(DateOrder::MonthFirst) => (true, false),
                Some(DateOrder::DayFirst) => (false, true),
                None => continue,
            };
            let seen = fields.entry(name.clone()).or_default();
            *seen = (seen.0 || proof.0, seen.1 || proof.1);
        }
        Self {
            chosen,
            fields,
            unclear: 0,
            example: String::new(),
            date_only: 0,
        }
    }

    /// The order for a field: the analyst's choice, else what the field proves, else what the file proves.
    fn order(&self, field: &str) -> Option<DateOrder> {
        let decide = |seen: (bool, bool)| match seen {
            (true, false) => Some(DateOrder::MonthFirst),
            (false, true) => Some(DateOrder::DayFirst),
            _ => None,
        };
        self.chosen.or_else(|| match self.fields.get(field) {
            Some(&seen) => decide(seen),
            None => decide(
                self.fields
                    .values()
                    .fold((false, false), |all, one| (all.0 || one.0, all.1 || one.1)),
            ),
        })
    }

    fn read(&mut self, field: &str, value: &str) -> Option<i64> {
        if let Some(ts) = parse_ts(value) {
            return Some(ts);
        }
        let (first, second, _, _) = slash_date(value)?;
        let order = self.order(field);
        let ts = parse_slash_date(value, order.unwrap_or(DateOrder::MonthFirst))?;
        if order.is_none() && first != second && proven_order(first, second).is_none() {
            if self.unclear == 0 {
                self.example = value.to_string();
            }
            self.unclear += 1;
        }
        Some(ts)
    }

    /// Finds when an event happened. A full time wins over a date alone, and a date in one column is
    /// combined with a time of day in another.
    fn event_time(&mut self, fields: &BTreeMap<String, String>) -> Option<i64> {
        let named = |wanted: &str| {
            fields
                .iter()
                .find(|(name, value)| !value.is_empty() && name.to_lowercase() == wanted)
        };
        let known: Vec<_> = TS_KEYS.iter().filter_map(|key| named(key)).collect();
        let other: Vec<_> = fields
            .iter()
            .filter(|(name, _)| {
                let name = name.to_lowercase();
                name.contains("time") || name.contains("date")
            })
            .collect();
        let clock = CLOCK_KEYS
            .iter()
            .filter_map(|key| named(key))
            .map(|(_, value)| value.trim().trim_end_matches(" UTC"))
            .find(|value| parse_clock(value).is_some());
        for columns in [&known, &other] {
            for (name, value) in columns.iter().filter(|(_, value)| !is_date_only(value)) {
                if let Some(ts) = self.read(name, value) {
                    return Some(ts);
                }
            }
            for (name, value) in columns.iter().filter(|(_, value)| is_date_only(value)) {
                let joined = clock.map(|clock| format!("{} {clock}", value.trim()));
                if let Some(ts) = self.read(name, joined.as_deref().unwrap_or(value)) {
                    self.date_only += usize::from(clock.is_none());
                    return Some(ts);
                }
            }
        }
        None
    }

    fn warnings(&self) -> Vec<String> {
        let mut warnings = vec![];
        if self.unclear > 0 {
            warnings.push(format!(
                "Dates such as {} could be day first or month first, and this file does not show which. Read as month first for {}. If that is wrong, remove this import, choose the date order, and import the file again.",
                self.example,
                counted(self.unclear, "event")
            ));
        }
        if self.date_only > 0 {
            warnings.push(format!(
                "No time of day was found for {}, so 00:00:00 is shown.",
                counted(self.date_only, "event")
            ));
        }
        warnings
    }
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
                    .find(|(name, value)| is_filled(value) && name.to_lowercase().ends_with(key))
                    .map(|(_, value)| value)
            })
        })
        .cloned()
        .unwrap_or_default()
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

fn build(
    id: u64,
    file: &str,
    source: &str,
    ltype: &str,
    fields: BTreeMap<String, String>,
    dates: &mut DateReader,
) -> Event {
    let ts = dates.event_time(&fields);
    // In Windows sign-in events the subject is the PC that reported it, and the target is who signed in.
    let windows_event = pick_named(&fields, &["eventid", "event id", "event_id"]);
    let mut actor = String::new();
    if windows_event.is_some_and(|id| WINDOWS_SIGN_IN_EVENTS.contains(&id.trim())) {
        actor = pick(&fields, &["targetusername"]);
    }
    if actor.is_empty() {
        actor = pick(&fields, ACTOR_KEYS);
    }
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

/// A parsed file, with anything about it that the analyst should check.
pub struct ParsedFile {
    pub events: Vec<Event>,
    pub warnings: Vec<String>,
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

fn counted(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// Names for CSV columns. Blank and repeated headers get their own name, so that no cell is lost.
fn column_names(headers: &csv::StringRecord) -> Vec<String> {
    let mut names: Vec<String> = vec![];
    for (index, header) in headers.iter().enumerate() {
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

/// Parse an uploaded file. `type_override` = "auto" or a fixed type.
pub fn parse_file(
    name: &str,
    data: &[u8],
    type_override: &str,
    source: &str,
    date_order: Option<DateOrder>,
    next_id: &mut u64,
) -> Result<ParsedFile, String> {
    let text = if is_evtx_file(name, data) {
        convert_evtx_to_xml(data)?
    } else {
        decode_text(data)?
    };
    let text = text.trim_start_matches('\u{feff}');
    let trimmed = text.trim_start();
    let mut warnings = vec![];
    let mut rows: Vec<BTreeMap<String, String>> = vec![];
    let ltype;

    if trimmed.starts_with('<') && trimmed.contains("<Event") {
        let records = parse_xml_events(trimmed)?;
        ltype = if type_override == "auto" {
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
            rows.push(m);
        }
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let mut records: Vec<Value> = vec![];
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(a)) => records = a,
            // Exports often wrap their events: "Records" is AWS CloudTrail and "value" is Microsoft Graph.
            Ok(Value::Object(mut m)) => {
                let wrapper = ["items", "events", "records", "Records", "value"]
                    .into_iter()
                    .find(|key| {
                        m.get(*key)
                            .and_then(Value::as_array)
                            .is_some_and(|list| list.iter().all(Value::is_object))
                    });
                match wrapper.and_then(|key| m.remove(key)) {
                    Some(Value::Array(list)) => records = list,
                    _ => records.push(Value::Object(m)),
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
        ltype = if type_override == "auto" {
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
            rows.push(m);
        }
    } else {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .delimiter(delimiter(trimmed))
            .from_reader(trimmed.as_bytes());
        let headers = column_names(rdr.headers().map_err(|e| format!("{name}: {e}"))?);
        ltype = if type_override == "auto" {
            detect_type(name, &headers)
        } else {
            type_override.to_string()
        };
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
            let mut m = BTreeMap::new();
            for (index, v) in rec.iter().enumerate() {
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
            rows.push(m);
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
    let mut dates = DateReader::new(date_order, &rows);
    let mut events = Vec::with_capacity(rows.len());
    for fields in rows {
        *next_id += 1;
        events.push(build(*next_id, name, source, &ltype, fields, &mut dates));
    }
    warnings.extend(dates.warnings());
    if events.is_empty() {
        warnings.push("No events were found in this file.".into());
    }
    intern_event_strings(&mut events);
    Ok(ParsedFile { events, warnings })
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

    fn import(text: &str, order: Option<DateOrder>) -> ParsedFile {
        parse_file("log.csv", text.as_bytes(), "auto", "src", order, &mut 0).unwrap()
    }

    fn times(parsed: &ParsedFile) -> Vec<Option<i64>> {
        parsed.events.iter().map(|event| event.ts).collect()
    }

    #[test]
    fn one_file_uses_one_date_order() {
        let at = |text| parse_ts(text);
        // The second row proves day first, so the first row must not be read as March 4.
        let day_first = import(
            "Date,User\n03/04/2026 10:00:00,ana\n25/04/2026 10:00:00,sam\n",
            None,
        );
        assert_eq!(
            times(&day_first),
            [at("2026-04-03 10:00:00"), at("2026-04-25 10:00:00")]
        );
        assert!(day_first.warnings.is_empty());

        let month_first = import(
            "Date,User\n3/4/2026 2:05:00 PM,ana\n3/25/2026 14:05,sam\n",
            None,
        );
        assert_eq!(
            times(&month_first),
            [at("2026-03-04 14:05:00"), at("2026-03-25 14:05:00")]
        );
        assert!(month_first.warnings.is_empty());
    }

    #[test]
    fn unclear_date_order_is_reported_and_can_be_chosen() {
        let text = "Date,User\n03/04/2026 10:00:00,ana\n05/05/2026 10:00:00,sam\n";
        let guessed = import(text, None);
        assert_eq!(times(&guessed)[0], parse_ts("2026-03-04 10:00:00"));
        assert_eq!(guessed.warnings.len(), 1);
        assert!(guessed.warnings[0].contains("for 1 event."));
        let chosen = import(text, Some(DateOrder::DayFirst));
        assert_eq!(times(&chosen)[0], parse_ts("2026-04-03 10:00:00"));
        assert!(chosen.warnings.is_empty());

        // One column holding both orders cannot be settled, so its unclear dates are reported.
        let mixed = import(
            "Date,User\n25/04/2026 10:00:00,a\n04/25/2026 10:00:00,b\n03/04/2026 10:00:00,c\n",
            None,
        );
        assert_eq!(times(&mixed)[0], times(&mixed)[1]);
        assert_eq!(mixed.warnings.len(), 1);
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
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("in 2 rows."));

        let unclosed = import("Time,Note\n2026-01-01,\"open\n2026-01-02,lost\n", None);
        assert_eq!(unclosed.events.len(), 1);
        assert!(unclosed.warnings.iter().any(|w| w.contains("never closed")));
        assert!(import("Time,Note\n2026-01-01 10:00,\"a\nb\"\n", None)
            .warnings
            .is_empty());
    }

    #[test]
    fn dates_and_times_in_separate_columns_are_joined() {
        let parsed = import(
            "Date,Time,User\n2026-01-02,10:30:00,ana\n1/25/2026,2:05 PM,sam\n",
            None,
        );
        assert_eq!(
            times(&parsed),
            [
                parse_ts("2026-01-02 10:30:00"),
                parse_ts("2026-01-25 14:05:00")
            ]
        );
        assert!(parsed.warnings.is_empty());
        let date_only = import("Date,User\n2026-01-02,ana\n", None);
        assert_eq!(times(&date_only), [parse_ts("2026-01-02")]);
        assert_eq!(date_only.warnings.len(), 1);
    }

    #[test]
    fn durations_are_not_timestamps_and_offsets_need_no_colon() {
        let parsed = import("ResponseTimeMs,User\n532,ana\n", None);
        assert_eq!(times(&parsed), [None]);
        assert_eq!(
            parse_ts("2026-03-08T14:30:00+0100"),
            parse_ts("2026-03-08T13:30:00Z")
        );
        assert_eq!(
            parse_ts("2026-03-08 14:30"),
            parse_ts("2026-03-08 14:30:00")
        );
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
            let parsed = parse_file("log.csv", &bytes, "auto", "src", None, &mut 0).unwrap();
            assert_eq!(parsed.events[0].actor, "zoë");
        }
    }

    #[test]
    fn unwraps_cloudtrail_and_graph_exports() {
        for wrapper in ["Records", "value"] {
            let text = format!(
                r#"{{"next":"x","{wrapper}":[{{"time":"2026-01-02"}},{{"time":"2026-01-03"}}]}}"#
            );
            let parsed =
                parse_file("e.json", text.as_bytes(), "auto", "src", None, &mut 0).unwrap();
            assert_eq!(parsed.events.len(), 2, "{wrapper}");
        }
    }

    #[test]
    fn windows_events_keep_every_value_and_name_who_signed_in() {
        let xml = r#"<Events><Event><System><EventID>4625</EventID></System><EventData>
            <Data Name="SubjectUserName">PC$</Data><Data Name="TargetUserName">ana</Data>
            <Data>first</Data><Data>second</Data></EventData></Event></Events>"#;
        let parsed = parse_file("e.xml", xml.as_bytes(), "auto", "src", None, &mut 0).unwrap();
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
            "auto",
            "EVTX",
            None,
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
        let events = parse_file("events.json", js.as_bytes(), "auto", "src", None, &mut next)
            .unwrap()
            .events;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "4624");
        assert_eq!(events[0].actor, "bob");
        assert_eq!(events[0].ip, "10.9.8.7");
    }
}
