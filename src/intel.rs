use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{stream, StreamExt};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, net::IpAddr, path::Path, time::Duration};

const SETTINGS_FILE: &str = "intel-settings.json";
const DAMAGED_SETTINGS_FILE: &str = "intel-settings.damaged.json";
/// Verdict, summary and details, or why the lookup failed.
type Finding = Result<(String, String, Vec<String>), String>;

#[derive(Clone, Default)]
pub struct Settings {
    pub virustotal_key: String,
    pub abuseipdb_key: String,
    pub otx_key: String,
    /// Set when saved keys exist but could not be read, until new ones are saved.
    pub load_error: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct StoredSettings {
    #[serde(default)]
    virustotal_key: String,
    #[serde(default)]
    abuseipdb_key: String,
    #[serde(default)]
    otx_key: String,
}

#[derive(Deserialize, Default)]
pub struct SettingsUpdate {
    pub virustotal_key: Option<String>,
    pub abuseipdb_key: Option<String>,
    pub otx_key: Option<String>,
}

#[derive(Serialize)]
pub struct LookupResult {
    pub provider: &'static str,
    pub kind: String,
    pub indicator: String,
    pub verdict: String,
    pub summary: String,
    pub abuse_confidence: Option<u64>,
    pub details: Vec<String>,
    pub reference: &'static str,
}

/// Unreadable keys only cost the lookups, so LogLens starts without them and says why.
pub fn load(dir: &Path) -> Settings {
    read_settings(dir).unwrap_or_else(|error| Settings {
        load_error: Some(error),
        ..Settings::default()
    })
}

fn read_settings(dir: &Path) -> Result<Settings, String> {
    let path = dir.join(SETTINGS_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(e) => return Err(format!("could not read intel settings: {e}")),
    };
    let stored: StoredSettings = serde_json::from_slice(&bytes)
        .map_err(|e| format!("could not parse intel settings: {e}"))?;
    Ok(Settings {
        virustotal_key: unprotect(&stored.virustotal_key)?,
        abuseipdb_key: unprotect(&stored.abuseipdb_key)?,
        otx_key: unprotect(&stored.otx_key)?,
        load_error: None,
    })
}

pub fn save(dir: &Path, settings: &Settings) -> Result<(), String> {
    let stored = StoredSettings {
        virustotal_key: protect(&settings.virustotal_key)?,
        abuseipdb_key: protect(&settings.abuseipdb_key)?,
        otx_key: protect(&settings.otx_key)?,
    };
    let bytes = serde_json::to_vec_pretty(&stored)
        .map_err(|e| format!("could not serialize intel settings: {e}"))?;
    let path = dir.join(SETTINGS_FILE);
    if settings.load_error.is_some() && path.exists() {
        fs::copy(&path, dir.join(DAMAGED_SETTINGS_FILE))
            .map_err(|e| format!("could not back up the unreadable intel settings: {e}"))?;
    }
    crate::sync::write_atomic(&path, |writer| writer.write_all(&bytes))
        .map_err(|e| format!("could not save intel settings: {e}"))
}

pub fn public_settings(settings: &Settings) -> Value {
    json!({
        "virustotal": {"configured": !settings.virustotal_key.is_empty()},
        "abuseipdb": {"configured": !settings.abuseipdb_key.is_empty()},
        "otx": {"configured": !settings.otx_key.is_empty()},
        "error": settings.load_error
    })
}

#[cfg(windows)]
fn protect(value: &str) -> Result<String, String> {
    if value.is_empty() {
        Ok(String::new())
    } else {
        dpapi(value.as_bytes(), true).map(|encrypted| encode_hex(&encrypted))
    }
}

#[cfg(windows)]
fn unprotect(value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let bytes = decode_hex(value)?;
    String::from_utf8(dpapi(&bytes, false)?)
        .map_err(|e| format!("could not decode protected API key: {e}"))
}

#[cfg(not(windows))]
fn protect(_value: &str) -> Result<String, String> {
    Err("API key storage currently requires Windows DPAPI".into())
}

#[cfg(not(windows))]
fn unprotect(_value: &str) -> Result<String, String> {
    Err("API key storage currently requires Windows DPAPI".into())
}

#[cfg(windows)]
fn dpapi(input: &[u8], protect_data: bool) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        size: u32,
        data: *mut u8,
    }

    #[link(name = "Crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            input: *const DataBlob,
            description: *const u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const DataBlob,
            description: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut DataBlob,
        ) -> i32;
    }
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    let source = DataBlob {
        size: u32::try_from(input.len()).map_err(|_| "API key is too long")?,
        data: input.as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        size: 0,
        data: std::ptr::null_mut(),
    };
    let succeeded = unsafe {
        if protect_data {
            CryptProtectData(
                &source,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &source,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                &mut output,
            )
        }
    };
    if succeeded == 0 {
        return Err("Windows could not protect or unprotect an API key".into());
    }
    let result = unsafe { std::slice::from_raw_parts(output.data, output.size as usize).to_vec() };
    unsafe {
        LocalFree(output.data as *mut c_void);
    }
    Ok(result)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("invalid protected API key data".into());
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            match (digit(pair[0]), digit(pair[1])) {
                (Some(hi), Some(lo)) => Ok(hi << 4 | lo),
                _ => Err("invalid protected API key data".into()),
            }
        })
        .collect()
}

fn encode_path_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn supported(kind: &str, value: &str) -> bool {
    match kind {
        "ip" => value.parse::<IpAddr>().is_ok_and(is_public_ip),
        "domain" => {
            let domain = value.trim_end_matches('.');
            is_public_host(domain)
                && domain.len() <= 253
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.as_bytes()[0].is_ascii_alphanumeric()
                        && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        "url" => reqwest::Url::parse(value).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && is_public_host(url.host_str().unwrap_or_default())
                && url.username().is_empty()
                && url.password().is_none()
        }),
        "hash" => {
            matches!(value.len(), 32 | 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
        }
        _ => false,
    }
}

/// Internal names must never reach a provider: they reveal the network and return nothing useful.
/// A private domain under a public suffix (`dc01.corp.example.com`) can't be told apart here.
fn is_public_host(host: &str) -> bool {
    const INTERNAL_SUFFIXES: [&str; 13] = [
        "local",
        "localhost",
        "localdomain",
        "internal",
        "intranet",
        "lan",
        "home",
        "corp",
        "private",
        "home.arpa",
        "test",
        "invalid",
        "example",
    ];
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_public_ip(ip);
    }
    host.contains('.')
        && !INTERNAL_SUFFIXES.iter().any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|rest| rest.ends_with('.'))
        })
}

pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    // `::ffff:10.0.0.5` is the same machine as `10.0.0.5`, so it follows the IPv4 rules.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_documentation()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                || (octets[0] == 198 && matches!(octets[1], 18 | 19))
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 240)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

fn required_count(data: &Value, key: &str) -> Result<u64, String> {
    data.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("provider response omitted numeric field '{key}'"))
}

fn count_verdict(malicious: u64, suspicious: u64, total: u64) -> String {
    if malicious > 0 {
        "Malicious".into()
    } else if suspicious > 0 {
        "Suspicious".into()
    } else if total > 0 {
        "No detections".into()
    } else {
        "Unknown".into()
    }
}

fn provider_supports(provider: &str, kind: &str) -> bool {
    match provider {
        "VirusTotal" | "AlienVault OTX" => matches!(kind, "ip" | "domain" | "url" | "hash"),
        "AbuseIPDB" => kind == "ip",
        _ => false,
    }
}

fn detail_text(data: &Value, key: &str, label: &str, details: &mut Vec<String>) {
    if let Some(value) = data
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.trim().is_empty())
    {
        details.push(format!("{label}: {value}"));
    }
}

fn detail_number(data: &Value, key: &str, label: &str, details: &mut Vec<String>) {
    if let Some(value) = data.get(key).and_then(Value::as_i64) {
        details.push(format!("{label}: {value}"));
    }
}

fn detail_coordinate(data: &Value, key: &str, label: &str, details: &mut Vec<String>) {
    let value = data
        .get(key)
        .and_then(|value| {
            value
                .as_f64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .filter(|value: &f64| value.is_finite());
    if let Some(value) = value {
        details.push(format!("{label}: {value}"));
    }
}

fn detail_date(data: &Value, key: &str, label: &str, details: &mut Vec<String>) {
    if let Some(date) = data
        .get(key)
        .and_then(Value::as_i64)
        .and_then(|timestamp| chrono::DateTime::from_timestamp(timestamp, 0))
    {
        details.push(format!("{label}: {} UTC", date.format("%Y-%m-%d %H:%M")));
    }
}

fn detail_location(data: &Value, details: &mut Vec<String>) {
    for (key, label) in [
        ("state", "State"),
        ("region", "Region"),
        ("region_name", "Region"),
        ("city", "City"),
    ] {
        detail_text(data, key, label, details);
    }
    for (keys, label) in [
        (&["latitude", "lat"][..], "Latitude"),
        (&["longitude", "lon", "lng"][..], "Longitude"),
    ] {
        if let Some(key) = keys.iter().find(|key| data.get(**key).is_some()) {
            detail_coordinate(data, key, label, details);
        }
    }
}

fn detail_domain_age(data: &Value, details: &mut Vec<String>) {
    let Some(timestamp) = data.get("creation_date").and_then(Value::as_i64) else {
        return;
    };
    let Some(created) = chrono::DateTime::from_timestamp(timestamp, 0) else {
        return;
    };
    let age_days = chrono::Utc::now()
        .timestamp()
        .saturating_sub(timestamp)
        .max(0)
        / 86_400;
    let age = if age_days >= 365 {
        format!("about {} year(s) old", age_days / 365)
    } else if age_days >= 30 {
        format!("about {} month(s) old", age_days / 30)
    } else {
        format!("about {age_days} day(s) old")
    };
    details.push(format!(
        "Domain created: {} ({age})",
        created.format("%Y-%m-%d")
    ));
}

fn virus_total_details(kind: &str, attributes: &Value) -> Vec<String> {
    let mut details = Vec::new();
    match kind {
        "ip" => {
            detail_text(attributes, "country", "Country code", &mut details);
            detail_text(attributes, "continent", "Continent", &mut details);
            detail_location(attributes, &mut details);
            detail_number(attributes, "asn", "ASN", &mut details);
            detail_text(attributes, "as_owner", "Network owner", &mut details);
            detail_text(attributes, "network", "Network range", &mut details);
            detail_text(
                attributes,
                "regional_internet_registry",
                "Registry",
                &mut details,
            );
            detail_date(
                attributes,
                "last_analysis_date",
                "Last analyzed",
                &mut details,
            );
        }
        "domain" => {
            detail_domain_age(attributes, &mut details);
            detail_text(attributes, "registrar", "Registrar", &mut details);
            detail_date(
                attributes,
                "last_modification_date",
                "Last record update",
                &mut details,
            );
            detail_date(
                attributes,
                "last_analysis_date",
                "Last analyzed",
                &mut details,
            );
            if let Some(categories) = attributes.get("categories").and_then(Value::as_object) {
                let values: Vec<&str> = categories
                    .values()
                    .filter_map(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .take(4)
                    .collect();
                if !values.is_empty() {
                    details.push(format!("Categories: {}", values.join(", ")));
                }
            }
            if let Some(records) = attributes.get("last_dns_records").and_then(Value::as_array) {
                for record in records.iter().take(4) {
                    let record_type = record.get("type").and_then(Value::as_str).unwrap_or("DNS");
                    if let Some(value) = record.get("value").and_then(Value::as_str) {
                        details.push(format!("DNS {record_type}: {value}"));
                    }
                }
            }
        }
        "url" => {
            detail_text(attributes, "title", "Page title", &mut details);
            detail_text(attributes, "last_final_url", "Final URL", &mut details);
            detail_number(
                attributes,
                "last_http_response_code",
                "Last HTTP status",
                &mut details,
            );
            detail_date(
                attributes,
                "first_submission_date",
                "First submitted",
                &mut details,
            );
            detail_date(
                attributes,
                "last_analysis_date",
                "Last analyzed",
                &mut details,
            );
        }
        "hash" => {
            detail_text(attributes, "meaningful_name", "File name", &mut details);
            detail_text(attributes, "type_description", "File type", &mut details);
            detail_number(attributes, "size", "File size (bytes)", &mut details);
            detail_date(
                attributes,
                "first_submission_date",
                "First submitted",
                &mut details,
            );
            detail_date(
                attributes,
                "last_analysis_date",
                "Last analyzed",
                &mut details,
            );
        }
        _ => {}
    }
    details
}

struct ProviderError {
    status: Option<StatusCode>,
    message: String,
}

impl From<ProviderError> for String {
    fn from(error: ProviderError) -> Self {
        match error.status {
            Some(status) => format!("HTTP {status}: {}", error.message),
            None => error.message,
        }
    }
}

/// "No record" and "too many lookups" are answers an analyst acts on, not failures.
fn finding_from_error(provider: &str, error: ProviderError) -> Finding {
    match error.status {
        Some(StatusCode::NOT_FOUND) => Ok((
            "Unknown".into(),
            format!("{provider} has no record of this indicator"),
            Vec::new(),
        )),
        Some(StatusCode::TOO_MANY_REQUESTS) => Ok((
            "Rate limited".into(),
            format!(
                "Not checked: your {provider} key reached its lookup limit. \
                 Run enrichment for this indicator again later."
            ),
            Vec::new(),
        )),
        _ => Err(error.into()),
    }
}

async fn request_json(request: reqwest::RequestBuilder) -> Result<Value, ProviderError> {
    let failed = |status, message| ProviderError { status, message };
    let response = request
        .send()
        .await
        .map_err(|e| failed(None, format!("request failed: {e}")))?;
    let status = response.status();
    let body = response.json::<Value>().await;
    if !status.is_success() {
        let body = body.unwrap_or_default();
        let message = body
            .pointer("/errors/0/detail")
            .or_else(|| body.pointer("/error/message"))
            .or_else(|| body.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("provider rejected the request");
        return Err(failed(Some(status), message.into()));
    }
    body.map_err(|e| failed(None, format!("invalid provider response: {e}")))
}

async fn virustotal(client: &Client, key: &str, kind: &str, value: &str) -> Finding {
    let category = match kind {
        "ip" => "ip_addresses",
        "domain" => "domains",
        "hash" => "files",
        "url" => "urls",
        _ => return Err("VirusTotal supports IPs, domains, URLs, and file hashes".into()),
    };
    let id = if kind == "url" {
        URL_SAFE_NO_PAD.encode(value)
    } else {
        encode_path_segment(value)
    };
    let url = format!("https://www.virustotal.com/api/v3/{category}/{id}");
    let body = match request_json(client.get(url).header("x-apikey", key)).await {
        Ok(body) => body,
        Err(error) => return finding_from_error("VirusTotal", error),
    };
    let attributes = body
        .pointer("/data/attributes")
        .ok_or("provider response omitted attributes")?;
    let stats = attributes
        .get("last_analysis_stats")
        .ok_or("provider response omitted analysis statistics")?;
    let malicious = required_count(stats, "malicious")?;
    let suspicious = required_count(stats, "suspicious")?;
    let total = malicious
        + suspicious
        + required_count(stats, "harmless")?
        + required_count(stats, "undetected")?;
    Ok((
        count_verdict(malicious, suspicious, total),
        format!("{malicious} malicious, {suspicious} suspicious of {total} engines"),
        virus_total_details(kind, attributes),
    ))
}

async fn abuseipdb(client: &Client, key: &str, kind: &str, value: &str) -> Finding {
    if kind != "ip" {
        return Ok((
            "Unsupported".into(),
            "AbuseIPDB supports public IP addresses only".into(),
            Vec::new(),
        ));
    }
    let request = client
        .get("https://api.abuseipdb.com/api/v2/check")
        .query(&[("ipAddress", value), ("maxAgeInDays", "90")])
        .header("Key", key)
        .header("Accept", "application/json");
    let body = match request_json(request).await {
        Ok(body) => body,
        Err(error) => return finding_from_error("AbuseIPDB", error),
    };
    let data = body.get("data").ok_or("provider response omitted data")?;
    let score = required_count(data, "abuseConfidenceScore")?;
    let reports = required_count(data, "totalReports")?;
    let verdict = if score >= 75 {
        "Malicious"
    } else if score > 0 {
        "Suspicious"
    } else {
        "No detections"
    };
    let mut details = Vec::new();
    detail_text(data, "countryName", "Country", &mut details);
    if details.is_empty() {
        detail_text(data, "countryCode", "Country code", &mut details);
    }
    detail_location(data, &mut details);
    detail_text(data, "isp", "ISP / network owner", &mut details);
    detail_text(data, "usageType", "Network use", &mut details);
    detail_text(data, "domain", "Associated domain", &mut details);
    detail_number(data, "numDistinctUsers", "Distinct reporters", &mut details);
    if let Some(last_report) = data.get("lastReportedAt").and_then(Value::as_str) {
        details.push(format!("Last reported: {last_report}"));
    }
    if let Some(is_tor) = data.get("isTor").and_then(Value::as_bool) {
        details.push(format!(
            "Tor exit node: {}",
            if is_tor { "yes" } else { "no" }
        ));
    }
    Ok((
        verdict.into(),
        format!("Abuse confidence {score}%; {reports} report(s) in the past 90 days"),
        details,
    ))
}

async fn otx(client: &Client, key: &str, kind: &str, value: &str) -> Finding {
    let indicator_type = match kind {
        "ip" if value.contains(':') => "IPv6",
        "ip" => "IPv4",
        "domain" => "domain",
        "url" => "url",
        "hash" => "file",
        _ => return Err("OTX supports IPs, domains, URLs, and file hashes".into()),
    };
    let url = format!(
        "https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{}/general",
        encode_path_segment(value)
    );
    let body = match request_json(client.get(url).header("X-OTX-API-KEY", key)).await {
        Ok(body) => body,
        Err(error) => return finding_from_error("AlienVault OTX", error),
    };
    let pulse_info = &body["pulse_info"];
    let pulses = required_count(pulse_info, "count")?;
    let mut details = Vec::new();
    detail_text(&body["geo"], "country_name", "Country", &mut details);
    detail_text(&body["geo"], "country_code", "Country code", &mut details);
    detail_location(&body["geo"], &mut details);
    if let Some(items) = pulse_info.get("pulses").and_then(Value::as_array) {
        for pulse in items.iter().take(3) {
            if let Some(name) = pulse.get("name").and_then(Value::as_str) {
                let author = pulse
                    .get("author_name")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty());
                details.push(match author {
                    Some(author) => format!("Pulse: {name} (by {author})"),
                    None => format!("Pulse: {name}"),
                });
            }
        }
    }
    Ok((
        if pulses > 0 {
            "Listed in OTX"
        } else {
            "No OTX pulses found"
        }
        .into(),
        format!("{pulses} pulse(s) reference this indicator"),
        details,
    ))
}

pub async fn check(settings: &Settings, indicators: &[(String, String)]) -> Vec<LookupResult> {
    let client = match Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            return indicators
                .iter()
                .map(|(kind, value)| LookupResult {
                    provider: "Threat intel",
                    kind: kind.clone(),
                    indicator: value.clone(),
                    verdict: "Error".into(),
                    summary: format!("could not create HTTP client: {e}"),
                    abuse_confidence: None,
                    details: Vec::new(),
                    reference: "",
                })
                .collect();
        }
    };
    let mut checks = Vec::with_capacity(indicators.len());
    for (kind, value) in indicators {
        let client = client.clone();
        let kind = kind.clone();
        let value = value.clone();
        let vt_key = settings.virustotal_key.clone();
        let abuse_key = settings.abuseipdb_key.clone();
        let otx_key = settings.otx_key.clone();
        checks.push(async move {
            if !supported(&kind, &value) {
                return vec![LookupResult {
                    provider: "Threat intel",
                    kind: kind.clone(),
                    indicator: value.clone(),
                    verdict: "Skipped".into(),
                    summary: if kind == "ip" {
                        "IP must be a valid public IPv4 or IPv6 address".into()
                    } else if matches!(kind.as_str(), "domain" | "url") {
                        "Not sent: internal or invalid address".into()
                    } else {
                        format!("unsupported or invalid indicator type: {kind}")
                    },
                    abuse_confidence: None,
                    details: Vec::new(),
                    reference: "",
                }];
            }

            let virus_total = async {
                if vt_key.is_empty() || !provider_supports("VirusTotal", &kind) {
                    None
                } else {
                    Some(virustotal(&client, &vt_key, &kind, &value).await)
                }
            };
            let abuse_ipdb = async {
                if abuse_key.is_empty() || !provider_supports("AbuseIPDB", &kind) {
                    None
                } else {
                    Some(abuseipdb(&client, &abuse_key, &kind, &value).await)
                }
            };
            let alienvault = async {
                if otx_key.is_empty() || !provider_supports("AlienVault OTX", &kind) {
                    None
                } else {
                    Some(otx(&client, &otx_key, &kind, &value).await)
                }
            };
            let (vt, abuse, otx) = tokio::join!(virus_total, abuse_ipdb, alienvault);
            let mut results = Vec::new();
            if let Some(result) = vt {
                add_result(
                    &mut results,
                    "VirusTotal",
                    "https://www.virustotal.com/gui/home/search",
                    &kind,
                    &value,
                    result,
                );
            }
            if let Some(result) = abuse {
                add_result(
                    &mut results,
                    "AbuseIPDB",
                    "https://www.abuseipdb.com/",
                    &kind,
                    &value,
                    result,
                );
            }
            if let Some(result) = otx {
                add_result(
                    &mut results,
                    "AlienVault OTX",
                    "https://otx.alienvault.com/",
                    &kind,
                    &value,
                    result,
                );
            }
            results
        });
    }
    stream::iter(checks)
        .buffer_unordered(5)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .flatten()
        .collect()
}

fn add_result(
    results: &mut Vec<LookupResult>,
    provider: &'static str,
    reference: &'static str,
    kind: &str,
    value: &str,
    result: Finding,
) {
    let (verdict, summary, details) = match result {
        Ok((verdict, summary, details)) => (verdict, summary, details),
        Err(error) => ("Error".into(), error, Vec::new()),
    };
    let abuse_confidence = if provider == "AbuseIPDB" {
        summary
            .strip_prefix("Abuse confidence ")
            .and_then(|value| value.split_once('%'))
            .and_then(|(score, _)| score.parse().ok())
    } else {
        None
    };
    results.push(LookupResult {
        provider,
        kind: kind.into(),
        indicator: value.into(),
        verdict,
        summary,
        abuse_confidence,
        details,
        reference,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abuse_confidence_is_returned_as_a_structured_field() {
        let mut results = Vec::new();
        add_result(
            &mut results,
            "AbuseIPDB",
            "",
            "ip",
            "203.0.113.1",
            Ok((
                "Suspicious".into(),
                "Abuse confidence 42%; 3 report(s) in the past 90 days".into(),
                Vec::new(),
            )),
        );
        assert_eq!(results[0].abuse_confidence, Some(42));
    }

    #[test]
    fn location_details_keep_provider_coordinates_when_available() {
        let mut details = Vec::new();
        detail_location(
            &json!({"city": "Example City", "latitude": 12.5, "longitude": "-41.25"}),
            &mut details,
        );
        assert!(details.iter().any(|detail| detail == "City: Example City"));
        assert!(details.iter().any(|detail| detail == "Latitude: 12.5"));
        assert!(details.iter().any(|detail| detail == "Longitude: -41.25"));
    }

    #[tokio::test]
    async fn missing_records_and_rate_limits_are_not_errors() {
        async fn lookup(status: u16, body: &'static str) -> Finding {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = axum::Router::new().fallback(move || async move {
                (axum::http::StatusCode::from_u16(status).unwrap(), body)
            });
            tokio::spawn(async move { axum::serve(listener, router).await });
            let client = Client::builder().no_proxy().build().unwrap();
            match request_json(client.get(format!("http://{address}/"))).await {
                Ok(_) => panic!("status {status} should not succeed"),
                Err(error) => finding_from_error("VirusTotal", error),
            }
        }
        let missing = lookup(
            404,
            r#"{"error":{"code":"NotFoundError","message":"none"}}"#,
        )
        .await;
        assert_eq!(missing.unwrap().0, "Unknown");
        assert_eq!(lookup(429, "slow down").await.unwrap().0, "Rate limited");
        let denied = lookup(401, r#"{"error":{"message":"Wrong API key"}}"#).await;
        assert_eq!(denied.unwrap_err(), "HTTP 401 Unauthorized: Wrong API key");
        let denied = lookup(422, r#"{"errors":[{"detail":"Bad address"}]}"#).await;
        assert!(denied.unwrap_err().ends_with("Bad address"));
    }

    #[test]
    fn unreadable_saved_keys_do_not_stop_startup() {
        let dir = std::env::temp_dir().join(format!("loglens-intel-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir).load_error.is_none());
        fs::write(dir.join(SETTINGS_FILE), b"{\"virustotal_key\": \"ab").unwrap();
        let settings = load(&dir);
        assert!(settings.virustotal_key.is_empty());
        assert!(public_settings(&settings)["error"].is_string());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn encodes_path_segments() {
        assert_eq!(encode_path_segment("a/b c"), "a%2Fb%20c");
    }

    #[test]
    fn verdicts_distinguish_zero_engines_from_clean() {
        assert_eq!(count_verdict(1, 0, 20), "Malicious");
        assert_eq!(count_verdict(0, 1, 20), "Suspicious");
        assert_eq!(count_verdict(0, 0, 20), "No detections");
        assert_eq!(count_verdict(0, 0, 0), "Unknown");
    }

    #[test]
    fn provider_capabilities_only_send_abuseipdb_ips() {
        assert!(provider_supports("VirusTotal", "ip"));
        assert!(provider_supports("VirusTotal", "url"));
        assert!(provider_supports("AlienVault OTX", "hash"));
        assert!(provider_supports("AbuseIPDB", "ip"));
        assert!(!provider_supports("AbuseIPDB", "domain"));
        assert!(!provider_supports("AbuseIPDB", "url"));
        assert!(!provider_supports("AbuseIPDB", "hash"));
        assert!(!provider_supports("AbuseIPDB", "user"));
    }

    #[test]
    fn virus_total_ip_details_include_network_context() {
        let details = virus_total_details(
            "ip",
            &json!({
                "country": "US",
                "asn": 64500,
                "as_owner": "Example Network",
                "network": "192.0.2.0/24"
            }),
        );
        assert!(details.iter().any(|item| item == "Country code: US"));
        assert!(details.iter().any(|item| item == "ASN: 64500"));
        assert!(details
            .iter()
            .any(|item| item == "Network owner: Example Network"));
    }

    #[test]
    fn virus_total_domain_details_include_registration_context() {
        let details = virus_total_details(
            "domain",
            &json!({
                "creation_date": 1_577_836_800,
                "registrar": "Example Registrar",
                "last_modification_date": 1_609_459_200
            }),
        );
        assert!(details
            .iter()
            .any(|item| item.starts_with("Domain created: 2020-01-01")));
        assert!(details
            .iter()
            .any(|item| item == "Registrar: Example Registrar"));
        assert!(details
            .iter()
            .any(|item| item.starts_with("Last record update:")));
    }

    #[test]
    fn skips_non_public_ips() {
        assert!(!supported("ip", "127.0.0.1"));
        assert!(!supported("ip", "10.0.0.1"));
        assert!(!supported("ip", "not-an-ip"));
        assert!(supported("ip", "8.8.8.8"));
    }

    #[test]
    fn ipv4_mapped_addresses_follow_the_ipv4_rules() {
        assert!(!supported("ip", "::ffff:192.168.1.10"));
        assert!(!supported("ip", "::ffff:10.0.0.5"));
        assert!(supported("ip", "::ffff:8.8.8.8"));
        assert!(!supported("ip", "198.51.100.7"));
        assert!(supported("ip", "198.51.44.7"));
    }

    #[test]
    fn internal_names_and_urls_are_never_sent() {
        for name in [
            "fileserver01",
            "dc01.corp.local",
            "Intranet.LOCAL.",
            "nas.home.arpa",
            "10.0.0.5",
        ] {
            assert!(!supported("domain", name), "{name}");
        }
        for url in [
            "http://10.0.0.5/admin",
            "http://[::1]/",
            "http://[::ffff:10.0.0.5]/",
            "http://0x0a000005/",
            "http://fileserver01/share",
            "https://wiki.corp.local/page",
        ] {
            assert!(!supported("url", url), "{url}");
        }
        assert!(supported("domain", "notlocal.com"));
        assert!(supported("url", "http://8.8.8.8/a"));
        assert!(supported("url", "http://[2606:4700:4700::1111]/"));
    }

    #[test]
    fn validates_domains_and_urls() {
        assert!(supported("domain", "example.com"));
        assert!(!supported("domain", "internal domain"));
        assert!(supported("url", "https://example.com/a"));
        assert!(!supported("url", "https://user:pass@example.com/"));
        assert!(!supported("url", "file:///etc/passwd"));
    }

    #[cfg(windows)]
    #[test]
    fn protects_api_keys_with_dpapi() {
        let secret = "test-api-key-123";
        let protected = protect(secret).unwrap();
        assert_ne!(protected, secret);
        assert_eq!(unprotect(&protected).unwrap(), secret);
    }
}
