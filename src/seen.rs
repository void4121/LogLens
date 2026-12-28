//! One way to look at an event, whatever product wrote it: which product that was, its columns under the names that
//! rules use, whether it is a sign-in, and what it can be linked by. Findings and Trace back are built on this.
use crate::{parse::Event, times};
use rsigma_eval::event::{Event as RuleEvent, EventValue};
use std::{borrow::Cow, collections::HashMap};

/// A product whose logs can be told apart. `confirmed` says whether the names of its columns come from the vendor's
/// public pages. The others are from general knowledge, so their rules may miss events (docs/log-formats.md).
pub struct Product {
    pub id: &'static str,
    pub label: &'static str,
    pub confirmed: bool,
}
const fn product(id: &'static str, label: &'static str, confirmed: bool) -> Product {
    Product {
        id,
        label,
        confirmed,
    }
}
static PRODUCTS: &[Product] = &[
    product("login", "Google user log", true),
    product("token", "Google OAuth log", true),
    product("gmail", "Google Gmail log", true),
    product("drive", "Google Drive log", true),
    product("admin", "Google Admin log", true),
    product("saml", "Google SAML log", true),
    product("groups", "Google Groups log", true),
    product("calendar", "Google Calendar log", true),
    product("chat", "Google Chat log", true),
    product("meet", "Google Meet log", true),
    product("rules", "Google Rules log", true),
    product("devices", "Google Devices log", true),
    product("user-accounts", "Google user accounts log", true),
    product("purview", "Microsoft Purview", true),
    product("entra-id", "Microsoft Entra ID", true),
    product("entra-csv", "Microsoft Entra ID, CSV", false),
    product("defender", "Microsoft Defender hunting", true),
    product("defender-incidents", "Microsoft Defender incidents", false),
    product("windows-evtx", "Windows event log", true),
    product("duo", "Cisco Duo", true),
    product("cloudtrail", "AWS CloudTrail", true),
    product("cloudtrail-csv", "AWS CloudTrail, CSV", false),
    product("proofpoint", "Proofpoint TAP", true),
    product("checkpoint-harmony", "Check Point Harmony", true),
    product("crowdstrike", "CrowdStrike events", true),
    product("crowdstrike-detections", "CrowdStrike detections", false),
    product("okta", "Okta", false),
    product("sentinelone", "SentinelOne", false),
    product("fortinet", "Fortinet", false),
    product("paloalto", "Palo Alto Networks", false),
    product("cisco-firewall", "Cisco Secure Firewall", false),
    product("stellar", "Stellar Cyber", false),
    product("splunk", "Splunk export", false),
    product("web", "Web server log", true),
];
/// A log that LogLens doesn't know.
static UNKNOWN: Product = product("unknown", "Unknown log", false);

pub fn products() -> &'static [Product] {
    PRODUCTS
}

pub fn find_product(id: &str) -> &'static Product {
    PRODUCTS
        .iter()
        .find(|product| product.id == id)
        .unwrap_or(&UNKNOWN)
}

/// A column name without capitals, spaces and signs, so "Event ID", "event_id" and "EventID" are the same. Places in
/// a list are left out: "target[0].name" becomes "target.name".
pub fn plain_name(name: &str) -> String {
    let mut plain = String::with_capacity(name.len());
    let mut inside = false;
    for c in name.chars() {
        match c {
            '[' => inside = true,
            ']' => inside = false,
            _ if inside => {}
            '.' => plain.push('.'),
            _ if c.is_alphanumeric() => plain.extend(c.to_lowercase()),
            _ => {}
        }
    }
    plain
}

/// Remembers plain names, because the same few columns repeat on every event.
#[derive(Default)]
pub struct Names(HashMap<String, std::sync::Arc<str>>);
impl Names {
    pub fn plain(&mut self, name: &str) -> std::sync::Arc<str> {
        if let Some(known) = self.0.get(name) {
            return known.clone();
        }
        let plain: std::sync::Arc<str> = plain_name(name).into();
        self.0.insert(name.into(), plain.clone());
        plain
    }
}

/// What the products call the fields that Sigma rules name after Windows events. Tried in order.
const ALIASES: &[(&str, &[&str])] = &[
    (
        "commandline",
        &[
            "processcommandline",
            "cmdline",
            "src.process.cmdline",
            "tgt.process.cmdline",
        ],
    ),
    (
        "image",
        &[
            "newprocessname",
            "imagefilename",
            "src.process.name",
            "processname",
            "filename",
        ],
    ),
    (
        "parentimage",
        &[
            "parentprocessname",
            "parentbasefilename",
            "initiatingprocessfilename",
            "src.process.parent.name",
        ],
    ),
    (
        "parentcommandline",
        &["initiatingprocesscommandline", "src.process.parent.cmdline"],
    ),
    ("targetfilename", &["folderpath", "tgt.file.path"]),
    ("targetobject", &["registrykey"]),
    (
        "destinationip",
        &["remoteip", "remoteaddressip4", "dst.ip.address"],
    ),
    ("destinationhostname", &["remoteurl", "domainname"]),
    ("queryname", &["domainname"]),
    ("computer", &["computername", "devicename", "endpoint.name"]),
    ("hashes", &["sha256", "sha256hashdata", "md5"]),
    ("useragent", &["client.useragent.rawuseragent", "browser"]),
    // Public rules for Microsoft 365 use the names of its older alert feed.
    ("eventsource", &["workload"]),
    ("eventname", &["operation"]),
    ("resulttype", &["status.errorcode", "signinerrorcode"]),
    ("resultdescription", &["status.failurereason"]),
    ("properties.message", &["activitydisplayname"]),
    ("operationname", &["activitydisplayname"]),
];
/// These hold a program's path in Sigma rules, which look for a backslash before its name.
const PATHS: &[&str] = &["image", "parentimage"];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SignIn {
    Success,
    Failure,
    /// The password was right, but the second step was refused or not answered.
    SecondStep,
}
impl SignIn {
    fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::SecondStep => "second step refused",
        }
    }
}

/// An event with its columns under plain names.
pub struct View<'a> {
    pub event: &'a Event,
    columns: Vec<(std::sync::Arc<str>, &'a str)>,
    pub product: &'static Product,
    /// The account that did it. Cases imported before LogLens read Okta's account column still hold it as a column.
    pub actor: &'a str,
    pub sign_in: Option<SignIn>,
}

impl<'a> View<'a> {
    pub fn new(event: &'a Event, names: &mut Names) -> Self {
        let columns = event
            .fields
            .iter()
            .filter(|(name, value)| {
                !matches!(value.trim(), "" | "-") && !name.starts_with(times::OWN_FIELDS)
            })
            .map(|(name, value)| (names.plain(name), value.as_str()))
            .collect();
        let mut view = Self {
            event,
            columns,
            product: &UNKNOWN,
            actor: &event.actor,
            sign_in: None,
        };
        if view.actor.is_empty() {
            view.actor = view.exact("actor.alternateid").unwrap_or_default();
        }
        view.product = view.recognise();
        view.sign_in = view.read_sign_in();
        view
    }

    pub fn columns(&self) -> impl Iterator<Item = (&str, &'a str)> {
        self.columns.iter().map(|(name, value)| (&**name, *value))
    }

    /// The value of a column with exactly this plain name.
    pub fn exact(&self, name: &str) -> Option<&'a str> {
        self.columns
            .iter()
            .find(|(column, _)| &**column == name)
            .map(|(_, value)| *value)
    }

    /// The values of a column. Without one of that name, the last part of a longer name counts too, because imports
    /// write what was nested as "EventData.CommandLine".
    fn named(&self, name: &str) -> Vec<&'a str> {
        let ends = |column: &str| {
            column
                .strip_suffix(name)
                .is_some_and(|before| before.ends_with('.'))
        };
        let exact: Vec<_> = self
            .columns
            .iter()
            .filter(|(column, _)| &**column == name)
            .map(|(_, value)| *value)
            .collect();
        if !exact.is_empty() {
            return exact;
        }
        self.columns
            .iter()
            .filter(|(column, _)| ends(column))
            .map(|(_, value)| *value)
            .collect()
    }

    /// The values of a field that a rule names.
    pub fn values(&self, field: &str) -> Vec<Cow<'a, str>> {
        let common = match field {
            "LogLens.actor" => Some(self.actor),
            "LogLens.event" => Some(self.event.event.as_str()),
            "LogLens.ip" => Some(self.event.ip.as_str()),
            "LogLens.detail" => Some(self.event.summary.as_str()),
            "LogLens.signin" => self.sign_in.map(SignIn::name),
            _ => None,
        };
        if let Some(value) = common.or(field.starts_with("LogLens.").then_some("")) {
            return (!value.is_empty())
                .then_some(Cow::Borrowed(value))
                .into_iter()
                .collect();
        }
        let name = plain_name(field);
        let mut found = self.named(&name);
        if found.is_empty() {
            if let Some((_, others)) = ALIASES.iter().find(|(known, _)| *known == name) {
                found = others
                    .iter()
                    .map(|other| self.named(other))
                    .find(|values| !values.is_empty())
                    .unwrap_or_default();
            }
        }
        let path = PATHS.contains(&name.as_str());
        found
            .into_iter()
            .map(|value| match path && !value.contains(['\\', '/']) {
                true => Cow::Owned(format!("\\{value}")),
                false => Cow::Borrowed(value),
            })
            .collect()
    }

    pub fn has(&self, field: &str) -> bool {
        !self.values(field).is_empty()
    }

    pub fn zone_unknown(&self) -> bool {
        self.event
            .fields
            .get(times::ZONE_FIELD)
            .is_some_and(|label| label == times::UNKNOWN_LABEL)
    }

    pub fn is_download(&self) -> bool {
        let event = self.event.event.to_lowercase();
        event.contains("download") || self.product.id == "cloudtrail" && event == "getobject"
    }

    /// The import decides the log type. Products it has no type for are told apart here, by columns only they write.
    fn recognise(&self) -> &'static Product {
        let has = |name: &str| self.columns.iter().any(|(column, _)| &**column == name);
        let log_type = &*self.event.log_type;
        if has("compositeid") && has("tactic") {
            return find_product("crowdstrike-detections");
        }
        if has("incidentname") && has("incidentid") {
            return find_product("defender-incidents");
        }
        let known = find_product(log_type);
        // The import names some logs by a word in the file name, which can belong to another product.
        let google = matches!(log_type, "login" | "admin" | "token" | "devices" | "rules");
        if known.id != "unknown" && !(google && !has("event") && !has("eventname")) {
            return known;
        }
        find_product(
            if has("signinerrorcode") || has("correlationid") && has("activity") {
                "entra-csv"
            } else if has("eventsource") && has("eventname") && has("awsregion") {
                "cloudtrail-csv"
            } else if has("eventtype") && (has("outcome.result") || has("displaymessage")) {
                "okta"
            } else if has("threatinfo.threatname")
                || has("src.process.cmdline")
                || has("agentdetectioninfo.agentipv4")
            {
                "sentinelone"
            } else if has("logid") && has("type") && (has("subtype") || has("tz") || has("devid")) {
                "fortinet"
            } else if has("threatcontenttype") {
                "paloalto"
            } else if has("accesscontrolrule")
                || has("initiatorip")
                || self.text_has("%ftd-")
                || self.text_has("%asa-")
            {
                "cisco-firewall"
            } else if has("xdrevent.displayname") || has("srcipusername") || has("eventscore") {
                "stellar"
            } else if has("raw") && (has("sourcetype") || has("time")) {
                "splunk"
            } else if self.is_web_request() {
                "web"
            } else {
                return known;
            },
        )
    }

    fn message(&self) -> &'a str {
        self.exact("message").or(self.exact("raw")).unwrap_or("")
    }
    fn text_has(&self, part: &str) -> bool {
        let message = self.message();
        !message.is_empty() && message.to_lowercase().contains(part)
    }
    fn is_web_request(&self) -> bool {
        let message = self.message();
        ["\"GET /", "\"POST /", "\"HEAD /", "\"PUT /"]
            .iter()
            .any(|verb| message.contains(verb))
    }

    fn read_sign_in(&self) -> Option<SignIn> {
        use SignIn::*;
        let exact = |name: &str| self.exact(name).unwrap_or("").trim().to_lowercase();
        let ending = |name: &str| self.named(name).first().map_or("", |value| value.trim());
        match self.product.id {
            "windows-evtx" => {
                let person = !self.actor.ends_with('$')
                    && !matches!(
                        self.actor.to_uppercase().as_str(),
                        "" | "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE" | "ANONYMOUS LOGON"
                    );
                match ["eventid", "id"]
                    .iter()
                    .map(|name| ending(name))
                    .find(|id| !id.is_empty())?
                {
                    // Services and unlocked screens also log 4624, but nobody signed in from elsewhere.
                    "4624"
                        if person && matches!(ending("logontype"), "" | "2" | "3" | "8" | "10") =>
                    {
                        Some(Success)
                    }
                    "4625" | "4771" if person => Some(Failure),
                    "4776" if person && !matches!(ending("status"), "" | "0x0") => Some(Failure),
                    _ => None,
                }
            }
            "entra-id" | "entra-csv" => {
                let code = self.values("ResultType");
                match code.first()?.trim() {
                    "0" => Some(Success),
                    "50126" | "50053" | "50055" | "50056" | "50034" => Some(Failure),
                    "500121" => Some(SecondStep),
                    // Other codes often mean that one more step was needed.
                    _ => None,
                }
            }
            "duo" => match exact("result").as_str() {
                "success" => Some(Success),
                "fraud" => Some(SecondStep),
                "denied" | "failure" if exact("factor").contains("push") => Some(SecondStep),
                "denied" | "failure" => Some(Failure),
                _ => None,
            },
            "cloudtrail" | "cloudtrail-csv" => {
                if self.event.event != "ConsoleLogin" {
                    return None;
                }
                match exact("responseelements.consolelogin").as_str() {
                    "success" => Some(Success),
                    "failure" => Some(Failure),
                    _ => None,
                }
            }
            "okta" => {
                let kind = exact("eventtype");
                if kind != "user.session.start" && !kind.starts_with("user.authentication") {
                    return None;
                }
                match exact("outcome.result").as_str() {
                    "success" | "allow" => Some(Success),
                    _ if kind.ends_with("mfa") => Some(SecondStep),
                    "failure" | "deny" => Some(Failure),
                    _ => None,
                }
            }
            "crowdstrike" => match self.event.event.as_str() {
                "UserLogon" => Some(Success),
                "UserLogonFailed" | "UserLogonFailed2" => Some(Failure),
                _ => None,
            },
            // These name sign-in pages and login scripts without anyone signing in.
            "gmail"
            | "drive"
            | "admin"
            | "token"
            | "proofpoint"
            | "checkpoint-harmony"
            | "web"
            | "sentinelone"
            | "paloalto"
            | "cisco-firewall"
            | "crowdstrike-detections"
            | "defender-incidents" => None,
            _ => self.sign_in_words(),
        }
    }

    /// Reads a sign-in from the words of the event, for products without a rule of their own.
    fn sign_in_words(&self) -> Option<SignIn> {
        const SIGN_IN: &[&str] = &[
            "login",
            "log in",
            "logon",
            "logged in",
            "logged on",
            "loggedin",
            "signin",
            "sign in",
            "signed in",
            "authentication",
            "authenticated",
            "vpn connected",
            "tunnel up",
            "failed password",
            "accepted password",
            "accepted publickey",
            "accepted keyboard",
            "invalid user",
        ];
        /// About accounts and settings, or the end of a visit.
        const OTHER: &[&str] = &[
            "logout",
            "log out",
            "logoff",
            "sign out",
            "policy",
            "method",
            "changed",
            "registered",
            "reset",
            "delete",
            "creat",
            "update",
            "challenge",
            "login profile",
            "loginprofile",
        ];
        const FAILED: &[&str] = &[
            "fail",
            "denied",
            "deny",
            "invalid",
            "incorrect",
            "refused",
            "reject",
            "unsuccessful",
            "blocked",
            "error",
        ];
        const WORKED: &[&str] = &[
            "success",
            "succeed",
            "accepted",
            "allow",
            "granted",
            "loggedin",
            "logged in",
            "logged on",
            "signed in",
            "vpn connected",
            "tunnel up",
            "authenticated",
            "ok",
        ];
        let words = |text: &str| {
            let text = text.to_lowercase();
            text.replace(['_', '-', '.'], " ")
        };
        let has = |text: &str, list: &[&str]| list.iter().any(|word| text.contains(word));
        let mut text = words(&self.event.event);
        if text.len() > 300 {
            return None;
        }
        if !has(&text, SIGN_IN) {
            // Splunk and similar exports name the event in another column.
            text = ["signature", "logdesc", "msg", "message"]
                .iter()
                .filter_map(|name| self.exact(name))
                .filter(|value| value.len() <= 300)
                .map(words)
                .find(|value| has(value, SIGN_IN))?;
        }
        if has(&text, OTHER) {
            return None;
        }
        let outcome: String = [
            "result",
            "outcome",
            "status",
            "action",
            "outcome.result",
            "issuccess",
        ]
        .iter()
        .filter_map(|name| self.exact(name))
        .filter(|value| value.len() <= 60)
        .map(|value| words(value) + " ")
        .collect();
        for text in [&text, &outcome] {
            if has(text, FAILED) {
                return Some(SignIn::Failure);
            }
            if has(text, WORKED) {
                return Some(SignIn::Success);
            }
        }
        None
    }
}

impl RuleEvent for View<'_> {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        let mut values = self.values(path);
        match values.len() {
            0 => None,
            1 => values.pop().map(EventValue::Str),
            _ => Some(EventValue::Array(
                values.into_iter().map(EventValue::Str).collect(),
            )),
        }
    }
    fn any_string_value(&self, matches: &dyn Fn(&str) -> bool) -> bool {
        self.columns.iter().any(|(_, value)| matches(value))
    }
    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.columns
            .iter()
            .map(|(_, value)| Cow::Borrowed(*value))
            .collect()
    }
    fn to_json(&self) -> serde_json::Value {
        self.columns
            .iter()
            .map(|(name, value)| (name.to_string(), serde_json::Value::from(*value)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

/// What two events can have in common.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum LinkKind {
    User,
    Ip,
    Message,
    Domain,
    Url,
    Hash,
    App,
    Host,
    Sender,
}

/// Columns that hold something to link by, by the last part of their plain name.
const LINK_COLUMNS: &[(LinkKind, &[&str])] = &[
    (
        LinkKind::User,
        &[
            "affecteduser",
            "recipient",
            "recipientemailaddress",
            "toenvelope",
            "targetusername",
            "targetuser",
            "accountupn",
            "initiatingprocessaccountupn",
            "mailboxownerupn",
            "owner",
            "userprincipalname",
            "username",
            "target1userprincipalname",
            "sourceuser",
            "lastloggedinusername",
        ],
    ),
    (
        LinkKind::Message,
        &["messageid", "internetmessageid", "networkmessageid"],
    ),
    (
        LinkKind::Domain,
        &[
            "linkdomain",
            "urldomain",
            "domainname",
            "destinationhostname",
            "targetdomain",
        ],
    ),
    (
        LinkKind::Url,
        &[
            "targetlinkurl",
            "url",
            "remoteurl",
            "threaturl",
            "clickedurl",
        ],
    ),
    (
        LinkKind::Hash,
        &[
            "sha256",
            "sha1",
            "md5",
            "sha256hashdata",
            "attachmenthash",
            "targetattachmenthash",
            "filehash",
            "hash",
        ],
    ),
    (
        LinkKind::App,
        &[
            "applicationid",
            "appid",
            "clientid",
            "oauthclientid",
            "actoroauthclientid",
        ],
    ),
    (
        LinkKind::Host,
        &[
            "computer",
            "computername",
            "devicename",
            "endpoint.name",
            "hostname",
            "agentcomputername",
        ],
    ),
    (
        LinkKind::Sender,
        &[
            "fromenvelope",
            "fromheaderaddress",
            "senderfromaddress",
            "sender",
            "senderaddress",
        ],
    ),
];

/// The site of an address: "https://login.example.net/a" is on "login.example.net".
fn site_of(url: &str) -> Option<String> {
    let after = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = after.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?.split(':').next()?;
    (host.contains('.') && host.len() > 3).then(|| host.to_lowercase())
}

/// Everything this event can be linked by, in lowercase and without repeats.
pub fn links(view: &View) -> Vec<(LinkKind, String)> {
    let mut found: Vec<(LinkKind, String)> = vec![];
    let mut add = |kind: LinkKind, value: &str| {
        let value = value.trim().trim_matches(['<', '>', '"']).to_lowercase();
        if value.len() < 3 || value.len() > 500 || matches!(value.as_str(), "n/a" | "none" | "null")
        {
            return;
        }
        let entry = (kind, value);
        if !found.contains(&entry) {
            found.push(entry);
        }
    };
    if is_person(&view.actor.trim().to_lowercase()) {
        add(LinkKind::User, view.actor);
    }
    if view.event.ip.parse::<std::net::IpAddr>().is_ok() {
        add(LinkKind::Ip, &view.event.ip);
    }
    for (name, value) in view.columns() {
        let last = name.rsplit('.').next().unwrap_or(name);
        let Some((kind, _)) = LINK_COLUMNS
            .iter()
            .find(|(_, names)| names.contains(&last) || names.contains(&name))
        else {
            continue;
        };
        match kind {
            // Names alone are too common to link by. A sign-in name has a domain.
            LinkKind::User | LinkKind::Sender => value
                .split([',', ';', ' '])
                .filter(|part| part.contains('@'))
                .take(50)
                .for_each(|part| add(*kind, part)),
            LinkKind::Domain => value
                .split([',', ';', ' '])
                .filter(|part| part.contains('.'))
                .take(20)
                .for_each(|part| add(*kind, part)),
            LinkKind::Url => {
                add(*kind, value);
                if let Some(site) = site_of(value) {
                    add(LinkKind::Domain, &site);
                }
            }
            LinkKind::Hash => {
                if value.len() >= 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    add(*kind, value);
                }
            }
            _ => add(*kind, value),
        }
    }
    found
}

/// Whether an account, in lowercase, is a person's, and not a name that products write when nobody did it.
pub fn is_person(account: &str) -> bool {
    let name = account.rsplit('\\').next().unwrap_or(account);
    account.len() > 1
        && !name.ends_with('$')
        && !matches!(
            name,
            "system"
                | "local service"
                | "network service"
                | "anonymous"
                | "anonymous logon"
                | "unknown"
                | "n/a"
                | "none"
                | "null"
        )
}

/// Whether an address can be reached from the internet. One inside a network says nothing about who was behind it.
pub fn is_public(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || a == 100 && (64..128).contains(&b))
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80)
        }
        Err(_) => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::parse::{parse_file, ImportOptions};

    pub(crate) fn import(name: &str, text: &str) -> Vec<Event> {
        parse_file(
            name,
            text.as_bytes(),
            &ImportOptions::default(),
            name,
            &mut 1,
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"))
        .events
    }
    fn seen(name: &str, text: &str) -> (&'static str, Option<SignIn>) {
        let events = import(name, text);
        let view = View::new(&events[0], &mut Names::default());
        (view.product.id, view.sign_in)
    }

    #[test]
    fn names_ignore_capitals_signs_and_list_places() {
        assert_eq!(plain_name("Event ID"), "eventid");
        assert_eq!(plain_name("src_ip"), "srcip");
        assert_eq!(
            plain_name("targetResources[0].displayName"),
            "targetresources.displayname"
        );
    }

    #[test]
    fn sign_ins_of_each_product_are_read() {
        use SignIn::*;
        for (name, text, product, expected) in [
            ("a.csv", "Date,Event,Actor,IP address,Login type\n2026-11-05T09:15:00Z,Successful login,a@example.org,203.0.113.9,Google Password", "login", Some(Success)),
            ("a.csv", "Date,Event,Actor,IP address,Login type\n2026-11-05T09:15:00Z,Failed login,a@example.org,203.0.113.9,Google Password", "login", Some(Failure)),
            ("a.csv", "Date,Event,Actor,IP address,Login type\n2026-11-05T09:15:00Z,Logout,a@example.org,203.0.113.9,Google Password", "login", None),
            ("a.json", r#"[{"createdDateTime":"2026-11-05T14:15:00Z","userPrincipalName":"a@example.org","appDisplayName":"Mail","ipAddress":"203.0.113.9","status":{"errorCode":50126}}]"#, "entra-id", Some(Failure)),
            ("a.json", r#"[{"createdDateTime":"2026-11-05T14:15:00Z","userPrincipalName":"a@example.org","appDisplayName":"Mail","ipAddress":"203.0.113.9","status":{"errorCode":50140}}]"#, "entra-id", None),
            ("a.json", r#"[{"access_device":{"ip":"203.0.113.9"},"email":"a@example.org","factor":"duo_push","isotimestamp":"2026-11-05T14:15:00Z","result":"fraud","txid":"t"}]"#, "duo", Some(SecondStep)),
            ("a.json", r#"[{"eventTime":"2026-11-05T14:15:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9","responseElements":{"ConsoleLogin":"Success"}}]"#, "cloudtrail", Some(Success)),
            ("a.json", r#"[{"published":"2026-11-05T14:15:00Z","eventType":"user.session.start","displayMessage":"User login to Okta","actor":{"alternateId":"a@example.org"},"client":{"ipAddress":"203.0.113.9"},"outcome":{"result":"FAILURE"}}]"#, "okta", Some(Failure)),
            ("a.csv", "_time,user,src_ip,action,signature,sourcetype,_raw\n2026-11-05T09:15:00Z,a,203.0.113.9,failure,Failed logon,linux_secure,x", "splunk", Some(Failure)),
            ("a.jsonl", r#"{"timestamp":"2026-11-05T09:15:00Z","user":"a@example.org","event":"vpn_login_failed","ip":"203.0.113.9"}"#, "unknown", Some(Failure)),
            ("a.jsonl", r#"{"timestamp":"2026-11-05T09:15:00Z","user":"a@example.org","event":"Door opened"}"#, "unknown", None),
        ] {
            assert_eq!(seen(name, text), (product, expected), "{text}");
        }
    }

    #[test]
    fn fields_are_found_under_the_names_of_other_products() {
        let events = import("hunt.csv", "Timestamp,DeviceId,DeviceName,ActionType,FileName,ProcessCommandLine,InitiatingProcessFileName,ReportId\n2026-11-05T14:15:00Z,d,host1,ProcessCreated,powershell.exe,powershell -enc AAAA,winword.exe,7");
        let view = View::new(&events[0], &mut Names::default());
        assert_eq!(view.product.id, "defender");
        assert_eq!(view.values("CommandLine"), ["powershell -enc AAAA"]);
        assert_eq!(view.values("Image"), ["\\powershell.exe"]);
        assert_eq!(view.values("ParentImage"), ["\\winword.exe"]);
        assert!(!view.has("TargetObject"));
    }

    #[test]
    fn events_are_linked_by_people_messages_sites_and_apps() {
        let events = import("mail.csv", "Date,Event,Message ID,Owner,From (Envelope),Target link URL,IP address\n2026-11-05T14:15:00Z,Link click,<1@example.net>,a@example.org,b@example.net,https://login.example.net/x?y,198.51.100.4");
        let found = links(&View::new(&events[0], &mut Names::default()));
        for expected in [
            (LinkKind::User, "a@example.org"),
            (LinkKind::Message, "1@example.net"),
            (LinkKind::Domain, "login.example.net"),
            (LinkKind::Sender, "b@example.net"),
            (LinkKind::Ip, "198.51.100.4"),
        ] {
            assert!(
                found.contains(&(expected.0, expected.1.into())),
                "{expected:?} in {found:?}"
            );
        }
    }

    #[test]
    fn addresses_inside_a_network_are_not_public() {
        assert!(is_public("203.0.113.9") && is_public("2001:db8::1"));
        for ip in [
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "100.64.0.1",
            "fe80::1",
            "fd00::1",
            "",
        ] {
            assert!(!is_public(ip), "{ip}");
        }
    }
}
