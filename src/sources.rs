//! What LogLens knows about each vendor's export: how to recognise it, where the common values are, and
//! which time zone its times use when they do not say.

/// Column names are lowercase and in order of preference.
pub struct Profile {
    /// The log types this applies to.
    types: &'static [&'static str],
    pub vendor: &'static str,
    pub times: &'static [&'static str],
    /// Columns that the vendor documents as UTC, for exports that leave the zone out.
    pub utc: &'static [&'static str],
    /// What to tell the analyst when the time zone is unknown.
    pub hint: &'static str,
    pub actor: &'static [&'static str],
    pub event: &'static [&'static str],
    /// Columns that may hold the IP address. Values that are not addresses are passed over.
    pub ip: &'static [&'static str],
    pub summary: &'static [&'static str],
}

const GENERIC: Profile = Profile {
    types: &[],
    vendor: "",
    times: &[],
    utc: &[],
    hint: "",
    actor: &[],
    event: &[],
    ip: &[],
    summary: &[],
};

static UNKNOWN: Profile = GENERIC;

static PROFILES: &[Profile] = &[
    // Event timestamps are UTC, and the endpoint's own clock is in UTC as well:
    // https://library.humio.com/crowdstrike-query-language/events-standard-fields.html
    Profile {
        types: &["crowdstrike"],
        vendor: "CrowdStrike",
        times: &[
            "@timestamp",
            "timestamp",
            "contexttimestamp",
            "contexttimestamp_decimal",
        ],
        utc: &[
            "@timestamp",
            "timestamp",
            "contexttimestamp",
            "contexttimestamp_decimal",
        ],
        hint: "Include the @timestamp column in the export, which is always UTC.",
        actor: &["username", "user name", "userprincipalname", "sourceusername"],
        event: &[
            "#event_simplename",
            "event_simplename",
            "detectname",
            "detection name",
            "eventtype",
        ],
        ip: &[
            "remoteaddressip4",
            "remoteaddressip6",
            "remoteip",
            "localaddressip4",
            "localaddressip6",
            "localip",
            "aip",
        ],
        summary: &["commandline", "domainname", "targetfilename", "filename", "imagefilename"],
    },
    Profile {
        types: &["checkpoint-harmony"],
        vendor: "Check Point",
        hint: "Check Point does not document which zone this export uses. Compare one event with the portal to find out.",
        actor: &["user", "user name", "source user name", "src_user_name"],
        event: &[
            "event type",
            "event_type",
            "action",
            "blade",
            "blade/practice type",
        ],
        ip: &["source", "source ip", "src", "client ip", "destination", "dst"],
        summary: &[
            "protection name",
            "protection_name",
            "malware name",
            "file name",
            "file_name",
            "resource",
            "message",
            "description",
        ],
        ..GENERIC
    },
    // https://learn.microsoft.com/purview/audit-log-detailed-properties (CreationTime) and
    // https://learn.microsoft.com/powershell/module/exchange/search-unifiedauditlog (stored in UTC)
    Profile {
        types: &["purview"],
        vendor: "Microsoft",
        times: &["creationtime", "creationdate"],
        utc: &["creationtime", "creationdate"],
        ..GENERIC
    },
    // https://knowledge.workspace.google.com/admin/reports/drive-log-events and the pages for the other
    // logs: "Date and time the event occurred (displayed in your browser's default time zone)"
    Profile {
        types: &[
            "drive", "login", "admin", "token", "gmail", "saml", "groups", "calendar", "chat", "meet",
            "rules", "devices", "user-accounts",
        ],
        vendor: "Google",
        hint: "If it came from the Google Admin console, they use the time zone of the browser that made the export, or the one chosen in the investigation settings.",
        actor: &["actor.email", "actor", "user", "owner", "from (header address)", "from (envelope)"],
        event: &["event name", "events.name", "event"],
        summary: &["document title", "title", "subject", "application name", "app name"],
        ..GENERIC
    },
    Profile {
        types: &["windows-evtx"],
        vendor: "Microsoft",
        times: &["timecreated.systemtime", "systemtime"],
        utc: &["timecreated.systemtime", "systemtime"],
        hint: "Event Viewer and PowerShell write the local time of the PC that made the export.",
        ..GENERIC
    },
];

/// The profile of a log type, or an empty one.
pub fn profile(log_type: &str) -> &'static Profile {
    PROFILES
        .iter()
        .find(|profile| profile.types.contains(&log_type))
        .unwrap_or(&UNKNOWN)
}

/// Recognises an export by columns that only that product writes.
pub fn recognise(columns: &[String]) -> Option<&'static str> {
    let columns: Vec<String> = columns.iter().map(|name| name.to_lowercase()).collect();
    let has = |name: &str| columns.iter().any(|column| column == name);
    let any = |names: &[&str]| names.iter().any(|name| has(name));
    if any(&["#event_simplename", "event_simplename", "#repo.cid"])
        || has("aid") && any(&["cid", "aip", "computername"])
    {
        return Some("crowdstrike");
    }
    if any(&["product family", "blade/practice type", "src_machine_name"])
        || has("blade") && any(&["severity", "action", "origin"])
    {
        return Some("checkpoint-harmony");
    }
    if has("auditdata") {
        return Some("purview");
    }
    // The Google Admin console names its columns the same way in every log.
    if !has("date") || !any(&["event", "event name"]) {
        return None;
    }
    if has("document id") {
        Some("drive")
    } else if has("message id") && any(&["from (envelope)", "from (header address)", "owner"]) {
        Some("gmail")
    } else if any(&["login type", "challenge type", "is second factor"]) {
        Some("login")
    } else if any(&["application name", "app name"]) && any(&["scope", "api name", "client type"]) {
        Some("token")
    } else {
        None
    }
}
