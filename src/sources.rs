//! What LogLens knows about each vendor's export: how to recognise it, where the common values are, and
//! which time zone its times use when they do not say.
use std::collections::BTreeMap;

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
            "threat type",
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
            "details",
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
    // Sign-in and audit events as Microsoft Graph and the JSON download write them. Both are always UTC:
    // https://learn.microsoft.com/graph/api/resources/signin (createdDateTime) and
    // https://learn.microsoft.com/graph/api/resources/directoryaudit (activityDateTime)
    Profile {
        types: &["entra-id"],
        vendor: "Microsoft",
        times: &["createddatetime", "activitydatetime"],
        utc: &["createddatetime", "activitydatetime"],
        actor: &[
            "userprincipalname",
            "initiatedby.user.userprincipalname",
            "initiatedby.app.displayname",
            "userdisplayname",
        ],
        event: &["activitydisplayname"],
        ip: &["ipaddress", "initiatedby.user.ipaddress"],
        summary: &[
            "appdisplayname",
            "targetresources[0].userprincipalname",
            "targetresources[0].displayname",
        ],
        ..GENERIC
    },
    // The data is in UTC, but the portal converts results to the time zone set in its own settings:
    // https://learn.microsoft.com/defender-xdr/advanced-hunting-overview#time-zone
    Profile {
        types: &["defender"],
        vendor: "Microsoft",
        times: &["timestamp", "timegenerated"],
        hint: "Defender shows and exports results in the time zone chosen in its settings.",
        actor: &[
            "accountupn",
            "recipientemailaddress",
            "initiatingprocessaccountupn",
            "accountname",
            "initiatingprocessaccountname",
            "accountdisplayname",
        ],
        event: &["actiontype", "deliveryaction", "title"],
        ip: &[
            "remoteip",
            "ipaddress",
            "senderipv4",
            "senderipv6",
            "localip",
        ],
        summary: &[
            "processcommandline",
            "remoteurl",
            "url",
            "subject",
            "filename",
            "initiatingprocesscommandline",
            "failurereason",
        ],
        ..GENERIC
    },
    // The authentication log as the Admin API writes it: https://duo.com/docs/adminapi
    Profile {
        types: &["duo"],
        vendor: "Cisco Duo",
        times: &["isotimestamp", "timestamp"],
        actor: &["email", "user.name"],
        ip: &["access_device.ip", "auth_device.ip"],
        summary: &["application.name"],
        ..GENERIC
    },
    // https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    Profile {
        types: &["cloudtrail"],
        vendor: "AWS",
        times: &["eventtime"],
        utc: &["eventtime"],
        // A role has no user name of its own. Its ARN ends in the session, which says who used it.
        actor: &[
            "useridentity.username",
            "useridentity.arn",
            "useridentity.invokedby",
            "useridentity.principalid",
        ],
        event: &["eventname"],
        ip: &["sourceipaddress"],
        summary: &["errormessage", "errorcode", "eventsource"],
        ..GENERIC
    },
    // The TAP response, or one of its lists. In both, the person at risk is the recipient.
    Profile {
        types: &["proofpoint"],
        vendor: "Proofpoint",
        times: &["clicktime", "messagetime"],
        actor: &["recipient", "recipient[0]"],
        ip: &["clickip", "senderip"],
        summary: &["subject", "url", "threaturl"],
        ..GENERIC
    },
];

/// Names an event whose product spreads that over several fields, or has no field for it.
pub fn describe(log_type: &str, fields: &BTreeMap<String, String>) -> Option<String> {
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, value)| !value.is_empty() && key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    match log_type {
        "entra-id" if get("activityDisplayName").is_none() => {
            // Some codes only mean that another step was needed, so they are not called failures.
            Some(
                match (get("status.errorCode")?, get("status.failureReason")) {
                    ("0", _) => "Sign-in succeeded".into(),
                    (code, Some(reason)) => format!("Sign-in error {code}: {reason}"),
                    (code, None) => format!("Sign-in error {code}"),
                },
            )
        }
        "duo" => {
            let kind = get("event_type").unwrap_or("authentication");
            Some(format!("{kind}: {}", get("result")?))
        }
        "proofpoint" => Some(
            match get(crate::parse::LIST_FIELD) {
                Some("messagesDelivered") => "Message delivered",
                Some("messagesBlocked") => "Message blocked",
                Some("clicksPermitted") => "Click permitted",
                Some("clicksBlocked") => "Click blocked",
                // One list saved by itself does not say which one it was.
                _ if get("clickTime").is_some() => "Click",
                _ => "Message",
            }
            .into(),
        ),
        _ => None,
    }
}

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
        // Harmony Email & Collaboration events
        || has("saas") && has("threat type")
    {
        return Some("checkpoint-harmony");
    }
    if has("auditdata") {
        return Some("purview");
    }
    if has("createddatetime")
        && has("userprincipalname")
        && any(&["appdisplayname", "status.errorcode"])
        || has("activitydatetime") && has("activitydisplayname")
    {
        return Some("entra-id");
    }
    // Every advanced hunting table has these, with the name of what happened in one of several columns.
    if has("timestamp")
        && (has("actiontype")
            && any(&[
                "reportid",
                "deviceid",
                "devicename",
                "accountupn",
                "accountobjectid",
            ])
            || has("networkmessageid") && has("recipientemailaddress"))
    {
        return Some("defender");
    }
    if has("factor") && has("result") && any(&["access_device.ip", "isotimestamp", "txid"]) {
        return Some("duo");
    }
    if has("eventsource") && has("eventname") && any(&["awsregion", "useridentity.type"]) {
        return Some("cloudtrail");
    }
    if has("loglens list")
        || has("clicktime") && has("clickip")
        || has("messagetime") && any(&["phishscore", "threatsinfomap", "guid"])
    {
        return Some("proofpoint");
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
