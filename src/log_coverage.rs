//! Which logs a case has, and where its indicators appear in them. The log guide uses this to suggest what to pull
//! next. The suggestions themselves are in `static/log-suggestions.js`.
use crate::*;
use memchr::memmem;

const MAX_INDICATORS: usize = 500;
/// An address with more accounts than this is probably shared, such as an office or a VPN.
const MAX_ACCOUNTS: usize = 20;

#[derive(Deserialize, Clone, PartialEq)]
pub(crate) struct Indicator {
    kind: String,
    value: String,
}
#[derive(Deserialize)]
pub(crate) struct CoverageRequest {
    indicators: Vec<Indicator>,
}

/// The parts of a saved event that are used here.
#[derive(Deserialize)]
struct SeenEvent {
    #[serde(default)]
    file: Arc<str>,
    #[serde(default)]
    log_type: Arc<str>,
    #[serde(default)]
    ts: Option<i64>,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    event: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    fields: HashMap<String, String>,
}

/// How many events, and when the first and last of them happened.
#[derive(Serialize, Clone, Copy, Default, Debug, PartialEq)]
struct Span {
    events: usize,
    first: Option<i64>,
    last: Option<i64>,
}
impl Span {
    fn add(&mut self, ts: Option<i64>) {
        self.join(&Span {
            events: 1,
            first: ts,
            last: ts,
        });
    }
    fn join(&mut self, other: &Span) {
        self.events += other.events;
        self.first = self.first.into_iter().chain(other.first).min();
        self.last = self.last.into_iter().chain(other.last).max();
    }
}

/// Events of one kind in one imported file. `event` is the first word of the event name, which is enough to tell
/// apart the logs that a product puts in one export.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Group {
    log_type: Arc<str>,
    event: String,
    file: Arc<str>,
}
/// One account's events in a group, and those that came from an indicator's address.
#[derive(Clone, Copy, Default)]
struct AccountSpan {
    all: Span,
    suspect: Span,
}
/// What was found in one or more log sets. Indicators are known by their place in the list.
#[derive(Clone, Default)]
struct Found {
    groups: HashMap<Group, Span>,
    accounts: HashMap<(Group, String), AccountSpan>,
    mentions: HashMap<(Group, usize), (Span, HashSet<String>)>,
    /// Accounts with events from each address.
    from_address: HashMap<(usize, String), Span>,
}
impl Found {
    fn join(&mut self, other: &Found) {
        for (key, span) in &other.groups {
            self.groups.entry(key.clone()).or_default().join(span);
        }
        for (key, account) in &other.accounts {
            let mine = self.accounts.entry(key.clone()).or_default();
            mine.all.join(&account.all);
            mine.suspect.join(&account.suspect);
        }
        for (key, (span, accounts)) in &other.mentions {
            let mine = self.mentions.entry(key.clone()).or_default();
            mine.0.join(span);
            mine.1.extend(accounts.iter().cloned());
        }
        for (key, span) in &other.from_address {
            self.from_address.entry(key.clone()).or_default().join(span);
        }
    }
}

/// Finds an indicator in lowercase text, but not inside a longer one: 192.0.2.1 is not in 192.0.2.10.
struct Matcher {
    kind: String,
    value: String,
    finder: memmem::Finder<'static>,
}
impl Matcher {
    fn new(indicator: &Indicator) -> Self {
        Self {
            kind: indicator.kind.clone(),
            finder: memmem::Finder::new(indicator.value.as_bytes()).into_owned(),
            value: indicator.value.clone(),
        }
    }
    fn is_in(&self, text: &str) -> bool {
        if self.kind == "url" || self.kind == "hash" {
            return self.finder.find(text.as_bytes()).is_some();
        }
        let part = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
        self.finder.find_iter(text.as_bytes()).any(|at| {
            let mut before = text[..at].chars().rev();
            let mut after = text[at + self.value.len()..].chars();
            let starts = match before.next() {
                // A domain also matches its subdomains.
                Some('.') => self.kind == "domain" || !before.next().is_some_and(part),
                Some(c) => !part(c) && !(self.kind == "user" && c == '+'),
                None => true,
            };
            let ends = match after.next() {
                Some('.') => !after.next().is_some_and(part),
                Some(c) => !part(c) && !(self.kind == "domain" && c == '@'),
                None => true,
            };
            starts && ends
        })
    }
}

fn scan(events: &[SeenEvent], matchers: &[Matcher]) -> Found {
    let mut found = Found::default();
    let mut text = String::new();
    for event in events {
        let group = Group {
            log_type: event.log_type.clone(),
            event: event
                .event
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .into(),
            file: event.file.clone(),
        };
        let actor = event.actor.trim().to_lowercase();
        let ip = event.ip.trim().to_lowercase();
        let address = matchers
            .iter()
            .position(|matcher| matcher.kind == "ip" && matcher.value == ip);
        text.clear();
        for value in [&event.actor, &event.ip]
            .into_iter()
            .chain(event.fields.values())
        {
            text.push_str(&value.to_lowercase());
            text.push('\n');
        }
        for (index, matcher) in matchers.iter().enumerate() {
            // A bare name such as "admin" is a common word, so only the actor counts.
            let named = if matcher.kind == "user" && !matcher.value.contains('@') {
                actor == matcher.value
            } else {
                matcher.is_in(&text)
            };
            if named {
                let mention = found.mentions.entry((group.clone(), index)).or_default();
                mention.0.add(event.ts);
                if !actor.is_empty() && mention.1.len() <= MAX_ACCOUNTS {
                    mention.1.insert(actor.clone());
                }
            }
        }
        if !actor.is_empty() {
            let account = found
                .accounts
                .entry((group.clone(), actor.clone()))
                .or_default();
            account.all.add(event.ts);
            if let Some(address) = address {
                account.suspect.add(event.ts);
                found
                    .from_address
                    .entry((address, actor))
                    .or_default()
                    .add(event.ts);
            }
        }
        found.groups.entry(group).or_default().add(event.ts);
    }
    found
}

type FileStamp = (u64, std::time::SystemTime);
struct Scanned {
    folder: PathBuf,
    indicators: Vec<Indicator>,
    files: HashMap<PathBuf, (FileStamp, Arc<Found>)>,
}
/// The answer for the last case, so that reopening a tab doesn't read every log again.
static LAST_SCAN: Mutex<Option<Scanned>> = Mutex::new(None);

fn scan_log_set(
    folder: &std::path::Path,
    repo_id: &str,
    indicators: &[Indicator],
    matchers: &[Matcher],
) -> Result<Arc<Found>, String> {
    let path = repository_event_path(folder, repo_id)?;
    let details = match fs::metadata(&path) {
        Ok(details) => details,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Arc::default()),
        Err(error) => return Err(error.to_string()),
    };
    let stamp = (
        details.len(),
        details.modified().map_err(|error| error.to_string())?,
    );
    let current = |scanned: &Scanned| scanned.folder == folder && scanned.indicators == indicators;
    if let Some(scanned) = LAST_SCAN.lock().unwrap().as_ref().filter(|s| current(s)) {
        if let Some((known, found)) = scanned.files.get(&path) {
            if *known == stamp {
                return Ok(found.clone());
            }
        }
    }
    let bytes = fs::read(&path).map_err(|error| error.to_string())?;
    let events: Vec<SeenEvent> =
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    drop(bytes);
    let found = Arc::new(scan(&events, matchers));
    let mut last = LAST_SCAN.lock().unwrap();
    if !last.as_ref().is_some_and(current) {
        *last = Some(Scanned {
            folder: folder.into(),
            indicators: indicators.into(),
            files: HashMap::new(),
        });
    }
    if let Some(scanned) = last.as_mut() {
        scanned.files.insert(path, (stamp, found.clone()));
    }
    Ok(found)
}

/// Names that products write when no person did it.
fn is_person(account: &str) -> bool {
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

fn describe(found: &Found, indicators: &[Indicator], unchecked: Vec<String>) -> serde_json::Value {
    let mut groups: Vec<&Group> = found.groups.keys().collect();
    groups.sort_by_key(|group| (&group.log_type, &group.file, &group.event));
    let place: HashMap<&Group, usize> = groups.iter().enumerate().map(|(i, g)| (*g, i)).collect();

    // The accounts to describe: the user indicators, and whoever an indicator's address was used by.
    let mut by_address: BTreeMap<usize, Vec<(&String, &Span)>> = BTreeMap::new();
    for ((address, account), span) in &found.from_address {
        if is_person(account) {
            by_address
                .entry(*address)
                .or_default()
                .push((account, span));
        }
    }
    let mut wanted: HashSet<&str> = indicators
        .iter()
        .filter(|indicator| indicator.kind == "user")
        .map(|indicator| indicator.value.as_str())
        .collect();
    let (mut used_by, mut shared) = (vec![], vec![]);
    for (address, mut accounts) in by_address {
        let ip = &indicators[address].value;
        if accounts.len() > MAX_ACCOUNTS {
            shared.push(json!({"ip": ip, "accounts": accounts.len()}));
            continue;
        }
        accounts.sort_by_key(|(account, _)| *account);
        for (account, span) in accounts {
            wanted.insert(account);
            used_by.push(json!({"ip": ip, "account": account, "span": span}));
        }
    }
    // Some products leave out the domain, so "alex" may be alex@example.org. The page decides which ones are.
    let short_names: HashSet<&str> = wanted
        .iter()
        .filter_map(|account| account.split_once('@'))
        .map(|(name, _)| name)
        .collect();
    let is_wanted = |account: &str| {
        let name = account.rsplit('\\').next().unwrap_or(account);
        wanted.contains(account) || short_names.contains(name)
    };
    let mut others = vec![0usize; groups.len()];
    let mut accounts = vec![];
    for ((group, account), spans) in &found.accounts {
        if is_wanted(account) {
            accounts.push(json!({"account": account, "group": place[group], "all": spans.all, "suspect": spans.suspect}));
        } else if is_person(account) {
            others[place[group]] += 1;
        }
    }
    let mentions: Vec<_> = found
        .mentions
        .iter()
        .map(|((group, index), (span, accounts))| {
            let mut accounts: Vec<_> = accounts.iter().collect();
            accounts.sort();
            json!({"kind": indicators[*index].kind, "value": indicators[*index].value,
                "group": place[group], "span": span, "accounts": accounts})
        })
        .collect();
    let groups: Vec<_> = groups
        .iter()
        .enumerate()
        .map(|(index, group)| {
            json!({"type": group.log_type, "event": group.event, "file": group.file,
                "span": found.groups[*group], "others": others[index]})
        })
        .collect();
    json!({"groups": groups, "accounts": accounts, "mentions": mentions, "used_by": used_by,
        "shared": shared, "unchecked": unchecked})
}

/// Reads every log set of a case, saved or not. Log sets that could not be read are named in `unchecked`.
pub(crate) async fn log_coverage(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(request): Json<CoverageRequest>,
) -> Response {
    if request.indicators.len() > MAX_INDICATORS {
        return (StatusCode::BAD_REQUEST, "Too many indicators.").into_response();
    }
    let mut indicators: Vec<Indicator> = vec![];
    for Indicator { kind, value } in request.indicators {
        let value = value.trim().to_lowercase();
        let indicator = Indicator { kind, value };
        if !indicator.value.is_empty() && !indicators.contains(&indicator) {
            indicators.push(indicator);
        }
    }
    let (folder, repositories, mut unchecked) = {
        let mut cases = app.cases.write().unwrap();
        if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
            return sync_failed(error);
        }
        let Some(data) = cases.get(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let repositories: Vec<_> = data
            .repositories
            .iter()
            .map(|repo| (repo.id.clone(), repo.name.clone()))
            .collect();
        let unchecked: Vec<String> = data.repository_load_error.iter().cloned().collect();
        (data.folder.clone(), repositories, unchecked)
    };
    // Reading logs can take a while, and nobody should have to wait for it to save a case.
    let work = tokio::task::spawn_blocking(move || {
        let matchers: Vec<Matcher> = indicators.iter().map(Matcher::new).collect();
        let mut found = Found::default();
        for (repo_id, name) in repositories {
            match scan_log_set(&folder, &repo_id, &indicators, &matchers) {
                Ok(part) => found.join(&part),
                Err(error) => {
                    eprintln!("Could not read log repository '{repo_id}': {error}");
                    unchecked.push(name);
                }
            }
        }
        describe(&found, &indicators, unchecked)
    });
    match work.await {
        Ok(answer) => Json(answer).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indicator(kind: &str, value: &str) -> Indicator {
        Indicator {
            kind: kind.into(),
            value: value.into(),
        }
    }

    #[test]
    fn an_indicator_is_not_found_inside_a_longer_one() {
        let is_in =
            |kind: &str, value: &str, text: &str| Matcher::new(&indicator(kind, value)).is_in(text);
        assert!(is_in("ip", "192.0.2.1", "from 192.0.2.1:443"));
        assert!(!is_in("ip", "192.0.2.1", "192.0.2.10\n8.192.0.2.1"));
        assert!(is_in("ip", "192.0.2.1", "192.0.2.10 then 192.0.2.1."));
        assert!(is_in(
            "domain",
            "example.net",
            "https://login.example.net/a"
        ));
        assert!(!is_in(
            "domain",
            "example.net",
            "example.net.test notexample.net"
        ));
        assert!(is_in("user", "sam@example.org", "to: <sam@example.org>"));
        assert!(!is_in("user", "sam@example.org", "é.sam@example.org"));
    }

    #[test]
    fn finds_who_used_an_address_and_what_each_log_holds() {
        let events: Vec<SeenEvent> = serde_json::from_value(json!([
            {"file": "a.csv", "log_type": "login", "ts": 10, "actor": "Alex@example.org", "event": "Successful login", "ip": "203.0.113.9"},
            {"file": "a.csv", "log_type": "login", "ts": 30, "actor": "alex@example.org", "event": "Successful login", "ip": "192.0.2.1"},
            {"file": "a.csv", "log_type": "login", "ts": 20, "actor": "sam@example.org", "event": "Successful login", "ip": "203.0.113.9"},
            {"file": "a.csv", "log_type": "login", "ts": 5, "actor": "robin@example.org", "event": "Failed login", "ip": "192.0.2.1"},
            {"file": "b.csv", "log_type": "gmail", "ts": null, "actor": "system", "event": "Receive", "ip": "203.0.113.9",
                "fields": {"To": "alex@example.org"}}
        ]))
        .unwrap();
        let indicators = [
            indicator("ip", "203.0.113.9"),
            indicator("user", "alex@example.org"),
        ];
        let matchers: Vec<_> = indicators.iter().map(Matcher::new).collect();
        let (first, second) = events.split_at(2);
        let mut found = scan(first, &matchers);
        found.join(&scan(second, &matchers));
        let answer = describe(&found, &indicators, vec![]);

        let used: Vec<_> = answer["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["account"].as_str().unwrap())
            .collect();
        assert_eq!(used, ["alex@example.org", "sam@example.org"]);
        let groups = answer["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 3);
        let successful = groups
            .iter()
            .position(|g| g["event"] == "Successful")
            .unwrap();
        assert_eq!(
            groups[successful]["span"],
            json!({"events": 3, "first": 10, "last": 30})
        );
        let failed = groups.iter().find(|g| g["event"] == "Failed").unwrap();
        assert_eq!(failed["others"], 1);
        let alex = answer["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["account"] == "alex@example.org")
            .unwrap();
        assert_eq!(
            (&alex["all"]["events"], &alex["suspect"]["events"]),
            (&json!(2), &json!(1))
        );
        let mail = answer["mentions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["kind"] == "user" && m["group"] != json!(successful))
            .unwrap();
        assert_eq!(
            mail["span"],
            json!({"events": 1, "first": null, "last": null})
        );
    }

    #[test]
    fn accounts_written_without_their_domain_are_described_too() {
        let events: Vec<SeenEvent> = ["alex", r"CORP\Alex", "alexandra"]
            .iter()
            .map(|actor| serde_json::from_value(json!({"actor": actor})).unwrap())
            .collect();
        let indicators = [indicator("user", "alex@example.org")];
        let answer = describe(&scan(&events, &[]), &indicators, vec![]);
        assert_eq!(answer["accounts"].as_array().unwrap().len(), 2);
        assert_eq!(answer["groups"][0]["others"], 1);
    }

    #[test]
    fn an_address_used_by_many_accounts_is_called_shared() {
        let events: Vec<SeenEvent> = (0..30)
            .map(|n| {
                serde_json::from_value(
                    json!({"actor": format!("user{n}@example.org"), "ip": "192.0.2.1"}),
                )
                .unwrap()
            })
            .collect();
        let indicators = [indicator("ip", "192.0.2.1")];
        let found = scan(&events, &[Matcher::new(&indicators[0])]);
        let answer = describe(&found, &indicators, vec![]);
        assert_eq!(
            answer["shared"],
            json!([{"ip": "192.0.2.1", "accounts": 30}])
        );
        assert_eq!(answer["used_by"], json!([]));
    }
}
