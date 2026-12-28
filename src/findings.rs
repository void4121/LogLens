//! Looks for signs of an attack in every log set of a case: with the Sigma rules (`src/rules.rs`), and with checks that
//! need more than one event, such as guessed passwords. `src/trace.rs` follows an attack through the same events.
use crate::{
    exclusions::{self, Exclusion, Exclusions},
    log_query::in_parallel,
    rules::{load_rules, Rules},
    seen::{is_person, is_public, links, LinkKind, Names, Product, SignIn, View},
    *,
};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// How many events of one finding are sent to the page. The count covers all of them.
const SHOWN_EVENTS: usize = 25;
/// How many people or addresses one finding lists.
const SHOWN_SUBJECTS: usize = 500;

/// What is kept of an event once its log set has been read.
pub(crate) struct Seen {
    pub(crate) id: u64,
    pub(crate) repo: u32,
    pub(crate) ts: Option<i64>,
    /// The log doesn't state the time zone, so the time can't be compared with other files.
    pub(crate) zone_unknown: bool,
    pub(crate) log_type: Arc<str>,
    pub(crate) source: Arc<str>,
    pub(crate) file: Arc<str>,
    pub(crate) product: &'static Product,
    pub(crate) actor: String,
    pub(crate) ip: String,
    pub(crate) event: String,
    pub(crate) summary: String,
    pub(crate) sign_in: Option<SignIn>,
    pub(crate) download: bool,
    /// Places in `Rules::all` of the rules that match.
    pub(crate) rules: Vec<u32>,
    pub(crate) links: Vec<(LinkKind, String)>,
    /// The exclusions it matches, as places in `CaseLogs::exclusions`.
    pub(crate) excluded: Vec<u16>,
}
impl Seen {
    /// The account in lowercase, or nothing when no person did it.
    pub(crate) fn person(&self) -> Option<String> {
        let name = self.actor.trim().to_lowercase();
        is_person(&name).then_some(name)
    }
    pub(crate) fn describe(&self) -> serde_json::Value {
        json!({"id": self.id, "repo": self.repo, "ts": self.ts, "zone_unknown": self.zone_unknown,
            "log_type": self.log_type, "source": self.source, "file": self.file, "actor": self.actor,
            "ip": self.ip, "event": self.event, "summary": self.summary, "product": self.product.label})
    }
}

/// What one imported file is, and what could be checked in it.
#[derive(Clone)]
pub(crate) struct FileSeen {
    pub(crate) product: &'static Product,
    pub(crate) events: usize,
    pub(crate) timed: usize,
    pub(crate) zone_unknown: usize,
    people: usize,
    addresses: usize,
    sign_ins: usize,
    pub(crate) first: Option<i64>,
    pub(crate) last: Option<i64>,
    rules: BTreeSet<u32>,
}
type Files = BTreeMap<(String, String), FileSeen>;

/// One log set after every rule was compared with every event.
struct Checked {
    events: Vec<Seen>,
    files: Files,
}

fn shorten(text: &str) -> String {
    match text.char_indices().nth(240) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

fn check_events(events: &[Event], rules: &Rules, exclusions: &Exclusions) -> Checked {
    let parts = in_parallel(events, |part| {
        let mut names = Names::default();
        let mut files: HashMap<(Arc<str>, &str), FileSeen> = HashMap::new();
        // Events with the same columns can be checked by the same rules, so one of each is enough.
        let mut shapes: HashSet<(Arc<str>, &str, u64)> = HashSet::new();
        let events: Vec<Seen> = part
            .iter()
            .map(|event| {
                let view = View::new(event, &mut names);
                let key = (event.file.clone(), view.product.id);
                let person = is_person(&view.actor.trim().to_lowercase());
                let address = event.ip.parse::<std::net::IpAddr>().is_ok();
                let zone_unknown = view.zone_unknown();
                let file = files.entry(key.clone()).or_insert_with(|| FileSeen {
                    product: view.product,
                    events: 0,
                    timed: 0,
                    zone_unknown: 0,
                    people: 0,
                    addresses: 0,
                    sign_ins: 0,
                    first: None,
                    last: None,
                    rules: BTreeSet::new(),
                });
                file.events += 1;
                file.timed += usize::from(event.ts.is_some());
                file.zone_unknown += usize::from(zone_unknown);
                file.people += usize::from(person);
                file.addresses += usize::from(address);
                file.sign_ins += usize::from(view.sign_in.is_some());
                file.first = file.first.into_iter().chain(event.ts).min();
                file.last = file.last.into_iter().chain(event.ts).max();
                let shape = {
                    use std::hash::{Hash, Hasher};
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    view.columns().for_each(|(name, _)| name.hash(&mut hasher));
                    hasher.finish()
                };
                if shapes.insert((key.0, key.1, shape)) {
                    file.rules.extend(
                        (0u32..)
                            .zip(&rules.all)
                            .filter(|(_, rule)| {
                                rule.level != "informational" && rule.can_check(&view)
                            })
                            .map(|(index, _)| index),
                    );
                }
                Seen {
                    id: event.id,
                    repo: 0,
                    ts: event.ts,
                    zone_unknown,
                    log_type: event.log_type.clone(),
                    source: event.source.clone(),
                    file: event.file.clone(),
                    product: view.product,
                    actor: view.actor.to_string(),
                    ip: event.ip.clone(),
                    event: shorten(&event.event),
                    summary: shorten(&event.summary),
                    sign_in: view.sign_in,
                    download: view.is_download(),
                    rules: rules.matching(&view),
                    links: links(&view),
                    excluded: exclusions.matching(&view),
                }
            })
            .collect();
        let files: Vec<((String, String), FileSeen)> = files
            .into_iter()
            .map(|((file, product), seen)| ((file.to_string(), product.to_string()), seen))
            .collect();
        (events, files)
    });
    let mut checked = Checked {
        events: Vec::with_capacity(events.len()),
        files: Files::new(),
    };
    for (events, files) in parts {
        checked.events.extend(events);
        join_files(&mut checked.files, files);
    }
    checked
}

fn join_files(into: &mut Files, more: impl IntoIterator<Item = ((String, String), FileSeen)>) {
    for (key, seen) in more {
        match into.entry(key) {
            std::collections::btree_map::Entry::Vacant(place) => {
                place.insert(seen);
            }
            std::collections::btree_map::Entry::Occupied(mut place) => {
                let known = place.get_mut();
                known.events += seen.events;
                known.timed += seen.timed;
                known.zone_unknown += seen.zone_unknown;
                known.people += seen.people;
                known.addresses += seen.addresses;
                known.sign_ins += seen.sign_ins;
                known.first = known.first.into_iter().chain(seen.first).min();
                known.last = known.last.into_iter().chain(seen.last).max();
                known.rules.extend(seen.rules);
            }
        }
    }
}

/// Every event of a case, oldest first. Events without a time come last.
pub(crate) struct CaseLogs {
    pub(crate) events: Vec<Seen>,
    pub(crate) files: Files,
    pub(crate) rules: Arc<Rules>,
    /// The IDs of the log sets. An event names its log set by the place in this list.
    pub(crate) repos: Vec<String>,
    /// Log sets that could not be read, by name.
    pub(crate) unchecked: Vec<String>,
    pub(crate) exclusions: Exclusions,
}

type FileStamp = (u64, std::time::SystemTime);
struct Kept {
    folder: PathBuf,
    sets: Vec<(String, Option<FileStamp>)>,
    rules: Arc<Rules>,
    logs: Arc<CaseLogs>,
    everywhere: Vec<Exclusion>,
    of_case: Vec<Exclusion>,
}
/// The logs of the last case, so that reopening the tab doesn't read them again. Replaced when a log set, rule or exclusion changes.
static LAST_CASE: Mutex<Option<Kept>> = Mutex::new(None);

fn read_case(
    folder: PathBuf,
    sets: Vec<(String, String)>,
    mut unchecked: Vec<String>,
    rules: Arc<Rules>,
    of_case: Vec<Exclusion>,
    everywhere: Vec<Exclusion>,
) -> Arc<CaseLogs> {
    // Two checks at once would each hold the whole case in memory, so the second waits and uses the first one's answer.
    let mut last = LAST_CASE
        .lock()
        .unwrap_or_else(|stopped| stopped.into_inner());
    let stamps: Vec<(String, Option<FileStamp>)> = sets
        .iter()
        .map(|(id, _)| {
            let details = repository_event_path(&folder, id)
                .ok()
                .and_then(|path| fs::metadata(path).ok());
            let stamp = details.and_then(|details| Some((details.len(), details.modified().ok()?)));
            (id.clone(), stamp)
        })
        .collect();
    if let Some(kept) = last.as_ref() {
        if kept.folder == folder
            && kept.sets == stamps
            && Arc::ptr_eq(&kept.rules, &rules)
            && kept.of_case == of_case
            && kept.everywhere == everywhere
            && unchecked.is_empty()
        {
            return kept.logs.clone();
        }
    }
    *last = None;
    let exclusions = Exclusions::new(&of_case, &everywhere);
    let mut logs = CaseLogs {
        events: vec![],
        files: Files::new(),
        rules: rules.clone(),
        repos: vec![],
        unchecked: vec![],
        exclusions: Exclusions::default(),
    };
    for (id, name) in sets {
        match read_repository_events(&folder, &id) {
            Ok(events) => {
                let place = logs.repos.len() as u32;
                let mut checked = check_events(&events, &rules, &exclusions);
                drop(events);
                checked
                    .events
                    .iter_mut()
                    .for_each(|event| event.repo = place);
                logs.events.append(&mut checked.events);
                join_files(&mut logs.files, checked.files);
                logs.repos.push(id);
            }
            Err(error) => {
                eprintln!("{error}");
                unchecked.push(name);
            }
        }
    }
    logs.events
        .sort_by_key(|event| (event.ts.is_none(), event.ts, event.id));
    let complete = unchecked.is_empty();
    logs.unchecked = unchecked;
    logs.exclusions = exclusions;
    let logs = Arc::new(logs);
    if complete {
        *last = Some(Kept {
            folder,
            sets: stamps,
            rules,
            logs: logs.clone(),
            everywhere,
            of_case,
        });
    }
    logs
}

/// Reads and checks every log set of a case, then gives the result to `work`, away from the threads that answer requests.
pub(crate) async fn with_case_logs(
    app: Shared,
    id: String,
    work: impl FnOnce(&CaseLogs) -> serde_json::Value + Send + 'static,
) -> Response {
    let (folder, sets, unchecked, of_case) = {
        let mut cases = app.cases.write().unwrap();
        if let Err(error) = sync::sync_case(&app.dir, &mut cases, &id) {
            return sync_failed(error);
        }
        let Some(data) = cases.get(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let sets: Vec<(String, String)> = data
            .repositories
            .iter()
            .map(|repo| (repo.id.clone(), repo.name.clone()))
            .collect();
        let unchecked: Vec<String> = data.repository_load_error.iter().cloned().collect();
        let of_case = data.case.finding_exclusions.clone();
        (data.folder.clone(), sets, unchecked, of_case)
    };
    let done = tokio::task::spawn_blocking(move || {
        let rules = load_rules(&app.settings_dir)?;
        let everywhere = exclusions::saved(&app.settings_dir)?;
        Ok::<_, String>(work(&read_case(
            folder, sets, unchecked, rules, of_case, everywhere,
        )))
    });
    match done.await {
        Ok(Ok(answer)) => Json(answer).into_response(),
        Ok(Err(error)) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "The logs could not be checked.",
        )
            .into_response(),
    }
}

/* ---------- checks over several events ---------- */

/// A check that needs more than one event. The rest of a finding is the same as for a rule.
pub(crate) struct Pattern {
    pub(crate) id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) level: &'static str,
    pub(crate) description: &'static str,
    pub(crate) normal: &'static str,
    pub(crate) technique: &'static str,
    /// The functions in this file that do it, for the Detection rules page.
    functions: &'static [&'static str],
}
/// This file, so that the page can show exactly what a check does.
const SOURCE: &str = include_str!("findings.rs");
fn function_source(name: &str) -> Option<String> {
    let source = SOURCE.replace("\r\n", "\n");
    let start = source.find(&format!("\nfn {name}("))? + 1;
    let comment = source[..start]
        .lines()
        .rev()
        .take_while(|line| line.starts_with("///"))
        .map(|line| line.len() + 1)
        .sum::<usize>();
    let end = start + source[start..].find("\n}\n")? + 2;
    Some(source[start - comment..end].to_string())
}
impl Pattern {
    pub(crate) fn code(&self) -> String {
        let parts: Vec<String> = self
            .functions
            .iter()
            .filter_map(|name| function_source(name))
            .collect();
        parts.join("\n\n")
    }
}
pub(crate) static GUESSED: Pattern = Pattern {
    id: "loglens-guessed",
    title: "Many failed sign-ins, and then one that worked",
    level: "high",
    description: "Ten or more failed sign-ins came from one address within an hour, and then the account signed in from there. The password may have been guessed.",
    normal: "A saved old password on a phone can fail many times before the person corrects it.",
    technique: "T1110.001",
    functions: &["find_guessing", "busiest"],
};
pub(crate) static GUESSING: Pattern = Pattern {
    id: "loglens-guessing",
    title: "Many failed sign-ins for one account",
    level: "medium",
    description: "Ten or more sign-ins failed within an hour, from one address. None of them worked in these logs.",
    normal: "A saved old password on a phone or in a mail program does this.",
    technique: "T1110.001",
    functions: &["find_guessing", "busiest"],
};
pub(crate) static SPRAYED: Pattern = Pattern {
    id: "loglens-spray",
    title: "One address tried many accounts",
    level: "high",
    description: "Sign-ins for five or more accounts failed from one address within an hour. Attackers try a few common passwords on everyone.",
    normal: "An office or VPN that many people share, when a sign-in service has a problem.",
    technique: "T1110.003",
    functions: &["find_spray"],
};
pub(crate) static NEW_ADDRESS: Pattern = Pattern {
    id: "loglens-new-address",
    title: "Sign-in from a network that is new for the account",
    level: "low",
    description: "The account signed in from a network that it hadn't used before in these logs, and that at most five accounts use. It needs five earlier sign-ins over two days first.",
    normal: "Travel, a new internet provider and mobile networks. Look up the address, and look for other signs.",
    technique: "T1078",
    functions: &["find_new_networks"],
};
pub(crate) static SHARED_NEW: Pattern = Pattern {
    id: "loglens-shared-new",
    title: "The same new address signed in to several accounts",
    level: "high",
    description: "An address that was new for each of them signed in to two or more accounts. One attacker may be using them all.",
    normal: "Coworkers who travel together, or a new office or VPN.",
    technique: "T1078",
    functions: &["find_new_networks"],
};
pub(crate) static TIRED_OUT: Pattern = Pattern {
    id: "loglens-push-fatigue",
    title: "Repeated sign-in prompts, and then one was approved",
    level: "high",
    description: "The second step was refused or ignored three or more times within an hour, and then approved. Attackers who have the password send prompts until someone gives in.",
    normal: "A phone with a bad connection.",
    technique: "T1621",
    functions: &["find_tired_out"],
};
pub(crate) static MANY_DOWNLOADS: Pattern = Pattern {
    id: "loglens-downloads",
    title: "Many files downloaded in a short time",
    level: "medium",
    description: "One account downloaded 50 or more files within an hour.",
    normal: "Syncing a folder to a new computer does this.",
    technique: "T1530",
    functions: &["find_downloads", "busiest"],
};
pub(crate) static PATTERNS: [&Pattern; 7] = [
    &GUESSED,
    &GUESSING,
    &SPRAYED,
    &NEW_ADDRESS,
    &SHARED_NEW,
    &TIRED_OUT,
    &MANY_DOWNLOADS,
];

/// What a pattern found: who or which address it is about, and the places of its events in the list.
pub(crate) struct Hit {
    pub(crate) pattern: &'static Pattern,
    pub(crate) subject: (&'static str, String),
    pub(crate) events: Vec<usize>,
}

/// The network an address is in. Providers give the same person other addresses in it.
pub(crate) fn network(ip: &str) -> String {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            let [a, b, c, _] = ip.octets();
            format!("{a}.{b}.{c}")
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            let part = ip.segments();
            format!("{:x}:{:x}:{:x}", part[0], part[1], part[2])
        }
        Err(_) => String::new(),
    }
}

/// The largest group of events within `window`, or none if it has fewer than `least`. Events are oldest first.
fn busiest(
    events: &[usize],
    times: impl Fn(usize) -> i64,
    window: i64,
    least: usize,
) -> Option<std::ops::Range<usize>> {
    let (mut start, mut best) = (0, 0..0);
    for end in 0..events.len() {
        while times(events[end]) - times(events[start]) > window {
            start += 1;
        }
        if end + 1 - start > best.len() {
            best = start..end + 1;
        }
    }
    (best.len() >= least).then_some(best)
}

/// Runs the checks over several events. Files whose time zone is unknown are each looked at by themselves, because
/// their times can't be compared with others. Excluded events don't count, and checks that are turned `off` don't run.
pub(crate) fn find_patterns(events: &[Seen], off: &BTreeSet<String>) -> Vec<Hit> {
    let mut streams: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    // The same event is often in two exports. It must not count as two sign-ins.
    let mut known: HashMap<(i64, &str, &str, &str, bool, bool), &Arc<str>> = HashMap::new();
    for (place, event) in events.iter().enumerate() {
        let (Some(ts), true) = (event.ts, event.sign_in.is_some() || event.download) else {
            continue;
        };
        let first = known
            .entry((
                ts,
                &event.actor,
                &event.ip,
                &event.event,
                event.zone_unknown,
                event.excluded.is_empty(),
            ))
            .or_insert(&event.file);
        if **first != event.file {
            continue;
        }
        let stream = if event.zone_unknown { &*event.file } else { "" };
        streams.entry(stream).or_default().push(place);
    }
    let mut hits: Vec<Hit> = vec![];
    for stream in streams.values() {
        patterns_in(events, stream, &mut hits);
    }
    hits.retain(|hit| !off.contains(hit.pattern.id));
    hits
}

fn patterns_in(events: &[Seen], stream: &[usize], hits: &mut Vec<Hit>) {
    // By account and address, and by account or address alone.
    let mut pairs: BTreeMap<(String, &str), Vec<usize>> = BTreeMap::new();
    let mut failed_at: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut signed_in: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut second_step: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut downloads: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for &place in stream {
        let event = &events[place];
        let Some(person) = event.person() else {
            continue;
        };
        if !event.excluded.is_empty() {
            // It isn't a sign of anything, but shows which networks the account usually has.
            if event.sign_in == Some(SignIn::Success) {
                signed_in.entry(person).or_default().push(place);
            }
            continue;
        }
        if event.download {
            downloads.entry(person.clone()).or_default().push(place);
        }
        match event.sign_in {
            Some(SignIn::Failure) => {
                pairs.entry((person, &event.ip)).or_default().push(place);
                if !event.ip.is_empty() {
                    failed_at.entry(&event.ip).or_default().push(place);
                }
            }
            Some(SignIn::Success) => {
                pairs
                    .entry((person.clone(), &event.ip))
                    .or_default()
                    .push(place);
                second_step.entry(person.clone()).or_default().push(place);
                signed_in.entry(person).or_default().push(place);
            }
            Some(SignIn::SecondStep) => second_step.entry(person).or_default().push(place),
            None => {}
        }
    }
    find_guessing(events, &pairs, hits);
    find_spray(events, &failed_at, hits);
    find_tired_out(events, &second_step, hits);
    find_downloads(events, &downloads, hits);
    find_new_networks(events, &signed_in, hits);
}

fn worked(event: &Seen) -> bool {
    event.sign_in == Some(SignIn::Success)
}

/// Failed sign-ins of one account from one address, and whether one worked within an hour after them.
fn find_guessing(
    events: &[Seen],
    pairs: &BTreeMap<(String, &str), Vec<usize>>,
    hits: &mut Vec<Hit>,
) {
    let time = |place: usize| events[place].ts.unwrap_or_default();
    let worked = |place: &usize| worked(&events[*place]);
    for ((person, _), places) in pairs {
        let failed: Vec<usize> = places
            .iter()
            .copied()
            .filter(|place| !worked(place))
            .collect();
        let guessed = places.iter().copied().filter(worked).find_map(|place| {
            let before = failed
                .iter()
                .copied()
                .filter(|other| (0..=HOUR).contains(&(time(place) - time(*other))));
            let mut found: Vec<usize> = before.collect();
            found.push(place);
            (found.len() > 10).then_some(found)
        });
        let (pattern, found) = match guessed {
            Some(found) => (&GUESSED, found),
            None => match busiest(&failed, time, HOUR, 10) {
                Some(burst) => (&GUESSING, failed[burst].to_vec()),
                None => continue,
            },
        };
        hits.push(Hit {
            pattern,
            subject: ("user", person.clone()),
            events: found,
        });
    }
}

/// Failed sign-ins from one address, and for how many accounts within an hour.
fn find_spray(events: &[Seen], failed_at: &BTreeMap<&str, Vec<usize>>, hits: &mut Vec<Hit>) {
    let time = |place: usize| events[place].ts.unwrap_or_default();
    for (ip, places) in failed_at {
        let mut start = 0;
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut best = 0..0;
        let mut most = 0;
        for end in 0..places.len() {
            *counts
                .entry(events[places[end]].person().unwrap_or_default())
                .or_default() += 1;
            while time(places[end]) - time(places[start]) > HOUR {
                let person = events[places[start]].person().unwrap_or_default();
                if let Some(count) = counts.get_mut(&person) {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(&person);
                    }
                }
                start += 1;
            }
            if counts.len() > most {
                (most, best) = (counts.len(), start..end + 1);
            }
        }
        if most >= 5 {
            hits.push(Hit {
                pattern: &SPRAYED,
                subject: ("ip", ip.to_string()),
                events: places[best].to_vec(),
            });
        }
    }
}

/// Second steps that were refused or ignored, and then a sign-in that worked within an hour.
fn find_tired_out(
    events: &[Seen],
    second_step: &BTreeMap<String, Vec<usize>>,
    hits: &mut Vec<Hit>,
) {
    let time = |place: usize| events[place].ts.unwrap_or_default();
    let worked = |place: &usize| worked(&events[*place]);
    for (person, places) in second_step {
        let refused: Vec<usize> = places
            .iter()
            .copied()
            .filter(|place| !worked(place))
            .collect();
        let approved = places.iter().copied().filter(worked).find_map(|place| {
            let before: Vec<usize> = refused
                .iter()
                .copied()
                .filter(|other| (0..=HOUR).contains(&(time(place) - time(*other))))
                .collect();
            (before.len() >= 3).then(|| [before, vec![place]].concat())
        });
        if let Some(events) = approved {
            hits.push(Hit {
                pattern: &TIRED_OUT,
                subject: ("user", person.clone()),
                events,
            });
        }
    }
}

/// The most downloads of one account within an hour.
fn find_downloads(events: &[Seen], downloads: &BTreeMap<String, Vec<usize>>, hits: &mut Vec<Hit>) {
    let time = |place: usize| events[place].ts.unwrap_or_default();
    for (person, places) in downloads {
        if let Some(burst) = busiest(places, time, HOUR, 50) {
            hits.push(Hit {
                pattern: &MANY_DOWNLOADS,
                subject: ("user", person.clone()),
                events: places[burst].to_vec(),
            });
        }
    }
}

/// Sign-ins from networks that an account didn't use before. An account needs a history first, or every address is new.
/// An excluded sign-in is still part of that history.
fn find_new_networks(
    events: &[Seen],
    signed_in: &BTreeMap<String, Vec<usize>>,
    hits: &mut Vec<Hit>,
) {
    let time = |place: usize| events[place].ts.unwrap_or_default();
    let mut users: HashMap<String, BTreeSet<&str>> = HashMap::new();
    for (person, places) in signed_in {
        for &place in places {
            users
                .entry(network(&events[place].ip))
                .or_default()
                .insert(person);
        }
    }
    let mut by_address: BTreeMap<&str, Vec<(&str, usize)>> = BTreeMap::new();
    for (person, places) in signed_in {
        let mut before: HashSet<String> = HashSet::new();
        let mut found = vec![];
        let first = time(places[0]);
        for (count, &place) in places.iter().enumerate() {
            let ip = events[place].ip.as_str();
            if !is_public(ip) {
                continue;
            }
            let net = network(ip);
            let known = before.contains(&net);
            // A place that many people sign in from is an office, a school or a VPN.
            let shared = users.get(&net).map_or(0, BTreeSet::len) > 5;
            if !known && !shared && count >= 5 && time(place) - first >= 2 * DAY {
                found.push(place);
                if events[place].excluded.is_empty() {
                    by_address.entry(ip).or_default().push((person, place));
                }
            }
            before.insert(net);
        }
        // Someone whose network changes all the time is on a mobile one, so another change means little.
        let often = found.len() > 5;
        found.retain(|place| events[*place].excluded.is_empty());
        if !found.is_empty() && !often {
            hits.push(Hit {
                pattern: &NEW_ADDRESS,
                subject: ("user", person.clone()),
                events: found,
            });
        }
    }
    for (ip, found) in by_address {
        if found.len() >= 2 {
            let mut places: Vec<usize> = found.iter().map(|(_, place)| *place).collect();
            places.sort_unstable();
            hits.push(Hit {
                pattern: &SHARED_NEW,
                subject: ("ip", ip.to_string()),
                events: places,
            });
        }
    }
}

/* ---------- the answer for the page ---------- */

fn describe_subject(events: &[Seen], subject: (&str, &str), places: &[usize]) -> serde_json::Value {
    let distinct = |value: &dyn Fn(&Seen) -> Option<String>| -> Vec<String> {
        let all: BTreeSet<String> = places
            .iter()
            .filter_map(|place| value(&events[*place]))
            .collect();
        all.into_iter().collect()
    };
    let ips = distinct(&|event| (!event.ip.is_empty()).then(|| event.ip.clone()));
    let people = distinct(&Seen::person);
    let times: Vec<i64> = places
        .iter()
        .filter_map(|place| events[*place].ts)
        .collect();
    // The first ones show how it began, and the last one how it ended.
    let shown: Vec<_> = if places.len() <= SHOWN_EVENTS {
        places
            .iter()
            .map(|place| events[*place].describe())
            .collect()
    } else {
        places[..SHOWN_EVENTS - 1]
            .iter()
            .chain(places.last())
            .map(|place| events[*place].describe())
            .collect()
    };
    json!({"kind": subject.0, "value": subject.1, "count": places.len(), "first": times.iter().min(),
        "last": times.iter().max(), "ips": ips.iter().take(10).collect::<Vec<_>>(), "ip_count": ips.len(),
        "people": people.iter().take(10).collect::<Vec<_>>(), "people_count": people.len(), "events": shown})
}

/// Whom an event is about: the account, or else the address or computer.
pub(crate) fn subject_of(event: &Seen) -> (&'static str, String) {
    if let Some(person) = event.person() {
        return ("user", person);
    }
    if !event.ip.is_empty() {
        return ("ip", event.ip.to_lowercase());
    }
    event
        .links
        .iter()
        .find(|(kind, _)| *kind == LinkKind::Host)
        .map_or(("", String::new()), |(_, host)| ("host", host.clone()))
}

fn describe(logs: &CaseLogs) -> serde_json::Value {
    let mut by_rule: BTreeMap<u32, BTreeMap<(&str, String), Vec<usize>>> = BTreeMap::new();
    let counted = |(_, event): &(usize, &Seen)| event.excluded.is_empty();
    for (place, event) in logs.events.iter().enumerate().filter(counted) {
        for rule in &event.rules {
            if logs.rules.all[*rule as usize].level != "informational" {
                by_rule
                    .entry(*rule)
                    .or_default()
                    .entry(subject_of(event))
                    .or_default()
                    .push(place);
            }
        }
    }
    let subjects = |found: Vec<((&str, String), Vec<usize>)>| {
        let mut found = found;
        found.sort_by_key(|(_, places)| std::cmp::Reverse(places.len()));
        let (total, count) = (
            found.iter().map(|(_, places)| places.len()).sum::<usize>(),
            found.len(),
        );
        let shown: Vec<_> = found
            .iter()
            .take(SHOWN_SUBJECTS)
            .map(|((kind, value), places)| describe_subject(&logs.events, (kind, value), places))
            .collect();
        (total, count, shown)
    };
    let mut findings = vec![];
    for (rule, found) in by_rule {
        let rule = &logs.rules.all[rule as usize];
        let (events, count, subjects) = subjects(found.into_iter().collect());
        findings.push(json!({"id": rule.id, "title": rule.title, "level": rule.level, "description": rule.description,
            "normal": rule.normal, "author": rule.author, "own": rule.own, "techniques": rule.techniques,
            "references": rule.references, "events": events, "subject_count": count, "subjects": subjects}));
    }
    let hits = find_patterns(&logs.events, &logs.rules.off);
    for pattern in PATTERNS {
        let mut found: BTreeMap<(&str, String), Vec<usize>> = BTreeMap::new();
        for hit in hits.iter().filter(|hit| hit.pattern.id == pattern.id) {
            found
                .entry(hit.subject.clone())
                .or_default()
                .extend(&hit.events);
        }
        if found.is_empty() {
            continue;
        }
        found.values_mut().for_each(|places| places.sort_unstable());
        let (events, count, subjects) = subjects(found.into_iter().collect());
        findings.push(json!({"id": pattern.id, "title": pattern.title, "level": pattern.level,
            "description": pattern.description, "normal": [pattern.normal], "author": "LogLens", "own": false,
            "techniques": [pattern.technique], "references": [], "events": events, "subject_count": count,
            "subjects": subjects}));
    }
    let files: Vec<_> = logs
        .files
        .iter()
        .map(|((file, _), seen)| {
            let known = seen.product.id != "unknown";
            json!({"file": file, "product": seen.product.label, "known": known,
                "confirmed": seen.product.confirmed, "events": seen.events, "timed": seen.timed,
                "zone_unknown": seen.zone_unknown, "people": seen.people, "addresses": seen.addresses,
                "sign_ins": seen.sign_ins, "rules": seen.rules.len(),
                "product_rules": seen.rules.iter().filter(|rule| known && logs.rules.all[**rule as usize].is_for_a_product()).count()})
        })
        .collect();
    let (rules_on, rules_off) = logs.rules.on_and_off();
    json!({"findings": findings, "files": files, "repos": logs.repos, "unchecked": logs.unchecked,
        "events": logs.events.len(), "exclusions": logs.exclusions.describe(logs.events.iter().map(|event| &event.excluded[..])),
        "rules": rules_on, "rules_off": rules_off})
}

pub(crate) async fn case_findings(State(app): State<Shared>, Path(id): Path<String>) -> Response {
    with_case_logs(app, id, describe).await
}

/// The ATT&CK techniques that the rules find in one event, each with the titles of its rules. Rules that are only clues don't
/// count, and neither does anything in an excluded event, as on the Findings tab.
fn techniques_in(
    event: &Event,
    rules: &Rules,
    exclusions: &Exclusions,
) -> BTreeMap<String, Vec<String>> {
    let mut names = Names::default();
    let view = View::new(event, &mut names);
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if !exclusions.matching(&view).is_empty() {
        return found;
    }
    for place in rules.matching(&view) {
        let rule = &rules.all[place as usize];
        if rule.level != "informational" {
            for technique in &rule.techniques {
                let titles = found.entry(technique.clone()).or_default();
                if !titles.contains(&rule.title) {
                    titles.push(rule.title.clone());
                }
            }
        }
    }
    found
}

/// Checks only the event that is open, so the size of the log makes no difference.
pub(crate) async fn event_techniques(
    State(app): State<Shared>,
    Path((id, event_id)): Path<(String, u64)>,
    Query(selection): Query<RepoSelection>,
) -> Response {
    let repo_id = selection.repo.as_deref().unwrap_or("default");
    let (event, of_case) = {
        let mut cases = app.cases.write().unwrap();
        let case = match ensure_repository_events_loaded(&mut cases, &id, repo_id) {
            Ok(case) => case,
            Err(error) if error == "Case not found" || error == "Log repository not found" => {
                return StatusCode::NOT_FOUND.into_response()
            }
            Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        };
        let Some(event) = case.events.iter().find(|event| event.id == event_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        (event.clone(), case.case.finding_exclusions.clone())
    };
    let found = load_rules(&app.settings_dir).and_then(|rules| {
        let everywhere = exclusions::saved(&app.settings_dir)?;
        let exclusions = Exclusions::new(&of_case, &everywhere);
        Ok(techniques_in(&event, &rules, &exclusions))
    });
    match found {
        Ok(found) => {
            let found: Vec<_> = found
                .into_iter()
                .map(|(id, rules)| json!({"id": id, "rules": rules}))
                .collect();
            Json(found).into_response()
        }
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{rules::tests::built_in, seen::tests::import};

    /// Files as they are imported, in one log set.
    pub(crate) fn case_logs(files: &[(&str, String)]) -> CaseLogs {
        case_logs_without(files, &[])
    }
    pub(crate) fn case_logs_without(
        files: &[(&str, String)],
        excluded: &[(&str, &str)],
    ) -> CaseLogs {
        let excluded: Vec<Exclusion> = excluded
            .iter()
            .map(|(kind, value)| Exclusion {
                kind: kind.to_string(),
                value: value.to_string(),
                ..Default::default()
            })
            .collect();
        let exclusions = Exclusions::new(&excluded, &[]);
        let rules = Arc::new(built_in());
        let mut all = vec![];
        for (name, text) in files {
            for mut event in import(name, text) {
                event.id = all.len() as u64 + 1;
                all.push(event);
            }
        }
        let checked = check_events(&all, &rules, &exclusions);
        let mut events = checked.events;
        events.sort_by_key(|event| (event.ts.is_none(), event.ts, event.id));
        CaseLogs {
            events,
            files: checked.files,
            rules,
            repos: vec!["default".into()],
            unchecked: vec![],
            exclusions,
        }
    }
    /// Lines of day, time, account, event and address.
    pub(crate) fn vpn(lines: &[(&str, &str, &str, &str)]) -> String {
        lines
            .iter()
            .map(|(at, user, event, ip)| format!("{{\"timestamp\":\"2026-11-{at}Z\",\"user\":\"{user}\",\"event\":\"{event}\",\"ip\":\"{ip}\"}}\n"))
            .collect()
    }
    fn found(files: &[(&str, String)]) -> Vec<(&'static str, String, usize)> {
        find_patterns(&case_logs(files).events, &BTreeSet::new())
            .into_iter()
            .map(|hit| (hit.pattern.id, hit.subject.1, hit.events.len()))
            .collect()
    }
    fn failures(count: usize) -> String {
        (0..count)
            .map(|i| {
                vpn(&[(
                    &format!("05T09:{i:02}:00"),
                    "a@example.org",
                    "login_failed",
                    "203.0.113.9",
                )])
            })
            .collect()
    }

    #[test]
    fn guessed_passwords_are_told_from_failed_guessing() {
        assert!(found(&[("v.jsonl", failures(9))]).is_empty());
        assert_eq!(
            found(&[("v.jsonl", failures(10))]),
            [("loglens-guessing", "a@example.org".into(), 10)]
        );
        let worked = failures(12)
            + &vpn(&[(
                "05T09:20:00",
                "a@example.org",
                "login_success",
                "203.0.113.9",
            )]);
        assert_eq!(
            found(&[("v.jsonl", worked)]),
            [("loglens-guessed", "a@example.org".into(), 13)]
        );
        // Someone who signs in from home while an attacker guesses has not been guessed.
        let elsewhere = failures(12)
            + &vpn(&[(
                "05T09:20:00",
                "a@example.org",
                "login_success",
                "198.51.100.4",
            )]);
        assert_eq!(found(&[("v.jsonl", elsewhere)])[0].0, "loglens-guessing");
    }

    #[test]
    fn the_same_events_in_two_exports_count_once() {
        assert!(found(&[("a.jsonl", failures(6)), ("b.jsonl", failures(6))]).is_empty());
    }

    #[test]
    fn one_address_on_many_accounts_is_found() {
        let people: String = (0..6)
            .map(|i| {
                vpn(&[(
                    &format!("05T09:0{i}:00"),
                    &format!("user{i}@example.org"),
                    "login_failed",
                    "203.0.113.9",
                )])
            })
            .collect();
        assert_eq!(
            found(&[("v.jsonl", people)]),
            [("loglens-spray", "203.0.113.9".into(), 6)]
        );
    }

    fn history(user: &str) -> String {
        (1..=6)
            .map(|day| {
                vpn(&[(
                    &format!("0{day}T08:00:00"),
                    user,
                    "login_success",
                    "198.51.100.4",
                )])
            })
            .collect()
    }
    #[test]
    fn a_new_network_needs_a_history_and_two_accounts_make_it_serious() {
        let new = |user: &str| vpn(&[("08T02:00:00", user, "login_success", "203.0.113.9")]);
        assert!(found(&[("v.jsonl", new("a@example.org"))]).is_empty());
        let one = history("a@example.org") + &new("a@example.org");
        assert_eq!(
            found(&[("v.jsonl", one.clone())]),
            [("loglens-new-address", "a@example.org".into(), 1)]
        );
        let two = one + &history("b@example.org") + &new("b@example.org");
        assert!(found(&[("v.jsonl", two)]).contains(&(
            "loglens-shared-new",
            "203.0.113.9".into(),
            2
        )));
        // Another address of the same provider is not news.
        let near = history("a@example.org")
            + &vpn(&[(
                "08T02:00:00",
                "a@example.org",
                "login_success",
                "198.51.100.77",
            )]);
        assert!(found(&[("v.jsonl", near)]).is_empty());
    }

    #[test]
    fn repeated_prompts_count_only_when_one_was_approved() {
        let duo = |results: &[&str]| {
            let rows: Vec<String> = results.iter().enumerate().map(|(i, result)| format!(r#"{{"access_device":{{"ip":"203.0.113.9"}},"email":"a@example.org","factor":"duo_push","isotimestamp":"2026-11-05T14:0{i}:00Z","result":"{result}","txid":"{i}"}}"#)).collect();
            format!("[{}]", rows.join(","))
        };
        assert!(found(&[("d.json", duo(&["denied", "denied", "denied"]))]).is_empty());
        assert_eq!(
            found(&[("d.json", duo(&["denied", "denied", "denied", "success"]))]),
            [("loglens-push-fatigue", "a@example.org".into(), 4)]
        );
    }

    #[test]
    fn times_without_a_zone_are_not_compared_with_other_files() {
        let local = |name: &'static str| {
            (
                name,
                failures(6)
                    .replace("Z\"", "\"")
                    .replace("09:0", if name == "a.jsonl" { "09:0" } else { "09:1" }),
            )
        };
        let logs = case_logs(&[local("a.jsonl"), local("b.jsonl")]);
        assert!(logs.events.iter().all(|event| event.zone_unknown));
        assert!(find_patterns(&logs.events, &logs.rules.off).is_empty());
    }

    #[test]
    fn the_answer_says_what_could_be_checked_in_each_file() {
        let answer = describe(&case_logs(&[
            ("vpn.jsonl", failures(10)),
            ("okta.json", r#"[{"published":"2026-11-05T14:15:00Z","eventType":"user.mfa.factor.reset_all","displayMessage":"Reset","actor":{"alternateId":"a@example.org"},"outcome":{"result":"SUCCESS"}}]"#.into()),
        ]));
        let files = answer["files"].as_array().unwrap();
        assert_eq!(
            (
                files[0]["product"].as_str(),
                files[0]["confirmed"].as_bool()
            ),
            (Some("Okta"), Some(false))
        );
        assert!(files[0]["product_rules"].as_u64() > Some(0));
        assert_eq!(
            (files[1]["known"].as_bool(), files[1]["sign_ins"].as_u64()),
            (Some(false), Some(10))
        );
        let titles: Vec<_> = answer["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["title"].as_str().unwrap())
            .collect();
        assert_eq!(
            titles,
            [
                "Okta sign-in methods were removed or reset",
                "Many failed sign-ins for one account"
            ]
        );
        assert_eq!(answer["findings"][1]["subjects"][0]["count"], 10);
    }

    #[test]
    fn one_event_gets_the_techniques_of_the_rules_it_matches() {
        let lines = |command: &str| {
            format!("@timestamp,#event_simpleName,ComputerName,UserName,CommandLine,aid\n1793888100000,ProcessRollup2,HOST1,a,{command},x")
        };
        let techniques = |command: &str, excluded: &[Exclusion]| {
            let event = import("cs.csv", &lines(command)).remove(0);
            techniques_in(&event, &built_in(), &Exclusions::new(excluded, &[]))
        };
        let hidden = "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA";
        let found = techniques(hidden, &[]);
        assert_eq!(found["T1059.001"], ["PowerShell ran a hidden command"]);
        assert!(techniques("powershell.exe -File backup.ps1", &[]).is_empty());
        let trusted = Exclusion {
            value: "HOST1".into(),
            ..Default::default()
        };
        assert!(techniques(hidden, &[trusted]).is_empty());
    }

    #[test]
    fn an_exclusion_counts_for_every_finding_and_any_column() {
        let other = failures(10)
            .replace("a@example.org", "b@example.org")
            .replace("203.0.113.9", "198.51.100.7");
        let logs = (failures(12) + &other).replace("\"ip\"", "\"laptop\":\"PC-7\",\"ip\"");
        // One account name in another column, as when someone shares a file with a person.
        let files = [("vpn.jsonl", logs.replacen("PC-7", "b@example.org", 12))];
        let accounts = |kind: &str, value: &str| -> Vec<String> {
            describe(&case_logs_without(&files, &[(kind, value)]))["findings"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|finding| finding["subjects"].as_array().unwrap())
                .map(|subject| subject["value"].as_str().unwrap().to_string())
                .collect()
        };
        let (a, b) = ("a@example.org", "b@example.org");
        for value in [
            "203.0.113.0/24",
            "203.0.113.9",
            "203.0.113.*",
            "A@example.org",
        ] {
            assert_eq!(accounts("", value), [b], "{value}");
        }
        assert_eq!(accounts("", "pc-7"), [a]);
        assert_eq!(accounts("user", b), [a]);
        assert!(accounts("", b).is_empty());
        assert!(accounts("event", "login_failed").is_empty());
        // Half a value hides nothing.
        assert_eq!(accounts("", "203.0.113"), [a, b]);
        assert_eq!(accounts("ip", "203.0.113"), [a, b]);
        let answer = describe(&case_logs_without(&files, &[("ip", "203.0.113.9")]));
        assert_eq!(answer["exclusions"][0]["events"], 12);
    }

    #[test]
    fn an_attack_from_elsewhere_shows_although_the_office_is_excluded() {
        let office: String = (0..80)
            .map(|i| format!("{{\"timestamp\":\"2026-11-05T09:{:02}:{:02}Z\",\"user\":\"a@example.org\",\"event\":\"FileDownloaded\",\"ip\":\"203.0.113.9\"}}\n", i / 2, i % 2))
            .collect();
        let away = (0..55)
            .map(|i| format!("{{\"timestamp\":\"2026-11-06T02:{i:02}:00Z\",\"user\":\"a@example.org\",\"event\":\"FileDownloaded\",\"ip\":\"198.51.100.7\"}}\n"))
            .collect::<String>();
        let files = [("files.jsonl", office + &away)];
        let logs = case_logs_without(&files, &[("", "203.0.113.9")]);
        let hits = find_patterns(&logs.events, &logs.rules.off);
        assert_eq!(
            hits.iter().map(|hit| hit.events.len()).collect::<Vec<_>>(),
            [55]
        );
    }
}
