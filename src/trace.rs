//! Trace back: from one account, address, link, file or app to how the attack probably began, and to who else it reached.
//! It follows values that events share, and gives the reason for each step. It never claims more than the logs show.
use crate::{
    findings::{
        find_patterns, network, with_case_logs, CaseLogs, Hit, Pattern, Seen, GUESSED, GUESSING,
        PATTERNS, SPRAYED,
    },
    rules::Step,
    seen::{is_public, LinkKind, SignIn},
    *,
};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// How long before a suspicious sign-in a dangerous message can be its cause, and how long for any clicked link.
const BEFORE: i64 = 3 * DAY;
const BEFORE_ANY_CLICK: i64 = DAY;
/// How long after it entered an account an attacker's steps are followed.
const AFTER: i64 = 14 * DAY;
const MAX_STEPS: usize = 60;
const MAX_VALUES: usize = 200;
const MAX_ACCOUNTS: usize = 200;

type Value = (LinkKind, String);

#[derive(Deserialize)]
pub(crate) struct TraceRequest {
    kind: String,
    value: String,
}

/// What makes an event suspicious by itself.
struct Sign {
    title: String,
    step: Option<Step>,
    techniques: Vec<String>,
}

/// How an account is connected to the attack.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Part {
    /// Someone else probably used it.
    Entered,
    Clicked,
    /// Sign-ins were tried, and none worked.
    Tried,
    Received,
}

struct Trace<'a> {
    events: &'a [Seen],
    logs: &'a CaseLogs,
    signs: HashMap<usize, Vec<Sign>>,
    hits: Vec<Hit>,
    by_value: HashMap<(LinkKind, &'a str), Vec<usize>>,
    by_person: HashMap<String, Vec<usize>>,
    /// Events of the attack, each with how it is connected.
    chosen: BTreeMap<usize, String>,
    values: BTreeMap<Value, String>,
    shared: Vec<(Value, usize)>,
    accounts: BTreeMap<String, (Part, String, Option<i64>)>,
    waiting: Vec<Work>,
}
enum Work {
    Value(Value),
    /// An account, and the event that shows someone else used it.
    Account(String, usize),
}

fn minutes(time: i64) -> String {
    let (count, unit) = match time {
        ..HOUR => (time / MINUTE, "minute"),
        HOUR..DAY => (time / HOUR, "hour"),
        _ => (time / DAY, "day"),
    };
    match count {
        0 => "less than a minute".into(),
        1 => format!("1 {unit}"),
        _ => format!("{count} {unit}s"),
    }
}
fn kind_name(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::User => "account",
        LinkKind::Ip => "address",
        LinkKind::Message => "message",
        LinkKind::Domain => "site",
        LinkKind::Url => "link",
        LinkKind::Hash => "file",
        LinkKind::App => "app",
        LinkKind::Host => "computer",
        LinkKind::Sender => "sender",
    }
}

impl<'a> Trace<'a> {
    /// An excluded match is not a sign of an attack, but its event is still followed when it shares a value.
    fn new(logs: &'a CaseLogs) -> Self {
        let events = &logs.events[..];
        let mut signs: HashMap<usize, Vec<Sign>> = HashMap::new();
        for (place, event) in events.iter().enumerate() {
            for rule in event
                .rules
                .iter()
                .map(|rule| &logs.rules.all[*rule as usize])
            {
                if matches!(rule.level, "medium" | "high" | "critical") && event.excluded.is_empty()
                {
                    signs.entry(place).or_default().push(Sign {
                        title: rule.title.clone(),
                        step: rule.step,
                        techniques: rule.techniques.clone(),
                    });
                }
            }
        }
        let hits = find_patterns(events, &logs.rules.off);
        for hit in &hits {
            let step = |pattern: &Pattern, place: usize| {
                if events[place].sign_in == Some(SignIn::Success) {
                    Some(Step::SignIn)
                } else if [GUESSED.id, GUESSING.id, SPRAYED.id].contains(&pattern.id) {
                    Some(Step::Entry)
                } else {
                    None
                }
            };
            for &place in &hit.events {
                signs.entry(place).or_default().push(Sign {
                    title: hit.pattern.title.into(),
                    step: step(hit.pattern, place),
                    techniques: vec![hit.pattern.technique.into()],
                });
            }
        }
        let mut by_value: HashMap<(LinkKind, &str), Vec<usize>> = HashMap::new();
        let mut by_person: HashMap<String, Vec<usize>> = HashMap::new();
        for (place, event) in events.iter().enumerate() {
            for (kind, value) in &event.links {
                if *kind == LinkKind::User {
                    by_person.entry(value.clone()).or_default().push(place);
                } else {
                    by_value.entry((*kind, value)).or_default().push(place);
                }
            }
        }
        Self {
            events,
            logs,
            signs,
            hits,
            by_value,
            by_person,
            chosen: BTreeMap::new(),
            values: BTreeMap::new(),
            shared: vec![],
            accounts: BTreeMap::new(),
            waiting: vec![],
        }
    }

    fn step(&self, place: usize) -> Option<Step> {
        let event = &self.events[place];
        let own = self
            .signs
            .get(&place)
            .into_iter()
            .flatten()
            .filter_map(|sign| sign.step);
        let clues = event
            .rules
            .iter()
            .filter_map(|rule| self.logs.rules.all[*rule as usize].step);
        let steps: Vec<Step> = own.chain(clues).collect();
        // An alert says that something was noticed, so another step says more about what happened.
        let named = steps.iter().copied().find(|step| *step != Step::Alert);
        named.or(steps.first().copied()).or(match event.sign_in {
            Some(SignIn::Success) => Some(Step::SignIn),
            Some(_) => Some(Step::Entry),
            None => event.download.then_some(Step::Act),
        })
    }

    /// The people who did something with a value, and not only those a message was sent to.
    fn people(&self, places: &[usize]) -> BTreeSet<String> {
        places
            .iter()
            .filter_map(|place| self.events[*place].person())
            .collect()
    }

    /// Whether few enough people use a value that it can point to an attacker. Everyone uses the office's address.
    fn is_telling(&self, kind: LinkKind, people: usize) -> bool {
        let part = |share: usize| people <= 5 || people * share <= self.by_person.len();
        match kind {
            LinkKind::Message => true,
            LinkKind::Hash => people <= 50,
            LinkKind::Domain | LinkKind::Url => people <= 50 && part(5),
            _ => people <= 5,
        }
    }

    fn follow(&mut self, value: Value, why: String) {
        if self.values.contains_key(&value) || self.values.len() >= MAX_VALUES {
            return;
        }
        if value.0 == LinkKind::Ip && !is_public(&value.1) {
            return;
        }
        let places = self
            .by_value
            .get(&(value.0, value.1.as_str()))
            .cloned()
            .unwrap_or_default();
        let people = self.people(&places).len();
        if !self.is_telling(value.0, people) {
            if !self.shared.iter().any(|(known, _)| *known == value) {
                self.shared.push((value, people));
            }
            return;
        }
        self.values.insert(value.clone(), why);
        self.waiting.push(Work::Value(value));
    }

    fn choose(&mut self, place: usize, why: impl FnOnce() -> String) {
        self.chosen.entry(place).or_insert_with(why);
    }

    fn connect(&mut self, person: String, part: Part, how: String, place: usize) {
        let ts = self.events[place].ts;
        let entry = self.accounts.get(&person);
        // The strongest connection is kept, and the earliest event of it.
        if entry.is_some_and(|(known, _, first)| {
            (*known, first.unwrap_or(i64::MAX)) <= (part, ts.unwrap_or(i64::MAX))
        }) {
            return;
        }
        let entered = entry.is_some_and(|(known, _, _)| *known == Part::Entered);
        if entry.is_none() && self.accounts.len() >= MAX_ACCOUNTS {
            return;
        }
        self.accounts.insert(person.clone(), (part, how, ts));
        if part == Part::Entered && !entered {
            self.waiting.push(Work::Account(person, place));
        }
    }

    /// Whether an account already used an address's network on three or more days. Then it is the person's own.
    fn is_usual(&self, person: &str, ip: &str, until: Option<i64>) -> bool {
        let net = network(ip);
        let days: HashSet<i64> = self
            .by_person
            .get(person)
            .into_iter()
            .flatten()
            .map(|place| &self.events[*place])
            .filter(|event| network(&event.ip) == net)
            .filter_map(|event| event.ts.filter(|ts| until.is_none_or(|until| *ts < until)))
            .map(|ts| ts.div_euclid(DAY))
            .collect();
        days.len() >= 3
    }

    fn work(&mut self) {
        // Breadth first, so that a value close to the start gives the reason.
        let mut at = 0;
        while at < self.waiting.len() {
            let work = std::mem::replace(
                &mut self.waiting[at],
                Work::Value((LinkKind::Host, String::new())),
            );
            at += 1;
            match work {
                Work::Value(value) => self.visit_value(value),
                Work::Account(person, place) => self.visit_account(&person, place),
            }
        }
    }

    fn visit_value(&mut self, (kind, value): Value) {
        let places = self
            .by_value
            .get(&(kind, value.as_str()))
            .cloned()
            .unwrap_or_default();
        for place in places {
            let event = &self.events[place];
            let why = format!("Same {}: {value}", kind_name(kind));
            let step = self.step(place);
            self.choose(place, || why.clone());
            if let Some(person) = event.person() {
                let failed = matches!(event.sign_in, Some(SignIn::Failure | SignIn::SecondStep));
                match (kind, step) {
                    (_, _) if failed => self.connect(
                        person,
                        Part::Tried,
                        format!("Failed sign-in from {}", event.ip),
                        place,
                    ),
                    (LinkKind::Ip, Some(Step::Click)) => {
                        self.connect(person, Part::Clicked, why, place)
                    }
                    (LinkKind::Ip | LinkKind::App, _) => {
                        self.connect(person, Part::Entered, why, place)
                    }
                    (LinkKind::Host, _) => {
                        if self.signs.contains_key(&place) {
                            self.connect(person, Part::Entered, why, place);
                        }
                    }
                    (_, Some(Step::Click)) => self.connect(person, Part::Clicked, why, place),
                    (LinkKind::Hash, Some(Step::Run)) => {
                        self.connect(person, Part::Entered, why, place)
                    }
                    _ => {}
                }
            }
            if step == Some(Step::Deliver) {
                let to: Vec<String> = event
                    .links
                    .iter()
                    .filter(|(kind, _)| *kind == LinkKind::User)
                    .map(|(_, person)| person.clone())
                    .collect();
                for person in to {
                    self.connect(
                        person,
                        Part::Received,
                        format!("Same {}: {value}", kind_name(kind)),
                        place,
                    );
                }
            }
            // A message leads to its link and its file, and back.
            if matches!(kind, LinkKind::Message | LinkKind::Url | LinkKind::Hash) {
                self.follow_content(place, "It belongs to the same message");
            }
        }
    }

    fn follow_content(&mut self, place: usize, why: &str) {
        let content: Vec<Value> = self.events[place]
            .links
            .iter()
            .filter(|(kind, _)| {
                matches!(
                    kind,
                    LinkKind::Message | LinkKind::Domain | LinkKind::Url | LinkKind::Hash
                )
            })
            .cloned()
            .collect();
        for value in content {
            self.follow(value, why.into());
        }
    }

    /// Looks at what led to an account being entered, and at what was done with it afterwards.
    fn visit_account(&mut self, person: &str, entry: usize) {
        let Some(entered) = self.events[entry].ts else {
            return;
        };
        if self.events[entry].zone_unknown {
            return;
        }
        let ip = self.events[entry].ip.to_lowercase();
        if !ip.is_empty() && !self.is_usual(person, &ip, Some(entered)) {
            self.follow(
                (LinkKind::Ip, ip),
                format!("Not an address {person} usually has, when someone else used the account"),
            );
        }
        let places = self.by_person.get(person).cloned().unwrap_or_default();
        let mut last_click = None;
        for place in places {
            let event = &self.events[place];
            let (Some(ts), false) = (event.ts, event.zone_unknown) else {
                continue;
            };
            let step = self.step(place);
            let sign = self
                .signs
                .get(&place)
                .and_then(|signs| signs.first())
                .map(|sign| sign.title.clone());
            if (entered - BEFORE..entered).contains(&ts) {
                let ago = minutes(entered - ts);
                match (step, sign) {
                    (Some(Step::Deliver | Step::Click | Step::Entry | Step::Run), Some(title)) => {
                        self.choose(place, || {
                            format!("{title}, {ago} before someone else used {person}")
                        });
                        self.follow_content(place, "Part of what came before");
                    }
                    (Some(Step::Click), None) if entered - ts <= BEFORE_ANY_CLICK => {
                        last_click = Some(place)
                    }
                    _ => {}
                }
            } else if (entered..entered + AFTER).contains(&ts) {
                let known = !event.ip.is_empty()
                    && self
                        .values
                        .contains_key(&(LinkKind::Ip, event.ip.to_lowercase()));
                let later = minutes(ts - entered);
                match step {
                    Some(Step::Persist | Step::Act | Step::Run) if known || sign.is_some() => {
                        self.choose(place, || match sign {
                            Some(title) => {
                                format!("{title}, {later} after someone else first used {person}")
                            }
                            None => format!(
                                "Same address, {later} after someone else first used {person}"
                            ),
                        });
                        if step == Some(Step::Persist) {
                            let apps: Vec<Value> = event
                                .links
                                .iter()
                                .filter(|(kind, _)| *kind == LinkKind::App)
                                .cloned()
                                .collect();
                            for app in apps {
                                self.follow(
                                    app,
                                    format!(
                                        "It got access to {person} after someone else used the account"
                                    ),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // The last click before is a lead and not proof, so it only counts when nothing dangerous was found.
        let explained = self.chosen.keys().any(|place| {
            self.events[*place].person().as_deref() == Some(person)
                && self.events[*place].ts.is_some_and(|ts| ts < entered)
                && matches!(
                    self.step(*place),
                    Some(Step::Deliver | Step::Click | Step::Run)
                )
        });
        if let (Some(place), false) = (last_click, explained) {
            let ago = minutes(entered - self.events[place].ts.unwrap_or(entered));
            self.choose(place, || format!("The last link or file that {person} opened, {ago} before someone else used the account. Check whether it is the cause"));
            self.follow_content(place, "Opened shortly before someone else used the account");
        }
    }

    /// Starts from an account: its suspicious events, and the addresses they came from.
    fn begin_with_person(&mut self, person: &str) {
        let places = self.by_person.get(person).cloned().unwrap_or_default();
        for place in places {
            let event = &self.events[place];
            // A message about someone is not something they did.
            let own = event.person().as_deref() == Some(person);
            let Some(title) = self
                .signs
                .get(&place)
                .and_then(|signs| signs.first())
                .map(|sign| sign.title.clone())
            else {
                continue;
            };
            let step = self.step(place);
            self.choose(place, || title.clone());
            if !own {
                self.connect(person.into(), Part::Received, title, place);
                self.follow_content(place, "Part of a suspicious message");
                continue;
            }
            let failed = matches!(event.sign_in, Some(SignIn::Failure | SignIn::SecondStep));
            let usual = self.is_usual(person, &event.ip, event.ts);
            match step {
                Some(Step::Click) => {
                    self.connect(person.into(), Part::Clicked, title.clone(), place);
                    self.follow_content(place, "Part of a suspicious message");
                }
                _ if failed => self.connect(person.into(), Part::Tried, title.clone(), place),
                _ => self.connect(person.into(), Part::Entered, title.clone(), place),
            }
            if !usual
                && step != Some(Step::Click)
                && step != Some(Step::Deliver)
                && !event.ip.is_empty()
            {
                self.follow(
                    (LinkKind::Ip, event.ip.to_lowercase()),
                    format!("{title}, for {person}"),
                );
            }
        }
    }

    /// The rules that events of the asked value hit. Low ones are included, which are too weak to be a sign.
    fn rules_hit(&self, places: &BTreeSet<usize>) -> Vec<serde_json::Value> {
        let mut found: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for &place in places {
            let event = &self.events[place];
            if event.excluded.is_empty() {
                for rule in &event.rules {
                    found.entry(*rule).or_default().push(place);
                }
            }
        }
        let describe = |id: &str, title: &str, level: &str, about: &str, places: &[usize]| {
            let times = || places.iter().filter_map(|place| self.events[*place].ts);
            json!({"id": id, "title": title, "level": level, "description": about, "events": places.len(),
                "first": times().min(), "last": times().max()})
        };
        let mut rules: Vec<_> = found
            .iter()
            .map(|(rule, places)| (&self.logs.rules.all[*rule as usize], places))
            .filter(|(rule, _)| rule.level != "informational")
            .map(|(rule, places)| {
                describe(&rule.id, &rule.title, rule.level, &rule.description, places)
            })
            .collect();
        for pattern in PATTERNS {
            let hit: BTreeSet<usize> = self
                .hits
                .iter()
                .filter(|hit| hit.pattern.id == pattern.id)
                .flat_map(|hit| &hit.events)
                .filter(|place| places.contains(place))
                .copied()
                .collect();
            if !hit.is_empty() {
                let hit: Vec<usize> = hit.into_iter().collect();
                rules.push(describe(
                    pattern.id,
                    pattern.title,
                    pattern.level,
                    pattern.description,
                    &hit,
                ));
            }
        }
        rules
    }

    /* ---------- the answer ---------- */

    fn answer(self, asked: &str) -> serde_json::Value {
        // Many events of one kind are one step.
        type Same = (Option<Step>, String, String, String);
        let mut groups: HashMap<Same, usize> = HashMap::new();
        let mut steps: Vec<(usize, usize, Option<i64>)> = vec![];
        let mut unplaced: BTreeMap<&str, usize> = BTreeMap::new();
        for place in self.chosen.keys().copied() {
            let event = &self.events[place];
            if event.ts.is_none() || event.zone_unknown {
                *unplaced.entry(&event.file).or_default() += 1;
                continue;
            }
            let key = (
                self.step(place),
                event.actor.to_lowercase(),
                event.ip.clone(),
                event.event.clone(),
            );
            match groups.get(&key) {
                Some(at) => {
                    steps[*at].1 += 1;
                    steps[*at].2 = event.ts;
                }
                None => {
                    groups.insert(key, steps.len());
                    steps.push((place, 1, event.ts));
                }
            }
        }
        let start = steps.first().map(|(place, _, _)| *place);
        let left_out = steps.len().saturating_sub(MAX_STEPS);
        if left_out > 0 {
            // The start stays, and then what is suspicious by itself, in order.
            let mut kept: Vec<_> = steps.iter().copied().enumerate().collect();
            kept.sort_by_key(|(at, (place, _, _))| {
                (*at != 0 && !self.signs.contains_key(place), *at)
            });
            kept.truncate(MAX_STEPS);
            kept.sort_by_key(|(at, _)| *at);
            steps = kept.into_iter().map(|(_, step)| step).collect();
        }
        let described: Vec<_> = steps
            .iter()
            .map(|(place, count, last)| {
                let signs = self.signs.get(place);
                let titles: BTreeSet<&str> = signs.into_iter().flatten().map(|sign| sign.title.as_str()).collect();
                let techniques: BTreeSet<&str> =
                    signs.into_iter().flatten().flat_map(|sign| &sign.techniques).map(String::as_str).collect();
                json!({"event": self.events[*place].describe(), "count": count, "last": last, "step": self.step(*place),
                    "why": self.chosen[place], "signs": titles, "techniques": techniques})
            })
            .collect();
        let accounts: Vec<_> = {
            let mut all: Vec<_> = self.accounts.iter().collect();
            all.sort_by_key(|(name, (part, _, first))| (*part, first.is_none(), *first, *name));
            all.into_iter()
                .map(|(name, (part, how, first))| {
                    let part = match part {
                        Part::Entered => "entered",
                        Part::Clicked => "clicked",
                        Part::Tried => "tried",
                        Part::Received => "received",
                    };
                    json!({"account": name, "part": part, "how": how, "first": first})
                })
                .collect()
        };
        let values: Vec<_> = self
            .values
            .iter()
            .map(|((kind, value), why)| {
                let places = self
                    .by_value
                    .get(&(*kind, value.as_str()))
                    .map_or(0, Vec::len);
                json!({"kind": kind, "value": value, "why": why, "events": places})
            })
            .collect();
        let shared: Vec<_> = self
            .shared
            .iter()
            .map(|((kind, value), people)| json!({"kind": kind, "value": value, "people": people}))
            .collect();
        json!({"asked": asked, "steps": described, "left_out": left_out,
            "start": start.map(|place| self.explain_start(place)), "gaps": self.gaps(start), "accounts": accounts,
            "values": values, "shared": shared, "repos": self.logs.repos, "unchecked": self.logs.unchecked,
            "unplaced": unplaced.iter().map(|(file, count)| json!({"file": file, "events": count})).collect::<Vec<_>>()})
    }

    fn explain_start(&self, place: usize) -> serde_json::Value {
        let (kind, text) = match self.step(place) {
            Some(Step::Deliver) => ("message", "A message is the earliest sign. These logs show that it arrived, and the steps below show whether someone acted on it."),
            Some(Step::Click) => ("click", "An opened link or file is the earliest sign. A click doesn't prove that a password was entered or a program was run."),
            Some(Step::Entry) if self.events[place].sign_in.is_some() => ("guessing", "Failed sign-ins are the earliest sign, so the attacker may have guessed or tried known passwords."),
            Some(Step::Entry) => ("entry", "An attempt to break in is the earliest sign. The steps below show whether it led to anything."),
            Some(Step::SignIn) => ("signin", "A sign-in is the earliest sign. These logs don't show how the attacker got the password or session."),
            Some(Step::Run) => ("program", "A program or command is the earliest sign. These logs don't show what started it."),
            Some(Step::Persist | Step::Act) => ("later", "This is usually a later step of an attack, so the start is probably missing from these logs."),
            Some(Step::Alert) | None => ("unknown", "This is the earliest connected event. Read it to see whether the attack began here."),
        };
        json!({"kind": kind, "text": text, "event": self.events[place].describe()})
    }

    /// What is missing that could change the answer.
    fn gaps(&self, start: Option<usize>) -> Vec<String> {
        let mut gaps = vec![];
        let Some((place, ts)) = start.and_then(|place| Some((place, self.events[place].ts?)))
        else {
            return gaps;
        };
        let covers = |ids: &[&str]| {
            self.logs.files.values().any(|file| {
                ids.contains(&file.product.id)
                    && file.first.is_some_and(|first| first <= ts)
                    && file.last.is_some_and(|last| last >= ts - BEFORE)
            })
        };
        let step = self.step(place);
        if !matches!(step, Some(Step::Deliver | Step::Click))
            && !covers(&["gmail", "proofpoint", "checkpoint-harmony", "defender"])
        {
            gaps.push("No email log covers the three days before the likely start, so a harmful message would not show.".into());
        }
        let has_sign_ins = self.events.iter().any(|event| event.sign_in.is_some());
        if !has_sign_ins {
            gaps.push("No sign-ins were recognized in these logs, so how the accounts were entered would not show.".into());
        }
        let earliest = self.events.first().and_then(|event| event.ts);
        if let Some(earliest) = earliest.filter(|earliest| ts - earliest < 7 * DAY) {
            gaps.push(format!(
                "The logs begin {} before the likely start. Older logs may show an earlier one.",
                minutes(ts - earliest)
            ));
        }
        gaps
    }
}

fn values_asked(kind: &str, value: &str) -> Vec<Value> {
    let kinds: &[LinkKind] = match kind {
        "ip" => &[LinkKind::Ip],
        "domain" => &[LinkKind::Domain],
        "url" => &[LinkKind::Url],
        "hash" => &[LinkKind::Hash],
        "message" => &[LinkKind::Message],
        "app" => &[LinkKind::App],
        "host" => &[LinkKind::Host],
        "sender" => &[LinkKind::Sender],
        _ => &[
            LinkKind::Host,
            LinkKind::App,
            LinkKind::Message,
            LinkKind::Sender,
            LinkKind::Hash,
            LinkKind::Domain,
        ],
    };
    kinds
        .iter()
        .map(|kind| (*kind, value.to_string()))
        .collect()
}

fn trace(logs: &CaseLogs, kind: &str, value: &str) -> serde_json::Value {
    let asked = value.trim().trim_matches(['<', '>']).to_lowercase();
    let mut trace = Trace::new(logs);
    let mut places: BTreeSet<usize> = BTreeSet::new();
    if kind == "user" {
        places.extend(trace.by_person.get(&asked).into_iter().flatten());
        trace.begin_with_person(&asked);
    } else {
        for value in values_asked(kind, &asked) {
            if let Some(found) = trace.by_value.get(&(value.0, value.1.as_str())) {
                places.extend(found);
                let people = trace.people(found).len();
                // It was asked for by name, so more people may share it than when it is only found on the way.
                if people <= 50 {
                    trace
                        .values
                        .insert(value.clone(), "You asked about it".into());
                    trace.waiting.push(Work::Value(value));
                } else {
                    trace.shared.push((value, people));
                }
            }
        }
    }
    trace.work();
    let rules = trace.rules_hit(&places);
    let mut answer = trace.answer(&asked);
    answer["present"] = (!places.is_empty()).into();
    answer["rules"] = rules.into();
    answer
}

pub(crate) async fn trace_case(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(request): Json<TraceRequest>,
) -> Response {
    if request.value.trim().is_empty() || request.value.len() > 2_000 {
        return (
            StatusCode::BAD_REQUEST,
            "Enter an account, address, link, file hash or app.",
        )
            .into_response();
    }
    with_case_logs(app, id, move |logs| {
        trace(logs, &request.kind, &request.value)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::tests::{case_logs, case_logs_without, vpn};

    const GMAIL: &str =
        "Date,Event,Message ID,Subject,Owner,From (Envelope),Target link URL,IP address\n";
    const USER: &str = "Date,Event,Actor,IP address,Login type,Is suspicious\n";
    const OAUTH: &str =
        "Date,Event,User,Application name,Application ID,Scope,Client type,IP address\n";

    /// Six people sign in from their office for a week, and then one of them is phished.
    fn phished() -> Vec<(&'static str, String)> {
        let mut user = USER.to_string();
        for day in 1..=6 {
            for person in 1..=8 {
                user += &format!("2026-11-0{day}T08:0{person}:00Z,Successful login,user{person}@example.org,198.51.100.10,Google Password,false\n");
            }
        }
        user += "2026-11-07T09:06:00Z,Successful login,user1@example.org,203.0.113.9,Google Password,true\n";
        user += "2026-11-07T09:40:00Z,Successful login,user2@example.org,203.0.113.9,Google Password,false\n";
        let gmail = format!("{GMAIL}2026-11-07T07:00:00Z,Link click,<0@example.com>,News,user1@example.org,news@example.com,https://news.example.com/a,198.51.100.10
2026-11-07T09:02:00Z,Link click,<1@example.net>,Invoice,user1@example.org,b@example.net,https://login.example.net/x,198.51.100.10
2026-11-07T09:30:00Z,Link click,<1@example.net>,Invoice,user3@example.org,b@example.net,https://login.example.net/x,198.51.100.10\n");
        let oauth = format!("{OAUTH}2026-11-07T09:11:00Z,Grant,user1@example.org,Example Mail App,9.apps,https://mail.google.com/,WEB,203.0.113.9\n");
        vec![
            ("gmail.csv", gmail),
            ("user.csv", user),
            ("oauth.csv", oauth),
        ]
    }
    fn part(answer: &serde_json::Value, account: &str) -> Option<String> {
        let accounts = answer["accounts"].as_array().unwrap();
        accounts
            .iter()
            .find(|a| a["account"] == account)
            .map(|a| a["part"].as_str().unwrap().to_string())
    }
    fn times(answer: &serde_json::Value) -> Vec<String> {
        let steps = answer["steps"].as_array().unwrap();
        steps
            .iter()
            .map(|step| {
                chrono::DateTime::from_timestamp_millis(step["event"]["ts"].as_i64().unwrap())
                    .unwrap()
                    .format("%H:%M")
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn a_phished_account_is_traced_to_the_click_and_on_to_the_others() {
        let logs = case_logs(&phished());
        for (kind, value) in [
            ("user", "user1@example.org"),
            ("ip", "203.0.113.9"),
            ("app", "9.apps"),
        ] {
            let answer = trace(&logs, kind, value);
            assert_eq!(answer["start"]["kind"], "click", "{kind}: {answer:#}");
            assert_eq!(
                times(&answer),
                ["09:02", "09:06", "09:11", "09:30", "09:40"],
                "{kind}"
            );
            assert_eq!(
                part(&answer, "user1@example.org").as_deref(),
                Some("entered")
            );
            assert_eq!(
                part(&answer, "user2@example.org").as_deref(),
                Some("entered")
            );
            assert_eq!(
                part(&answer, "user3@example.org").as_deref(),
                Some("clicked")
            );
            assert_eq!(part(&answer, "user4@example.org"), None);
        }
        let from_site = trace(&logs, "domain", "login.example.net");
        assert_eq!(times(&from_site), ["09:02", "09:30"]);
    }

    #[test]
    fn the_rules_that_the_asked_account_hit_are_listed() {
        let logs = case_logs(&phished());
        let titles = |kind: &str, value: &str| -> Vec<String> {
            let answer = trace(&logs, kind, value);
            let rules = answer["rules"].as_array().unwrap().iter();
            rules
                .map(|rule| rule["title"].as_str().unwrap().into())
                .collect()
        };
        let user1 = titles("user", "user1@example.org");
        for title in [
            "Google marked a sign-in as suspicious",
            "An app was given access to mail, files or the directory",
            "The same new address signed in to several accounts",
        ] {
            assert!(
                user1.iter().any(|found| found == title),
                "{title}: {user1:?}"
            );
        }
        // Only what the second account did itself, not what the first one did from the same address.
        let user2 = titles("user", "user2@example.org");
        assert!(
            !user2.contains(&"Google marked a sign-in as suspicious".to_string()),
            "{user2:?}"
        );
        assert!(titles("user", "user5@example.org").is_empty());
    }

    #[test]
    fn without_the_email_log_the_answer_says_what_is_missing() {
        let logs = case_logs(&phished()[1..]);
        let answer = trace(&logs, "user", "user1@example.org");
        assert_eq!(answer["start"]["kind"], "signin");
        assert!(
            answer["gaps"][0].as_str().unwrap().contains("No email log"),
            "{answer:#}"
        );
    }

    #[test]
    fn an_account_with_nothing_suspicious_has_no_story() {
        let logs = case_logs(&phished());
        let answer = trace(&logs, "user", "user5@example.org");
        assert_eq!(
            (
                answer["present"].as_bool(),
                answer["steps"].as_array().unwrap().len()
            ),
            (Some(true), 0)
        );
        assert!(answer["start"].is_null());
        assert_eq!(trace(&logs, "user", "nobody@example.org")["present"], false);
    }

    #[test]
    fn an_address_that_everyone_uses_does_not_connect_them() {
        let mut files = phished();
        // The attacker's rule was made from the office's network, such as with a stolen laptop.
        files[1].1 += "2026-11-07T10:00:00Z,Successful login,user6@example.org,198.51.100.10,Google Password,true\n";
        let answer = trace(&case_logs(&files), "user", "user6@example.org");
        assert_eq!(part(&answer, "user5@example.org"), None);
        assert_eq!(answer["steps"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn guessed_passwords_are_the_start_and_untouched_accounts_are_only_targets() {
        let mut lines = String::new();
        for i in 10..22 {
            lines += &vpn(&[(
                &format!("05T09:{i}:00"),
                "a@example.org",
                "login_failed",
                "203.0.113.9",
            )]);
        }
        lines += &vpn(&[
            (
                "05T09:05:00",
                "b@example.org",
                "login_failed",
                "203.0.113.9",
            ),
            (
                "05T09:25:00",
                "a@example.org",
                "login_success",
                "203.0.113.9",
            ),
        ]);
        let answer = trace(&case_logs(&[("vpn.jsonl", lines)]), "user", "a@example.org");
        assert_eq!(answer["start"]["kind"], "guessing");
        assert_eq!(part(&answer, "a@example.org").as_deref(), Some("entered"));
        assert_eq!(part(&answer, "b@example.org").as_deref(), Some("tried"));
        let grouped = answer["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["count"] == 12);
        assert!(grouped.is_some(), "{answer:#}");
    }

    #[test]
    fn events_without_a_known_zone_are_counted_and_not_ordered() {
        let mut files = phished();
        files.push(("badge.jsonl", "{\"timestamp\":\"2026-11-07T08:00:00\",\"user\":\"x@example.org\",\"event\":\"Door opened\",\"ip\":\"203.0.113.9\"}\n".into()));
        let answer = trace(&case_logs(&files), "ip", "203.0.113.9");
        assert_eq!(answer["unplaced"][0]["file"], "badge.jsonl");
        assert_eq!(times(&answer)[0], "09:02");
    }

    #[test]
    fn an_excluded_office_is_not_the_start_but_can_be_traced() {
        let mut lines = vec![];
        let minutes: Vec<String> = (0..12).map(|i| format!("05T09:{i:02}:00")).collect();
        for at in &minutes {
            lines.push((at.as_str(), "a@example.org", "login_failed", "203.0.113.9"));
        }
        let later: Vec<String> = (0..12).map(|i| format!("05T11:{i:02}:00")).collect();
        for at in &later {
            lines.push((at.as_str(), "a@example.org", "login_failed", "198.51.100.7"));
        }
        lines.push((
            "05T11:20:00",
            "a@example.org",
            "login_success",
            "198.51.100.7",
        ));
        let files = [("vpn.jsonl", vpn(&lines))];
        let start = |excluded: &[(&str, &str)], value: &str| {
            let logs = case_logs_without(&files, excluded);
            trace(&logs, "ip", value)["start"]["event"]["ip"].clone()
        };
        let office = [("ip", "203.0.113.9")];
        assert_eq!(start(&[], "198.51.100.7"), "203.0.113.9");
        assert_eq!(start(&office, "198.51.100.7"), "198.51.100.7");
        assert_eq!(start(&office, "203.0.113.9"), "203.0.113.9");
    }
}
