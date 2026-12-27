//! How it spread: for every account, the events that a finding or an indicator of the case points at, so that the page
//! can list the accounts in the order they were reached. `static/spread.js` leaves out what was dismissed and draws it.
use crate::{
    findings::{find_patterns, subject_of, with_case_logs, CaseLogs, Seen},
    rules::Step,
    seen::{is_public, LinkKind, SignIn},
    *,
};

/// Alike events this close together are one mark.
const TOGETHER: i64 = 10 * 60_000;
const MAX_MARKS: usize = 5_000;
/// More accounts than this on one address or site, and it is probably shared, unless every one of them is suspicious.
const FEW: usize = 5;

/// An address or site that an account used on this many days before anything suspicious is a usual one.
const USUAL_DAYS: usize = 3;

type Link = (LinkKind, String);

/// What an event can connect accounts by. Everyone uses the same few apps, so one only counts when it was given access.
fn connecting(event: &Seen, logs: &CaseLogs) -> Vec<Link> {
    let granted = event
        .rules
        .iter()
        .any(|rule| logs.rules.all[*rule as usize].step == Some(Step::Persist));
    let counts = |(kind, value): &&Link| match kind {
        LinkKind::User => false,
        LinkKind::Ip => is_public(value),
        LinkKind::App => granted,
        _ => true,
    };
    event.links.iter().filter(counts).cloned().collect()
}

/// The values of suspicious events that say something about the attacker, and not about the office.
fn telling<'a>(logs: &'a CaseLogs, suspicious: &HashMap<usize, Vec<Link>>) -> HashSet<&'a Link> {
    #[derive(Default)]
    struct Use {
        people: HashSet<String>,
        suspects: HashSet<String>,
        since: Option<i64>,
        days: HashMap<String, HashSet<i64>>,
        usual: bool,
    }
    let wanted: HashSet<&Link> = suspicious.values().flatten().collect();
    let mut uses: HashMap<&Link, Use> = HashMap::new();
    // Oldest first, so the days before the first suspicious event are known when it comes.
    for (place, event) in logs.events.iter().enumerate() {
        let Some(person) = event.person() else {
            continue;
        };
        if !event.links.iter().any(|link| wanted.contains(link)) || only_tried(event, logs) {
            continue;
        }
        let suspect = suspicious.contains_key(&place);
        for link in event.links.iter().filter(|link| wanted.contains(link)) {
            let known = uses.entry(link).or_default();
            known.people.insert(person.clone());
            if suspect {
                known.suspects.insert(person.clone());
                known.since = known.since.or(event.ts);
            } else if let (None, Some(ts)) = (known.since, event.ts) {
                let days = known.days.entry(person.clone()).or_default();
                days.insert(ts.div_euclid(24 * 60 * 60_000));
                known.usual |= days.len() >= USUAL_DAYS;
            }
        }
    }
    uses.into_iter()
        .filter(|(_, known)| {
            !known.usual && (known.people.len() <= FEW || known.people == known.suspects)
        })
        .map(|(link, _)| link)
        .collect()
}

/// The indicators come from the page, so that one that was just added counts too.
#[derive(Deserialize)]
pub(crate) struct SpreadRequest {
    #[serde(default)]
    indicators: Vec<Indicator>,
}
#[derive(Deserialize)]
struct Indicator {
    kind: String,
    value: String,
}

/// Whether an event holds an indicator. An account is only one as a sender, because it has a row of its own.
fn holds(event: &Seen, kind: &str, value: &str) -> bool {
    event.links.iter().any(|(link, found)| match (kind, link) {
        ("ip", LinkKind::Ip)
        | ("url", LinkKind::Url)
        | ("hash", LinkKind::Hash)
        | ("domain", LinkKind::Domain)
        | ("user", LinkKind::Sender)
        | ("other", LinkKind::App | LinkKind::Host | LinkKind::Message | LinkKind::Sender) => {
            found == value
        }
        ("domain", LinkKind::Sender) => found
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain == value),
        _ => false,
    })
}

/// Whose event it is: the person who did it, or else everyone a message was for.
fn accounts(event: &Seen) -> (Vec<String>, bool) {
    if let Some(person) = event.person() {
        return (vec![person], true);
    }
    let named = event
        .links
        .iter()
        .filter(|(kind, _)| *kind == LinkKind::User)
        .map(|(_, name)| name.clone());
    (named.collect(), false)
}

/// Whether nothing the account did succeeded: a message only arrived, or something failed or was stopped.
fn only_tried(event: &Seen, logs: &CaseLogs) -> bool {
    let name = event.event.to_lowercase();
    matches!(event.sign_in, Some(SignIn::Failure | SignIn::SecondStep))
        || ["deliver", "receive", "block", "quarantine"]
            .iter()
            .any(|word| name.contains(word))
        || event
            .rules
            .iter()
            .any(|rule| logs.rules.all[*rule as usize].step == Some(Step::Deliver))
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct Same {
    account: String,
    event: String,
    ip: String,
    signs: Vec<usize>,
    indicators: Vec<usize>,
    passive: bool,
    links: Vec<Link>,
}
struct Mark {
    same: Same,
    place: usize,
    first: i64,
    last: i64,
    count: usize,
}

fn spread(logs: &CaseLogs, asked: &[Indicator]) -> serde_json::Value {
    let events = &logs.events[..];
    // Whom a finding is about is kept with it, because the analyst dismisses findings for one account or address.
    type About<'a> = (&'a str, &'a str, &'a str, (&'static str, String));
    let mut found: BTreeMap<About, BTreeSet<usize>> = BTreeMap::new();
    for (place, event) in events.iter().enumerate() {
        for rule in &event.rules {
            let rule = &logs.rules.all[*rule as usize];
            if rule.level != "informational" && event.excluded.is_empty() {
                found
                    .entry((&rule.id, &rule.title, rule.level, subject_of(event)))
                    .or_default()
                    .insert(place);
            }
        }
    }
    for hit in find_patterns(events, &logs.rules.off) {
        let pattern = hit.pattern;
        found
            .entry((pattern.id, pattern.title, pattern.level, hit.subject))
            .or_default()
            .extend(hit.events);
    }
    let mut totals: HashMap<&str, usize> = HashMap::new();
    let mut signs_of: HashMap<usize, Vec<usize>> = HashMap::new();
    for (sign, ((id, ..), places)) in found.iter().enumerate() {
        *totals.entry(id).or_default() += places.len();
        for place in places {
            signs_of.entry(*place).or_default().push(sign);
        }
    }
    let signs: Vec<_> = found
        .iter()
        .map(|((id, title, level, (kind, value)), places)| {
            json!({"id": id, "title": title, "level": level, "kind": kind, "value": value,
                "count": places.len(), "events": totals[id]})
        })
        .collect();

    let asked: Vec<(&str, String)> = asked
        .iter()
        .map(|one| (one.kind.as_str(), one.value.trim().to_lowercase()))
        .collect();
    let indicators_of = |event: &Seen| -> Vec<usize> {
        (0..asked.len())
            .filter(|index| !asked[*index].1.is_empty())
            .filter(|index| holds(event, asked[*index].0, &asked[*index].1))
            .collect()
    };
    let suspicious: HashMap<usize, Vec<Link>> = signs_of
        .keys()
        .map(|place| (*place, connecting(&events[*place], logs)))
        .collect();
    let telling = telling(logs, &suspicious);
    let mut open: HashMap<Same, usize> = HashMap::new();
    let mut marks: Vec<Mark> = vec![];
    let mut unplaced = 0;
    for (place, event) in events.iter().enumerate() {
        let signs = signs_of.remove(&place).unwrap_or_default();
        let indicators = indicators_of(event);
        if signs.is_empty() && indicators.is_empty() {
            continue;
        }
        let (Some(ts), false) = (event.ts, event.zone_unknown) else {
            unplaced += 1;
            continue;
        };
        let (accounts, own) = accounts(event);
        // An event without an account still shows when something happened.
        let (accounts, own) = if accounts.is_empty() {
            (vec![String::new()], true)
        } else {
            (accounts, own)
        };
        let passive = !own || only_tried(event, logs);
        let links: Vec<Link> = suspicious
            .get(&place)
            .into_iter()
            .flatten()
            .filter(|link| telling.contains(link))
            .cloned()
            .collect();
        for account in accounts {
            let same = Same {
                account,
                event: event.event.clone(),
                ip: event.ip.clone(),
                signs: signs.clone(),
                indicators: indicators.clone(),
                passive,
                links: links.clone(),
            };
            match open.get(&same).map(|index| &mut marks[*index]) {
                Some(mark) if ts - mark.last <= TOGETHER => {
                    mark.last = ts;
                    mark.count += 1;
                }
                _ => {
                    open.insert(same.clone(), marks.len());
                    marks.push(Mark {
                        same,
                        place,
                        first: ts,
                        last: ts,
                        count: 1,
                    });
                }
            }
        }
    }
    let left_out = marks.len().saturating_sub(MAX_MARKS);
    marks.truncate(MAX_MARKS);
    let marks: Vec<_> = marks
        .into_iter()
        .map(|Mark { same, place, first, last, count }| {
            let links: Vec<_> = same.links.iter().map(|(kind, value)| json!({"kind": kind, "value": value})).collect();
            json!({"account": same.account, "event": same.event, "ip": same.ip, "signs": same.signs,
                "indicators": same.indicators, "passive": same.passive, "links": links, "first": first, "last": last,
                "count": count, "id": events[place].id, "repo": logs.repos[events[place].repo as usize],
                "summary": events[place].summary})
        })
        .collect();
    json!({"marks": marks, "signs": signs, "left_out": left_out, "unplaced": unplaced,
        "events": events.len(), "unchecked": logs.unchecked})
}

pub(crate) async fn case_spread(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Json(request): Json<SpreadRequest>,
) -> Response {
    with_case_logs(app, id, move |logs| spread(logs, &request.indicators)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::tests::{case_logs, case_logs_without, vpn};

    fn indicator(kind: &str, value: &str) -> Vec<Indicator> {
        vec![Indicator {
            kind: kind.into(),
            value: value.into(),
        }]
    }
    fn rows(answer: &serde_json::Value) -> Vec<(String, u64, bool)> {
        answer["marks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|mark| {
                (
                    mark["account"].as_str().unwrap().to_string(),
                    mark["count"].as_u64().unwrap(),
                    mark["passive"].as_bool().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn events_with_an_indicator_are_grouped_by_account_and_time() {
        let logs = case_logs(&[(
            "vpn.jsonl",
            vpn(&[
                (
                    "05T09:00:00",
                    "a@example.org",
                    "login_failed",
                    "203.0.113.9",
                ),
                (
                    "05T09:01:00",
                    "A@example.org",
                    "login_failed",
                    "203.0.113.9",
                ),
                (
                    "05T09:02:00",
                    "a@example.org",
                    "login_success",
                    "203.0.113.9",
                ),
                (
                    "05T12:00:00",
                    "a@example.org",
                    "login_success",
                    "203.0.113.9",
                ),
                (
                    "05T12:00:00",
                    "b@example.org",
                    "login_success",
                    "198.51.100.7",
                ),
            ]),
        )]);
        let answer = spread(&logs, &indicator("ip", " 203.0.113.9"));
        let a = "a@example.org".to_string();
        assert_eq!(
            rows(&answer),
            [(a.clone(), 2, true), (a.clone(), 1, false), (a, 1, false)]
        );
        let nothing = spread(&logs, &[]);
        assert!(rows(&nothing).is_empty(), "{nothing:#}");
    }

    #[test]
    fn a_message_that_arrived_is_told_from_a_click() {
        let lines = "Date,Event,Message ID,Subject,Owner,From (Envelope),Target link URL,IP address
2026-11-07T09:00:00Z,Receive,<1@example.net>,Invoice,a@example.org,b@example.net,,198.51.100.10
2026-11-07T09:02:00Z,Link click,<1@example.net>,Invoice,a@example.org,b@example.net,https://login.example.net/x,198.51.100.10\n";
        let answer = spread(
            &case_logs(&[("gmail.csv", lines.into())]),
            &indicator("user", "b@example.net"),
        );
        let a = "a@example.org".to_string();
        assert_eq!(rows(&answer), [(a.clone(), 1, true), (a, 1, false)]);
    }

    #[test]
    fn accounts_are_linked_by_what_the_attacker_used_and_not_by_the_office() {
        let mut user = "Date,Event,Actor,IP address,Login type,Is suspicious\n".to_string();
        for day in 1..=4 {
            for person in ["a", "b"] {
                user += &format!("2026-11-0{day}T08:00:00Z,Successful login,{person}@example.org,198.51.100.10,Google Password,false\n");
            }
        }
        // Eight stolen accounts are more than share an address by chance, but nobody else uses it.
        for (minute, person) in ["a", "b", "c", "d", "e", "f", "g", "h"].iter().enumerate() {
            user += &format!("2026-11-07T09:0{minute}:00Z,Successful login,{person}@example.org,203.0.113.9,Google Password,true\n");
        }
        for person in ["a", "b"] {
            user += &format!("2026-11-07T10:00:00Z,Successful login,{person}@example.org,198.51.100.10,Google Password,true\n");
        }
        let gmail = "Date,Event,Message ID,Subject,Owner,From (Envelope),Target link URL,IP address\n2026-11-07T09:02:00Z,Link click,<1@example.net>,Invoice,a@example.org,b@example.net,https://login.example.net/x,198.51.100.10\n";
        let logs = case_logs(&[("user.csv", user), ("gmail.csv", gmail.into())]);
        let answer = spread(&logs, &indicator("domain", "login.example.net"));
        let links = |ip: &str| -> Vec<serde_json::Value> {
            let marks = answer["marks"].as_array().unwrap().iter();
            marks
                .filter(|mark| mark["ip"] == ip && mark["event"] == "Successful login")
                .map(|mark| mark["links"].clone())
                .collect()
        };
        let attacker = links("203.0.113.9");
        assert_eq!(attacker.len(), 8, "{answer:#}");
        assert!(attacker
            .iter()
            .all(|links| *links == json!([{"kind": "ip", "value": "203.0.113.9"}])));
        assert_eq!(links("198.51.100.10"), [json!([]), json!([])]);
    }

    #[test]
    fn findings_are_marked_with_whom_they_are_about_unless_excluded() {
        let at: Vec<String> = (10..22)
            .map(|minute| format!("05T09:{minute}:00"))
            .collect();
        let lines: Vec<_> = at
            .iter()
            .map(|at| (at.as_str(), "a@example.org", "login_failed", "203.0.113.9"))
            .collect();
        let logs = case_logs(&[("vpn.jsonl", vpn(&lines))]);
        let answer = spread(&logs, &[]);
        assert_eq!(rows(&answer), [("a@example.org".to_string(), 12, true)]);
        let sign = &answer["signs"][answer["marks"][0]["signs"][0].as_u64().unwrap() as usize];
        assert_eq!(
            (&sign["id"], &sign["value"], &sign["count"]),
            (
                &json!("loglens-guessing"),
                &json!("a@example.org"),
                &json!(12)
            )
        );
        let office = [("", "203.0.113.0/24")];
        let without = case_logs_without(&[("vpn.jsonl", vpn(&lines))], &office);
        assert!(rows(&spread(&without, &[])).is_empty());
        // An indicator still shows, because the analyst added it.
        let known = spread(&without, &indicator("ip", "203.0.113.9"));
        assert_eq!(rows(&known).len(), 1);
    }

    #[test]
    fn a_message_reaches_its_recipient_and_a_time_without_a_zone_is_only_counted() {
        let gmail = "Date,Event,Message ID,Subject,Owner,From (Envelope),Target link URL,IP address\n2026-11-07T09:02:00Z,Link click,<1@example.net>,Invoice,a@example.org,b@example.net,https://login.example.net/x,198.51.100.10\n";
        let badge = "{\"timestamp\":\"2026-11-07T08:00:00\",\"user\":\"x@example.org\",\"event\":\"Door opened\",\"ip\":\"198.51.100.10\"}\n";
        let logs = case_logs(&[("gmail.csv", gmail.into()), ("badge.jsonl", badge.into())]);
        for (kind, value) in [
            ("domain", "example.net"),
            ("domain", "login.example.net"),
            ("url", "https://login.example.net/x"),
            ("user", "b@example.net"),
        ] {
            let answer = spread(&logs, &indicator(kind, value));
            assert_eq!(rows(&answer).len(), 1, "{kind} {value}: {answer:#}");
            assert_eq!(answer["marks"][0]["account"], "a@example.org");
        }
        let answer = spread(&logs, &indicator("ip", "198.51.100.10"));
        assert_eq!((rows(&answer).len(), &answer["unplaced"]), (1, &json!(1)));
    }
}
