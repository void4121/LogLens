//! How it spread: for every account, the events that a finding or an indicator of the case points at, so that the page
//! can list the accounts in the order they were reached. `static/spread.js` leaves out what was dismissed and draws it.
use crate::{
    exclusions::Exclusions,
    findings::{find_patterns, subject_of, with_case_logs, CaseLogs, Seen},
    rules::Step,
    seen::{is_public, LinkKind, SignIn},
    *,
};

/// Alike events this close together are one mark.
const TOGETHER: i64 = 10 * 60_000;
const MAX_MARKS: usize = 5_000;
/// More accounts than this on one address, and it is probably an office or a VPN.
const FEW: usize = 5;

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
}
struct Mark {
    same: Same,
    place: usize,
    first: i64,
    last: i64,
    count: usize,
}

fn spread(logs: &CaseLogs, exclusions: &Exclusions, asked: &[Indicator]) -> serde_json::Value {
    let events = &logs.events[..];
    // Whom a finding is about is kept with it, because the analyst dismisses findings for one account or address.
    type About<'a> = (&'a str, &'a str, &'a str, (&'static str, String));
    let mut found: BTreeMap<About, BTreeSet<usize>> = BTreeMap::new();
    for (place, event) in events.iter().enumerate() {
        for rule in &event.rules {
            let rule = &logs.rules.all[*rule as usize];
            if rule.level != "informational" && !exclusions.hide(&rule.id, event) {
                found
                    .entry((&rule.id, &rule.title, rule.level, subject_of(event)))
                    .or_default()
                    .insert(place);
            }
        }
    }
    for hit in find_patterns(events, exclusions) {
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
    let mut users: HashMap<&str, HashSet<String>> = HashMap::new();
    let mut open: HashMap<Same, usize> = HashMap::new();
    let mut marks: Vec<Mark> = vec![];
    let mut unplaced = 0;
    for (place, event) in events.iter().enumerate() {
        if let (false, Some(person)) = (event.ip.is_empty(), event.person()) {
            users.entry(&event.ip).or_default().insert(person);
        }
        let signs = signs_of.remove(&place).unwrap_or_default();
        let indicators: Vec<usize> = (0..asked.len())
            .filter(|index| !asked[*index].1.is_empty())
            .filter(|index| holds(event, asked[*index].0, &asked[*index].1))
            .collect();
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
        for account in accounts {
            let same = Same {
                account,
                event: event.event.clone(),
                ip: event.ip.clone(),
                signs: signs.clone(),
                indicators: indicators.clone(),
                passive,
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
            let few = is_public(&same.ip) && users.get(same.ip.as_str()).is_none_or(|all| all.len() <= FEW);
            json!({"account": same.account, "event": same.event, "ip": same.ip, "signs": same.signs,
                "indicators": same.indicators, "passive": same.passive, "few": few, "first": first, "last": last,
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
    with_case_logs(app, id, move |logs, exclusions| {
        spread(logs, exclusions, &request.indicators)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        exclusions::Exclusion,
        findings::tests::{case_logs, vpn},
    };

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
        let answer = spread(
            &logs,
            &Exclusions::default(),
            &indicator("ip", " 203.0.113.9"),
        );
        let a = "a@example.org".to_string();
        assert_eq!(
            rows(&answer),
            [(a.clone(), 2, true), (a.clone(), 1, false), (a, 1, false)]
        );
        assert_eq!(answer["marks"][0]["few"], true);
        let nothing = spread(&logs, &Exclusions::default(), &[]);
        assert!(rows(&nothing).is_empty(), "{nothing:#}");
    }

    #[test]
    fn a_message_that_arrived_is_told_from_a_click() {
        let lines = "Date,Event,Message ID,Subject,Owner,From (Envelope),Target link URL,IP address
2026-11-07T09:00:00Z,Receive,<1@example.net>,Invoice,a@example.org,b@example.net,,198.51.100.10
2026-11-07T09:02:00Z,Link click,<1@example.net>,Invoice,a@example.org,b@example.net,https://login.example.net/x,198.51.100.10\n";
        let answer = spread(
            &case_logs(&[("gmail.csv", lines.into())]),
            &Exclusions::default(),
            &indicator("user", "b@example.net"),
        );
        let a = "a@example.org".to_string();
        assert_eq!(rows(&answer), [(a.clone(), 1, true), (a, 1, false)]);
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
        let answer = spread(&logs, &Exclusions::default(), &[]);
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
        let office = Exclusion {
            kind: "ip".into(),
            value: "203.0.113.0/24".into(),
            ..Default::default()
        };
        assert!(rows(&spread(&logs, &Exclusions::new(&[office], &[]), &[])).is_empty());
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
            let answer = spread(&logs, &Exclusions::default(), &indicator(kind, value));
            assert_eq!(rows(&answer).len(), 1, "{kind} {value}: {answer:#}");
            assert_eq!(answer["marks"][0]["account"], "a@example.org");
        }
        let answer = spread(
            &logs,
            &Exclusions::default(),
            &indicator("ip", "198.51.100.10"),
        );
        assert_eq!((rows(&answer).len(), &answer["unplaced"]), (1, &json!(1)));
    }
}
