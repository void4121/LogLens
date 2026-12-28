//! Answers one question about a log set in a single pass over its events, using every processor core.
//!
//! An event list, five fixed lists and any number of chosen lists all depend on the same filters. Each list
//! ignores its own filter, so that it keeps offering the other values. One pass therefore notes, for each event,
//! whether it passes everything, or fails only the filter of one list.
use crate::*;
use std::borrow::Cow;

/// What the filters say about one event.
#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    Shown,
    /// Hidden only by the filter with this number, so its list still counts the event.
    HiddenBy(u16),
    Hidden,
}

/// The filter that belongs to a value list.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Column<'a> {
    LogType,
    Source,
    Actor,
    Ip,
    Event,
    /// A main column such as `file`, or `field:` and an imported field name.
    Field(&'a str),
}

struct Filters<'a> {
    filter: &'a Filter,
    types: Vec<String>,
    sources: Vec<String>,
    actors: Vec<&'a str>,
    ips: Vec<&'a str>,
    names: Vec<&'a str>,
    /// Imported fields with a filter, and the values that pass it.
    fields: Vec<(String, Vec<String>)>,
    text: Needle,
    rules: Option<FilterRuleSet>,
    include: Vec<Vec<u8>>,
    exclude: Vec<Vec<u8>>,
}

/// The number of a list's own filter, when that filter is in use. `judge` checks them in this order.
fn number_of(column: Column, filtered_fields: &[String]) -> Option<u16> {
    match column {
        Column::LogType => Some(0),
        Column::Source => Some(1),
        Column::Actor => Some(2),
        Column::Ip => Some(3),
        Column::Event => Some(4),
        Column::Field(field) => filtered_fields
            .iter()
            .position(|name| name == field)
            .map(|at| 5 + at as u16),
    }
}

/// Lowercase text to look for, without copying the text it is looked for in.
pub(crate) struct Needle {
    text: String,
    first: [u8; 2],
}

impl Needle {
    pub(crate) fn new(text: &str) -> Self {
        let text = text.trim().to_lowercase();
        let first = text.as_bytes().first().copied().unwrap_or(0);
        Self {
            first: [first, first.to_ascii_uppercase()],
            text,
        }
    }

    pub(crate) fn is_in(&self, value: &str) -> bool {
        if self.text.is_empty() {
            return true;
        }
        // Lowercasing can turn other letters into ASCII ones, so only plain ASCII takes the short way.
        if !value.is_ascii() {
            return value.to_lowercase().contains(&self.text);
        }
        let (value, wanted) = (value.as_bytes(), self.text.as_bytes());
        memchr::memchr2_iter(self.first[0], self.first[1], value).any(|at| {
            value
                .get(at..at + wanted.len())
                .is_some_and(|part| part.eq_ignore_ascii_case(wanted))
        })
    }
}

/// The value of a column, or `None` when it is blank.
fn value_of<'e>(event: &'e Event, column: Column) -> Option<Cow<'e, str>> {
    let value = match column {
        Column::LogType => event.log_type.as_ref(),
        Column::Source => event.source.as_ref(),
        Column::Actor => &event.actor,
        Column::Ip => &event.ip,
        Column::Event => &event.event,
        Column::Field(field) => return filter_field_value(event, field),
    };
    (!value.is_empty()).then_some(Cow::Borrowed(value))
}

impl<'a> Filters<'a> {
    fn new(filter: &'a Filter) -> Result<Self, String> {
        Ok(Self {
            types: set(&filter.types),
            sources: set(&filter.sources),
            actors: split_values(filter.actor.as_deref(), true, false),
            ips: split_values(filter.ip.as_deref(), true, true),
            names: split_values(filter.event.as_deref(), false, false),
            fields: group_field_filters(&filter.parsed_field_filters)
                .into_iter()
                .collect(),
            text: Needle::new(filter.q.as_deref().unwrap_or("")),
            rules: parse_filter_rules(filter)?,
            include: inclusion_patterns(filter),
            exclude: exclusion_patterns(filter),
            filter,
        })
    }

    fn judge(&self, event: &Event) -> Verdict {
        if self.filter.event_id.is_some_and(|id| id != event.id) {
            return Verdict::Hidden;
        }
        let time_fits = |fits: &dyn Fn(i64) -> bool| event.ts.is_some_and(fits);
        if self
            .filter
            .from
            .is_some_and(|from| !time_fits(&|t| t >= from))
            || self.filter.to.is_some_and(|to| !time_fits(&|t| t <= to))
        {
            return Verdict::Hidden;
        }
        let pinned = &self.filter.pinned_ids;
        if pinned.as_ref().is_some_and(|ids| !ids.contains(&event.id))
            || self.filter.parsed_hidden_values.iter().any(|hidden| {
                filter_field_value(event, &hidden.field)
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(hidden.value.trim()))
            })
        {
            return Verdict::Hidden;
        }
        let none_of = |values: &[&str], target: &str| {
            !values.is_empty()
                && !values
                    .iter()
                    .any(|value| target.eq_ignore_ascii_case(value))
        };
        let not_listed = |names: &[String], target: &str| {
            !names.is_empty() && !names.iter().any(|name| name == target)
        };
        let mut verdict = Verdict::Shown;
        let fixed = [
            not_listed(&self.types, &event.log_type),
            not_listed(&self.sources, &event.source),
            none_of(&self.actors, &event.actor),
            none_of(&self.ips, &event.ip),
            none_of(&self.names, &event.event),
        ];
        let chosen = self.fields.iter().map(|(field, wanted)| {
            !filter_field_value(event, field)
                .is_some_and(|value| wanted.iter().any(|one| value.eq_ignore_ascii_case(one)))
        });
        for (number, fails) in fixed.into_iter().chain(chosen).enumerate() {
            if fails {
                if verdict != Verdict::Shown {
                    return Verdict::Hidden;
                }
                verdict = Verdict::HiddenBy(number as u16);
            }
        }
        // The slower checks come last, for events that are still wanted by something.
        let found = self.text.text.is_empty()
            || self.text.is_in(&event.file)
            || self.text.is_in(&event.log_type)
            || event.fields.values().any(|value| self.text.is_in(value));
        let kept = found
            && (self.include.is_empty() || event_matches_patterns(event, &self.include))
            && !event_matches_patterns(event, &self.exclude)
            && self
                .rules
                .as_ref()
                .is_none_or(|rules| filter_rule_set_matches(event, rules));
        if kept {
            verdict
        } else {
            Verdict::Hidden
        }
    }
}

/// Splits the work over the processor cores and returns the results in order.
pub(crate) fn in_parallel<'e, T: Send>(
    events: &'e [Event],
    work: impl Fn(&'e [Event]) -> T + Sync,
) -> Vec<T> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let size = events.len().div_ceil(cores).max(2_000);
    std::thread::scope(|scope| {
        let work = &work;
        let running: Vec<_> = events
            .chunks(size)
            .map(|part| scope.spawn(move || work(part)))
            .collect();
        running
            .into_iter()
            .map(|part| part.join().expect("a log search thread stopped"))
            .collect()
    })
}

/// The events of a log set, judged by a set of filters.
pub(crate) struct Judged<'e> {
    events: &'e [Event],
    filter: &'e Filter,
    filtered_fields: Vec<String>,
    verdicts: Vec<Verdict>,
}

impl<'e> Judged<'e> {
    pub(crate) fn new(events: &'e [Event], filter: &'e Filter) -> Result<Self, String> {
        let filters = Filters::new(filter)?;
        let verdicts = in_parallel(events, |part| {
            part.iter()
                .map(|event| filters.judge(event))
                .collect::<Vec<_>>()
        })
        .concat();
        Ok(Self {
            events,
            filter,
            filtered_fields: filters.fields.into_iter().map(|(name, _)| name).collect(),
            verdicts,
        })
    }

    /// The events that pass every filter, in time order.
    pub(crate) fn shown(&self) -> Vec<&'e Event> {
        let mut shown: Vec<&Event> = self
            .events
            .iter()
            .zip(&self.verdicts)
            .filter(|(_, verdict)| **verdict == Verdict::Shown)
            .map(|(event, _)| event)
            .collect();
        shown.sort_by_key(|event| (event.ts.unwrap_or(i64::MIN), event.id));
        if self.filter.desc.unwrap_or(false) {
            shown.reverse();
        }
        shown
    }

    /// Counts the values of several columns at once: column, search text and how many to list.
    pub(crate) fn lists(
        &self,
        wanted: &[(Column, Option<&str>, usize)],
    ) -> Vec<(Vec<serde_json::Value>, usize)> {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let done = Mutex::new(vec![Default::default(); wanted.len()]);
        std::thread::scope(|scope| {
            for _ in 0..cores.min(wanted.len()) {
                scope.spawn(|| loop {
                    let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((column, search, limit)) = wanted.get(at) else {
                        break;
                    };
                    let counted = self.values(*column, *search, *limit);
                    done.lock().unwrap()[at] = counted;
                });
            }
        });
        done.into_inner().unwrap()
    }

    /// Counts each value of a column, and always lists the values that are already chosen.
    pub(crate) fn values(
        &self,
        column: Column,
        search: Option<&str>,
        limit: usize,
    ) -> (Vec<serde_json::Value>, usize) {
        let number = number_of(column, &self.filtered_fields);
        let search = Needle::new(search.unwrap_or(""));
        let mut counts: HashMap<Cow<str>, usize> = HashMap::new();
        for (event, verdict) in self.events.iter().zip(&self.verdicts) {
            let counted = match *verdict {
                Verdict::Shown => true,
                Verdict::HiddenBy(by) => Some(by) == number,
                Verdict::Hidden => false,
            };
            if !counted {
                continue;
            }
            if let Some(value) = value_of(event, column) {
                if let Some(count) = counts.get_mut(&value) {
                    *count += 1;
                } else if search.is_in(&value) {
                    counts.insert(value, 1);
                }
            }
        }
        let distinct = counts.len();
        let mut listed: Vec<(&str, usize)> = counts
            .iter()
            .map(|(value, count)| (value.as_ref(), *count))
            .collect();
        let order = |a: &(&str, usize), b: &(&str, usize)| b.1.cmp(&a.1).then(a.0.cmp(b.0));
        if limit < listed.len() {
            listed.select_nth_unstable_by(limit, order);
            listed.truncate(limit);
        }
        listed.sort_unstable_by(order);
        let chosen: Vec<&str> = match column {
            Column::LogType | Column::Source => Vec::new(),
            Column::Actor => split_values(self.filter.actor.as_deref(), true, false),
            Column::Ip => split_values(self.filter.ip.as_deref(), true, true),
            Column::Event => split_values(self.filter.event.as_deref(), false, false),
            Column::Field(field) => self
                .filter
                .parsed_field_filters
                .iter()
                .filter(|chosen| chosen.field == field)
                .map(|chosen| chosen.value.as_str())
                .collect(),
        };
        for value in chosen {
            if !listed
                .iter()
                .any(|(known, _)| known.eq_ignore_ascii_case(value))
            {
                let counted = counts
                    .iter()
                    .find(|(known, _)| known.eq_ignore_ascii_case(value));
                listed.push(counted.map_or((value, 0), |(known, count)| (known.as_ref(), *count)));
            }
        }
        let listed = listed
            .into_iter()
            .map(|(value, count)| json!({"k": value, "n": count}))
            .collect();
        (listed, distinct)
    }
}

/// Every imported field name, and the first example of each column that has one.
pub(crate) fn names_and_examples(events: &[Event]) -> (BTreeSet<&str>, BTreeMap<String, String>) {
    let mut names = BTreeSet::new();
    let mut examples = BTreeMap::new();
    for (part_names, part_examples) in in_parallel(events, log_field_names_and_examples) {
        names.extend(part_names);
        for (column, example) in part_examples {
            examples.entry(column).or_insert(example);
        }
    }
    (names, examples)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_found_whatever_its_case_and_alphabet() {
        for (text, wanted, found) in [
            ("Failed LOGIN for sam", " login ", true),
            ("Failed login", "logins", false),
            ("aab", "ab", true),
            ("CAFÉ closed", "café", true),
            ("300 \u{212A}", "k", true), // the Kelvin sign is a K in lowercase
            ("anything", "", true),
        ] {
            assert_eq!(Needle::new(wanted).is_in(text), found, "{wanted} in {text}");
        }
    }

    /// Enough events to be split between threads.
    fn many() -> Vec<Event> {
        (0..9_000u64)
            .map(|id| Event {
                id,
                file: "a.csv".into(),
                source: "a".into(),
                log_type: if id % 3 == 0 { "login" } else { "drive" }.into(),
                ts: Some(1_000 * (9_000 - id as i64)),
                actor: format!("user{}", id % 10),
                event: "Sign-in".into(),
                ip: format!("203.0.113.{}", id % 4),
                summary: String::new(),
                fields: BTreeMap::from([("Host".into(), format!("pc{}", id % 5))]),
                attack_techniques: Vec::new(),
            })
            .collect()
    }

    #[test]
    fn each_list_ignores_only_its_own_filter() {
        let events = many();
        let mut filter = Filter {
            actor: Some("user1".into()),
            field_filters: Some(r#"[{"field":"field:Host","value":"PC1"}]"#.into()),
            types: Some(r#"["drive"]"#.into()),
            ..Default::default()
        };
        filter.parsed_field_filters = parse_field_facet_filters(&filter).unwrap();
        let judged = Judged::new(&events, &filter).unwrap();
        let expected = |keep: &dyn Fn(u64) -> bool| (0..9_000).filter(|id| keep(*id)).count();

        let shown = judged.shown();
        assert_eq!(shown.len(), expected(&|id| id % 10 == 1 && id % 3 != 0));
        assert!(shown.windows(2).all(|pair| pair[0].ts < pair[1].ts));

        let lists = judged.lists(&[
            (Column::Actor, None, 8),
            (Column::Field("field:Host"), None, 8),
            (Column::LogType, None, 8),
            (Column::Ip, None, 1),
        ]);
        let actors: Vec<_> = lists[0].0.iter().map(|value| value["k"].clone()).collect();
        assert_eq!(actors, ["user1", "user6"]);
        assert_eq!(lists[1].1, 1);
        assert_eq!(lists[2].1, 2);
        assert_eq!((lists[3].0.len(), lists[3].1), (1, 2));
    }

    #[test]
    fn hidden_values_and_unpinned_events_are_left_out() {
        let mut events = many();
        events[0].fields.clear(); // has no Host, so hiding a host keeps it
        let shown = |mut filter: Filter, timeline: &[Tl]| {
            filter.prepare(timeline).unwrap();
            Judged::new(&events, &filter).unwrap().shown().len()
        };
        let hide = Filter {
            hidden_values: Some(r#"[{"field":"field:Host","value":"PC0"}]"#.into()),
            ..Default::default()
        };
        assert_eq!(shown(hide, &[]), 9_000 - 1_799);

        let pin = |ev, repo: &str| Tl {
            ev: Some(ev),
            repo: repo.into(),
            ..Default::default()
        };
        let timeline = [pin(3, ""), pin(4, "default"), pin(5, "other")];
        let pinned = |repo: Option<&str>| Filter {
            pinned_only: Some(true),
            repo: repo.map(String::from),
            ..Default::default()
        };
        assert_eq!(shown(pinned(None), &timeline), 2);
        assert_eq!(shown(pinned(Some("other")), &timeline), 1);
        assert_eq!(shown(pinned(None), &[]), 0);
    }

    #[test]
    fn names_and_examples_come_from_the_whole_log_set() {
        let mut events = many();
        events[2].fields.insert("Rare".into(), " ".into());
        events[8_999].fields.insert("Rare".into(), "found".into());
        parse::intern_event_strings(&mut events);
        let (names, examples) = names_and_examples(&events);
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["Host", "Rare"]);
        assert_eq!(examples["field:Rare"], "found");
        assert_eq!(examples["field:Host"], "pc0");
    }
}
