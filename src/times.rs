//! Works out when an event happened, and how sure that is.
//!
//! A time without a zone is never treated as certain. Each event is labelled with where its zone came
//! from, and a time whose zone nobody stated is labelled unknown and keeps what the log said.
use crate::sources::Profile;
use chrono::{
    DateTime, FixedOffset, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, Offset, TimeDelta,
    TimeZone,
};
use chrono_tz::Tz;
use std::collections::BTreeMap;

/// Fields LogLens adds to an event. They sit with the imported fields, so they can be searched, filtered
/// and shown as columns, and older versions of LogLens keep them.
pub const ZONE_FIELD: &str = "LogLens time zone";
pub const LOGGED_FIELD: &str = "LogLens time as logged";
pub const OWN_FIELDS: &str = "LogLens ";

pub const UNKNOWN_LABEL: &str = "UNKNOWN, shown as if UTC";
const CHOSEN_MARK: &str = " (chosen)";
const LOGGED_FORMAT: &str = "%Y-%m-%d %H:%M:%S%.f";

type Fields = BTreeMap<String, String>;

const TS_KEYS: &[&str] = &[
    "id.time",
    "creationtime",
    "creationdate",
    "timestamp",
    "date",
    "time",
    "event time",
    "event_time",
    "datetime",
    "_time",
    "@timestamp",
    "created",
    "timecreated",
    "time created",
    "systemtime",
    "timecreated.systemtime",
];
/// Endings of names that hold a time without saying so. They are tried last.
const CREATED_KEYS: &[&str] = &["createdat", "created_at", "published"];
/// Columns that may hold a time of day next to a separate date column.
const CLOCK_KEYS: &[&str] = &["time", "time utc", "time (utc)", "event time", "event_time"];
/// Columns that may name the zone of the times beside them.
const ZONE_KEYS: &[&str] = &["timezone", "time zone", "time_zone", "tz", "utc offset"];

/// 1990-01-01, in milliseconds.
const EARLIEST_NUMERIC_TIME: f64 = 631_152_000_000.0;
const QUARTER_HOUR_MS: i64 = 15 * 60 * 1000;

/// A time zone found in a log or chosen by the analyst.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Zone {
    Offset(FixedOffset),
    Named(Tz),
}

const UTC: Zone = Zone::Named(Tz::UTC);

/// A time as written: either a moment, or a wall clock whose zone is not given.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reading {
    Moment(i64),
    Clock(NaiveDateTime),
}

/// How a wall clock time maps to a moment when clocks change.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fit {
    Once,
    /// The hour happened twice. The first one is used.
    Repeated,
    /// Clocks skipped this hour, so the zone may be wrong.
    Skipped,
}

fn to_moment(clock: NaiveDateTime, zone: Zone) -> (i64, Fit) {
    fn resolve<Z: TimeZone>(clock: NaiveDateTime, zone: &Z) -> (i64, Fit) {
        match zone.from_local_datetime(&clock) {
            LocalResult::Single(time) => (time.timestamp_millis(), Fit::Once),
            LocalResult::Ambiguous(first, _) => (first.timestamp_millis(), Fit::Repeated),
            LocalResult::None => {
                // Uses the offset from before the change.
                let before = zone
                    .offset_from_utc_datetime(&(clock - TimeDelta::days(1)))
                    .fix();
                let moment =
                    clock.and_utc().timestamp_millis() - i64::from(before.local_minus_utc()) * 1000;
                (moment, Fit::Skipped)
            }
        }
    }
    match zone {
        Zone::Offset(offset) => resolve(clock, &offset),
        Zone::Named(zone) => resolve(clock, &zone),
    }
}

fn as_utc(clock: NaiveDateTime) -> i64 {
    clock.and_utc().timestamp_millis()
}

/// Reads `+05:30`, `-0500` or `-5`.
fn parse_offset(text: &str) -> Option<FixedOffset> {
    let sign = match text.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits = &text[1..];
    let (hours, minutes) = match digits.split_once(':') {
        Some(parts) => parts,
        None if digits.len() == 4 && digits.is_ascii() => digits.split_at(2),
        None => (digits, "0"),
    };
    let number = |part: &str| {
        (matches!(part.len(), 1 | 2) && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<i32>().ok())
            .flatten()
    };
    let (hours, minutes) = (number(hours)?, number(minutes)?);
    if hours > 14 || minutes > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (hours * 3600 + minutes * 60))
}

/// Reads a zone name. Abbreviations that mean different zones in different countries, such as IST and
/// BST, are not guessed. The US ones have the meaning that the email standard (RFC 5322) gives them.
fn parse_zone(text: &str) -> Option<Zone> {
    let text = text.trim();
    let upper = text.to_ascii_uppercase();
    for prefix in ["UTC", "GMT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            return match rest.trim() {
                "" => Some(UTC),
                offset => parse_offset(offset).map(Zone::Offset),
            };
        }
    }
    let hours = match upper.as_str() {
        "Z" | "ZULU" => 0,
        "EDT" => -4,
        "EST" | "CDT" => -5,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" | "AKDT" => -8,
        "AKST" => -9,
        "HST" => -10,
        "CET" => 1,
        "CEST" => 2,
        _ if text.contains('/') => return text.parse().ok().map(Zone::Named),
        _ => return parse_offset(text).map(Zone::Offset),
    };
    if hours == 0 {
        return Some(UTC);
    }
    FixedOffset::east_opt(hours * 3600).map(Zone::Offset)
}

/// Reads the zone an analyst picked, such as `America/New_York`.
pub fn chosen_zone(name: &str) -> Result<Option<Tz>, String> {
    match name.trim() {
        "" => Ok(None),
        name => name
            .parse()
            .map(Some)
            .map_err(|_| format!("\"{name}\" is not a known time zone.")),
    }
}

/// Splits a zone off the end of a time. The zone is `Err` when there is one that cannot be read.
fn split_zone(text: &str) -> (&str, Option<Result<Zone, ()>>) {
    let mut text = text.trim();
    // "-0500 (EST)": the offset is enough.
    if let Some((before, note)) = text.rsplit_once('(') {
        if note.ends_with(')') {
            let before = before.trim();
            return match split_zone(before) {
                (_, None) => (before, Some(parse_zone(&note[..note.len() - 1]).ok_or(()))),
                found => found,
            };
        }
    }
    if let Some((before, last)) = text.rsplit_once(' ') {
        // "UTC -05:00" is one zone in two words.
        if let Some((earlier, name)) = before.trim_end().rsplit_once(' ') {
            if matches!(name, "UTC" | "GMT") && parse_offset(last).is_some() {
                return (
                    earlier.trim_end(),
                    parse_offset(last).map(|o| Ok(Zone::Offset(o))),
                );
            }
        }
        let clock_mark = last.eq_ignore_ascii_case("am") || last.eq_ignore_ascii_case("pm");
        let word = last.starts_with(|c: char| c.is_ascii_alphabetic());
        let has_clock = before.contains(':');
        if has_clock && !clock_mark && (word || last.starts_with(['+', '-'])) {
            return (before.trim_end(), Some(parse_zone(last).ok_or(())));
        }
    }
    // Attached to the clock: "10:00:00Z", "10:00:00-05:00".
    if let Some(clock_at) = text.find(':') {
        if let Some(before) = text.strip_suffix(['Z', 'z']) {
            text = before;
            return (text, Some(Ok(UTC)));
        }
        if let Some(at) = text[clock_at..].rfind(['+', '-']).map(|at| at + clock_at) {
            if let Some(offset) = parse_offset(&text[at..]) {
                return (&text[..at], Some(Ok(Zone::Offset(offset))));
            }
        }
    }
    (text, None)
}

/// Reads a number as Unix time in seconds, milliseconds, microseconds or nanoseconds, or as Windows file time.
fn parse_number(text: &str) -> Option<i64> {
    // Excel saves long numbers as 1.79155E+12, which has lost the time. See `is_rounded_number`.
    if !text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let number = text.parse::<f64>().ok()?;
    let millis = if number < 1e11 {
        number * 1_000.0
    } else if number < 1e14 {
        number
    } else if number < 1e17 {
        number / 1_000.0
    } else if (1.2e17..1.6e17).contains(&number) {
        // 100-nanosecond steps since 1601.
        (text.parse::<i64>().ok()? / 10_000 - 11_644_473_600_000) as f64
    } else {
        number / 1_000_000.0
    };
    // Small numbers are durations or counters, such as ResponseTimeMs=532, not dates in 1970.
    (millis >= EARLIEST_NUMERIC_TIME && millis < i64::MAX as f64).then_some(millis.round() as i64)
}

/// True for a Unix time that a spreadsheet rounded, such as 1.79155E+12.
fn is_rounded_number(text: &str) -> bool {
    let text = text.trim();
    text.contains(['E', 'e'])
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .parse::<f64>()
            .is_ok_and(|number| (1e9..1e19).contains(&number))
}

fn parse_clock(time: &str) -> Option<NaiveTime> {
    let time = time.trim();
    [
        "%H:%M:%S%.f",
        "%I:%M:%S %p",
        "%I:%M:%S%.f %p",
        "%H:%M",
        "%I:%M %p",
        "%H:%M:%S,%f",
    ]
    .iter()
    .find_map(|format| NaiveTime::parse_from_str(time, format).ok())
}

/// Which number comes first in dates such as 03/04/2026.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DateOrder {
    MonthFirst,
    DayFirst,
}

/// Splits "3/4/2026 14:30" into its two leading numbers, year and time.
fn slash_date(text: &str) -> Option<(u32, u32, i32, &str)> {
    let (date, time) = text.split_once([' ', ',']).unwrap_or((text, ""));
    let mut parts = date.split('/');
    let (first, second, year) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !matches!(year.len(), 2 | 4) || first.len() > 2 {
        return None;
    }
    let short = if year.len() == 2 { 2000 } else { 0 };
    Some((
        first.parse().ok()?,
        second.parse().ok()?,
        year.parse::<i32>().ok()? + short,
        time.trim_start_matches([' ', ',']),
    ))
}

/// The order a date proves by itself: only days go above 12.
fn proven_order(first: u32, second: u32) -> Option<DateOrder> {
    match (first > 12, second > 12) {
        (true, false) => Some(DateOrder::DayFirst),
        (false, true) => Some(DateOrder::MonthFirst),
        _ => None,
    }
}

/// Reads a date and time without a zone. A date alone means midnight.
fn parse_wall_clock(text: &str, order: DateOrder) -> Option<NaiveDateTime> {
    let at = |date: NaiveDate, time: &str| {
        let time = time.trim_start_matches([' ', ',', '@']);
        Some(date.and_time(if time.is_empty() {
            NaiveTime::MIN
        } else {
            parse_clock(time)?
        }))
    };
    if let Some((first, second, year, time)) = slash_date(text) {
        // A date that only works one way is read that way, whatever the rest of the file uses.
        let (month, day) = match proven_order(first, second).unwrap_or(order) {
            DateOrder::MonthFirst => (first, second),
            DateOrder::DayFirst => (second, first),
        };
        return at(NaiveDate::from_ymd_opt(year, month, day)?, time);
    }
    let (date, time) = text.split_once([' ', 'T']).unwrap_or((text, ""));
    for format in ["%Y-%m-%d", "%Y/%m/%d", "%d.%m.%Y"] {
        if let Ok(date) = NaiveDate::parse_from_str(date, format) {
            return at(date, time);
        }
    }
    // Web server style: 09/Oct/2026:14:03:11
    if let Some((date, time)) = text.split_once(':') {
        if let Ok(date) = NaiveDate::parse_from_str(date, "%d/%b/%Y") {
            return at(date, time);
        }
    }
    if !text.contains(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    // Month names: "Oct 9, 2026, 10:03:12 AM", "Fri, 09 Oct 2026 10:03:11", "09-Oct-2026 10:03", "Fri Oct 9 10:03:11 2026"
    let text = text.replace(',', " ").replace('-', " ");
    let mut words: Vec<&str> = text.split_whitespace().collect();
    const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    if words.first().is_some_and(|word| {
        DAYS.iter()
            .any(|day| word.to_ascii_lowercase().starts_with(day))
    }) {
        words.remove(0);
    }
    if words.len() == 4 && words[2].contains(':') {
        words.swap(2, 3);
    }
    let date = words.get(..3)?.join(" ");
    let date = ["%b %d %Y", "%d %b %Y"]
        .iter()
        .find_map(|format| NaiveDate::parse_from_str(&date, format).ok())?;
    at(date, &words[3..].join(" "))
}

/// True for values that hold a date without a time of day.
fn is_date_only(value: &str) -> bool {
    let value = value.trim();
    !value.contains([':', ' ', 'T'])
        && value.contains(['-', '/', '.'])
        && value.len() <= 10
        && value.starts_with(|first: char| first.is_ascii_digit())
        && value.parse::<f64>().is_err()
}

/// The zone a column name states, such as `Date (UTC)` or `time_utc`.
fn zone_of_name(name: &str) -> Option<Zone> {
    if let Some((_, inside)) = name.split_once(['(', '[']) {
        return parse_zone(inside.trim_end_matches([')', ']']));
    }
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case("utc") || word.eq_ignore_ascii_case("gmt"))
        .then_some(UTC)
}

/// Some exports put narrow or non-breaking spaces before AM and PM.
fn tidy(value: &str) -> std::borrow::Cow<'_, str> {
    if value.is_ascii() {
        value.trim().into()
    } else {
        value
            .replace(['\u{202f}', '\u{a0}'], " ")
            .trim()
            .to_string()
            .into()
    }
}

/// An event's time, with how its zone is known.
#[derive(Debug, PartialEq)]
pub struct Timed {
    pub ts: i64,
    pub label: String,
    /// What the log said, when the log did not state the zone.
    pub logged: Option<NaiveDateTime>,
}

impl Timed {
    /// The fields that record how the time was read.
    pub fn fields(&self) -> impl Iterator<Item = (&'static str, String)> {
        let logged = self
            .logged
            .map(|clock| (LOGGED_FIELD, clock.format(LOGGED_FORMAT).to_string()));
        std::iter::once((ZONE_FIELD, self.label.clone())).chain(logged)
    }
}

/// Whether an analyst may set the zone of a time with this label.
pub fn can_set_zone(label: &str) -> bool {
    label == UNKNOWN_LABEL || label.contains(CHOSEN_MARK)
}

/// The zone an analyst chose, from a label that `in_chosen_zone` wrote.
pub fn zone_in_label(label: &str) -> Option<Tz> {
    label.split_once(CHOSEN_MARK)?.0.parse().ok()
}

pub fn parse_logged(text: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(text, LOGGED_FORMAT).ok()
}

/// Places a wall clock time in the analyst's zone, or marks it unknown.
pub fn in_chosen_zone(clock: NaiveDateTime, zone: Option<Tz>) -> Timed {
    let (ts, label) = match zone {
        None => (as_utc(clock), UNKNOWN_LABEL.to_string()),
        Some(zone) => {
            let (ts, fit) = to_moment(clock, Zone::Named(zone));
            let note = match fit {
                Fit::Once => "",
                Fit::Repeated => ", clocks went back: may be 1 hour later",
                Fit::Skipped => ", clocks skipped this hour: zone may be wrong",
            };
            (ts, format!("{zone}{CHOSEN_MARK}{note}"))
        }
    };
    Timed {
        ts,
        label,
        logged: Some(clock),
    }
}

/// Reads the times of one file, so that rows of the same log never use different rules.
pub struct TimeReader {
    profile: &'static Profile,
    chosen_order: Option<DateOrder>,
    chosen_zone: Option<Tz>,
    /// What each field's own dates prove: (month first, day first).
    orders: BTreeMap<String, (bool, bool)>,
    /// Columns without a zone that show the same moments as a column with one.
    twins: BTreeMap<String, String>,
    unclear: usize,
    example: String,
    date_only: usize,
    rounded: usize,
    unread_zone: usize,
    future: usize,
    clock_changes: usize,
    /// Events whose zone nobody stated.
    pub unknown: usize,
}

impl TimeReader {
    pub fn new(
        profile: &'static Profile,
        chosen_order: Option<DateOrder>,
        chosen_zone: Option<Tz>,
        records: &[Fields],
    ) -> Self {
        let mut orders: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for (name, value) in records.iter().flatten() {
            let Some((first, second, _, _)) = slash_date(value.trim()) else {
                continue;
            };
            let proof = match proven_order(first, second) {
                Some(DateOrder::MonthFirst) => (true, false),
                Some(DateOrder::DayFirst) => (false, true),
                None => continue,
            };
            let seen = orders.entry(name.clone()).or_default();
            *seen = (seen.0 || proof.0, seen.1 || proof.1);
        }
        let mut reader = Self {
            profile,
            chosen_order,
            chosen_zone,
            orders,
            twins: BTreeMap::new(),
            unclear: 0,
            example: String::new(),
            date_only: 0,
            rounded: 0,
            unread_zone: 0,
            future: 0,
            clock_changes: 0,
            unknown: 0,
        };
        reader.twins = reader.find_twins(records);
        reader
    }

    /// The order for a field: the analyst's choice, else what the field proves, else what the file proves.
    fn order(&self, field: &str) -> Option<DateOrder> {
        let decide = |seen: (bool, bool)| match seen {
            (true, false) => Some(DateOrder::MonthFirst),
            (false, true) => Some(DateOrder::DayFirst),
            _ => None,
        };
        self.chosen_order.or_else(|| match self.orders.get(field) {
            Some(&seen) => decide(seen),
            None => decide(
                self.orders
                    .values()
                    .fold((false, false), |all, one| (all.0 || one.0, all.1 || one.1)),
            ),
        })
    }

    /// Reads a value. The flag is true when it names a zone that is not known here.
    fn read(&self, field: &str, value: &str) -> Option<(Reading, bool)> {
        let value = tidy(value);
        if value.is_empty() {
            return None;
        }
        if let Some(moment) = parse_number(&value) {
            return Some((Reading::Moment(moment), false));
        }
        if let Ok(time) = DateTime::parse_from_rfc3339(&value) {
            return Some((Reading::Moment(time.timestamp_millis()), false));
        }
        let (rest, zone) = split_zone(&value);
        let order = self.order(field).unwrap_or(DateOrder::MonthFirst);
        let clock = parse_wall_clock(rest, order)?;
        Some(match zone {
            Some(Ok(zone)) => (Reading::Moment(to_moment(clock, zone).0), false),
            Some(Err(())) => (Reading::Clock(clock), true),
            None => (Reading::Clock(clock), false),
        })
    }

    /// Columns to try, best first: the source's own, common names, then any other that mentions a time.
    fn columns<'a>(&self, fields: &'a Fields) -> [Vec<(&'a String, &'a String)>; 2] {
        let filled = || {
            fields
                .iter()
                .filter(|(name, value)| !value.is_empty() && !name.starts_with(OWN_FIELDS))
        };
        let known = self
            .profile
            .times
            .iter()
            .chain(TS_KEYS)
            .filter_map(|key| filled().find(|(name, _)| name.to_lowercase() == **key))
            .collect();
        let other = filled()
            .filter(|(name, _)| {
                let name = name.to_lowercase();
                name.contains("time") || name.contains("date")
            })
            .chain(filled().filter(|(name, _)| {
                let name = name.to_lowercase();
                CREATED_KEYS.iter().any(|key| name.ends_with(key))
            }))
            .collect();
        [known, other]
    }

    /// Finds pairs of time columns that show the same moments, one with a zone and one without. The column
    /// with a zone then settles the other, because in every row they differ by a whole time zone offset.
    fn find_twins(&self, records: &[Fields]) -> BTreeMap<String, String> {
        /// What the rows say about one pair of columns.
        #[derive(Default)]
        struct Pair {
            offsets: Vec<i64>,
            /// False while every time falls exactly on a quarter hour, which would prove nothing.
            telling: bool,
            broken: bool,
        }
        let mut pairs: BTreeMap<(&String, &String), Pair> = BTreeMap::new();
        for fields in records {
            let [known, _] = self.columns(fields);
            let read: Vec<_> = known
                .iter()
                .filter(|(_, value)| !is_date_only(value))
                .filter_map(|(name, value)| Some((*name, self.read(name, value)?.0)))
                .collect();
            for (clock_name, clock) in &read {
                let Reading::Clock(clock) = clock else {
                    continue;
                };
                for (moment_name, moment) in &read {
                    let Reading::Moment(moment) = moment else {
                        continue;
                    };
                    let pair = pairs.entry((*clock_name, *moment_name)).or_default();
                    if pair.broken {
                        continue;
                    }
                    let difference = as_utc(*clock) - moment;
                    let offset = (difference as f64 / QUARTER_HOUR_MS as f64).round() as i64;
                    let close = (difference - offset * QUARTER_HOUR_MS).abs() < 1000;
                    if !close || offset.abs() > 14 * 4 {
                        pair.broken = true;
                        continue;
                    }
                    pair.telling |= moment.rem_euclid(QUARTER_HOUR_MS) >= 1000;
                    if !pair.offsets.contains(&offset) {
                        pair.offsets.push(offset);
                    }
                }
            }
        }
        let mut twins = BTreeMap::new();
        for ((clock_name, moment_name), pair) in pairs {
            // Two offsets are possible when the log covers a clock change.
            let one_zone = match pair.offsets[..] {
                [_] => true,
                [first, second] => (first - second).abs() == 4,
                _ => false,
            };
            if one_zone && pair.telling && !pair.broken {
                twins
                    .entry(clock_name.clone())
                    .or_insert_with(|| moment_name.clone());
            }
        }
        twins
    }

    /// Works out the moment of a wall clock time from the best evidence there is.
    fn place(
        &mut self,
        fields: &Fields,
        name: &str,
        clock: NaiveDateTime,
        odd_zone: bool,
    ) -> Timed {
        let settled = |zone: Zone, label: String| Timed {
            ts: to_moment(clock, zone).0,
            label,
            logged: None,
        };
        if odd_zone {
            self.unread_zone += 1;
        } else {
            if let Some(zone) = zone_of_name(name) {
                return settled(zone, format!("Stated by the column name \"{name}\""));
            }
            if self.profile.utc.contains(&name.to_lowercase().as_str()) {
                return settled(UTC, format!("UTC, documented by {}", self.profile.vendor));
            }
            if let Some(twin) = self.twins.get(name) {
                if let Some((Reading::Moment(ts), _)) =
                    fields.get(twin).and_then(|value| self.read(twin, value))
                {
                    return Timed {
                        ts,
                        label: format!("Worked out from \"{twin}\""),
                        logged: None,
                    };
                }
            }
            let stated = fields
                .iter()
                .filter(|(name, _)| ZONE_KEYS.contains(&name.to_lowercase().as_str()))
                .find_map(|(name, value)| Some((name, parse_zone(value)?)));
            if let Some((column, zone)) = stated {
                return settled(zone, format!("Stated in the column \"{column}\""));
            }
        }
        let timed = in_chosen_zone(clock, self.chosen_zone);
        self.unknown += usize::from(timed.label == UNKNOWN_LABEL);
        self.clock_changes += usize::from(timed.label.contains(", clocks"));
        timed
    }

    fn try_column(&mut self, fields: &Fields, name: &str, value: &str) -> Option<Timed> {
        let (reading, odd_zone) = self.read(name, value)?;
        if let Some((first, second, _, _)) = slash_date(&tidy(value)) {
            if self.order(name).is_none()
                && first != second
                && proven_order(first, second).is_none()
            {
                if self.unclear == 0 {
                    self.example = value.to_string();
                }
                self.unclear += 1;
            }
        }
        let timed = match reading {
            Reading::Moment(ts) => Timed {
                ts,
                label: "Stated in the log".into(),
                logged: None,
            },
            Reading::Clock(clock) => self.place(fields, name, clock, odd_zone),
        };
        let tolerance = 10 * 60 * 1000;
        self.future += usize::from(timed.ts > chrono::Utc::now().timestamp_millis() + tolerance);
        Some(timed)
    }

    /// Finds when an event happened. A full time wins over a date alone, and a date in one column is
    /// combined with a time of day in another.
    pub fn event_time(&mut self, fields: &Fields) -> Option<Timed> {
        let columns = self.columns(fields);
        let clock = CLOCK_KEYS
            .iter()
            .filter_map(|key| {
                fields
                    .iter()
                    .find(|(name, value)| !value.is_empty() && name.to_lowercase() == *key)
            })
            .find(|(_, value)| parse_clock(split_zone(&tidy(value)).0).is_some());
        for columns in &columns {
            for (name, value) in columns.iter().filter(|(_, value)| !is_date_only(value)) {
                if let Some(timed) = self.try_column(fields, name, value) {
                    return Some(timed);
                }
            }
            for (name, value) in columns.iter().filter(|(_, value)| is_date_only(value)) {
                let found = match clock {
                    Some((clock_name, clock)) => {
                        // Either column's name may state the zone.
                        let named = if zone_of_name(clock_name).is_some() {
                            clock_name
                        } else {
                            name
                        };
                        self.try_column(fields, named, &format!("{} {clock}", value.trim()))
                    }
                    None => self.try_column(fields, name, value),
                };
                if found.is_some() {
                    self.date_only += usize::from(clock.is_none());
                    return found;
                }
            }
        }
        let rounded = columns
            .iter()
            .flatten()
            .any(|(_, value)| is_rounded_number(value));
        self.rounded += usize::from(rounded);
        None
    }

    /// Reads the time from one column that the analyst chose.
    pub fn time_in(&mut self, fields: &Fields, column: &str) -> Option<Timed> {
        self.try_column(fields, column, fields.get(column)?)
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = vec![];
        if self.unknown > 0 {
            warnings.push(format!(
                "Time zone unknown for {}. The log does not say which zone its times use, so they are shown as if they were UTC and may be hours off.{} Set the zone below once you know it.",
                counted(self.unknown, "event"),
                if self.profile.hint.is_empty() { String::new() } else { format!(" {}", self.profile.hint) },
            ));
        }
        if self.unread_zone > 0 {
            warnings.push(format!(
                "{} a time zone abbreviation that means different zones in different countries, or that LogLens does not know. It was not used.",
                if self.unread_zone == 1 { "1 event has".into() } else { format!("{} events have", self.unread_zone) }
            ));
        }
        if self.rounded > 0 {
            warnings.push(format!(
                "The time of {} was rounded by a spreadsheet, for example to 1.79E+12, and cannot be recovered. Export the log again and import it without opening it in Excel first.",
                counted(self.rounded, "event")
            ));
        }
        if self.future > 0 {
            warnings.push(format!(
                "{} in the future, so the time zone or date order is probably wrong.",
                if self.future == 1 {
                    "1 event is".into()
                } else {
                    format!("{} events are", self.future)
                }
            ));
        }
        if self.clock_changes > 0 {
            warnings.push(format!(
                "{} in an hour when clocks changed, so the time can be 1 hour off. The field \"{ZONE_FIELD}\" marks them.",
                if self.clock_changes == 1 { "1 event falls".into() } else { format!("{} events fall", self.clock_changes) }
            ));
        }
        if self.unclear > 0 {
            warnings.push(format!(
                "Dates such as {} could be day first or month first, and this file does not show which. Read as month first for {}. If that is wrong, remove this import, choose the date order, and import the file again.",
                self.example,
                counted(self.unclear, "event")
            ));
        }
        if self.date_only > 0 {
            warnings.push(format!(
                "No time of day was found for {}, so 00:00:00 is shown.",
                counted(self.date_only, "event")
            ));
        }
        warnings
    }
}

pub fn counted(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// Reads the time of an event that an older version imported. Returns nothing when the time in the case
/// does not match what the log says, because it is then unclear what that version did.
pub fn recheck(profile: &'static Profile, fields: &Fields, ts: i64) -> Option<Timed> {
    [DateOrder::MonthFirst, DateOrder::DayFirst]
        .into_iter()
        .find_map(|order| {
            let mut reader = TimeReader::new(profile, Some(order), None, &[]);
            let timed = reader.event_time(fields)?;
            // Older versions read every time without a zone as UTC.
            (timed.ts == ts).then_some(timed)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::profile;

    fn row(pairs: &[(&str, &str)]) -> Fields {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    fn at(text: &str) -> i64 {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .timestamp_millis()
    }

    fn read(value: &str) -> Option<Timed> {
        let fields = row(&[("Time", value)]);
        TimeReader::new(profile("unknown"), None, None, &[]).event_time(&fields)
    }

    #[test]
    fn times_that_state_their_zone_are_exact() {
        let moment = at("2026-10-09T14:03:11Z");
        for value in [
            "1791554591",
            "1791554591000",
            "1791554591000000",
            "1791554591000000000",
            "134360281910000000",
            "2026-10-09T14:03:11Z",
            "2026-10-09T10:03:11-04:00",
            "2026-10-09T10:03:11-0400",
            "2026-10-09 14:03:11 UTC",
            "2026-10-09 10:03:11 GMT-4",
            "2026-10-09 10:03:11 UTC -04:00",
            "2026-10-09 10:03:11 EDT",
            "2026-10-09 10:03:11 America/New_York",
            "09/Oct/2026:14:03:11 +0000",
            "Fri, 09 Oct 2026 10:03:11 -0400 (EDT)",
            "Oct 9, 2026, 10:03:11\u{202f}AM EDT",
            "10/9/26 10:03:11 AM -04:00",
            "2026-10-09 14:03:11 (UTC)",
        ] {
            let timed = read(value).unwrap_or_else(|| panic!("{value} was not read"));
            assert_eq!(timed.ts, moment, "{value}");
            assert_eq!(timed.label, "Stated in the log", "{value}");
            assert_eq!(timed.logged, None, "{value}");
        }
    }

    #[test]
    fn times_without_a_zone_are_unknown_and_keep_what_was_logged() {
        for value in [
            "2026-10-09 10:03:11",
            "2026-10-09T10:03:11",
            "2026-10-09 10:03:11,000",
            "Oct 9, 2026 10:03:11 AM",
            "Oct 9, 2026 @ 10:03:11.000",
            "09-Oct-2026 10:03:11",
            "Fri Oct 9 10:03:11 2026",
            "09.10.2026 10:03:11",
            "10/9/2026, 10:03:11 AM",
        ] {
            let timed = read(value).unwrap_or_else(|| panic!("{value} was not read"));
            assert_eq!(timed.ts, at("2026-10-09T10:03:11Z"), "{value}");
            assert_eq!(timed.label, UNKNOWN_LABEL, "{value}");
            let (_, logged) = timed.fields().nth(1).unwrap();
            assert_eq!(parse_logged(&logged), timed.logged, "{value}");
        }
    }

    #[test]
    fn unclear_abbreviations_are_not_guessed() {
        let fields = row(&[("Time", "2026-10-09 10:03:11 IST")]);
        let mut reader = TimeReader::new(profile("unknown"), None, None, &[]);
        assert_eq!(reader.event_time(&fields).unwrap().label, UNKNOWN_LABEL);
        assert!(reader.warnings()[1].contains("abbreviation"));
    }

    #[test]
    fn numbers_that_are_not_times_and_rounded_times_are_left_out() {
        for value in [
            "532",
            "0",
            "-5",
            "1.5",
            "not a time",
            "192.0.2.1",
            "1.79155E+12",
        ] {
            assert_eq!(read(value), None, "{value}");
        }
        let fields = row(&[("@timestamp", "1.79155E+12")]);
        let mut reader = TimeReader::new(profile("crowdstrike"), None, None, &[]);
        assert_eq!(reader.event_time(&fields), None);
        assert!(reader.warnings()[0].contains("rounded by a spreadsheet"));
    }

    #[test]
    fn column_names_and_zone_columns_can_state_the_zone() {
        for (fields, expected) in [
            (
                row(&[("Date (UTC)", "2026-01-09 10:00:00")]),
                "2026-01-09T10:00:00Z",
            ),
            (
                row(&[("time_utc", "2026-01-09 10:00:00")]),
                "2026-01-09T10:00:00Z",
            ),
            (
                row(&[("Time (EST)", "2026-01-09 10:00:00")]),
                "2026-01-09T15:00:00Z",
            ),
            (
                row(&[("Time (UTC-05:00)", "2026-01-09 10:00:00")]),
                "2026-01-09T15:00:00Z",
            ),
            (
                row(&[("Date", "2026-01-09"), ("Time UTC", "10:00:00")]),
                "2026-01-09T10:00:00Z",
            ),
            (
                row(&[
                    ("Time", "2026-01-09 10:00:00"),
                    ("Timezone", "America/New_York"),
                ]),
                "2026-01-09T15:00:00Z",
            ),
        ] {
            let timed = TimeReader::new(profile("unknown"), None, None, &[])
                .event_time(&fields)
                .unwrap();
            assert_eq!(timed.ts, at(expected), "{fields:?}");
            assert!(timed.label.starts_with("Stated"), "{fields:?}");
        }
    }

    #[test]
    fn a_column_with_a_zone_settles_one_without() {
        let rows = [
            // Before and after US clocks went back on 1 November 2026.
            row(&[
                ("Time", "2026-10-31 10:03:11"),
                ("@timestamp", "2026-10-31T14:03:11.250Z"),
            ]),
            row(&[
                ("Time", "2026-11-02 10:04:12"),
                ("@timestamp", "2026-11-02T15:04:12.750Z"),
            ]),
        ];
        let mut reader = TimeReader::new(profile("unknown"), None, None, &rows);
        let timed = reader.event_time(&rows[0]).unwrap();
        assert_eq!(timed.ts, at("2026-10-31T14:03:11.250Z"));
        assert_eq!(timed.label, "Worked out from \"@timestamp\"");

        // The second row is a different moment, so the columns prove nothing.
        let mut unrelated = rows.clone();
        unrelated[1].insert("@timestamp".into(), "2026-11-02T15:09:47Z".into());
        let mut reader = TimeReader::new(profile("unknown"), None, None, &unrelated);
        assert_eq!(
            reader.event_time(&unrelated[0]).unwrap().label,
            UNKNOWN_LABEL
        );

        // Whole hours differ by whole hours whatever they mean.
        let round = [row(&[
            ("Date", "2026-10-31 10:00:00"),
            ("Created", "2026-10-31T03:00:00Z"),
        ])];
        let mut reader = TimeReader::new(profile("unknown"), None, None, &round);
        assert_eq!(reader.event_time(&round[0]).unwrap().label, UNKNOWN_LABEL);
    }

    #[test]
    fn a_chosen_zone_follows_clock_changes_and_never_overrides_the_log() {
        let zone = chosen_zone("America/New_York").unwrap();
        let mut reader = TimeReader::new(profile("unknown"), None, zone, &[]);
        let mut time = |value: &str| reader.event_time(&row(&[("Time", value)])).unwrap();
        assert_eq!(time("2026-07-01 10:00:00").ts, at("2026-07-01T14:00:00Z"));
        assert_eq!(time("2026-01-05 10:00:00").ts, at("2026-01-05T15:00:00Z"));
        assert_eq!(time("2026-01-05 10:00:00Z").ts, at("2026-01-05T10:00:00Z"));
        let repeated = time("2026-11-01 01:30:00");
        assert_eq!(repeated.ts, at("2026-11-01T05:30:00Z"));
        assert!(repeated.label.contains("may be 1 hour later"));
        let skipped = time("2026-03-08 02:30:00");
        assert_eq!(skipped.ts, at("2026-03-08T07:30:00Z"));
        assert!(skipped.label.contains("skipped"));
        assert!(can_set_zone(&skipped.label));
        assert!(reader.warnings()[0].starts_with("2 events fall"));
        assert!(chosen_zone("Mars/Base").is_err());
    }

    #[test]
    fn times_in_the_future_are_reported() {
        let soon = chrono::Utc::now() + TimeDelta::hours(4);
        let fields = row(&[("Time", &soon.format("%Y-%m-%d %H:%M:%S").to_string())]);
        let mut reader = TimeReader::new(profile("unknown"), None, None, &[]);
        reader.event_time(&fields);
        assert!(reader.warnings()[1].contains("in the future"));
    }

    #[test]
    fn older_imports_are_only_labelled_when_the_time_matches() {
        let fields = row(&[("Date", "04/03/2026 10:00:00")]);
        let day_first = recheck(profile("drive"), &fields, at("2026-03-04T10:00:00Z")).unwrap();
        assert_eq!(day_first.label, UNKNOWN_LABEL);
        assert_eq!(day_first.logged.unwrap().to_string(), "2026-03-04 10:00:00");
        assert_eq!(recheck(profile("drive"), &fields, 5), None);
    }
}
