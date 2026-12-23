//! Reads plain text logs that have one event per line and no column names, such as syslog and web server logs.
use std::collections::BTreeMap;

/// Where a line's time was found.
enum Found<'a> {
    /// A time that can be read, and the rest of the line.
    Time(String, &'a str),
    /// A syslog time without a year (RFC 3164), which could be from any year.
    NoYear(&'a str, &'a str),
}

pub struct Lines {
    pub rows: Vec<BTreeMap<String, String>>,
    /// Lines whose time has no year.
    pub no_year: usize,
}

/// Matches the start of a text against a shape, where `9` stands for any digit.
fn has_shape(text: &str, shape: &str) -> bool {
    let text = text.as_bytes();
    text.len() >= shape.len()
        && shape.bytes().zip(text).all(|(want, have)| match want {
            b'9' => have.is_ascii_digit(),
            _ => want == *have,
        })
}

fn is_zone(word: &str) -> bool {
    matches!(word, "UTC" | "GMT" | "Z") || has_shape(word, "+99") || has_shape(word, "-99")
}

/// Splits off the first words: a time, and its zone when one follows.
fn split_time(line: &str, words: usize) -> (String, &str) {
    let (mut time, mut rest) = (String::new(), line);
    for word in 0..=words {
        let next = rest.trim_start();
        let (head, tail) = next.split_once(char::is_whitespace).unwrap_or((next, ""));
        if word == words && !is_zone(head) {
            break;
        }
        if word > 0 {
            time.push(' ');
        }
        time += head;
        rest = tail;
    }
    (time, rest.trim_start())
}

fn find_time(line: &str) -> Option<Found<'_>> {
    // Syslog may start with a priority, and a version in the newer format: <34>1 2026-11-05T14:00:01Z
    let mut text = line.trim_start();
    if let Some((priority, rest)) = text.strip_prefix('<').and_then(|t| t.split_once('>')) {
        if !priority.is_empty() && priority.bytes().all(|b| b.is_ascii_digit()) {
            text = rest.strip_prefix("1 ").unwrap_or(rest);
        }
    }
    if has_shape(text, "9999-99-99T99:99") {
        let (time, rest) = split_time(text, 1);
        return Some(Found::Time(time, rest));
    }
    if has_shape(text, "9999-99-99 99:99") || has_shape(text, "9999/99/99 99:99") {
        let (time, rest) = split_time(text, 2);
        // Python writes milliseconds after a comma.
        return Some(Found::Time(time.replacen(',', ".", 1), rest));
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if MONTHS.iter().any(|month| text.starts_with(month))
        && text
            .get(3..)
            .is_some_and(|t| has_shape(t, " 99 99:99:99") || has_shape(t, "  9 99:99:99"))
    {
        return Some(Found::NoYear(&text[..15], text[15..].trim_start()));
    }
    // Web servers put the time in brackets inside the line: [05/Nov/2026:14:00:01 +0000]
    let (_, bracket) = text.split_once('[')?;
    let (time, _) = bracket.split_once(']')?;
    let month = time.get(3..6)?;
    (has_shape(time, "99/")
        && MONTHS.contains(&month)
        && time
            .get(6..)
            .is_some_and(|t| has_shape(t, "/9999:99:99:99")))
    .then(|| Found::Time(time.to_string(), text))
}

/// The first IP address in a text.
fn first_ip(text: &str) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_hexdigit() || matches!(c, '.' | ':')))
        .map(|word| word.trim_matches([':', '.']))
        .find_map(|word| {
            let host = match word.split_once(':') {
                Some((host, port)) if host.contains('.') && !port.contains(':') => host,
                _ => word,
            };
            // "::" alone and clock times such as 14:00:01 are not addresses worth listing.
            (host.contains('.') || host.matches(':').count() > 2)
                .then(|| host.parse::<std::net::IpAddr>().ok())
                .flatten()
                .map(|ip| ip.to_string())
        })
}

fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Splits `name=value name="two words"` into pairs. Words without a name belong to the value before them.
/// Returns `None` when the line does not start with a pair.
fn split_pairs(line: &str) -> Option<BTreeMap<String, String>> {
    let mut pairs: Vec<(String, String)> = vec![];
    let mut rest = line.trim();
    // Syslog may start with a priority: <189>date=2026-11-05
    if let Some((priority, after)) = rest.strip_prefix('<').and_then(|t| t.split_once('>')) {
        if !priority.is_empty() && priority.bytes().all(|b| b.is_ascii_digit()) {
            rest = after.trim_start();
        }
    }
    /// The text up to the closing quote, and what follows it. Quotes inside are doubled or escaped.
    fn quoted(text: &str) -> (String, &str) {
        let mut value = String::new();
        let mut chars = text.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            let next = chars.peek().map(|(_, next)| *next);
            match c {
                '\\' if matches!(next, Some('"' | '\\')) => {
                    value.extend(chars.next().map(|(_, c)| c))
                }
                '"' if next == Some('"') => value.extend(chars.next().map(|(_, c)| c)),
                '"' => return (value, &text[at + 1..]),
                _ => value.push(c),
            }
        }
        (value, "")
    }
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        // Some exports put each pair in quotes: "date=2026-11-05","time=09:15:00"
        if let Some(inside) = rest.strip_prefix('"') {
            let (text, after) = quoted(inside);
            if let Some((name, value)) = text.split_once('=').filter(|(name, _)| is_name(name)) {
                pairs.push((name.into(), value.trim_matches('"').into()));
                rest = after;
                continue;
            }
        }
        let word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        match rest[..word_end].split_once('=') {
            Some((name, _)) if is_name(name) => {
                let after = &rest[name.len() + 1..];
                let (value, after) = match after.strip_prefix('"') {
                    // An empty value is two quotes, which are not a doubled quote here.
                    Some(inside) if inside.starts_with('"') && !inside.starts_with("\"\"") => {
                        (String::new(), &inside[1..])
                    }
                    Some(inside) => quoted(inside),
                    None => {
                        let word = &after[..after.find(char::is_whitespace).unwrap_or(after.len())];
                        // A comma ends the value only when another pair follows it.
                        let end = word
                            .match_indices(',')
                            .find(|(at, _)| {
                                word[at + 1..]
                                    .split_once('=')
                                    .is_some_and(|(name, _)| is_name(name))
                            })
                            .map_or(word.len(), |(at, _)| at);
                        (word[..end].to_string(), &after[end..])
                    }
                };
                pairs.push((name.into(), value));
                rest = after;
            }
            _ => {
                let (_, value) = pairs.last_mut()?;
                value.push(' ');
                value.push_str(&rest[..word_end]);
                rest = &rest[word_end..];
            }
        }
    }
    let mut row = BTreeMap::new();
    for (name, value) in pairs.into_iter().filter(|(_, value)| !value.is_empty()) {
        let mut key = name.clone();
        let mut copy = 2;
        while row.contains_key(&key) {
            key = format!("{name} ({copy})");
            copy += 1;
        }
        row.insert(key, value);
    }
    (!row.is_empty()).then_some(row)
}

/// Reads a log whose lines are made of `name=value` pairs, as many firewalls write them, or returns `None`
/// when the first line is something else.
pub fn read_pairs(text: &str) -> Option<Vec<BTreeMap<String, String>>> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let first = split_pairs(lines.next()?).filter(|row| row.len() >= 3)?;
    let mut rows = vec![first];
    for line in lines {
        match split_pairs(line) {
            Some(row) => rows.push(row),
            // The rest of a message that was split over lines.
            None => {
                let message = rows.last_mut()?.entry("message".into()).or_default();
                if !message.is_empty() {
                    message.push('\n');
                }
                message.push_str(line.trim_end());
            }
        }
    }
    Some(rows)
}

/// Reads a log whose first line starts with a time, or returns `None` when it is another format.
pub fn read(text: &str) -> Option<Lines> {
    let first = text.lines().find(|line| !line.trim().is_empty())?;
    find_time(first)?;
    let mut rows: Vec<BTreeMap<String, String>> = vec![];
    let mut no_year = 0;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (field, time, message) = match find_time(line) {
            Some(Found::Time(time, rest)) => ("timestamp", time, rest),
            Some(Found::NoYear(time, rest)) => {
                no_year += 1;
                ("logged without a year", time.to_string(), rest)
            }
            None => {
                // A line without a time, such as part of an error report, belongs to the event before it.
                if let Some(message) = rows.last_mut().and_then(|row| row.get_mut("message")) {
                    message.push('\n');
                    message.push_str(line.trim_end());
                }
                continue;
            }
        };
        let mut row = BTreeMap::from([
            (field.to_string(), time),
            ("message".to_string(), message.trim_end().to_string()),
        ]);
        if let Some(ip) = first_ip(message) {
            row.insert("ip".to_string(), ip);
        }
        rows.push(row);
    }
    Some(Lines { rows, no_year })
}

#[cfg(test)]
mod tests {
    use crate::parse::{parse_file, ImportOptions, ParsedFile};

    fn import(name: &str, text: &str) -> ParsedFile {
        parse_file(
            name,
            text.as_bytes(),
            &ImportOptions::default(),
            "test",
            &mut 0,
        )
        .unwrap()
    }

    fn at(text: &str) -> Option<i64> {
        Some(
            chrono::DateTime::parse_from_rfc3339(text)
                .unwrap()
                .timestamp_millis(),
        )
    }

    #[test]
    fn plain_text_lines_become_events() {
        let parsed = import(
            "app.log",
            "2026-11-05T14:00:01Z host1 sshd[211]: Failed password from 203.0.113.9 port 5022\n\
             2026-11-05 14:00:05,250 +0000 ERROR first line\n  at second line, with a comma\n\
             <34>1 2026-11-05T14:00:07-05:00 host1 app - - - done\n",
        );
        assert_eq!(parsed.events.len(), 3);
        assert_eq!(parsed.events[0].ts, at("2026-11-05T14:00:01Z"));
        assert_eq!(parsed.events[0].ip, "203.0.113.9");
        assert_eq!(
            parsed.events[0].summary,
            "host1 sshd[211]: Failed password from 203.0.113.9 port 5022"
        );
        assert_eq!(parsed.events[1].ts, at("2026-11-05T14:00:05.250Z"));
        assert!(parsed.events[1]
            .summary
            .ends_with("at second line, with a comma"));
        assert_eq!(parsed.events[2].ts, at("2026-11-05T19:00:07Z"));
    }

    #[test]
    fn web_server_lines_keep_their_offset() {
        let parsed = import(
            "access.txt",
            "203.0.113.9 - - [05/Nov/2026:14:00:01 -0500] \"GET / HTTP/1.1\" 200 12\n",
        );
        assert_eq!(parsed.events[0].ts, at("2026-11-05T19:00:01Z"));
        assert_eq!(parsed.events[0].ip, "203.0.113.9");
    }

    #[test]
    fn a_time_without_a_year_is_reported_and_not_guessed() {
        let parsed = import(
            "messages.log",
            "Nov  5 14:02:00 host1 cron[1]: job started\n",
        );
        assert_eq!(parsed.events[0].ts, None);
        assert_eq!(
            parsed.events[0].fields["logged without a year"],
            "Nov  5 14:02:00"
        );
        assert!(parsed.warnings.iter().any(|w| w.contains("no year")));
    }

    #[test]
    fn a_time_without_a_zone_is_still_marked_unknown() {
        let parsed = import("app.log", "2026-11-05 14:00:01 started\n");
        assert_eq!(parsed.unknown_zone, 1);
    }

    #[test]
    fn files_with_column_names_are_still_read_as_tables() {
        let parsed = import("a.csv", "timestamp,user\n2026-11-05T14:00:01Z,test\n");
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].actor, "test");
    }

    #[test]
    fn pairs_keep_quotes_spaces_and_repeated_names() {
        let rows = super::read_pairs(
            "<189>a=1 b=\"two words\" c=\"\" d=three more e=\"say \\\"hi\\\"\" a=4 url=\"/x?y=1,z=2\"\n\
             \"a=1,5\",\"b=x\"\nrest of the message\n\
             a=1,b=2\n",
        )
        .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["b"], "two words");
        assert_eq!(rows[0]["d"], "three more");
        assert_eq!(rows[0]["e"], "say \"hi\"");
        assert_eq!(rows[0]["a (2)"], "4");
        assert_eq!(rows[0]["url"], "/x?y=1,z=2");
        assert!(!rows[0].contains_key("c"));
        assert_eq!(rows[1]["a"], "1,5");
        assert_eq!(rows[1]["message"], "rest of the message");
        assert_eq!(rows[2]["b"], "2");
        assert!(super::read_pairs("Time,User\na=1 b=2 c=3\n").is_none());
    }
}
