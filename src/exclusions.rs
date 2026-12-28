//! What the analyst leaves out of the findings, such as everything from the office's own address.
//! An exclusion is compared with every column of an event. Matching events count in no finding, and are no sign of an
//! attack in Trace back, but they stay in the logs and can still be traced.
//! It belongs to one case (`Case.finding_exclusions`), or to every case opened on this computer (`FILE`).
use crate::{filters::wildcard_match, library::read_settings_file, seen::View, *};
use std::net::IpAddr;

const FILE: &str = "finding-exclusions.json";
const MAX: usize = 1000;

#[derive(Clone, Default, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Exclusion {
    pub id: String,
    /// What to compare: `ip`, `user` or `event`, or nothing for every column.
    pub kind: String,
    /// The whole value in any case, with `*` for any text, or a range of addresses such as `203.0.113.0/24`.
    pub value: String,
    pub note: String,
    pub at: i64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Range {
    start: IpAddr,
    bits: u8,
}
impl Range {
    fn read(text: &str) -> Option<Self> {
        let (address, bits) = match text.trim().split_once('/') {
            Some((address, bits)) => (address, Some(bits.trim().parse::<u8>().ok()?)),
            None => (text.trim(), None),
        };
        let start: IpAddr = address.trim().parse().ok()?;
        let most = if start.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(most);
        // A range of every address would hide everything.
        (1..=most).contains(&bits).then_some(Self { start, bits })
    }
    fn holds(&self, address: IpAddr) -> bool {
        match (self.start, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)) >> (32 - u32::from(self.bits)) == 0
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)) >> (128 - u32::from(self.bits)) == 0
            }
            _ => false,
        }
    }
}

/// The exclusions that apply to a case, ready to compare with events.
#[derive(Default)]
pub(crate) struct Exclusions {
    all: Vec<Compiled>,
}
struct Compiled {
    exclusion: Exclusion,
    everywhere: bool,
    range: Option<Range>,
    pattern: String,
}
impl Compiled {
    /// Nothing when the value can't be read, or would match everything.
    fn new(exclusion: &Exclusion, everywhere: bool) -> Option<Self> {
        let pattern = exclusion.value.trim().to_lowercase();
        let range = Range::read(&pattern);
        let wanted = match exclusion.kind.as_str() {
            "ip" => range.is_some() || pattern.contains('*'),
            "" | "user" | "event" => true,
            _ => false,
        };
        let says_something = pattern.chars().any(char::is_alphanumeric);
        (wanted && says_something && !is_every_address(&pattern)).then(|| Self {
            exclusion: exclusion.clone(),
            everywhere,
            range,
            pattern,
        })
    }
    fn is(&self, value: &str) -> bool {
        if let Some(range) = &self.range {
            if value
                .trim()
                .parse()
                .is_ok_and(|address| range.holds(address))
            {
                return true;
            }
        }
        if self.pattern.contains('*') {
            wildcard_match(
                value.trim().to_lowercase().as_bytes(),
                self.pattern.as_bytes(),
            )
        } else {
            // Most values differ in length, which is quicker to see.
            let value = value.trim();
            value.eq_ignore_ascii_case(&self.pattern)
                || !value.is_ascii() && value.to_lowercase() == self.pattern
        }
    }
    fn matches(&self, view: &View) -> bool {
        let event = view.event;
        match self.exclusion.kind.as_str() {
            "ip" => self.is(&event.ip),
            "user" => self.is(view.actor),
            "event" => self.is(&event.event),
            _ => [
                view.actor,
                &event.ip,
                &event.event,
                &event.log_type,
                &event.source,
                &event.file,
            ]
            .into_iter()
            .chain(view.columns().map(|(_, value)| value))
            .any(|value| self.is(value)),
        }
    }
}
/// "0.0.0.0/0" isn't read as a range, and must not be taken for text either.
fn is_every_address(text: &str) -> bool {
    text.split_once('/').is_some_and(|(address, _)| {
        address.trim().parse::<IpAddr>().is_ok() && Range::read(text).is_none()
    })
}
impl Exclusions {
    pub(crate) fn new(of_case: &[Exclusion], everywhere: &[Exclusion]) -> Self {
        let of_case = of_case.iter().filter_map(|one| Compiled::new(one, false));
        let everywhere = everywhere.iter().filter_map(|one| Compiled::new(one, true));
        Self {
            all: of_case.chain(everywhere).collect(),
        }
    }
    /// The places of the exclusions that an event matches.
    pub(crate) fn matching(&self, view: &View) -> Vec<u16> {
        (0u16..)
            .zip(&self.all)
            .filter(|(_, one)| one.matches(view))
            .map(|(place, _)| place)
            .collect()
    }
    /// `events` holds what `matching` gave for each event.
    pub(crate) fn describe<'a>(
        &self,
        events: impl Iterator<Item = &'a [u16]>,
    ) -> Vec<serde_json::Value> {
        let mut counts = vec![0usize; self.all.len()];
        events
            .flatten()
            .for_each(|place| counts[usize::from(*place)] += 1);
        self.all
            .iter()
            .zip(counts)
            .map(|(one, count)| {
                let mut answer = json!(one.exclusion);
                answer["everywhere"] = json!(one.everywhere);
                answer["events"] = json!(count);
                answer
            })
            .collect()
    }
}

pub(crate) fn saved(settings_dir: &std::path::Path) -> Result<Vec<Exclusion>, String> {
    read_settings_file(settings_dir, FILE)
}

fn change(app: &App, edit: impl FnOnce(&mut Vec<Exclusion>) -> Result<(), String>) -> Response {
    let _guard = app.settings_write.lock().unwrap();
    let done = saved(&app.settings_dir).and_then(|mut all| {
        edit(&mut all)?;
        let bytes = serde_json::to_vec_pretty(&all).map_err(|error| error.to_string())?;
        sync::write_atomic(&app.settings_dir.join(FILE), |file| file.write_all(&bytes))
            .map_err(|error| format!("Could not save {FILE}: {error}"))
    });
    match done {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

/// Adds an exclusion for every case.
pub(crate) async fn add_exclusion(
    State(app): State<Shared>,
    Json(exclusion): Json<Exclusion>,
) -> Response {
    if exclusion.id.is_empty() || Compiled::new(&exclusion, true).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            "Enter a value, such as an account, an IP address or a range like 203.0.113.0/24.",
        )
            .into_response();
    }
    change(&app, |all| {
        if all.len() >= MAX {
            return Err(format!("LogLens holds up to {MAX} exclusions."));
        }
        all.retain(|other| other.id != exclusion.id);
        all.push(exclusion);
        Ok(())
    })
}

pub(crate) async fn delete_exclusion(
    State(app): State<Shared>,
    Path(id): Path<String>,
) -> Response {
    change(&app, |all| {
        all.retain(|exclusion| exclusion.id != id);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_compared_by_range() {
        let holds = |range: &str, address: &str| {
            Range::read(range).map(|range| range.holds(address.parse().unwrap()))
        };
        assert_eq!(holds("203.0.113.9", "203.0.113.9"), Some(true));
        assert_eq!(holds("203.0.113.9", "203.0.113.90"), Some(false));
        assert_eq!(holds("203.0.113.0/24", "203.0.113.90"), Some(true));
        assert_eq!(holds("203.0.113.0/25", "203.0.113.200"), Some(false));
        assert_eq!(holds("2001:db8::/32", "2001:db8:1::5"), Some(true));
        assert_eq!(holds("2001:db8::/32", "203.0.113.9"), Some(false));
        for wrong in ["", "office", "0.0.0.0/0", "203.0.113.0/33", "203.0.113"] {
            assert_eq!(Range::read(wrong), None, "{wrong}");
        }
        for wrong in ["", "*", "**", "0.0.0.0/0", "203.0.113.0/33"] {
            let exclusion = Exclusion {
                value: wrong.into(),
                ..Default::default()
            };
            assert!(Compiled::new(&exclusion, false).is_none(), "{wrong}");
        }
    }
}
