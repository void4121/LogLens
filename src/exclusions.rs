//! What the analyst leaves out of the findings, such as failed sign-ins from the office's own address.
//! An exclusion hides matches on the Findings tab only. The events stay in the logs, and you can still trace them.
//! It belongs to one case (`Case.finding_exclusions`), or to every case opened on this computer (`FILE`).
use crate::{findings::Seen, library::read_settings_file, *};
use std::net::IpAddr;

const FILE: &str = "finding-exclusions.json";
const MAX: usize = 1000;

#[derive(Clone, Default, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Exclusion {
    pub id: String,
    /// The finding it applies to, or nothing for all of them.
    pub finding: String,
    /// The finding's name, for the list.
    pub title: String,
    /// `ip` or `user`.
    pub kind: String,
    /// An account, an address, or a range such as `203.0.113.0/24`.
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

enum What {
    Address(Range),
    Account(String),
}
/// The exclusions that apply to a case, ready to compare with events.
#[derive(Default)]
pub(crate) struct Exclusions {
    all: Vec<(Exclusion, bool, What)>,
}
impl Exclusions {
    pub(crate) fn new(of_case: &[Exclusion], everywhere: &[Exclusion]) -> Self {
        let read = |exclusion: &Exclusion, everywhere| {
            let what = match exclusion.kind.as_str() {
                "ip" => What::Address(Range::read(&exclusion.value)?),
                "user" => What::Account(account(&exclusion.value)?),
                _ => return None,
            };
            Some((exclusion.clone(), everywhere, what))
        };
        let of_case = of_case.iter().filter_map(|one| read(one, false));
        Self {
            all: of_case
                .chain(everywhere.iter().filter_map(|one| read(one, true)))
                .collect(),
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.all.is_empty()
    }
    /// The places of the exclusions that hide this event from a finding.
    pub(crate) fn matching<'a>(
        &'a self,
        finding: &'a str,
        event: &'a Seen,
    ) -> impl Iterator<Item = usize> + 'a {
        self.all
            .iter()
            .enumerate()
            .filter(move |(_, (exclusion, _, what))| {
                (exclusion.finding.is_empty() || exclusion.finding == finding)
                    && match what {
                        What::Address(range) => {
                            event.ip.parse().is_ok_and(|address| range.holds(address))
                        }
                        What::Account(name) => event.actor.trim().to_lowercase() == *name,
                    }
            })
            .map(|(place, _)| place)
    }
    pub(crate) fn hide(&self, finding: &str, event: &Seen) -> bool {
        self.matching(finding, event).next().is_some()
    }
    /// `hidden` holds the events that each exclusion hides.
    pub(crate) fn describe(&self, hidden: &[HashSet<usize>]) -> Vec<serde_json::Value> {
        self.all
            .iter()
            .zip(hidden)
            .map(|((exclusion, everywhere, _), hidden)| {
                let mut answer = json!(exclusion);
                answer["everywhere"] = json!(everywhere);
                answer["hidden"] = json!(hidden.len());
                answer
            })
            .collect()
    }
    pub(crate) fn len(&self) -> usize {
        self.all.len()
    }
}

fn account(name: &str) -> Option<String> {
    let name = name.trim().to_lowercase();
    (!name.is_empty()).then_some(name)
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
    if exclusion.id.is_empty() || Exclusions::new(&[], &[exclusion.clone()]).is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "Enter an account, an IP address, or a range such as 203.0.113.0/24.",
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
    }
}
