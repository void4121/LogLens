//! Log filters, facets and column samples.
use crate::*;
use std::borrow::Cow;

#[derive(Deserialize, Default, Clone)]
pub(crate) struct Filter {
    pub(crate) repo: Option<String>,
    /// Lists only this event.
    pub(crate) event_id: Option<u64>,
    pub(crate) types: Option<String>,
    pub(crate) sources: Option<String>,
    pub(crate) q: Option<String>,
    pub(crate) actor: Option<String>,
    pub(crate) ip: Option<String>,
    pub(crate) event: Option<String>,
    pub(crate) include_patterns: Option<String>,
    pub(crate) exclude_patterns: Option<String>,
    pub(crate) filter_rules: Option<String>,
    pub(crate) find_actor: Option<String>,
    pub(crate) find_ip: Option<String>,
    pub(crate) find_event: Option<String>,
    pub(crate) find_field: Option<String>,
    pub(crate) facet_all: Option<String>,
    pub(crate) facet_field: Option<String>,
    pub(crate) facet_fields: Option<String>,
    pub(crate) facet_searches: Option<String>,
    pub(crate) filter_suggest_field: Option<String>,
    pub(crate) filter_suggest_search: Option<String>,
    pub(crate) field_filters: Option<String>,
    #[serde(skip)]
    pub(crate) parsed_field_filters: Vec<FieldFacetFilter>,
    /// Field and value pairs whose events are left out, as JSON. Events without the field stay.
    pub(crate) hidden_values: Option<String>,
    #[serde(skip)]
    pub(crate) parsed_hidden_values: Vec<FieldFacetFilter>,
    /// Lists only events on the case timeline.
    pub(crate) pinned_only: Option<bool>,
    #[serde(skip)]
    pub(crate) pinned_ids: Option<HashSet<u64>>,
    pub(crate) from: Option<i64>,
    pub(crate) to: Option<i64>,
    pub(crate) limit: Option<usize>,
    pub(crate) offset: Option<usize>,
    /// Answers with the page that this event is on, instead of the page at `offset`.
    pub(crate) around: Option<u64>,
    pub(crate) desc: Option<bool>,
    pub(crate) all_facets: Option<bool>,
    pub(crate) column_metadata: Option<bool>,
}

#[derive(Deserialize)]
pub(crate) struct FilterRuleSet {
    pub(crate) logic: String,
    pub(crate) rules: Vec<FilterRule>,
}

#[derive(Deserialize)]
pub(crate) struct FilterRule {
    pub(crate) field: String,
    pub(crate) operator: String,
    pub(crate) value: String,
}

#[derive(Deserialize, Clone)]
pub(crate) struct FieldFacetFilter {
    pub(crate) field: String,
    pub(crate) value: String,
}

pub(crate) fn group_field_filters(filters: &[FieldFacetFilter]) -> HashMap<String, Vec<String>> {
    let mut groups = HashMap::<String, Vec<String>>::new();
    for filter in filters {
        groups
            .entry(filter.field.clone())
            .or_default()
            .push(filter.value.trim().to_string());
    }
    groups
}

/// Reads a list of names. The page sends a JSON array, because names can contain commas.
/// A plain comma-separated list still works for simple names.
pub(crate) fn set(s: &Option<String>) -> Vec<String> {
    let text = s.as_deref().unwrap_or("");
    if let Ok(names) = serde_json::from_str::<Vec<String>>(text) {
        return names;
    }
    text.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

pub(crate) fn wildcard_match(value: &[u8], pattern: &[u8]) -> bool {
    let (mut value_index, mut pattern_index) = (0, 0);
    let (mut star_index, mut retry_index) = (None, 0);

    while value_index < value.len() {
        if pattern_index < pattern.len()
            && pattern[pattern_index] != b'*'
            && pattern[pattern_index] == value[value_index]
        {
            value_index += 1;
            pattern_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            retry_index = value_index;
        } else if let Some(star) = star_index {
            retry_index += 1;
            value_index = retry_index;
            pattern_index = star + 1;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

pub(crate) fn event_matches_patterns(e: &Event, patterns: &[Vec<u8>]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let timestamp =
        e.ts.and_then(chrono::DateTime::from_timestamp_millis)
            .map(|timestamp| timestamp.format("%Y-%m-%d %H:%M:%S").to_string());
    let displayed_values = [
        e.file.as_ref(),
        e.log_type.as_ref(),
        e.source.as_ref(),
        e.actor.as_str(),
        e.event.as_str(),
        e.ip.as_str(),
        e.summary.as_str(),
    ];
    let matches_value = |value: &str| {
        let value = value.to_lowercase();
        patterns.iter().any(|pattern| {
            if let Some(exact) = pattern.strip_prefix(b"=") {
                !exact.is_empty() && value.as_bytes() == exact
            } else if pattern.contains(&b'*') {
                wildcard_match(value.as_bytes(), pattern)
            } else {
                value
                    .as_bytes()
                    .windows(pattern.len())
                    .any(|part| part == pattern)
            }
        })
    };
    timestamp.as_deref().is_some_and(matches_value)
        || displayed_values.iter().any(|value| matches_value(value))
        || e.fields.values().any(|value| matches_value(value))
}

pub(crate) fn filter_field_value<'e>(e: &'e Event, field: &str) -> Option<Cow<'e, str>> {
    let value = match field {
        "time" => Cow::Owned(
            e.ts.and_then(chrono::DateTime::from_timestamp_millis)?
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
        ),
        "type" => Cow::Borrowed(e.log_type.as_ref()),
        "actor" => Cow::Borrowed(e.actor.as_str()),
        "event" => Cow::Borrowed(e.event.as_str()),
        "ip" => Cow::Borrowed(e.ip.as_str()),
        "detail" => Cow::Borrowed(e.summary.as_str()),
        "source" => Cow::Borrowed(e.source.as_ref()),
        "file" => Cow::Borrowed(e.file.as_ref()),
        _ => Cow::Borrowed(e.fields.get(field.strip_prefix("field:")?)?.as_str()),
    };
    (!value.trim().is_empty()).then_some(value)
}

/// Splits a list of chosen values on line breaks, and on semicolons or spaces and commas where asked.
pub(crate) fn split_values(values: Option<&str>, semicolon: bool, whitespace: bool) -> Vec<&str> {
    values
        .unwrap_or("")
        .split(|c: char| {
            matches!(c, '\n' | '\r')
                || (semicolon && c == ';')
                || (whitespace && (c == ',' || c.is_whitespace()))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect()
}

pub(crate) fn parse_filter_rules(f: &Filter) -> Result<Option<FilterRuleSet>, String> {
    let Some(serialized) = f.filter_rules.as_deref() else {
        return Ok(None);
    };
    let rules: FilterRuleSet = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid assisted filter rules: {error}"))?;
    if !matches!(rules.logic.as_str(), "all" | "any") {
        return Err("Assisted filter logic must be 'all' or 'any'.".into());
    }
    if rules.rules.len() > 25 {
        return Err("Use no more than 25 assisted filter conditions.".into());
    }
    for rule in &rules.rules {
        if rule.field.len() > 512 || rule.value.len() > 4096 || rule.value.trim().is_empty() {
            return Err(
                "Assisted filter fields and values must be non-empty and within size limits."
                    .into(),
            );
        }
        if !matches!(
            rule.operator.as_str(),
            "contains" | "not_contains" | "equals" | "not_equals"
        ) {
            return Err(format!(
                "Unsupported assisted filter operator: {}",
                rule.operator
            ));
        }
        let known_field = matches!(
            rule.field.as_str(),
            "time" | "type" | "actor" | "event" | "ip" | "detail" | "source" | "file"
        );
        if !known_field
            && !rule
                .field
                .strip_prefix("field:")
                .is_some_and(|name| !name.is_empty())
        {
            return Err(format!("Unsupported assisted filter field: {}", rule.field));
        }
    }
    if rules.rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(rules))
}

impl Filter {
    /// Reads the parts that arrive as JSON, and looks up the pinned events of the log set.
    pub(crate) fn prepare(&mut self, timeline: &[Tl]) -> Result<(), String> {
        self.parsed_field_filters = parse_field_facet_filters(self)?;
        self.parsed_hidden_values = parse_field_values(self.hidden_values.as_deref())?;
        let repo_id = self.repo.as_deref().unwrap_or("default");
        self.pinned_ids = self.pinned_only.unwrap_or(false).then(|| {
            timeline
                .iter()
                .filter(|pin| pin.repo == repo_id || pin.repo.is_empty() && repo_id == "default")
                .filter_map(|pin| pin.ev)
                .collect()
        });
        Ok(())
    }
}

pub(crate) fn parse_field_facet_filters(f: &Filter) -> Result<Vec<FieldFacetFilter>, String> {
    parse_field_values(f.field_filters.as_deref())
}

fn parse_field_values(serialized: Option<&str>) -> Result<Vec<FieldFacetFilter>, String> {
    let Some(serialized) = serialized else {
        return Ok(Vec::new());
    };
    let filters: Vec<FieldFacetFilter> = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid field filters: {error}"))?;
    if filters.len() > 100
        || filters
            .iter()
            .any(|filter| filter.field.trim().is_empty() || filter.value.trim().is_empty())
    {
        return Err("Field filters must contain at most 100 non-empty field/value pairs.".into());
    }
    Ok(filters)
}

pub(crate) fn parse_requested_field_facets(f: &Filter) -> Result<Vec<String>, String> {
    let Some(serialized) = f.facet_fields.as_deref() else {
        return Ok(Vec::new());
    };
    let fields: Vec<String> = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid field facets: {error}"))?;
    if fields.len() > 50
        || fields
            .iter()
            .any(|field| field.trim().is_empty() || field.len() > 200)
    {
        return Err("Field facets must contain at most 50 valid field names.".into());
    }
    Ok(fields)
}

pub(crate) fn column_samples(events: &[Event]) -> serde_json::Value {
    let mut samples: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for event in events {
        let standard = [
            ("time", event.ts.map(|value| value.to_string())),
            ("type", Some(event.log_type.to_string())),
            ("actor", Some(event.actor.clone())),
            ("event", Some(event.event.clone())),
            ("ip", Some(event.ip.clone())),
            ("detail", Some(event.summary.clone())),
            ("source", Some(event.source.to_string())),
            ("file", Some(event.file.to_string())),
        ];
        for (key, value) in standard {
            if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                let entry = samples.entry(key.to_string()).or_default();
                entry.0 += 1;
                if entry.1.is_empty() {
                    entry.1 = value.chars().take(240).collect();
                }
            }
        }
        for (name, value) in &event.fields {
            if !value.trim().is_empty() {
                let entry = samples.entry(format!("field:{name}")).or_default();
                entry.0 += 1;
                if entry.1.is_empty() {
                    entry.1 = value.chars().take(240).collect();
                }
            }
        }
    }

    serde_json::Value::Object(
        samples
            .into_iter()
            .map(|(key, (count, example))| (key, json!({"count": count, "example": example})))
            .collect(),
    )
}

pub(crate) fn log_field_names_and_examples<'a>(
    events: &'a [Event],
) -> (BTreeSet<&'a str>, BTreeMap<String, String>) {
    let mut field_names = BTreeSet::new();
    let mut examples = BTreeMap::new();
    // Names are shared between events, so a finished one is recognised by its address.
    let mut finished: HashSet<*const u8> = HashSet::new();
    let mut open_columns = true;
    for event in events {
        if let Some(timestamp) = event.ts.filter(|_| open_columns) {
            examples
                .entry("time".to_string())
                .or_insert_with(|| timestamp.to_string());
        }
        for (key, value) in open_columns
            .then(|| {
                [
                    ("type", event.log_type.as_ref()),
                    ("actor", event.actor.as_str()),
                    ("event", event.event.as_str()),
                    ("ip", event.ip.as_str()),
                    ("detail", event.summary.as_str()),
                    ("source", event.source.as_ref()),
                    ("file", event.file.as_ref()),
                ]
            })
            .into_iter()
            .flatten()
        {
            if !value.trim().is_empty() {
                examples
                    .entry(key.to_string())
                    .or_insert_with(|| value.chars().take(160).collect());
            }
        }
        open_columns = open_columns
            && examples
                .keys()
                .filter(|key| !key.starts_with("field:"))
                .count()
                < 8;
        for (name, value) in &event.fields {
            if finished.contains(&name.as_ptr()) {
                continue;
            }
            field_names.insert(name.as_ref());
            if !value.trim().is_empty() {
                finished.insert(name.as_ptr());
                examples
                    .entry(format!("field:{name}"))
                    .or_insert_with(|| value.chars().take(160).collect());
            }
        }
    }
    (field_names, examples)
}

#[derive(Deserialize)]
pub(crate) struct AttackTechniqueUpdate {
    pub(crate) technique: String,
    pub(crate) add: bool,
}

pub(crate) fn normalize_attack_technique(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_uppercase();
    let (technique, subtechnique) = value.split_once('.').unwrap_or((&value, ""));
    if technique.len() != 5
        || !technique.starts_with('T')
        || !technique[1..].bytes().all(|byte| byte.is_ascii_digit())
        || (value.contains('.') && subtechnique.is_empty())
        || (!subtechnique.is_empty()
            && (subtechnique.len() != 3 || !subtechnique.bytes().all(|byte| byte.is_ascii_digit())))
    {
        return None;
    }
    Some(value)
}

pub(crate) fn set_event_attack_technique(
    event: &mut Event,
    technique: &str,
    add: bool,
) -> Result<bool, ()> {
    let Some(technique) = normalize_attack_technique(technique) else {
        return Err(());
    };
    if add {
        if event
            .attack_techniques
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&technique))
        {
            return Ok(false);
        }
        event.attack_techniques.push(technique);
        event.attack_techniques.sort();
    } else {
        let previous_len = event.attack_techniques.len();
        event
            .attack_techniques
            .retain(|existing| !existing.eq_ignore_ascii_case(&technique));
        if previous_len == event.attack_techniques.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) async fn update_event_attack_techniques(
    State(app): State<Shared>,
    Path((id, event_id)): Path<(String, u64)>,
    Query(repository): Query<RepoSelection>,
    Json(update): Json<AttackTechniqueUpdate>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    let repo_id = repository.repo.as_deref().unwrap_or("default");
    if let Err(error) = ensure_repository_events_loaded(&mut cases, &id, repo_id) {
        return if error == "Case not found" || error == "Log repository not found" {
            StatusCode::NOT_FOUND.into_response()
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
        };
    }
    let Some(case) = cases.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (previous, changed, techniques) = {
        let Some(event) = case.events.iter_mut().find(|event| event.id == event_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let previous = event.attack_techniques.clone();
        let changed = match set_event_attack_technique(event, &update.technique, update.add) {
            Ok(changed) => changed,
            Err(()) => {
                return (
                    StatusCode::BAD_REQUEST,
                    "Use an ATT&CK technique ID such as T1059 or T1059.001.",
                )
                    .into_response()
            }
        };
        (previous, changed, event.attack_techniques.clone())
    };
    if changed {
        if let Err(error) = save_repository_events(&case.folder, repo_id, &case.events) {
            if let Some(event) = case.events.iter_mut().find(|event| event.id == event_id) {
                event.attack_techniques = previous;
            }
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        mark_events_saved(case, repo_id);
        let event = case.events.iter().find(|event| event.id == event_id);
        let name = event.map_or("", |event| event.event.as_str());
        let (before, after) = (previous.join("\n"), techniques.join("\n"));
        let change =
            audit::Change::new("changed", "events", &format!("{repo_id}:{event_id}"), name);
        audit::record(
            &case.folder,
            vec![change.field("techniques", &before, &after)],
        );
    }
    Json(techniques).into_response()
}

pub(crate) fn parse_field_facet_searches(f: &Filter) -> Result<HashMap<String, String>, String> {
    let Some(serialized) = f.facet_searches.as_deref() else {
        return Ok(HashMap::new());
    };
    let searches: HashMap<String, String> = serde_json::from_str(serialized)
        .map_err(|error| format!("Invalid field facet searches: {error}"))?;
    if searches.len() > 50 || searches.values().any(|search| search.len() > 200) {
        return Err(
            "Field facet searches must contain at most 50 values of 200 characters or fewer."
                .into(),
        );
    }
    Ok(searches)
}

pub(crate) fn filter_rule_matches(e: &Event, rule: &FilterRule) -> bool {
    let Some(value) = filter_field_value(e, &rule.field) else {
        return false;
    };
    let value = value.to_lowercase();
    let query = rule.value.trim().to_lowercase();
    match rule.operator.as_str() {
        "contains" => value.contains(&query),
        "not_contains" => !query.is_empty() && !value.contains(&query),
        "equals" => value == query,
        "not_equals" => value != query,
        _ => false,
    }
}

pub(crate) fn filter_rule_set_matches(e: &Event, rules: &FilterRuleSet) -> bool {
    match rules.logic.as_str() {
        "all" => rules.rules.iter().all(|rule| filter_rule_matches(e, rule)),
        "any" => rules.rules.iter().any(|rule| filter_rule_matches(e, rule)),
        _ => false,
    }
}

pub(crate) fn filter_suggestions(
    events: &[Event],
    f: &Filter,
    field: &str,
    search: Option<&str>,
) -> Vec<serde_json::Value> {
    let mut base = f.clone();
    base.filter_rules = None;
    base.include_patterns = None;
    base.exclude_patterns = None;
    Judged::new(events, &base).map_or_else(
        |_| Vec::new(),
        |judged| judged.values(Column::Field(field), search, 50).0,
    )
}

pub(crate) fn exclusion_patterns(f: &Filter) -> Vec<Vec<u8>> {
    filter_patterns(f.exclude_patterns.as_deref())
}

pub(crate) fn inclusion_patterns(f: &Filter) -> Vec<Vec<u8>> {
    filter_patterns(f.include_patterns.as_deref())
}

pub(crate) fn filter_patterns(value: Option<&str>) -> Vec<Vec<u8>> {
    value
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(|pattern| pattern.to_lowercase().into_bytes())
        .collect()
}

#[cfg(test)]
mod log_facet_tests {
    use super::*;

    fn event(source: &str, log_type: &str, actor: &str, ip: &str) -> Event {
        Event {
            id: 1,
            file: "events.csv".into(),
            source: source.into(),
            log_type: log_type.into(),
            ts: Some(1_700_000_000_000),
            actor: actor.into(),
            event: "Sign-in".into(),
            ip: ip.into(),
            summary: String::new(),
            fields: BTreeMap::from([(Arc::<str>::from("Subject"), "Routine report".into())]),
            attack_techniques: Vec::new(),
        }
    }

    fn values(
        events: &[Event],
        filter: &Filter,
        column: Column,
        limit: usize,
    ) -> (Vec<serde_json::Value>, usize) {
        Judged::new(events, filter)
            .unwrap()
            .values(column, None, limit)
    }

    fn hidden_ids(events: &[Event], filter: &Filter) -> Result<HashSet<u64>, String> {
        let judged = Judged::new(events, filter)?;
        let shown: HashSet<u64> = judged.shown().iter().map(|event| event.id).collect();
        Ok(events
            .iter()
            .map(|event| event.id)
            .filter(|id| !shown.contains(id))
            .collect())
    }

    fn passes(event: &Event, filter: &Filter) -> bool {
        hidden_ids(std::slice::from_ref(event), filter)
            .unwrap()
            .is_empty()
    }

    #[test]
    fn one_event_is_a_filter_like_the_others() {
        let mut events =
            ["alice", "bob", "carol"].map(|actor| event("a.csv", "gmail", actor, "203.0.113.1"));
        for (id, event) in (1..).zip(&mut events) {
            event.id = id;
        }
        let mut filter = Filter {
            event_id: Some(2),
            ..Filter::default()
        };
        assert_eq!(hidden_ids(&events, &filter).unwrap(), HashSet::from([1, 3]));
        let (actors, _) = values(&events, &filter, Column::Actor, usize::MAX);
        assert_eq!(actors, [json!({"k": "bob", "n": 1})]);
        filter.actor = Some("alice".into());
        assert_eq!(hidden_ids(&events, &filter).unwrap().len(), 3);
    }

    #[test]
    fn name_lists_keep_names_that_contain_commas() {
        let list = |text: &str| set(&Some(text.into()));
        assert_eq!(list(r#"["Mail, March","Okta"]"#), ["Mail, March", "Okta"]);
        assert_eq!(list("Mail, Okta,"), ["Mail", "Okta"]);
        assert_eq!(list("[draft"), ["[draft"]);
        assert!(set(&None).is_empty());
    }

    #[test]
    fn column_metadata_counts_populated_values_and_keeps_a_representative_example() {
        let mut first = event("edr", "endpoint", "analyst@example.test", "192.0.2.10");
        first.fields.insert(
            "process.command_line".into(),
            "powershell.exe -File scan.ps1".into(),
        );
        let mut second = event("edr", "endpoint", "", "");
        second
            .fields
            .insert("process.command_line".into(), String::new());
        second
            .fields
            .insert("host.name".into(), "workstation-02".into());

        let events = [first, second];
        let samples = column_samples(&events);
        let (field_names, examples) = log_field_names_and_examples(&events);

        assert_eq!(samples["field:process.command_line"]["count"], 1);
        assert_eq!(
            samples["field:process.command_line"]["example"],
            "powershell.exe -File scan.ps1"
        );
        assert_eq!(samples["field:host.name"]["count"], 1);
        assert_eq!(samples["actor"]["count"], 1);
        assert_eq!(samples["ip"]["count"], 1);
        assert!(field_names.contains("process.command_line"));
        assert!(field_names.contains("host.name"));
        assert_eq!(
            examples["field:process.command_line"],
            "powershell.exe -File scan.ps1"
        );
        assert_eq!(examples["field:host.name"], "workstation-02");
        assert_eq!(examples["event"], "Sign-in");
    }

    #[test]
    fn unlimited_lists_include_every_value_that_is_not_blank() {
        let events = ["alpha", "beta", "", "beta"].map(|actor| event("a.csv", "gmail", actor, ""));
        let (listed, distinct) = values(&events, &Filter::default(), Column::Actor, usize::MAX);
        assert_eq!(distinct, 2);
        assert_eq!(
            listed,
            [json!({"k": "beta", "n": 2}), json!({"k": "alpha", "n": 1})]
        );
    }

    #[test]
    fn source_and_type_facets_follow_other_filters_in_both_directions() {
        let events = vec![
            event("mail-a.csv", "gmail", "alice", "203.0.113.1"),
            event("mail-a.csv", "gmail", "alice", "203.0.113.1"),
            event("mail-b.csv", "gmail", "bob", "203.0.113.2"),
            event("drive.csv", "drive", "carol", "203.0.113.3"),
        ];
        let mut events = events;
        events[0].ts = Some(1_000);
        events[1].ts = Some(2_000);
        events[2].ts = Some(3_000);
        events[3].ts = Some(3_000);

        let mut filter = Filter::default();
        filter.from = Some(2_000);
        let (types, type_count) = values(&events, &filter, Column::LogType, usize::MAX);
        assert_eq!(type_count, 2);
        assert_eq!(types[0]["k"], "gmail");
        assert_eq!(types[0]["n"], 2);
        assert_eq!(types[1]["k"], "drive");

        filter.types = Some("gmail".into());
        let (sources, source_count) = values(&events, &filter, Column::Source, usize::MAX);
        assert_eq!(source_count, 2);
        assert_eq!(sources.len(), 2);
        assert!(sources.iter().all(|source| source["k"] != "drive.csv"));

        filter.types = None;
        filter.sources = Some("drive.csv".into());
        let (types, type_count) = values(&events, &filter, Column::LogType, usize::MAX);
        assert_eq!(type_count, 1);
        assert_eq!(types[0]["k"], "drive");
        assert_eq!(types[0]["n"], 1);

        filter.sources = None;
        filter.q = Some("gmail".into());
        let (sources, source_count) = values(&events, &filter, Column::Source, usize::MAX);
        assert_eq!(source_count, 2);
        assert!(sources.iter().all(|source| source["k"] != "drive.csv"));
    }

    #[test]
    fn filters_trim_values_and_accept_multiple_ip_addresses() {
        let target = event("mail.csv", "gmail", "Alice", "2001:db8::7");
        let mut filter = Filter::default();
        filter.actor = Some(" Alice ".into());
        filter.ip = Some("203.0.113.9,\n 2001:db8::7 ".into());
        filter.q = Some("  Routine  ".into());

        assert!(passes(&target, &filter));
    }

    #[test]
    fn actor_filter_accepts_multiple_exact_values() {
        let alice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        let bob = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        let mallory = event("mail.csv", "gmail", "Mallory", "203.0.113.3");
        let mut filter = Filter::default();
        filter.actor = Some("Alice\nBob".into());

        assert!(passes(&alice, &filter));
        assert!(passes(&bob, &filter));
        assert!(!passes(&mallory, &filter));
    }

    #[test]
    fn imported_field_facets_count_and_filter_values() {
        let mut first = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        first
            .fields
            .insert("Recipient".into(), "analyst@example.test".into());
        let mut second = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        second
            .fields
            .insert("Recipient".into(), "team@example.test".into());
        let events = vec![first, second];
        let mut filter = Filter::default();
        let (listed, count) = values(&events, &filter, Column::Field("field:Recipient"), 8);
        assert_eq!(count, 2);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0]["k"], "analyst@example.test");

        filter.field_filters =
            Some(r#"[{"field":"field:Recipient","value":"team@example.test"}]"#.into());
        filter.parsed_field_filters = parse_field_facet_filters(&filter).unwrap();
        assert!(!passes(&events[0], &filter));
        assert!(passes(&events[1], &filter));
        filter.facet_all = Some("field".into());
        let (_, available_count) = values(
            &events,
            &filter,
            Column::Field("field:Recipient"),
            usize::MAX,
        );
        assert_eq!(available_count, 2);
    }

    #[test]
    fn imported_field_facet_values_use_or_within_a_field_and_and_between_fields() {
        let make_event = |recipient: &str, subject: &str| {
            let mut event = event("mail.csv", "gmail", "Alice", "203.0.113.1");
            event.fields.insert("Recipient".into(), recipient.into());
            event.fields.insert("Subject".into(), subject.into());
            event
        };
        let mut events = vec![
            make_event("analyst@example.test", "Incident"),
            make_event("team@example.test", "Incident"),
            make_event("analyst@example.test", "Routine"),
            make_event("other@example.test", "Incident"),
        ];
        for (index, event) in events.iter_mut().enumerate() {
            event.id = index as u64 + 1;
        }
        let mut filter = Filter {
            field_filters: Some(
                r#"[{"field":"field:Recipient","value":"analyst@example.test"},{"field":"field:Recipient","value":"team@example.test"},{"field":"field:Subject","value":"Incident"}]"#
                    .into(),
            ),
            ..Filter::default()
        };
        filter.parsed_field_filters = parse_field_facet_filters(&filter).unwrap();

        assert!(passes(&events[0], &filter));
        assert!(passes(&events[1], &filter));
        assert!(!passes(&events[2], &filter));
        assert!(!passes(&events[3], &filter));

        let (listed, count) = values(&events, &filter, Column::Field("field:Recipient"), 1);
        assert_eq!(count, 3);
        assert!(listed.iter().any(|value| value["k"] == "team@example.test"));

        let mut combined_filters = Filter {
            field_filters: Some(
                r#"[{"field":"field:Recipient","value":"analyst@example.test"},{"field":"field:Recipient","value":"team@example.test"}]"#
                    .into(),
            ),
            filter_rules: Some(
                serde_json::json!({
                    "logic": "all",
                    "rules": [{
                        "field": "field:Subject",
                        "operator": "equals",
                        "value": "Incident"
                    }]
                })
                .to_string(),
            ),
            ..Filter::default()
        };
        combined_filters.parsed_field_filters =
            parse_field_facet_filters(&combined_filters).unwrap();
        assert_eq!(hidden_ids(&events, &combined_filters).unwrap().len(), 2);
    }

    #[test]
    fn facets_keep_other_values_while_respecting_other_active_filters() {
        let events = vec![
            event("mail.csv", "gmail", "Alice", "203.0.113.1"),
            event("mail.csv", "gmail", "Bob", "203.0.113.1"),
            event("mail.csv", "gmail", "Bob", "203.0.113.2"),
        ];
        let mut filter = Filter::default();
        filter.ip = Some("203.0.113.1".into());
        filter.actor = Some("Alice".into());

        let (_, selected_ip_count) = values(&events, &filter, Column::Ip, usize::MAX);
        let (selected_actors, selected_actor_count) =
            values(&events, &filter, Column::Actor, usize::MAX);
        assert_eq!(selected_ip_count, 1);
        assert_eq!(selected_actor_count, 2);
        assert_eq!(selected_actors[0]["k"], "Alice");

        filter.facet_all = Some("actor".into());
        let (actor_candidates, candidate_count) =
            values(&events, &filter, Column::Actor, usize::MAX);
        assert_eq!(candidate_count, 2);
        assert_eq!(actor_candidates.len(), 2);
        assert_eq!(actor_candidates[0]["k"], "Alice");
        assert_eq!(actor_candidates[1]["k"], "Bob");
    }

    #[test]
    fn ip_and_event_facets_support_multiple_selections_without_hiding_options() {
        let make_event = |actor: &str, ip: &str, event_name: &str| {
            let mut event = event("mail.csv", "gmail", actor, ip);
            event.event = event_name.into();
            event
        };
        let events = vec![
            make_event("Alice", "203.0.113.1", "Login"),
            make_event("Bob", "203.0.113.2", "Login"),
            make_event("Carol", "203.0.113.3", "Email"),
            make_event("Dave", "203.0.113.3", "Routine"),
        ];
        let mut filter = Filter {
            ip: Some("203.0.113.2\n203.0.113.3".into()),
            event: Some("Login\nEmail".into()),
            ..Filter::default()
        };

        assert!(!passes(&events[0], &filter));
        assert!(passes(&events[1], &filter));
        assert!(passes(&events[2], &filter));
        assert!(!passes(&events[3], &filter));

        let (ips, ip_count) = values(&events, &filter, Column::Ip, 1);
        assert_eq!(ip_count, 3);
        assert!(ips.iter().any(|value| value["k"] == "203.0.113.2"));
        assert!(ips.iter().any(|value| value["k"] == "203.0.113.3"));

        let (event_names, event_count) = values(&events, &filter, Column::Event, 1);
        assert_eq!(event_count, 3);
        assert!(event_names.iter().any(|value| value["k"] == "Login"));
        assert!(event_names.iter().any(|value| value["k"] == "Email"));

        filter.actor = Some("Bob\nCarol".into());
        let (actors, actor_count) = values(&events, &filter, Column::Actor, 1);
        assert_eq!(actor_count, 2);
        assert!(actors.iter().any(|value| value["k"] == "Bob"));
        assert!(actors.iter().any(|value| value["k"] == "Carol"));

        filter.event = Some("Missing\nEmail".into());
        let (event_names, event_count) = values(&events, &filter, Column::Event, 1);
        assert_eq!(event_count, 2);
        assert!(event_names
            .iter()
            .any(|value| value["k"] == "Missing" && value["n"] == 0));
    }

    #[test]
    fn exclusions_support_case_insensitive_literals_and_globs_across_event_values() {
        let target = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        let mut filter = Filter::default();
        filter.exclude_patterns = Some("missing\nPROD-*\n203.0.113.*".into());
        assert!(!passes(&target, &filter));

        filter.exclude_patterns = Some("*113.1".into());
        assert!(!passes(&target, &filter));

        let mut target = target;
        target
            .fields
            .insert("Computer".into(), "Prod-Web-01".into());
        filter.exclude_patterns = Some("missing\nPROD-*".into());
        assert!(!passes(&target, &filter));

        filter.exclude_patterns = Some("Prod".into());
        assert!(!passes(&target, &filter));

        filter.exclude_patterns = Some("=Prod".into());
        assert!(passes(&target, &filter));

        target
            .fields
            .insert("attribute".into(), "Ninja endpoint process".into());
        filter.exclude_patterns = Some("Ninja".into());
        assert!(!passes(&target, &filter));

        filter.exclude_patterns = Some("*routine REPORT*".into());
        assert!(!passes(&target, &filter));
    }

    #[test]
    fn assisted_filter_suggestions_ignore_the_unfinished_rule_and_match_search() {
        let mut first = event("edr", "endpoint", "Alice", "192.0.2.1");
        first
            .fields
            .insert("attribute".into(), "NinjaOne alert".into());
        let mut second = event("edr", "endpoint", "Bob", "192.0.2.2");
        second.id = 2;
        second
            .fields
            .insert("attribute".into(), "Windows Defender".into());
        let events = [first, second];
        let mut filter = Filter::default();
        filter.filter_rules = Some(
            r#"{"logic":"all","rules":[{"field":"field:attribute","operator":"equals","value":"no-match"}]}"#
                .into(),
        );
        filter.exclude_patterns = Some("exclude everything".into());

        let suggestions = filter_suggestions(&events, &filter, "field:attribute", Some("ninja"));

        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0]["k"], "NinjaOne alert");
    }

    #[test]
    fn attack_technique_tags_validate_normalize_and_deduplicate() {
        let mut target = event("edr", "endpoint", "Alice", "192.0.2.1");

        let mut legacy = serde_json::to_value(&target).unwrap();
        legacy.as_object_mut().unwrap().remove("attack_techniques");
        let legacy: Event = serde_json::from_value(legacy).unwrap();
        assert!(legacy.attack_techniques.is_empty());

        assert!(set_event_attack_technique(&mut target, " t1059.001 ", true).unwrap());
        assert!(!set_event_attack_technique(&mut target, "T1059.001", true).unwrap());
        assert_eq!(target.attack_techniques, ["T1059.001"]);
        assert!(set_event_attack_technique(&mut target, "T1059.001", false).unwrap());
        assert!(target.attack_techniques.is_empty());
        assert!(set_event_attack_technique(&mut target, "T1059.", true).is_err());
    }

    #[test]
    fn include_patterns_match_any_imported_field_or_ip_case_insensitively() {
        let mut invoice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        invoice
            .fields
            .insert("Subject".into(), "Quarterly Invoice".into());
        let mut routine = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        routine.id = 2;
        routine
            .fields
            .insert("Subject".into(), "Routine update".into());
        let events = [invoice, routine];
        let mut filter = Filter::default();
        filter.include_patterns = Some("203.0.113.1\n*INVOICE*".into());

        let excluded = hidden_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));

        filter.include_patterns = Some(" ".into());
        assert!(hidden_ids(&events, &filter).unwrap().is_empty());
    }

    #[test]
    fn assisted_filter_rules_support_and_or_exact_and_missing_fields() {
        let mut invoice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        invoice
            .fields
            .insert("Subject".into(), "Quarterly Invoice".into());
        invoice
            .fields
            .insert("Recipients".into(), "a@example.com".into());
        let mut routine = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        routine.id = 2;
        routine
            .fields
            .insert("Subject".into(), "Routine update".into());
        routine
            .fields
            .insert("Recipients".into(), "b@example.com".into());
        let events = [invoice, routine];
        let mut filter = Filter::default();
        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "all",
                "rules": [
                    {"field":"field:Subject", "operator":"contains", "value":"invoice"},
                    {"field":"ip", "operator":"equals", "value":"203.0.113.1"}
                ]
            })
            .to_string(),
        );
        let excluded = hidden_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));

        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "any",
                "rules": [
                    {"field":"field:Subject", "operator":"equals", "value":"quarterly invoice"},
                    {"field":"field:Recipients", "operator":"not_contains", "value":"a@example.com"}
                ]
            })
            .to_string(),
        );
        let excluded = hidden_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(!excluded.contains(&events[1].id));

        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "any",
                "rules": [
                    {"field":"field:Missing", "operator":"not_contains", "value":"anything"}
                ]
            })
            .to_string(),
        );
        let excluded = hidden_ids(&events, &filter).unwrap();
        assert!(excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));
    }

    #[test]
    fn assisted_filter_rules_reject_invalid_operators() {
        let events = [event("mail.csv", "gmail", "Alice", "203.0.113.1")];
        let mut filter = Filter::default();
        filter.filter_rules = Some(
            serde_json::json!({
                "logic": "all",
                "rules": [
                    {"field":"ip", "operator":"matches_regex", "value":"203.*"}
                ]
            })
            .to_string(),
        );
        assert!(hidden_ids(&events, &filter).is_err());
    }

    #[test]
    fn related_iocs_match_iocs_and_entities() {
        let mine = vec![
            ("ip".into(), "203.0.113.1".into()),
            ("domain".into(), "example.test".into()),
        ];
        let other = Case {
            iocs: vec![Ioc {
                kind: "domain".into(),
                value: "EXAMPLE.TEST".into(),
                ..Ioc::default()
            }],
            ..Case::default()
        };
        assert_eq!(
            shared_ioc_values(&mine, &other),
            vec!["example.test".to_string()]
        );

        let tracked = Case {
            entities: vec![CaseEntity {
                value: "203.0.113.1".into(),
                ..CaseEntity::default()
            }],
            ..Case::default()
        };
        assert_eq!(
            shared_ioc_values(&mine, &tracked),
            vec!["203.0.113.1".to_string()]
        );
    }

    #[test]
    fn tracked_entities_are_event_scoped_and_deduplicate_values_for_graphing() {
        let entities = vec![
            CaseEntity {
                id: "one".into(),
                field: "Sender".into(),
                value: "Alice@example.com".into(),
                event_ids: vec![7, 8],
                ..CaseEntity::default()
            },
            CaseEntity {
                id: "two".into(),
                field: "Recipients".into(),
                value: "alice@example.com".into(),
                event_ids: vec![7],
                ..CaseEntity::default()
            },
            CaseEntity {
                id: "three".into(),
                field: "Subject".into(),
                value: "Invoice".into(),
                event_ids: vec![9],
                ..CaseEntity::default()
            },
        ];

        let values_by_event = case_entity_values_by_event(&entities);
        assert_eq!(
            values_by_event.get(&7),
            Some(&vec!["alice@example.com".to_string()])
        );
        assert!(!values_by_event.contains_key(&10));
    }

    #[test]
    fn graph_reuses_existing_nodes_for_tracked_entity_values() {
        let events = vec![event(
            "mailbox",
            "gmail",
            "alice@example.test",
            "203.0.113.8",
        )];
        let iocs = vec![
            ("user".into(), "recipient@example.test".into()),
            ("domain".into(), "example.test".into()),
        ];
        let known_kinds = graph_entity_node_kinds(&events, &iocs);

        assert_eq!(
            graph_entity_node_kind("alice@example.test", &known_kinds),
            "user"
        );
        assert_eq!(graph_entity_node_kind("203.0.113.8", &known_kinds), "ip");
        assert_eq!(
            graph_entity_node_kind("recipient@example.test", &known_kinds),
            "user"
        );
        assert_eq!(
            graph_entity_node_kind("example.test", &known_kinds),
            "domain"
        );
        assert_eq!(
            graph_entity_node_kind("subject text", &known_kinds),
            "entity"
        );
    }

    #[test]
    fn old_cases_and_iocs_default_new_entity_provenance_fields() {
        let case: Case =
            serde_json::from_str(r#"{"id":"case-1","iocs":[{"kind":"ip","value":"203.0.113.1"}]}"#)
                .expect("older cases should deserialize");

        assert!(case.entities.is_empty());
        assert!(case.iocs[0].source_entities.is_empty());
    }

    #[test]
    fn legacy_evidence_defaults_to_no_figure_title() {
        let evidence: Evidence = serde_json::from_str(
            r#"{"id":"image-1","name":"screenshot.png","size":10,"sha256":"abc","added":1}"#,
        )
        .expect("legacy evidence should deserialize");
        assert!(evidence.title.is_empty());
    }

    #[test]
    fn evidence_preview_serves_only_supported_raster_image_types() {
        assert_eq!(
            evidence_image_content_type("screenshot.PNG"),
            Some("image/png")
        );
        assert_eq!(
            evidence_image_content_type("capture.jpeg"),
            Some("image/jpeg")
        );
        assert_eq!(evidence_image_content_type("notes.txt"), None);
        assert_eq!(evidence_image_content_type("active.svg"), None);
    }
}
