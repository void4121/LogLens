//! Log filters, facets and column samples.
use crate::*;

#[derive(Deserialize, Default, Clone)]
pub(crate) struct Filter {
    pub(crate) repo: Option<String>,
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
    #[serde(skip)]
    pub(crate) parsed_field_filter_groups: HashMap<String, Vec<String>>,
    pub(crate) from: Option<i64>,
    pub(crate) to: Option<i64>,
    pub(crate) limit: Option<usize>,
    pub(crate) offset: Option<usize>,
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

pub(crate) fn split_filter_values(value: Option<&str>, split_whitespace: bool) -> Vec<String> {
    value
        .unwrap_or("")
        .split(|c: char| {
            c == ';'
                || c == '\n'
                || c == '\r'
                || (split_whitespace && (c == ',' || c.is_whitespace()))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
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

pub(crate) fn filter_field_value(e: &Event, field: &str) -> Option<String> {
    let value = match field {
        "time" => {
            e.ts.and_then(chrono::DateTime::from_timestamp_millis)
                .map(|timestamp| timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
        }
        "type" => Some(e.log_type.to_string()),
        "actor" => Some(e.actor.clone()),
        "event" => Some(e.event.clone()),
        "ip" => Some(e.ip.clone()),
        "detail" => Some(e.summary.clone()),
        "source" => Some(e.source.to_string()),
        "file" => Some(e.file.to_string()),
        _ => field
            .strip_prefix("field:")
            .and_then(|name| e.fields.get(name))
            .cloned(),
    }?;
    (!value.trim().is_empty()).then_some(value)
}

pub(crate) fn matches_filter_value(
    values: &str,
    target: &str,
    split_semicolon: bool,
    split_whitespace: bool,
) -> bool {
    values
        .split(|character: char| {
            character == '\n'
                || character == '\r'
                || (split_semicolon && character == ';')
                || (split_whitespace && (character == ',' || character.is_whitespace()))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .any(|value| target.eq_ignore_ascii_case(value))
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

pub(crate) fn parse_field_facet_filters(f: &Filter) -> Result<Vec<FieldFacetFilter>, String> {
    let Some(serialized) = f.field_filters.as_deref() else {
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
    for event in events {
        if let Some(timestamp) = event.ts {
            examples
                .entry("time".to_string())
                .or_insert_with(|| timestamp.to_string());
        }
        for (key, value) in [
            ("type", event.log_type.as_ref()),
            ("actor", event.actor.as_str()),
            ("event", event.event.as_str()),
            ("ip", event.ip.as_str()),
            ("detail", event.summary.as_str()),
            ("source", event.source.as_ref()),
            ("file", event.file.as_ref()),
        ] {
            if !value.trim().is_empty() {
                examples
                    .entry(key.to_string())
                    .or_insert_with(|| value.chars().take(160).collect());
            }
        }
        for (name, value) in &event.fields {
            field_names.insert(name.as_ref());
            if !value.trim().is_empty() {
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
        let before = app.event_databases.stamp(&case.folder, repo_id);
        if let Err(error) = save_repository_events(&case.folder, repo_id, &case.events) {
            if let Some(event) = case.events.iter_mut().find(|event| event.id == event_id) {
                event.attack_techniques = previous;
            }
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        mark_events_saved(case, repo_id);
        if let Some(event) = case.events.iter().find(|event| event.id == event_id) {
            app.event_databases
                .retag(&id, repo_id, &case.folder, before, event);
        }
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

pub(crate) fn matches(
    e: &Event,
    f: &Filter,
    types: &[String],
    sources: &[String],
    q: &str,
    excluded_event_ids: &HashSet<u64>,
) -> bool {
    if !types.is_empty() && !types.iter().any(|value| value == e.log_type.as_ref()) {
        return false;
    }
    if !sources.is_empty() && !sources.iter().any(|value| value == e.source.as_ref()) {
        return false;
    }
    if let Some(a) = &f.actor {
        if !a.trim().is_empty() && !matches_filter_value(a, &e.actor, true, false) {
            return false;
        }
    }
    if let Some(i) = &f.ip {
        if !i.trim().is_empty() && !matches_filter_value(i, &e.ip, true, true) {
            return false;
        }
    }
    if let Some(v) = &f.event {
        if !v.trim().is_empty() && !matches_filter_value(v, &e.event, false, false) {
            return false;
        }
    }
    if !f.parsed_field_filters.is_empty() {
        let fallback_groups;
        let groups = if f.parsed_field_filter_groups.is_empty() {
            fallback_groups = group_field_filters(&f.parsed_field_filters);
            &fallback_groups
        } else {
            &f.parsed_field_filter_groups
        };
        if groups.iter().any(|(field, selected_values)| {
            filter_field_value(e, field).is_none_or(|value| {
                !selected_values
                    .iter()
                    .any(|selected| value.eq_ignore_ascii_case(selected))
            })
        }) {
            return false;
        }
    }
    if excluded_event_ids.contains(&e.id) {
        return false;
    }
    if let Some(from) = f.from {
        if e.ts.is_none_or(|t| t < from) {
            return false;
        }
    }
    if let Some(to) = f.to {
        if e.ts.is_none_or(|t| t > to) {
            return false;
        }
    }
    let q = q.trim();
    if !q.is_empty()
        && !(e.fields.values().any(|v| v.to_lowercase().contains(q))
            || e.file.to_lowercase().contains(q)
            || e.log_type.to_lowercase().contains(q))
    {
        return false;
    }
    true
}

#[derive(Clone, Copy)]
pub(crate) enum Facet {
    Actor,
    Ip,
    Event,
}

#[derive(Clone, Copy)]
pub(crate) enum CategoryFacet {
    LogType,
    Source,
}

pub(crate) fn category_facet_values(
    events: &[Event],
    f: &Filter,
    facet: CategoryFacet,
    limit: usize,
    excluded_event_ids: &HashSet<u64>,
) -> (Vec<serde_json::Value>, usize) {
    let mut base = f.clone();
    match facet {
        CategoryFacet::LogType => base.types = None,
        CategoryFacet::Source => base.sources = None,
    }
    let types = set(&base.types);
    let sources = set(&base.sources);
    let q = base.q.clone().unwrap_or_default().to_lowercase();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if !matches(event, &base, &types, &sources, &q, excluded_event_ids) {
            continue;
        }
        let value = match facet {
            CategoryFacet::LogType => &event.log_type,
            CategoryFacet::Source => &event.source,
        };
        if !value.is_empty() {
            *counts.entry(value.to_string()).or_default() += 1;
        }
    }
    let count = counts.len();
    (top(counts, limit), count)
}

pub(crate) fn facet_values(
    events: &[Event],
    f: &Filter,
    facet: Facet,
    search: Option<&str>,
    limit: usize,
    excluded_event_ids: &HashSet<u64>,
) -> (Vec<serde_json::Value>, usize) {
    let mut base = f.clone();
    let selected_values = match facet {
        Facet::Actor => {
            base.actor = None;
            split_filter_values(f.actor.as_deref(), false)
        }
        Facet::Ip => {
            base.ip = None;
            split_filter_values(f.ip.as_deref(), true)
        }
        Facet::Event => {
            base.event = None;
            f.event
                .as_deref()
                .unwrap_or("")
                .split(|character| character == '\n' || character == '\r')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        }
    };
    let needle = search.unwrap_or("").trim().to_lowercase();
    let types = set(&base.types);
    let sources = set(&base.sources);
    let q = base.q.clone().unwrap_or_default().to_lowercase();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if !matches(event, &base, &types, &sources, &q, excluded_event_ids) {
            continue;
        }
        let value = match facet {
            Facet::Actor => &event.actor,
            Facet::Ip => &event.ip,
            Facet::Event => &event.event,
        };
        if !value.is_empty() && (needle.is_empty() || value.to_lowercase().contains(&needle)) {
            *counts.entry(value.clone()).or_default() += 1;
        }
    }
    let count = counts.len();
    let mut values = top(counts.clone(), limit);
    for selected in selected_values {
        if values.iter().any(|value| {
            value["k"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(&selected))
        }) {
            continue;
        }
        if let Some((value, count)) = counts
            .iter()
            .find(|(value, _)| value.eq_ignore_ascii_case(&selected))
        {
            values.push(json!({"k": value, "n": count}));
        } else {
            values.push(json!({"k": selected, "n": 0}));
        }
    }
    (values, count)
}

pub(crate) fn field_facet_values(
    events: &[Event],
    f: &Filter,
    field: &str,
    search: Option<&str>,
    limit: usize,
    excluded_event_ids: &HashSet<u64>,
) -> (Vec<serde_json::Value>, usize) {
    let mut base = f.clone();
    let selected_values = f
        .parsed_field_filters
        .iter()
        .filter(|filter| filter.field == field)
        .map(|filter| filter.value.as_str())
        .collect::<Vec<_>>();
    base.parsed_field_filters
        .retain(|filter| filter.field != field);
    base.parsed_field_filter_groups.remove(field);
    let types = set(&base.types);
    let sources = set(&base.sources);
    let q = base.q.clone().unwrap_or_default().to_lowercase();
    let needle = search.unwrap_or("").trim().to_lowercase();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if !matches(event, &base, &types, &sources, &q, excluded_event_ids) {
            continue;
        }
        if let Some(value) = filter_field_value(event, field) {
            if needle.is_empty() || value.to_lowercase().contains(&needle) {
                *counts.entry(value).or_default() += 1;
            }
        }
    }
    let count = counts.len();
    let mut values = top(counts.clone(), limit);
    for selected in selected_values {
        if values.iter().any(|value| {
            value["k"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(selected))
        }) {
            continue;
        }
        if let Some((value, count)) = counts
            .iter()
            .find(|(value, _)| value.eq_ignore_ascii_case(selected))
        {
            values.push(json!({"k": value, "n": count}));
        } else {
            values.push(json!({"k": selected, "n": 0}));
        }
    }
    (values, count)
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
    let excluded = HashSet::new();
    field_facet_values(events, &base, field, search, 50, &excluded).0
}

pub(crate) fn top(m: HashMap<String, usize>, n: usize) -> Vec<serde_json::Value> {
    let mut v: Vec<_> = m.into_iter().filter(|(k, _)| !k.is_empty()).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.into_iter()
        .take(n)
        .map(|(k, c)| json!({"k": k, "n": c}))
        .collect()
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

pub(crate) fn excluded_event_ids(events: &[Event], f: &Filter) -> Result<HashSet<u64>, String> {
    let assisted_rules = parse_filter_rules(f)?;
    let inclusions = inclusion_patterns(f);
    let exclusions = exclusion_patterns(f);
    if inclusions.is_empty() && exclusions.is_empty() {
        if assisted_rules.is_none() {
            return Ok(HashSet::new());
        }
    }
    Ok(events
        .iter()
        .filter(|event| {
            (!inclusions.is_empty() && !event_matches_patterns(event, &inclusions))
                || event_matches_patterns(event, &exclusions)
                || assisted_rules
                    .as_ref()
                    .is_some_and(|rules| !filter_rule_set_matches(event, rules))
        })
        .map(|event| event.id)
        .collect())
}

pub(crate) fn filtered<'a>(
    evs: &'a [Event],
    f: &Filter,
    excluded_event_ids: &HashSet<u64>,
) -> Vec<&'a Event> {
    let (types, sources) = (set(&f.types), set(&f.sources));
    let q = f.q.clone().unwrap_or_default().to_lowercase();
    let mut hits: Vec<&Event> = evs
        .iter()
        .filter(|e| matches(e, f, &types, &sources, &q, excluded_event_ids))
        .collect();
    hits.sort_by_key(|e| (e.ts.unwrap_or(i64::MIN), e.id));
    if f.desc.unwrap_or(false) {
        hits.reverse();
    }
    hits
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
    fn unbounded_facets_include_all_nonempty_values() {
        let facets = top(
            HashMap::from([
                ("alpha".to_string(), 1),
                ("beta".to_string(), 3),
                ("".to_string(), 8),
            ]),
            usize::MAX,
        );

        assert_eq!(facets.len(), 2);
        assert_eq!(facets[0]["k"], "beta");
        assert_eq!(facets[1]["k"], "alpha");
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
        let no_exclusions = HashSet::new();
        let (types, type_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::LogType,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(type_count, 2);
        assert_eq!(types[0]["k"], "gmail");
        assert_eq!(types[0]["n"], 2);
        assert_eq!(types[1]["k"], "drive");

        filter.types = Some("gmail".into());
        let (sources, source_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::Source,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(source_count, 2);
        assert_eq!(sources.len(), 2);
        assert!(sources.iter().all(|source| source["k"] != "drive.csv"));

        filter.types = None;
        filter.sources = Some("drive.csv".into());
        let (types, type_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::LogType,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(type_count, 1);
        assert_eq!(types[0]["k"], "drive");
        assert_eq!(types[0]["n"], 1);

        filter.sources = None;
        filter.q = Some("gmail".into());
        let (sources, source_count) = category_facet_values(
            &events,
            &filter,
            CategoryFacet::Source,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(source_count, 2);
        assert!(sources.iter().all(|source| source["k"] != "drive.csv"));
    }

    #[test]
    fn filters_trim_values_and_accept_multiple_ip_addresses() {
        let target = event("mail.csv", "gmail", "Alice", "2001:db8::7");
        let mut filter = Filter::default();
        filter.actor = Some(" Alice ".into());
        filter.ip = Some("203.0.113.9,\n 2001:db8::7 ".into());

        assert!(matches(
            &target,
            &filter,
            &[],
            &[],
            "  routine  ",
            &HashSet::new()
        ));
    }

    #[test]
    fn actor_filter_accepts_multiple_exact_values() {
        let alice = event("mail.csv", "gmail", "Alice", "203.0.113.1");
        let bob = event("mail.csv", "gmail", "Bob", "203.0.113.2");
        let mallory = event("mail.csv", "gmail", "Mallory", "203.0.113.3");
        let mut filter = Filter::default();
        filter.actor = Some("Alice\nBob".into());

        assert!(matches(&alice, &filter, &[], &[], "", &HashSet::new()));
        assert!(matches(&bob, &filter, &[], &[], "", &HashSet::new()));
        assert!(!matches(&mallory, &filter, &[], &[], "", &HashSet::new()));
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
        let (values, count) = field_facet_values(
            &events,
            &filter,
            "field:Recipient",
            None,
            8,
            &HashSet::new(),
        );
        assert_eq!(count, 2);
        assert_eq!(values.len(), 2);
        assert_eq!(values[0]["k"], "analyst@example.test");

        filter.field_filters =
            Some(r#"[{"field":"field:Recipient","value":"team@example.test"}]"#.into());
        filter.parsed_field_filters = parse_field_facet_filters(&filter).unwrap();
        assert!(!matches(&events[0], &filter, &[], &[], "", &HashSet::new()));
        assert!(matches(&events[1], &filter, &[], &[], "", &HashSet::new()));
        filter.facet_all = Some("field".into());
        let (_, available_count) = field_facet_values(
            &events,
            &filter,
            "field:Recipient",
            None,
            usize::MAX,
            &HashSet::new(),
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

        assert!(matches(&events[0], &filter, &[], &[], "", &HashSet::new()));
        assert!(matches(&events[1], &filter, &[], &[], "", &HashSet::new()));
        assert!(!matches(&events[2], &filter, &[], &[], "", &HashSet::new()));
        assert!(!matches(&events[3], &filter, &[], &[], "", &HashSet::new()));

        let (values, count) = field_facet_values(
            &events,
            &filter,
            "field:Recipient",
            None,
            1,
            &HashSet::new(),
        );
        assert_eq!(count, 3);
        assert!(values.iter().any(|value| value["k"] == "team@example.test"));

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
        let excluded = excluded_event_ids(&events, &combined_filters).unwrap();
        assert_eq!(filtered(&events, &combined_filters, &excluded).len(), 2);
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

        let no_exclusions = HashSet::new();
        let (_, selected_ip_count) = facet_values(
            &events,
            &filter,
            Facet::Ip,
            None,
            usize::MAX,
            &no_exclusions,
        );
        let (selected_actors, selected_actor_count) = facet_values(
            &events,
            &filter,
            Facet::Actor,
            None,
            usize::MAX,
            &no_exclusions,
        );
        assert_eq!(selected_ip_count, 1);
        assert_eq!(selected_actor_count, 2);
        assert_eq!(selected_actors[0]["k"], "Alice");

        filter.facet_all = Some("actor".into());
        let (actor_candidates, candidate_count) = facet_values(
            &events,
            &filter,
            Facet::Actor,
            None,
            usize::MAX,
            &no_exclusions,
        );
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
        let excluded = HashSet::new();
        let types = set(&filter.types);
        let sources = set(&filter.sources);

        assert!(!matches(
            &events[0], &filter, &types, &sources, "", &excluded
        ));
        assert!(matches(
            &events[1], &filter, &types, &sources, "", &excluded
        ));
        assert!(matches(
            &events[2], &filter, &types, &sources, "", &excluded
        ));
        assert!(!matches(
            &events[3], &filter, &types, &sources, "", &excluded
        ));

        let (ips, ip_count) = facet_values(&events, &filter, Facet::Ip, None, 1, &excluded);
        assert_eq!(ip_count, 3);
        assert!(ips.iter().any(|value| value["k"] == "203.0.113.2"));
        assert!(ips.iter().any(|value| value["k"] == "203.0.113.3"));

        let (event_names, event_count) =
            facet_values(&events, &filter, Facet::Event, None, 1, &excluded);
        assert_eq!(event_count, 3);
        assert!(event_names.iter().any(|value| value["k"] == "Login"));
        assert!(event_names.iter().any(|value| value["k"] == "Email"));

        filter.actor = Some("Bob\nCarol".into());
        let (actors, actor_count) =
            facet_values(&events, &filter, Facet::Actor, None, 1, &excluded);
        assert_eq!(actor_count, 2);
        assert!(actors.iter().any(|value| value["k"] == "Bob"));
        assert!(actors.iter().any(|value| value["k"] == "Carol"));

        filter.event = Some("Missing\nEmail".into());
        let (event_names, event_count) =
            facet_values(&events, &filter, Facet::Event, None, 1, &excluded);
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
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("*113.1".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        let mut target = target;
        target
            .fields
            .insert("Computer".into(), "Prod-Web-01".into());
        filter.exclude_patterns = Some("missing\nPROD-*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("Prod".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("=Prod".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(matches(&target, &filter, &[], &[], "", &excluded));

        target
            .fields
            .insert("attribute".into(), "Ninja endpoint process".into());
        filter.exclude_patterns = Some("Ninja".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));

        filter.exclude_patterns = Some("*routine REPORT*".into());
        let excluded = excluded_event_ids(std::slice::from_ref(&target), &filter).unwrap();
        assert!(!matches(&target, &filter, &[], &[], "", &excluded));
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

        let excluded = excluded_event_ids(&events, &filter).unwrap();
        assert!(!excluded.contains(&events[0].id));
        assert!(excluded.contains(&events[1].id));

        filter.include_patterns = Some(" ".into());
        assert!(excluded_event_ids(&events, &filter).unwrap().is_empty());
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
        let excluded = excluded_event_ids(&events, &filter).unwrap();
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
        let excluded = excluded_event_ids(&events, &filter).unwrap();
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
        let excluded = excluded_event_ids(&events, &filter).unwrap();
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
        assert!(excluded_event_ids(&events, &filter).is_err());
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
                note: String::new(),
            },
            CaseEntity {
                id: "two".into(),
                field: "Recipients".into(),
                value: "alice@example.com".into(),
                event_ids: vec![7],
                note: String::new(),
            },
            CaseEntity {
                id: "three".into(),
                field: "Subject".into(),
                value: "Invoice".into(),
                event_ids: vec![9],
                note: String::new(),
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
