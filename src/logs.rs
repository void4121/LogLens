//! Log endpoints: query, upload, clear and CSV export.
use crate::*;

pub(crate) async fn query(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(mut f): Query<Filter>,
) -> Response {
    let cases = loop {
        let loaded = {
            let mut cases = app.cases.write().unwrap();
            ensure_repository_events_loaded(&mut cases, &id, f.repo.as_deref().unwrap_or("default"))
                .map(|_| ())
        };
        if let Err(error) = loaded {
            return if error == "Case not found" || error == "Log repository not found" {
                StatusCode::NOT_FOUND.into_response()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
            };
        }
        let cases = app.cases.read().unwrap();
        if !cases.contains_key(&id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if cases.get(&id).map_or(false, |data| {
            data.events_loaded
                && data.loaded_repo_id.as_deref() == Some(f.repo.as_deref().unwrap_or("default"))
        }) {
            break cases;
        }
    };
    let Some(d) = cases.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    f.parsed_field_filters = match parse_field_facet_filters(&f) {
        Ok(filters) => filters,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    f.parsed_field_filter_groups = group_field_filters(&f.parsed_field_filters);
    let requested_field_facets = match parse_requested_field_facets(&f) {
        Ok(fields) => fields,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    if f.filter_suggest_field
        .as_deref()
        .is_some_and(|field| field.trim().is_empty() || field.len() > 200)
        || f.filter_suggest_search
            .as_deref()
            .is_some_and(|search| search.len() > 200)
    {
        return (
            StatusCode::BAD_REQUEST,
            "Filter suggestion field and search must be 200 characters or fewer.",
        )
            .into_response();
    }
    let field_facet_searches = match parse_field_facet_searches(&f) {
        Ok(searches) => searches,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    if let Some(field) = f.filter_suggest_field.as_deref() {
        let suggestions =
            filter_suggestions(&d.events, &f, field, f.filter_suggest_search.as_deref());
        return Json(json!({"filter_suggestions": suggestions})).into_response();
    }
    let excluded_event_ids = match excluded_event_ids(&d.events, &f) {
        Ok(ids) => ids,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    let hits = if let Some(event_id) = f.event_id {
        d.events
            .iter()
            .filter(|event| event.id == event_id)
            .collect::<Vec<_>>()
    } else {
        filtered(&d.events, &f, &excluded_event_ids)
    };
    let all_facets = f.all_facets.unwrap_or(false);
    let common_facet_limit = if all_facets { usize::MAX } else { 50 };
    let (types, type_count) = category_facet_values(
        &d.events,
        &f,
        CategoryFacet::LogType,
        common_facet_limit,
        &excluded_event_ids,
    );
    let (sources, source_count) = category_facet_values(
        &d.events,
        &f,
        CategoryFacet::Source,
        common_facet_limit,
        &excluded_event_ids,
    );
    let (actors, actor_count) = facet_values(
        &d.events,
        &f,
        Facet::Actor,
        f.find_actor.as_deref(),
        if f.facet_all.as_deref() == Some("actor") {
            usize::MAX
        } else if f.find_actor.as_deref().unwrap_or("").trim().is_empty() {
            8
        } else {
            50
        },
        &excluded_event_ids,
    );
    let (ips, ip_count) = facet_values(
        &d.events,
        &f,
        Facet::Ip,
        f.find_ip.as_deref(),
        if f.facet_all.as_deref() == Some("ip") {
            usize::MAX
        } else if f.find_ip.as_deref().unwrap_or("").trim().is_empty() {
            8
        } else {
            50
        },
        &excluded_event_ids,
    );
    let (names, name_count) = facet_values(
        &d.events,
        &f,
        Facet::Event,
        f.find_event.as_deref(),
        if f.facet_all.as_deref() == Some("event") {
            usize::MAX
        } else if f.find_event.as_deref().unwrap_or("").trim().is_empty() {
            8
        } else {
            50
        },
        &excluded_event_ids,
    );
    let (field_values, field_count) = f.facet_field.as_deref().map_or_else(
        || (Vec::new(), 0),
        |field| {
            let limit = if f.facet_all.as_deref() == Some("field") {
                usize::MAX
            } else if f.find_field.as_deref().unwrap_or("").trim().is_empty() {
                8
            } else {
                50
            };
            field_facet_values(
                &d.events,
                &f,
                field,
                f.find_field.as_deref(),
                limit,
                &excluded_event_ids,
            )
        },
    );
    let mut field_facets = serde_json::Map::new();
    for field in requested_field_facets {
        let (values, count) = field_facet_values(
            &d.events,
            &f,
            &field,
            field_facet_searches.get(&field).map(String::as_str),
            8,
            &excluded_event_ids,
        );
        field_facets.insert(field, json!({"values": values, "count": count}));
    }
    let stamped: Vec<(i64, &str)> = hits
        .iter()
        .filter_map(|e| e.ts.map(|t| (t, e.log_type.as_ref())))
        .collect();
    let (mut lo, mut hi) = (i64::MAX, i64::MIN);
    for (t, _) in &stamped {
        lo = lo.min(*t);
        hi = hi.max(*t);
    }
    let (mut buckets, mut width) = (vec![], 0);
    if !stamped.is_empty() {
        width = ((hi - lo) / 80).max(1000);
        let mut m: BTreeMap<i64, BTreeMap<&str, usize>> = BTreeMap::new();
        for (t, ty) in &stamped {
            *m.entry(lo + (t - lo) / width * width)
                .or_default()
                .entry(ty)
                .or_default() += 1;
        }
        buckets = m
            .into_iter()
            .map(|(t, c)| json!({"t": t, "c": c}))
            .collect();
    }
    let page: Vec<&&Event> = hits
        .iter()
        .skip(f.offset.unwrap_or(0))
        .take(f.limit.unwrap_or(200).min(2000))
        .collect();
    let (field_names, field_examples) = log_field_names_and_examples(&d.events);
    let facet_counts = json!({
        "types": type_count, "sources": source_count, "actors": actor_count,
        "ips": ip_count, "names": name_count
    });
    let column_samples = f
        .column_metadata
        .unwrap_or(false)
        .then(|| column_samples(&d.events))
        .unwrap_or_else(|| json!({}));
    Json(json!({"total": hits.len(), "all": d.events.len(), "no_ts": hits.len() - stamped.len(), "events": page,
        "buckets": buckets, "bucket_ms": width, "facet_counts": facet_counts,
        "types": types, "sources": sources, "field_names": field_names, "field_examples": field_examples,
        "actors": actors, "ips": ips, "names": names,
        "field_values": field_values, "field_count": field_count, "field_facets": field_facets,
        "column_samples": column_samples})).into_response()
}

#[derive(Deserialize, Default)]
pub(crate) struct RepoSelection {
    pub(crate) repo: Option<String>,
}

pub(crate) async fn upload(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(repository): Query<RepoSelection>,
    mut mp: Multipart,
) -> Response {
    let repo_id = repository.repo.as_deref().unwrap_or("default");
    let mut options = parse::ImportOptions::default();
    let mut source = String::new();
    let mut results = vec![];
    loop {
        let field = match mp.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(error) => {
                results.push(json!({"file": "Upload", "error": format!(
                    "stopped early, so files after this point were not imported: {error}")}));
                break;
            }
        };
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(String::from) {
            let data = match field.bytes().await {
                Ok(d) => d,
                Err(e) => {
                    results.push(json!({"file": fname, "error": e.to_string()}));
                    continue;
                }
            };
            let src = if source.is_empty() {
                fname.clone()
            } else {
                source.clone()
            };
            let mut parsed_next_id = 0;
            match parse::parse_file(&fname, &data, &options, &src, &mut parsed_next_id) {
                Ok(parsed) => {
                    let (mut evs, warnings) = (parsed.events, parsed.warnings);
                    let unknown_zone = parsed.unknown_zone;
                    let n = evs.len();
                    let kind = evs.first().map(|e| e.log_type.clone()).unwrap_or_default();
                    let undated = evs.iter().filter(|e| e.ts.is_none()).count();
                    let mut g = app.cases.write().unwrap();
                    if let Err(error) = ensure_repository_events_loaded(&mut g, &id, repo_id) {
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    let Some(d) = g.get_mut(&id) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    let old_next_id = d.repository_next_event_id;
                    let Some(nid) = old_next_id.checked_add(n as u64) else {
                        results
                            .push(json!({"file": fname, "error": "event ID range is exhausted"}));
                        continue;
                    };
                    for (index, event) in evs.iter_mut().enumerate() {
                        event.id = old_next_id + index as u64 + 1;
                    }
                    let old_len = d.events.len();
                    if let Err(error) = save_log_repositories(&d.folder, &d.repositories, nid) {
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    d.next_id = nid;
                    d.repository_next_event_id = nid;
                    d.events.extend(evs);
                    if let Err(error) = save_repository_events(&d.folder, repo_id, &d.events) {
                        d.events.truncate(old_len);
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    mark_events_saved(d, repo_id);
                    d.event_count = Some(d.events.len());
                    d.has_logs = !d.events.is_empty();
                    if let Some(repo) = d.repositories.iter_mut().find(|repo| repo.id == repo_id) {
                        repo.event_count = Some(d.events.len());
                        repo.has_logs = !d.events.is_empty();
                    }
                    d.event_count = if d.repositories.iter().any(|repo| repo.event_count.is_none())
                    {
                        None
                    } else {
                        Some(
                            d.repositories
                                .iter()
                                .filter_map(|repo| repo.event_count)
                                .sum(),
                        )
                    };
                    d.has_logs = d.repositories.iter().any(|repo| repo.has_logs);
                    if let Err(error) = save_log_repositories(
                        &d.folder,
                        &d.repositories,
                        d.repository_next_event_id,
                    ) {
                        results.push(json!({"file": fname, "error": error}));
                        continue;
                    }
                    results.push(
                        json!({"file": fname, "events": n, "log_type": kind, "undated": undated, "warnings": warnings,
                        "source": src, "unknown_zone": unknown_zone}),
                    );
                }
                Err(e) => results.push(json!({"file": fname, "error": e})),
            }
        } else {
            let v = field.text().await.unwrap_or_default();
            match name.as_str() {
                "log_type" => options.log_type = (v != "auto").then_some(v),
                "source" => source = v.trim().to_string(),
                "date_order" => {
                    options.date_order = match v.as_str() {
                        "month" => Some(times::DateOrder::MonthFirst),
                        "day" => Some(times::DateOrder::DayFirst),
                        _ => None,
                    }
                }
                "time_zone" => match times::chosen_zone(&v) {
                    Ok(zone) => options.zone = zone,
                    Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
                },
                _ => {}
            }
        }
    }
    Json(json!({"results": results})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct ClearQ {
    pub(crate) source: Option<String>,
    pub(crate) repo: Option<String>,
}
pub(crate) async fn clear(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(c): Query<ClearQ>,
) -> Response {
    let repo_id = c.repo.as_deref().unwrap_or("default");
    let mut g = app.cases.write().unwrap();
    if let Err(error) = ensure_repository_events_loaded(&mut g, &id, repo_id) {
        return if error == "Case not found" || error == "Log repository not found" {
            StatusCode::NOT_FOUND.into_response()
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
        };
    }
    let Some(d) = g.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if c.source.is_none() {
        if let Err(error) = save_repository_events(&d.folder, repo_id, &[]) {
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        d.events = Vec::new();
        mark_events_saved(d, repo_id);
        if let Some(repo) = d.repositories.iter_mut().find(|repo| repo.id == repo_id) {
            repo.event_count = Some(0);
            repo.has_logs = false;
        }
        d.event_count = if d.repositories.iter().any(|repo| repo.event_count.is_none()) {
            None
        } else {
            Some(
                d.repositories
                    .iter()
                    .filter_map(|repo| repo.event_count)
                    .sum(),
            )
        };
        d.has_logs = d.repositories.iter().any(|repo| repo.has_logs);
        if let Err(error) =
            save_log_repositories(&d.folder, &d.repositories, d.repository_next_event_id)
        {
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        return StatusCode::NO_CONTENT.into_response();
    }
    let old_events = d.events.clone();
    match c.source {
        Some(s) => d.events.retain(|e| e.source.as_ref() != s),
        None => d.events.clear(),
    }
    if let Err(error) = save_repository_events(&d.folder, repo_id, &d.events) {
        d.events = old_events;
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    mark_events_saved(d, repo_id);
    d.event_count = Some(d.events.len());
    d.has_logs = !d.events.is_empty();
    if let Some(repo) = d.repositories.iter_mut().find(|repo| repo.id == repo_id) {
        repo.event_count = Some(d.events.len());
        repo.has_logs = !d.events.is_empty();
    }
    d.event_count = if d.repositories.iter().any(|repo| repo.event_count.is_none()) {
        None
    } else {
        Some(
            d.repositories
                .iter()
                .filter_map(|repo| repo.event_count)
                .sum(),
        )
    };
    d.has_logs = d.repositories.iter().any(|repo| repo.has_logs);
    if let Err(error) =
        save_log_repositories(&d.folder, &d.repositories, d.repository_next_event_id)
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}
/// Marks text that Excel would run as a formula, so log content can't execute in a spreadsheet.
/// Numbers such as `-5` are left alone.
pub(crate) fn csv_cell(value: &str) -> std::borrow::Cow<'_, str> {
    let formula = value.starts_with(['=', '+', '-', '@', '\t', '\r'])
        && value != "-"
        && value.parse::<f64>().is_err();
    if formula {
        format!("'{value}").into()
    } else {
        value.into()
    }
}

pub(crate) async fn export(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(mut f): Query<Filter>,
) -> Response {
    let mut cases = app.cases.write().unwrap();
    let repo_id = f.repo.as_deref().unwrap_or("default");
    let d = match ensure_repository_events_loaded(&mut cases, &id, repo_id) {
        Ok(data) => data,
        Err(error) if error == "Case not found" || error == "Log repository not found" => {
            return StatusCode::NOT_FOUND.into_response()
        }
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    };
    f.parsed_field_filters = match parse_field_facet_filters(&f) {
        Ok(filters) => filters,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    f.parsed_field_filter_groups = group_field_filters(&f.parsed_field_filters);
    let mut w = csv::Writer::from_writer(vec![]);
    let _ = w.write_record([
        "time_utc",
        "log_type",
        "source",
        "file",
        "actor",
        "event",
        "ip",
        "summary",
        "time_zone",
    ]);
    let excluded_event_ids = match excluded_event_ids(&d.events, &f) {
        Ok(ids) => ids,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    for e in filtered(&d.events, &f, &excluded_event_ids) {
        let t =
            e.ts.and_then(chrono::DateTime::from_timestamp_millis)
                .map(|d| d.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                .unwrap_or_default();
        let _ = w.write_record([
            csv_cell(&t).as_ref(),
            csv_cell(&e.log_type).as_ref(),
            csv_cell(&e.source).as_ref(),
            csv_cell(&e.file).as_ref(),
            csv_cell(&e.actor).as_ref(),
            csv_cell(&e.event).as_ref(),
            csv_cell(&e.ip).as_ref(),
            csv_cell(&e.summary).as_ref(),
            csv_cell(e.fields.get(times::ZONE_FIELD).map_or("", String::as_str)).as_ref(),
        ]);
    }

    (
        [
            (header::CONTENT_TYPE, "text/csv"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"loglens-export.csv\"",
            ),
        ],
        w.into_inner().unwrap_or_default(),
    )
        .into_response()
}

#[cfg(test)]
mod csv_cell_tests {
    use super::csv_cell;

    #[test]
    fn formulas_become_text_and_other_values_are_unchanged() {
        for formula in [
            "=HYPERLINK(\"http://a\")",
            "+cmd|x",
            "-1+2",
            "@SUM(A1)",
            "\t=1",
        ] {
            assert_eq!(csv_cell(formula), format!("'{formula}"));
        }
        for plain in ["alice", "-", "-5", "+1.5", "a=b", "2026-03-08", ""] {
            assert_eq!(csv_cell(plain), plain);
        }
    }
}
