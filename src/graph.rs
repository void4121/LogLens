//! The entity graph.
use crate::*;

#[derive(Deserialize)]
pub(crate) struct GQ {
    pub(crate) all: Option<bool>,
    pub(crate) group: Option<bool>,
    pub(crate) repo: Option<String>,
}
/// Network a non-IOC address belongs to: IPv4 /24, IPv6 /48.
pub(crate) fn net_of(ip: &str) -> Option<String> {
    if let Ok(a) = ip.parse::<std::net::Ipv4Addr>() {
        let o = a.octets();
        return Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]));
    }
    if let Ok(a) = ip.parse::<std::net::Ipv6Addr>() {
        let s = a.segments();
        return Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]));
    }
    None
}

pub(crate) fn case_entity_values_by_event(entities: &[CaseEntity]) -> HashMap<u64, Vec<String>> {
    let mut values_by_event: HashMap<u64, Vec<String>> = HashMap::new();
    let mut seen_by_event: HashMap<u64, std::collections::HashSet<String>> = HashMap::new();
    for entity in entities {
        let value = entity.value.trim().to_lowercase();
        if value.is_empty() {
            continue;
        }
        for &event_id in &entity.event_ids {
            if seen_by_event
                .entry(event_id)
                .or_default()
                .insert(value.clone())
            {
                values_by_event
                    .entry(event_id)
                    .or_default()
                    .push(value.clone());
            }
        }
    }
    values_by_event
}

pub(crate) fn graph_entity_node_kinds(
    events: &[Event],
    iocs: &[(String, String)],
) -> HashMap<String, String> {
    let mut kinds = HashMap::new();
    for event in events {
        let actor = event.actor.trim().to_lowercase();
        if !actor.is_empty() {
            kinds.entry(actor).or_insert_with(|| "user".into());
        }
        let ip = event.ip.trim().to_lowercase();
        if !ip.is_empty() {
            kinds.entry(ip).or_insert_with(|| "ip".into());
        }
    }
    for (kind, value) in iocs {
        let value = value.trim().to_lowercase();
        if !value.is_empty() {
            kinds.entry(value).or_insert_with(|| kind.clone());
        }
    }
    kinds
}

pub(crate) fn graph_entity_node_kind(value: &str, known_kinds: &HashMap<String, String>) -> String {
    known_kinds
        .get(value)
        .cloned()
        .unwrap_or_else(|| "entity".into())
}

pub(crate) async fn graph(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(gq): Query<GQ>,
) -> Response {
    let cases = loop {
        let loaded = {
            let mut cases = app.cases.write().unwrap();
            ensure_repository_events_loaded(
                &mut cases,
                &id,
                gq.repo.as_deref().unwrap_or("default"),
            )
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
                && data.loaded_repo_id.as_deref() == Some(gq.repo.as_deref().unwrap_or("default"))
        }) {
            break cases;
        }
    };
    let Some(d) = cases.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let all = gq.all.unwrap_or(false);
    let iocs: Vec<(String, String)> = d
        .case
        .iocs
        .iter()
        .map(|i| (i.kind.clone(), i.value.trim().to_lowercase()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let mut ioc_values = HashMap::<&str, std::collections::HashSet<&str>>::new();
    for (kind, value) in &iocs {
        ioc_values
            .entry(kind.as_str())
            .or_default()
            .insert(value.as_str());
    }
    let is_ioc = |kind: &str, value: &str| {
        ioc_values
            .get(kind)
            .map_or(false, |values| values.contains(value))
    };
    let subs: Vec<&(String, String)> = iocs
        .iter()
        .filter(|(k, _)| k != "ip" && k != "user")
        .collect();
    let mut entity_fields: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
    for entity in &d.case.entities {
        let value = entity.value.trim().to_lowercase();
        if !value.is_empty() {
            entity_fields
                .entry(value)
                .or_default()
                .insert(entity.field.clone());
        }
    }
    let entity_node_kinds = graph_entity_node_kinds(&d.events, &iocs);
    let entity_values_by_event = case_entity_values_by_event(&d.case.entities);
    let mut nodes: HashMap<String, (String, String, bool, usize)> = HashMap::new(); // id -> kind,value,ioc,count
    let mut edges: HashMap<(String, String), usize> = HashMap::new();
    for (k, v) in &iocs {
        nodes.insert(format!("{k}:{v}"), (k.clone(), v.clone(), true, 0));
    }
    for e in &d.events {
        let mut ents: Vec<(String, String, bool)> = vec![];
        let a = e.actor.trim().to_lowercase();
        let ip = e.ip.trim().to_lowercase();
        if !a.is_empty() {
            let i = is_ioc("user", &a);
            ents.push(("user".into(), a, i));
        }
        if !ip.is_empty() {
            let i = is_ioc("ip", &ip);
            ents.push(("ip".into(), ip, i));
        }
        let entity_values = entity_values_by_event
            .get(&e.id)
            .cloned()
            .unwrap_or_default();
        let has_tracked_entity = !entity_values.is_empty();
        ents.extend(entity_values.into_iter().map(|value| {
            let kind = graph_entity_node_kind(&value, &entity_node_kinds);
            let ioc = is_ioc(&kind, &value);
            (kind, value, ioc)
        }));
        if !subs.is_empty() {
            let fields: Vec<String> = e
                .fields
                .values()
                .map(|field| field.to_lowercase())
                .collect();
            for (k, v) in &subs {
                if fields.iter().any(|field| field.contains(v.as_str())) {
                    ents.push((k.clone(), v.clone(), true));
                }
            }
        }
        let mut seen_entities = std::collections::HashSet::new();
        ents.retain(|(kind, value, _)| seen_entities.insert((kind.clone(), value.clone())));
        if !all && !ents.iter().any(|x| x.2) && !has_tracked_entity {
            continue;
        }
        for x in &ents {
            nodes
                .entry(format!("{}:{}", x.0, x.1))
                .or_insert((x.0.clone(), x.1.clone(), x.2, 0))
                .3 += 1;
        }
        for i in 0..ents.len() {
            for j in i + 1..ents.len() {
                let (p, q) = (
                    format!("{}:{}", ents[i].0, ents[i].1),
                    format!("{}:{}", ents[j].0, ents[j].1),
                );
                if p == q {
                    continue;
                }
                *edges
                    .entry(if p < q { (p, q) } else { (q, p) })
                    .or_default() += 1;
            }
        }
    }
    // collapse look-alike addresses (same network, not an IOC) into one node so shared infrastructure stays readable
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    if gq.group.unwrap_or(true) {
        for n in nodes.values() {
            if n.0 == "ip" && !n.2 {
                if let Some(p) = net_of(&n.1) {
                    members.entry(p).or_default().push(n.1.clone());
                }
            }
        }
        members.retain(|_, v| v.len() >= 2);
    }
    let mut remap: HashMap<String, String> = HashMap::new();
    for (nid, n) in &nodes {
        if n.0 == "ip" && !n.2 {
            if let Some(p) = net_of(&n.1) {
                if members.contains_key(&p) {
                    remap.insert(nid.clone(), format!("net:{p}"));
                }
            }
        }
    }
    if !remap.is_empty() {
        let mut n2: HashMap<String, (String, String, bool, usize)> = HashMap::new();
        for (nid, n) in nodes {
            match remap.get(&nid) {
                Some(g) => {
                    n2.entry(g.clone())
                        .or_insert(("net".into(), g[4..].to_string(), false, 0))
                        .3 += n.3;
                }
                None => {
                    n2.insert(nid, n);
                }
            }
        }
        nodes = n2;
        let mut e2: HashMap<(String, String), usize> = HashMap::new();
        for ((a, b), w) in edges {
            let (a, b) = (
                remap.get(&a).cloned().unwrap_or(a),
                remap.get(&b).cloned().unwrap_or(b),
            );
            if a == b {
                continue;
            }
            *e2.entry(if a < b { (a, b) } else { (b, a) }).or_default() += w;
        }
        edges = e2;
    }
    let mut nv: Vec<_> = nodes.into_iter().collect();
    nv.sort_by_key(|(_, n)| std::cmp::Reverse((n.2, n.3)));
    nv.truncate(250);
    let keep: std::collections::HashSet<&String> = nv.iter().map(|(i, _)| i).collect();
    let ev: Vec<_> = edges
        .iter()
        .filter(|((a, b), _)| keep.contains(a) && keep.contains(b))
        .map(|((a, b), w)| json!({"a": a, "b": b, "w": w}))
        .collect();
    let nj: Vec<_> = nv
        .iter()
        .map(|(i, n)| {
            let fields: Vec<_> = entity_fields
                .get(&n.1)
                .map(|fields| fields.iter().cloned().collect())
                .unwrap_or_default();
            json!({"id": i, "kind": n.0, "value": n.1, "ioc": n.2, "n": n.3, "members": members.get(&n.1).map(|v| v.iter().take(60).collect::<Vec<_>>()), "fields": fields})
        })
        .collect();
    Json(json!({"nodes": nj, "edges": ev})).into_response()
}
