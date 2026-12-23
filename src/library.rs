//! Libraries shared by all cases: playbooks, IOC Registry and Knowledge Base.
use crate::*;

pub(crate) const PLAYBOOKS_FILE: &str = "playbooks.json";
pub(crate) const IOC_REGISTRY_FILE: &str = "ioc-registry.json";

/// Reads a per-PC settings file. A missing file is empty, but a damaged one is an error, so
/// nobody mistakes it for an empty list and saves over it.
pub(crate) fn read_settings_file<T: serde::de::DeserializeOwned + Default>(
    dir: &std::path::Path,
    name: &str,
) -> Result<T, String> {
    let path = dir.join(name);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
            format!(
                "{} is damaged, so LogLens left it unchanged. Restore a backup of it, or rename it to start again. ({error})",
                path.display()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(format!("Could not read {}: {error}", path.display())),
    }
}

/// Replaces a settings file whole, and refuses if the current one is damaged.
pub(crate) fn write_settings_file<T>(
    dir: &std::path::Path,
    lock: &Mutex<()>,
    name: &str,
    value: &T,
) -> Result<(), String>
where
    T: Serialize + serde::de::DeserializeOwned + Default,
{
    let _guard = lock.lock().unwrap();
    read_settings_file::<T>(dir, name)?;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("Could not encode {name}: {error}"))?;
    sync::write_atomic(&dir.join(name), |writer| writer.write_all(&bytes))
        .map_err(|error| format!("Could not save {name}: {error}"))
}

type Playbooks = serde_json::Map<String, serde_json::Value>;

pub(crate) async fn get_playbooks(State(app): State<Shared>) -> Response {
    match read_settings_file::<Playbooks>(&app.playbook_dir, PLAYBOOKS_FILE) {
        Ok(playbooks) => (sync::etag(&sync::revision(&playbooks)), Json(playbooks)).into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}
pub(crate) async fn put_playbooks(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(playbooks): Json<Playbooks>,
) -> Response {
    let Some(expected) = sync::header_revision(&headers, header::IF_MATCH) else {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            "This page is out of date. Reload LogLens, then make the change again.",
        )
            .into_response();
    };
    match replace_playbooks(
        &app.playbook_dir,
        &app.settings_write,
        &expected,
        &playbooks,
    ) {
        Ok(None) => (
            StatusCode::NO_CONTENT,
            sync::etag(&sync::revision(&playbooks)),
        )
            .into_response(),
        Ok(Some(saved)) => {
            let revision = sync::revision(&saved);
            (
                StatusCode::CONFLICT,
                Json(json!({"playbooks": saved, "revision": revision})),
            )
                .into_response()
        }
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}
/// Saves playbooks, or returns the saved ones unchanged when someone else saved since `expected` was read.
fn replace_playbooks(
    dir: &std::path::Path,
    lock: &Mutex<()>,
    expected: &str,
    playbooks: &Playbooks,
) -> Result<Option<Playbooks>, String> {
    let _guard = lock.lock().unwrap();
    let saved = read_settings_file::<Playbooks>(dir, PLAYBOOKS_FILE)?;
    if sync::revision(&saved) != expected {
        return Ok(Some(saved));
    }
    let bytes = serde_json::to_vec_pretty(playbooks)
        .map_err(|error| format!("Could not encode {PLAYBOOKS_FILE}: {error}"))?;
    sync::write_atomic(&dir.join(PLAYBOOKS_FILE), |writer| writer.write_all(&bytes))
        .map_err(|error| format!("Could not save {PLAYBOOKS_FILE}: {error}"))?;
    Ok(None)
}

pub(crate) fn registry_key(kind: &str, value: &str) -> String {
    format!(
        "{}\0{}",
        kind.trim().to_lowercase(),
        value.trim().to_lowercase()
    )
}

pub(crate) async fn get_ioc_registry(State(app): State<Shared>) -> Response {
    let mut records: RegistryPayload =
        match read_settings_file(&app.settings_dir, IOC_REGISTRY_FILE) {
            Ok(records) => records,
            Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        };
    let mut by_key: HashMap<String, RegistryRecord> = HashMap::new();
    for mut record in records.records.drain(..) {
        record.kind = record.kind.trim().to_lowercase();
        record.value = record.value.trim().to_string();
        record.tlp = record.tlp.trim().to_lowercase();
        record.tags = record
            .tags
            .iter()
            .map(|tag| tag.trim().to_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect();
        record.cases.clear();
        if record.kind.is_empty() || record.value.is_empty() {
            continue;
        }
        if record.id.is_empty() {
            record.id = registry_key(&record.kind, &record.value);
        }
        by_key.insert(registry_key(&record.kind, &record.value), record);
    }
    let cases = app.cases.read().unwrap();
    for data in cases.values() {
        for ioc in &data.case.iocs {
            let kind = ioc.kind.trim().to_lowercase();
            let value = ioc.value.trim();
            if kind.is_empty() || value.is_empty() {
                continue;
            }
            let key = registry_key(&kind, value);
            let record = by_key.entry(key.clone()).or_insert_with(|| RegistryRecord {
                id: key,
                kind,
                value: value.to_string(),
                classification: "unknown".into(),
                created_at: data.case.updated,
                updated_at: data.case.updated,
                ..RegistryRecord::default()
            });
            keep_newest_lookups(&mut record.lookups, &ioc.lookups);
            if !record.cases.iter().any(|case| case.case_id == data.case.id) {
                record.cases.push(RegistryCase {
                    case_id: data.case.id.clone(),
                    title: data.case.title.clone(),
                    added_at: data.case.updated,
                });
            }
        }
    }
    let mut records = by_key.into_values().collect::<Vec<_>>();
    records.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(a.value.to_lowercase().cmp(&b.value.to_lowercase()))
    });
    Json(RegistryPayload { records }).into_response()
}

/// Adds results looked up in a case to those already known, the newest from each provider.
fn keep_newest_lookups(known: &mut Vec<SavedLookup>, more: &[SavedLookup]) {
    for lookup in more {
        match known.iter_mut().find(|k| {
            k.provider == lookup.provider && k.indicator.eq_ignore_ascii_case(&lookup.indicator)
        }) {
            Some(older) if older.at < lookup.at => *older = lookup.clone(),
            Some(_) => {}
            None => known.push(lookup.clone()),
        }
    }
}

pub(crate) async fn put_ioc_registry(
    State(app): State<Shared>,
    Json(mut payload): Json<RegistryPayload>,
) -> Response {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    let mut seen = HashSet::new();
    payload.records.retain_mut(|record| {
        record.kind = record.kind.trim().to_lowercase();
        record.value = record.value.trim().to_string();
        record.cases.clear();
        if record.kind.is_empty() || record.value.is_empty() {
            return false;
        }
        let key = registry_key(&record.kind, &record.value);
        if !seen.insert(key.clone()) {
            return false;
        }
        if record.id.is_empty() {
            record.id = key;
        }
        if record.classification.is_empty() {
            record.classification = "unknown".into();
        }
        record.updated_at = now;
        record.tlp = record.tlp.trim().to_lowercase();
        if record.tlp.is_empty() {
            record.tlp = "amber".into();
        }
        record.tags = record
            .tags
            .iter()
            .map(|tag| tag.trim().to_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect();
        if record.created_at == 0 {
            record.created_at = now;
        }
        true
    });
    match write_settings_file(
        &app.settings_dir,
        &app.settings_write,
        IOC_REGISTRY_FILE,
        &payload,
    ) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

pub(crate) fn read_knowledge_base(app: &App) -> Result<KnowledgeBase, String> {
    match fs::read(app.knowledge_dir.join("knowledge-base.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
            format!("The Knowledge Base could not be read. It may still be syncing, so try again shortly. ({error})")
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(KnowledgeBase::default()),
        Err(error) => Err(format!("Could not read the Knowledge Base: {error}")),
    }
}

pub(crate) async fn get_knowledge_base(State(app): State<Shared>) -> Response {
    match read_knowledge_base(&app) {
        Ok(base) => (sync::etag(&sync::revision(&base)), Json(base)).into_response(),
        Err(error) => sync_failed(error),
    }
}

#[derive(Deserialize)]
pub(crate) struct KnowledgeWordExport {
    pub(crate) title: String,
    pub(crate) content: String,
}

pub(crate) fn xml_text(value: &str) -> String {
    value
        .chars()
        .filter(|c| report::valid_xml_char(*c))
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(crate) async fn export_knowledge_word(Json(document): Json<KnowledgeWordExport>) -> Response {
    if document.title.trim().is_empty()
        || document.title.len() > 200
        || document.content.len() > 2 * 1024 * 1024
    {
        return (
            StatusCode::BAD_REQUEST,
            "The page needs a title and must be smaller than 2 MiB.",
        )
            .into_response();
    }
    let paragraphs = document
        .content
        .lines()
        .map(|line| {
            format!(
                "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                xml_text(line)
            )
        })
        .collect::<String>();
    let document_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:rPr><w:b/><w:sz w:val=\"32\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>{}<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\"/></w:sectPr></w:body></w:document>",
        xml_text(document.title.trim()),
        paragraphs
    );
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let parts = [
        (
            "[Content_Types].xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
        ),
        (
            "_rels/.rels",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
        ),
    ];
    for (name, content) in parts {
        if let Err(error) = archive.start_file(name, SimpleFileOptions::default()) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not create Word document: {error}"),
            )
                .into_response();
        }
        if let Err(error) = archive.write_all(content.as_bytes()) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Could not create Word document: {error}"),
            )
                .into_response();
        }
    }
    if let Err(error) = archive.start_file("word/document.xml", SimpleFileOptions::default()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not write Word document: {error}"),
        )
            .into_response();
    }
    if let Err(error) = archive.write_all(document_xml.as_bytes()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not write Word document: {error}"),
        )
            .into_response();
    }
    match archive.finish() {
        Ok(writer) => (
            [
                (
                    header::CONTENT_TYPE,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                ),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"LogLens_Knowledge_Base.docx\"",
                ),
            ],
            writer.into_inner(),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not finish Word document: {error}"),
        )
            .into_response(),
    }
}

pub(crate) fn normalize_knowledge_folders(folders: &mut Vec<KnowledgeFolder>) {
    let ids: HashSet<String> = folders
        .iter()
        .map(|folder| folder.id.trim().to_string())
        .filter(|id| !id.is_empty())
        .collect();
    for folder in folders.iter_mut() {
        folder.id = folder.id.trim().to_string();
        folder.name = folder.name.trim().to_string();
        folder.parent_id = folder.parent_id.trim().to_string();
        if folder.parent_id == folder.id || !ids.contains(&folder.parent_id) {
            folder.parent_id.clear();
        }
    }
    let parents: HashMap<String, String> = folders
        .iter()
        .map(|folder| (folder.id.clone(), folder.parent_id.clone()))
        .collect();
    for folder in folders.iter_mut() {
        let mut seen = HashSet::new();
        let mut parent = folder.parent_id.clone();
        let mut cycle = false;
        while !parent.is_empty() {
            if !seen.insert(parent.clone()) {
                cycle = true;
                break;
            }
            let Some(next) = parents.get(&parent) else {
                cycle = true;
                break;
            };
            parent = next.clone();
        }
        if cycle {
            folder.parent_id.clear();
        }
    }
}

pub(crate) async fn put_knowledge_base(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(mut base): Json<KnowledgeBase>,
) -> Response {
    let Some(expected) = sync::header_revision(&headers, header::IF_MATCH) else {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            "This page is out of date. Reload LogLens, then make the change again.",
        )
            .into_response();
    };
    let _guard = app.knowledge_write.lock().unwrap();
    let saved = match read_knowledge_base(&app) {
        Ok(saved) => saved,
        Err(error) => return sync_failed(error),
    };
    let current = sync::revision(&saved);
    if expected != current {
        return (
            StatusCode::CONFLICT,
            Json(json!({"base": saved, "revision": current})),
        )
            .into_response();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    base.folders.retain(|folder| !folder.id.trim().is_empty());
    normalize_knowledge_folders(&mut base.folders);
    base.pages.retain_mut(|page| {
        if page.id.trim().is_empty() || page.title.trim().is_empty() {
            return false;
        }
        page.updated_at = now;
        if page.created_at == 0 {
            page.created_at = now;
        }
        true
    });
    match serde_json::to_vec_pretty(&base) {
        Ok(bytes) => {
            match sync::write_atomic(&app.knowledge_dir.join("knowledge-base.json"), |file| {
                file.write_all(&bytes)
            }) {
                Ok(_) => {
                    (StatusCode::NO_CONTENT, sync::etag(&sync::revision(&base))).into_response()
                }
                Err(error) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Could not save Knowledge Base: {error}"),
                )
                    .into_response(),
            }
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not encode Knowledge Base: {error}"),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod settings_file_tests {
    use super::*;

    #[test]
    fn a_damaged_settings_file_is_reported_and_never_replaced() {
        let dir =
            std::env::temp_dir().join(format!("loglens-settings-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&dir).unwrap();
        let lock = Mutex::new(());
        let empty: RegistryPayload = read_settings_file(&dir, IOC_REGISTRY_FILE).unwrap();
        assert!(empty.records.is_empty());

        let payload = RegistryPayload {
            records: vec![RegistryRecord {
                kind: "ip".into(),
                value: "8.8.8.8".into(),
                note: "Analyst note".into(),
                ..RegistryRecord::default()
            }],
        };
        write_settings_file(&dir, &lock, IOC_REGISTRY_FILE, &payload).unwrap();
        let saved: RegistryPayload = read_settings_file(&dir, IOC_REGISTRY_FILE).unwrap();
        assert_eq!(saved.records[0].note, "Analyst note");

        let damaged = b"{\"records\": [{\"note\": \"Analyst no";
        fs::write(dir.join(IOC_REGISTRY_FILE), damaged).unwrap();
        assert!(read_settings_file::<RegistryPayload>(&dir, IOC_REGISTRY_FILE).is_err());
        assert!(write_settings_file(&dir, &lock, IOC_REGISTRY_FILE, &payload).is_err());
        assert_eq!(fs::read(dir.join(IOC_REGISTRY_FILE)).unwrap(), damaged);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn library(text: &str) -> Playbooks {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn a_coworkers_playbook_changes_are_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("loglens-playbooks-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let lock = Mutex::new(());
        let empty = sync::revision(&Playbooks::new());
        let mine = library(r#"{"phishing":{"label":"Mine"}}"#);
        let theirs = library(r#"{"malware":{"label":"Theirs"}}"#);

        assert_eq!(replace_playbooks(&dir, &lock, &empty, &theirs), Ok(None));
        // This page still has the version from before the coworker saved.
        assert_eq!(
            replace_playbooks(&dir, &lock, &empty, &mine),
            Ok(Some(theirs.clone()))
        );
        let saved = read_settings_file::<Playbooks>(&dir, PLAYBOOKS_FILE).unwrap();
        assert_eq!(saved, theirs);
        assert_eq!(
            replace_playbooks(&dir, &lock, &sync::revision(&saved), &mine),
            Ok(None)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lookups_are_optional_and_the_newest_from_each_provider_is_kept() {
        let old: Ioc = serde_json::from_str(r#"{"kind":"ip","value":"192.0.2.1"}"#).unwrap();
        assert!(old.lookups.is_empty());
        assert!(!serde_json::to_string(&old).unwrap().contains("lookups"));

        let lookup = |provider: &str, at: i64| SavedLookup {
            provider: provider.into(),
            kind: "ip".into(),
            indicator: "192.0.2.1".into(),
            at,
            ..SavedLookup::default()
        };
        let mut known = vec![lookup("VirusTotal", 5)];
        keep_newest_lookups(
            &mut known,
            &[lookup("VirusTotal", 3), lookup("AbuseIPDB", 4)],
        );
        keep_newest_lookups(&mut known, &[lookup("AbuseIPDB", 9)]);
        let kept: Vec<_> = known.iter().map(|k| (k.provider.as_str(), k.at)).collect();
        assert_eq!(kept, [("VirusTotal", 5), ("AbuseIPDB", 9)]);
    }
}
