//! The guided tour's own workspace. It answers the same requests as the real one, under `/tour/api`, but keeps its
//! sample case in a temporary folder, so nothing done in the tour can reach a real case or setting.
use crate::*;
use axum::{extract::Request, middleware::Next};

const FOLDERS: [&str; 3] = ["Cases", "Settings", "Knowledge"];

/// Nothing is written until the tour starts.
pub(crate) fn workspace(root: &std::path::Path) -> Shared {
    let [cases, settings, knowledge] = FOLDERS.map(|name| root.join(name));
    Arc::new(App {
        cases: RwLock::new(HashMap::new()),
        dir: cases,
        playbook_dir: settings.clone(),
        settings_dir: settings,
        knowledge_dir: knowledge,
        storage_config: None,
        knowledge_storage_config: None,
        playbook_storage_config: None,
        previous_case_dir: RwLock::new(None),
        intel: RwLock::new(intel::Settings::default()),
        geolocation: RwLock::new(geolocation::DatabaseState::NotConfigured),
        knowledge_write: Mutex::new(()),
        settings_write: Mutex::new(()),
    })
}

fn remove(app: &App) -> std::io::Result<()> {
    app.cases.write().unwrap().clear();
    match app.dir.parent().map(fs::remove_dir_all) {
        Some(Err(error)) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn create(app: &App) -> std::io::Result<()> {
    remove(app)?;
    for folder in [&app.dir, &app.settings_dir, &app.knowledge_dir] {
        fs::create_dir_all(folder)?;
    }
    Ok(())
}

fn answer(done: std::io::Result<()>) -> Response {
    match done {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Could not prepare the sample folder: {error}"),
        )
            .into_response(),
    }
}

/// Starts the tour with an empty workspace, which the page then fills.
pub(crate) async fn start(State(app): State<Shared>) -> Response {
    answer(create(&app))
}

/// Removes everything the tour made.
pub(crate) async fn finish(State(app): State<Shared>) -> Response {
    answer(remove(&app))
}

/// Keys, folders and lookups belong to the real workspace. Saving a key here would lose it.
fn is_setting(path: &str, reads: bool) -> bool {
    let within = |areas: &[&str]| areas.iter().any(|area| path.starts_with(area));
    path.ends_with("/pick")
        || path == "/api/intel/check"
        || !reads
            && path != "/api/geolocation/lookup"
            && within(&[
                "/api/intel/",
                "/api/storage",
                "/api/knowledge-storage",
                "/api/playbook-storage",
                "/api/geolocation",
            ])
}

pub(crate) async fn refuse_settings(request: Request, next: Next) -> Response {
    if is_setting(request.uri().path(), request.method().is_safe()) {
        return (
            StatusCode::FORBIDDEN,
            "This is off in the tour. Go back to your own cases to use it.",
        )
            .into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_lookups_are_off() {
        for path in [
            "/api/intel/settings",
            "/api/storage",
            "/api/storage/merge",
            "/api/knowledge-storage",
            "/api/playbook-storage",
            "/api/geolocation",
        ] {
            assert!(is_setting(path, false), "{path}");
            assert!(!is_setting(path, true), "{path}");
        }
        assert!(is_setting("/api/storage/pick", true));
        assert!(is_setting("/api/intel/check", false));
        assert!(!is_setting("/api/geolocation/lookup", false));
        assert!(!is_setting("/api/cases/c1", false));
        assert!(!is_setting("/api/playbooks", false));
    }

    #[test]
    fn starts_empty_and_leaves_nothing_behind() {
        let root = std::env::temp_dir().join(format!("loglens-tour-test-{}", std::process::id()));
        let app = workspace(&root);
        assert!(!root.exists());
        create(&app).unwrap();
        fs::write(app.dir.join("left-over"), "x").unwrap();
        create(&app).unwrap();
        assert_eq!(fs::read_dir(&app.dir).unwrap().count(), 0);
        remove(&app).unwrap();
        assert!(!root.exists());
        remove(&app).unwrap();
    }
}
