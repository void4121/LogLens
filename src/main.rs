mod audit;
mod case_store;
mod cases;
mod column_match;
mod evidence;
mod excel;
mod exclusions;
mod filters;
mod findings;
mod geolocation;
mod graph;
mod guard;
mod integrity;
mod intel;
mod library;
mod lines;
mod log_coverage;
mod log_query;
mod log_sets;
mod logs;
mod model;
mod package;
mod parse;
mod report;
mod rules;
mod search;
mod seen;
mod settings;
mod sources;
mod spread;
mod storage;
mod sync;
mod time_zones;
mod times;
mod tour;
mod trace;
mod undo;
use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use case_store::*;
use cases::*;
use column_match::*;
use evidence::*;
use filters::*;
use findings::*;
use graph::*;
use library::*;
use log_coverage::*;
use log_query::*;
use log_sets::*;
use logs::*;
use model::*;
use package::*;
use parse::Event;
use rules::*;
use search::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use settings::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    io::{Cursor, Read, Write},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
};
use storage::*;
use time_zones::*;
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

const PAGE_HEADERS: [(header::HeaderName, &str); 2] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
];

/// Version 0.2.0 kept database copies of the logs on each PC. Nothing uses them any more, and they hold case data.
fn remove_log_copies(settings_dir: &std::path::Path) {
    let folder = std::env::var_os("LOCALAPPDATA")
        .map(|local| PathBuf::from(local).join("LogLens"))
        .unwrap_or_else(|| settings_dir.to_path_buf())
        .join("log-cache");
    for file in fs::read_dir(&folder).into_iter().flatten().flatten() {
        let name = file.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".duckdb") || name.ends_with(".duckdb.wal") {
            if let Err(error) = fs::remove_file(file.path()) {
                eprintln!("Could not remove '{}': {error}", file.path().display());
            }
        }
    }
    let _ = fs::remove_dir(folder); // only when it is empty
}

async fn page() -> impl IntoResponse {
    (PAGE_HEADERS, Html(include_str!("../static/index.html")))
}

fn api_routes() -> Router<Shared> {
    Router::new()
        .route("/api/cases", get(list_cases).post(create_case))
        .route("/api/cases/import", post(import_case_package))
        .route(
            "/api/cases/:id",
            get(get_case)
                .put(put_case)
                .patch(set_case_archived)
                .delete(delete_case),
        )
        .route(
            "/api/cases/:id/log-repositories",
            get(list_log_repositories).post(create_log_repository),
        )
        .route(
            "/api/cases/:id/log-repositories/save-current",
            post(save_current_log_repository_handler),
        )
        .route(
            "/api/cases/:id/log-repositories/:repo_id",
            patch(update_log_repository_handler).delete(delete_log_repository_handler),
        )
        .route("/api/cases/:id/package", get(export_case_package))
        .route("/api/cases/:id/report.docx", get(report_docx))
        .route("/api/cases/:id/evidence", post(ev_upload))
        .route(
            "/api/cases/:id/evidence/:eid",
            get(ev_get).delete(ev_del).patch(ev_patch),
        )
        .route("/api/cases/:id/evidence/:eid/preview", get(ev_preview))
        .route("/api/cases/:id/evidence/:eid/check", get(ev_check))
        .route("/api/cases/:id/related", get(related))
        .route("/api/cases/:id/graph", get(graph))
        .route("/api/search", get(search))
        .route("/api/playbooks", get(get_playbooks).put(put_playbooks))
        .route(
            "/api/ioc-registry",
            get(get_ioc_registry).put(put_ioc_registry),
        )
        .route(
            "/api/knowledge-base",
            get(get_knowledge_base).put(put_knowledge_base),
        )
        .route(
            "/api/knowledge-base/export.docx",
            post(export_knowledge_word),
        )
        .route(
            "/api/intel/settings",
            get(get_intel_settings).put(put_intel_settings),
        )
        .route("/api/storage", get(get_storage).post(select_case_folder))
        .route("/api/storage/pick", get(pick_storage_folder))
        .route(
            "/api/knowledge-storage",
            get(get_knowledge_storage).post(select_knowledge_folder),
        )
        .route("/api/knowledge-storage/pick", get(pick_storage_folder))
        .route(
            "/api/playbook-storage",
            get(get_playbook_storage).post(select_playbook_folder),
        )
        .route("/api/storage/merge", post(merge_previous_cases))
        .route("/api/intel/check", post(check_intel))
        .route(
            "/api/geolocation",
            get(get_geolocation)
                .post(upload_geolocation)
                .delete(remove_geolocation),
        )
        .route("/api/geolocation/lookup", post(lookup_geolocation))
        .route("/api/cases/:id/query", get(query))
        .route(
            "/api/cases/:id/events/:event_id/attack-techniques",
            get(event_techniques).patch(update_event_attack_techniques),
        )
        .route("/api/cases/:id/export", get(export))
        .route("/api/cases/:id/upload", post(upload))
        .route(
            "/api/cases/:id/log-columns",
            get(list_log_columns).post(match_log_columns),
        )
        .route(
            "/api/cases/:id/time-zones",
            get(list_time_zones).post(set_time_zone),
        )
        .route("/api/cases/:id/audit", get(audit::case_audit))
        .route("/api/cases/:id/audit/:key/undo", post(undo::undo_change))
        .route("/api/cases/:id/log-coverage", post(log_coverage))
        .route("/api/cases/:id/findings", get(case_findings))
        .route("/api/cases/:id/trace", post(trace::trace_case))
        .route("/api/cases/:id/spread", post(spread::case_spread))
        .route("/api/finding-exclusions", post(exclusions::add_exclusion))
        .route(
            "/api/finding-exclusions/:id",
            axum::routing::delete(exclusions::delete_exclusion),
        )
        .route("/api/rules", get(list_rules).post(add_rules))
        .route("/api/rules/switch", axum::routing::post(switch_rules))
        .route("/api/rules/:name", get(read_rules).delete(delete_rules))
        .route("/api/cases/:id/timeline-marks", get(list_timeline_marks))
        .route("/api/cases/:id/clear", axum::routing::delete(clear))
}

/// The guided tour: the same page and API, with a sample case in a temporary folder.
fn tour_routes(port: u16) -> Router {
    let folder = std::env::temp_dir().join(format!("loglens-tour-{port}"));
    api_routes()
        .route("/api/workspace", post(tour::start).delete(tour::finish))
        .layer(axum::middleware::from_fn(tour::refuse_settings))
        .route("/", get(page))
        .with_state(tour::workspace(&folder))
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("LOGLENS_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    let (settings_dir, dir, storage_config, previous_case_dir) = match resolve_data_dirs() {
        Ok(location) => location,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let intel_settings = intel::load(&settings_dir);
    if let Some(error) = &intel_settings.load_error {
        eprintln!("Starting without the saved API keys: {error}");
    }
    let geolocation_database = geolocation::load_database(&settings_dir);
    let knowledge_dir = match resolve_knowledge_dir(&settings_dir) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let playbook_dir = match resolve_playbook_dir(&settings_dir) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let playbook_storage_config = storage_config
        .as_ref()
        .map(|_| settings_dir.join(PLAYBOOK_LOCATION_FILE));
    let knowledge_storage_config = storage_config
        .as_ref()
        .map(|_| settings_dir.join(KNOWLEDGE_LOCATION_FILE));
    remove_log_copies(&settings_dir);
    let cases = load_all(&dir);
    let app = Arc::new(App {
        cases: RwLock::new(cases),
        dir: dir.clone(),
        settings_dir,
        knowledge_dir,
        playbook_dir,
        storage_config,
        knowledge_storage_config,
        playbook_storage_config,
        previous_case_dir: RwLock::new(previous_case_dir),
        intel: RwLock::new(intel_settings),
        geolocation: RwLock::new(geolocation_database),
        knowledge_write: Mutex::new(()),
        settings_write: Mutex::new(()),
    });
    let router = Router::new()
        .route("/", get(page))
        .route(
            "/favicon.ico",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/x-icon")],
                    include_bytes!("../assets/favicon.ico").as_slice(),
                )
            }),
        )
        .route(
            "/loglens-logo.svg",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/svg+xml")],
                    include_bytes!("../assets/loglens-logo.svg").as_slice(),
                )
            }),
        )
        .route(
            "/world-map.svg",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/svg+xml")],
                    include_str!("../assets/world-map.svg"),
                )
            }),
        )
        .route(
            "/merge.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/merge.js"),
                )
            }),
        )
        .route(
            "/origins.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/origins.js"),
                )
            }),
        )
        .route(
            "/audit.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/audit.js"),
                )
            }),
        )
        .route(
            "/findings.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/findings.js"),
                )
            }),
        )
        .route(
            "/rules-page.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/rules-page.js"),
                )
            }),
        )
        .route(
            "/text-editor.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/text-editor.js"),
                )
            }),
        )
        .route(
            "/notes.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/notes.js"),
                )
            }),
        )
        .route(
            "/spread.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/spread.js"),
                )
            }),
        )
        .route(
            "/case-tools.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/case-tools.js"),
                )
            }),
        )
        .route(
            "/log-guide.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/log-guide.js"),
                )
            }),
        )
        .route(
            "/log-suggestions.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/log-suggestions.js"),
                )
            }),
        )
        .route(
            "/duplicates.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/duplicates.js"),
                )
            }),
        )
        .route(
            "/ai-import.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/ai-import.js"),
                )
            }),
        )
        .route(
            "/tour.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/tour.js"),
                )
            }),
        )
        .route(
            "/tour-sample.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/tour-sample.js"),
                )
            }),
        )
        .merge(api_routes().with_state(app))
        .nest("/tour", tour_routes(port))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            guard::local_hosts(port),
            guard::local_only,
        ));
    // 127.0.0.1 only: case data never leaves this machine and nothing else on the network can reach the tool.
    let addr = format!("127.0.0.1:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Cannot bind {addr}: {e}. Set LOGLENS_PORT to use another port.");
            std::process::exit(1);
        }
    };
    let url = format!("http://{addr}");
    println!(
        "LogLens running at {url}\nCase data folder: {}\n(Ctrl+C to stop)",
        dir.display()
    );
    axum::serve(listener, router).await.unwrap();
}
