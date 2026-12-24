//! Refuses requests that other websites make through the analyst's browser.
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;

/// The `host:port` names this server answers to.
pub fn local_hosts(port: u16) -> Arc<Vec<String>> {
    Arc::new(
        ["127.0.0.1", "localhost", "[::1]"]
            .iter()
            .map(|name| format!("{name}:{port}"))
            .collect(),
    )
}

fn allowed(headers: &HeaderMap, path: &str, hosts: &[String]) -> bool {
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let known = |host: &str| {
        hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    };
    // A foreign Host means a hostile domain was pointed at 127.0.0.1 (DNS rebinding).
    if !text(header::HOST).is_some_and(known) {
        return false;
    }
    if headers.contains_key(header::ORIGIN)
        && !text(header::ORIGIN)
            .and_then(|origin| origin.strip_prefix("http://"))
            .is_some_and(known)
    {
        return false;
    }
    // Images and links send no Origin. Opening LogLens from a link is fine; calling its API is not.
    let site = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok());
    let api = path.strip_prefix("/tour").unwrap_or(path);
    !(api.starts_with("/api/") && matches!(site, Some("cross-site" | "same-site")))
}

pub async fn local_only(
    State(hosts): State<Arc<Vec<String>>>,
    request: Request,
    next: Next,
) -> Response {
    if !allowed(request.headers(), request.uri().path(), &hosts) {
        return (
            StatusCode::FORBIDDEN,
            "LogLens only accepts requests from its own page.",
        )
            .into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(path: &str, headers: &[(&'static str, &str)]) -> bool {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(*name, value.parse().unwrap());
        }
        allowed(&map, path, &local_hosts(8787))
    }

    #[test]
    fn accepts_its_own_page_and_local_scripts() {
        assert!(check("/api/cases", &[("host", "127.0.0.1:8787")]));
        assert!(check(
            "/api/cases",
            &[
                ("host", "localhost:8787"),
                ("origin", "http://localhost:8787"),
                ("sec-fetch-site", "same-origin"),
            ],
        ));
        assert!(check(
            "/",
            &[("host", "127.0.0.1:8787"), ("sec-fetch-site", "cross-site")],
        ));
    }

    #[test]
    fn rejects_other_hosts_origins_and_cross_site_calls() {
        assert!(!check("/api/cases", &[]));
        assert!(!check("/", &[("host", "attacker.example:8787")]));
        assert!(!check("/api/cases", &[("host", "127.0.0.1:9999")]));
        for origin in ["https://attacker.example", "null", "http://localhost:3000"] {
            assert!(!check(
                "/api/cases",
                &[("host", "127.0.0.1:8787"), ("origin", origin)],
            ));
        }
        for path in ["/api/cases/c1/export", "/tour/api/cases/c1/export"] {
            assert!(!check(
                path,
                &[("host", "127.0.0.1:8787"), ("sec-fetch-site", "cross-site")],
            ));
        }
    }
}
