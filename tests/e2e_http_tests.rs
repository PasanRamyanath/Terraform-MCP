use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use terraform_mcp_rs::config::{AppConfig, PermissionMode};
use terraform_mcp_rs::mcp::http::build_http_router;
use terraform_mcp_rs::mcp::server::AppState;

fn make_test_router(auth_secret: Option<&str>) -> axum::Router {
    let mut cfg = AppConfig::try_from_env().unwrap();
    cfg.auth_secret = auth_secret.map(str::to_string);
    cfg.permission_mode = PermissionMode::Write;
    cfg.public_base_url = Some("https://mcp.example.com/terraform".to_string());
    let state = Arc::new(AppState::new(cfg));
    build_http_router(state, CancellationToken::new())
}

async fn read_body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
        return v;
    }
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(data.trim())
        {
            return v;
        }
    }
    panic!("Expected JSON or SSE data payload, got: {text}");
}

#[tokio::test]
async fn health_ready_metrics_and_oauth_metadata_endpoints_work() {
    let app = make_test_router(Some("top-secret-token"));

    for path in [
        "/",
        "/health",
        "/ready",
        "/metrics",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::HOST, "localhost:8082")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "Expected 200 on {path}");
        let body = read_body_json(resp).await;
        assert!(body.is_object(), "Expected JSON object on {path}");
    }
}

#[tokio::test]
async fn auth_and_ssrf_guards_enforce_401_403_400() {
    let app = make_test_router(Some("my-secret-123"));

    // Missing Bearer token -> 401 with RFC 9728 WWW-Authenticate
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost:8082")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        www.contains("https://mcp.example.com/terraform/.well-known/oauth-protected-resource"),
        "Unexpected WWW-Authenticate header: {www}"
    );

    // X-TFE-Address header override -> 403 Forbidden (SSRF guard)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost:8082")
                .header("x-tfe-address", "https://evil.example.com")
                .header(header::AUTHORIZATION, "Bearer my-secret-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Token in query string -> 400 Bad Request
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp?tfe_token=leaked")
                .header(header::HOST, "localhost:8082")
                .header(header::AUTHORIZATION, "Bearer my-secret-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn streamable_http_mcp_initialize_readonly_and_toolsets_work() {
    let app = make_test_router(Some("gemini-secret"));

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "gemini-e2e-test", "version": "1.0.0" }
        }
    });

    // 1. /mcp initialize
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost:8082")
                .header(header::AUTHORIZATION, "Bearer gemini-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .expect("mcp-session-id header expected");
    let body = read_body_json(resp).await;
    assert_eq!(body["result"]["serverInfo"]["name"], "terraform-mcp-rs");

    // 2. Send notifications/initialized then tools/list on the active session
    let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let resp_n = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost:8082")
                .header(header::AUTHORIZATION, "Bearer gemini-secret")
                .header("mcp-session-id", &session_id)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(notif.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp_n.status().is_success());

    let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let resp_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "localhost:8082")
                .header(header::AUTHORIZATION, "Bearer gemini-secret")
                .header("mcp-session-id", &session_id)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(list_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_list.status(), StatusCode::OK);
    let list_body = read_body_json(resp_list).await;
    let tools = list_body["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 34);

    // 3. /readonly/mcp initialize with x-mcp-auth header
    let resp_ro = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/readonly/mcp")
                .header(header::HOST, "localhost:8082")
                .header("x-mcp-auth", "gemini-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ro.status(), StatusCode::OK);

    // 4. /x/analysis/mcp initialize
    let resp_ts = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/x/analysis/mcp")
                .header(header::HOST, "localhost:8082")
                .header(header::AUTHORIZATION, "Bearer gemini-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ts.status(), StatusCode::OK);
}
