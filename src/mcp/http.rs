use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::routing::get;
use axum::{Json, Router, middleware};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

use crate::auth::request_context_middleware;
use crate::config::AppConfig;
use crate::mcp::server::{AppState, TerraformMcpServer};

fn build_cors(cfg: &AppConfig) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers(Any);

    if cfg.allowed_origins.is_empty() || cfg.allowed_origins.iter().any(|o| o == "*") {
        return base.allow_origin(Any);
    }

    let mut origins: Vec<HeaderValue> = cfg
        .allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    if let Some(ref pub_url) = cfg.public_base_url
        && let Ok(parsed) = url::Url::parse(pub_url)
    {
        let origin = parsed.origin().ascii_serialization();
        if let Ok(hv) = HeaderValue::from_str(&origin) {
            origins.push(hv);
        }
    }

    base.allow_origin(AllowOrigin::list(origins))
}

async fn root_info(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "name": "terraform-mcp-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "streamable-http",
        "endpoints": {
            "mcp": "/mcp",
            "readonly_mcp": "/readonly/mcp",
            "toolset_mcp": "/x/{toolset}/mcp",
            "health": "/health",
            "ready": "/ready",
            "metrics": "/metrics",
            "oauth_metadata": "/.well-known/oauth-protected-resource",
        },
        "tools": state.catalog.len(),
    }))
}

async fn health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "server": "terraform-mcp-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "tools": state.catalog.len(),
    }))
}

async fn ready(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(state.status_json())
}

async fn metrics(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(state.metrics_json())
}

async fn oauth_protected_resource(State(state): State<Arc<AppState>>) -> Json<Value> {
    let resource = state
        .config
        .public_base_url
        .clone()
        .unwrap_or_else(|| format!("http://{}:{}", state.config.host, state.config.port));
    Json(json!({
        "resource": resource,
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read", "mcp:write", "mcp:destructive"],
        "resource_documentation": "https://github.com/PasanRamyanath/Terraform-MCP",
    }))
}

/// Build the full Axum Router (reusable for live server and in-process E2E tests).
pub fn build_http_router(state: Arc<AppState>, ct: CancellationToken) -> Router {
    let cfg = state.config.clone();

    let mut mcp_cfg = StreamableHttpServerConfig::default()
        .with_cancellation_token(ct.child_token())
        .with_legacy_session_mode(cfg.legacy_session_mode)
        .with_json_response(true)
        .disable_allowed_hosts();
    mcp_cfg.sse_keep_alive = Some(Duration::from_secs(20));

    let state_rw = state.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(TerraformMcpServer::new(state_rw.clone(), false)),
        LocalSessionManager::default().into(),
        mcp_cfg.clone(),
    );

    let state_ro = state.clone();
    let readonly_service = StreamableHttpService::new(
        move || Ok(TerraformMcpServer::new(state_ro.clone(), true)),
        LocalSessionManager::default().into(),
        mcp_cfg.clone(),
    );

    let state_ts = state.clone();
    let toolset_service = StreamableHttpService::new(
        move || Ok(TerraformMcpServer::new(state_ts.clone(), false)),
        LocalSessionManager::default().into(),
        mcp_cfg,
    );

    Router::new()
        .route("/", get(root_info))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(oauth_protected_resource),
        )
        .nest_service("/mcp", mcp_service)
        .nest_service("/readonly/mcp", readonly_service)
        .nest_service("/x/{toolset}/mcp", toolset_service)
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            cfg.clone(),
            request_context_middleware,
        ))
        .layer(build_cors(&cfg))
}

/// Start the Streamable HTTP server with graceful Ctrl-C / SIGTERM shutdown.
pub async fn serve_http(state: Arc<AppState>) -> Result<()> {
    let ct = CancellationToken::new();
    let addr: SocketAddr = format!("{}:{}", state.config.host, state.config.port).parse()?;
    let router = build_http_router(state, ct.clone());

    tracing::info!(%addr, "Starting Terraform MCP Streamable HTTP server");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            ct.cancel();
        })
        .await?;
    Ok(())
}
