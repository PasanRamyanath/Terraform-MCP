use std::collections::HashSet;
use std::path::PathBuf;

use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::config::{AppConfig, PermissionMode, Toolset};

/// Per-request effective permission, toolset scope, and optional TFE/workspace overrides.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub permission_mode: PermissionMode,
    pub toolset_filter: Option<HashSet<Toolset>>,
    pub client_id: String,
    pub tfe_token_override: Option<String>,
    pub working_dir_override: Option<PathBuf>,
    pub org_override: Option<String>,
    pub request_id: String,
}

impl RequestContext {
    pub fn from_config(cfg: &AppConfig) -> Self {
        Self {
            permission_mode: cfg.permission_mode,
            toolset_filter: None,
            client_id: "default".to_string(),
            tfe_token_override: None,
            working_dir_override: None,
            org_override: None,
            request_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn readonly(_cfg: &AppConfig) -> Self {
        Self {
            permission_mode: PermissionMode::Read,
            toolset_filter: None,
            client_id: "readonly".to_string(),
            tfe_token_override: None,
            working_dir_override: None,
            org_override: None,
            request_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn for_toolset(cfg: &AppConfig, toolset: Toolset) -> Self {
        let mut set = HashSet::new();
        set.insert(Toolset::Core);
        set.insert(toolset);
        Self {
            permission_mode: cfg.permission_mode,
            toolset_filter: Some(set),
            client_id: format!("toolset:{}", toolset.as_str()),
            tfe_token_override: None,
            working_dir_override: None,
            org_override: None,
            request_id: uuid::Uuid::new_v4().to_string(),
        }
    }
}

tokio::task_local! {
    /// Task-local request context scoped around every MCP tool invocation.
    pub static CURRENT_REQUEST_CTX: RequestContext;
}

/// Resolve effective HCP Terraform / TFE token (per-request passthrough header or server config).
pub fn effective_tfe_token(cfg: &AppConfig) -> Option<String> {
    CURRENT_REQUEST_CTX
        .try_with(|ctx| ctx.tfe_token_override.clone())
        .ok()
        .flatten()
        .or_else(|| cfg.tfe_token.clone())
}

/// Resolve effective working directory (per-request header or server config).
pub fn effective_working_dir(cfg: &AppConfig) -> PathBuf {
    CURRENT_REQUEST_CTX
        .try_with(|ctx| ctx.working_dir_override.clone())
        .ok()
        .flatten()
        .unwrap_or_else(|| cfg.terraform_dir.clone())
}

/// Resolve effective default organization (per-request header or server config).
pub fn effective_default_org(cfg: &AppConfig) -> Option<String> {
    CURRENT_REQUEST_CTX
        .try_with(|ctx| ctx.org_override.clone())
        .ok()
        .flatten()
        .or_else(|| cfg.default_organization.clone())
}

/// Resolve current correlation request ID.
pub fn current_request_id() -> String {
    CURRENT_REQUEST_CTX
        .try_with(|ctx| ctx.request_id.clone())
        .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
}

/// Resolve effective permission mode for the current request.
pub fn current_permission_mode(cfg: &AppConfig) -> PermissionMode {
    CURRENT_REQUEST_CTX
        .try_with(|ctx| ctx.permission_mode)
        .unwrap_or(cfg.permission_mode)
}

/// Resolve effective toolset filter for the current request.
pub fn current_toolset_filter() -> Option<HashSet<Toolset>> {
    CURRENT_REQUEST_CTX
        .try_with(|ctx| ctx.toolset_filter.clone())
        .ok()
        .flatten()
}

/// Constant-time SHA-256 comparison preventing timing side-channel attacks on bearer tokens.
pub fn constant_time_secret_eq(provided: &str, expected: &str) -> bool {
    let hash_a = Sha256::digest(provided.as_bytes());
    let hash_b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (a, b) in hash_a.iter().zip(hash_b.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Extract bearer token from `Authorization: Bearer <token>` or `x-mcp-auth: <token>`.
pub fn extract_auth_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION)
        && let Ok(val) = auth.to_str()
    {
        let trimmed = val.trim();
        if trimmed.len() > 7
            && trimmed
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
        {
            let token = trimmed[7..].trim();
            if !token.is_empty() {
                return Some(token);
            }
        }
    }
    if let Some(custom) = headers.get("x-mcp-auth")
        && let Ok(val) = custom.to_str()
    {
        let token = val.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

/// Extract optional per-request TFE token passthrough from `x-tfe-token` or `tfe_token` header.
pub fn extract_tfe_token_header(headers: &HeaderMap) -> Option<String> {
    for name in ["x-tfe-token", "tfe_token"] {
        if let Some(val) = headers.get(name)
            && let Ok(s) = val.to_str()
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .split(':')
        .next()
        .unwrap_or(host)
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    matches!(bare.as_str(), "localhost" | "127.0.0.1" | "::1" | "0.0.0.0")
}

/// Axum middleware enforcing DNS-rebinding guard, `MCP_AUTH_SECRET`, SSRF `TFE_ADDRESS` header
/// protection, RFC 9728 `WWW-Authenticate` on 401, and scoping `CURRENT_REQUEST_CTX`.
pub async fn request_context_middleware(
    axum::extract::State(cfg): axum::extract::State<AppConfig>,
    req: Request,
    next: Next,
) -> Response {
    // 1. DNS-rebinding guard when running locally with no auth secret & no public base URL
    if cfg.auth_secret.is_none()
        && cfg.public_base_url.is_none()
        && !cfg.allowed_hosts.iter().any(|h| h == "*")
        && let Some(host) = header_str(req.headers(), "host")
    {
        let host_ok = is_loopback_host(&host)
            || cfg
                .allowed_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&host));
        if !host_ok {
            return (
                StatusCode::FORBIDDEN,
                axum::Json(json!({
                    "ok": false,
                    "error": {
                        "code": "FORBIDDEN",
                        "message": format!("Host '{host}' is not allowed (DNS rebinding protection)")
                    }
                })),
            )
                .into_response();
        }
    }

    // 2. Reject client attempts to override TFE_ADDRESS (SSRF / token exfiltration guard)
    if req.headers().contains_key("tfe_address") || req.headers().contains_key("x-tfe-address") {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "ok": false,
                "error": {
                    "code": "FORBIDDEN",
                    "message": "TFE_ADDRESS cannot be overridden by client headers"
                }
            })),
        )
            .into_response();
    }

    // 3. Reject tokens in query parameters
    if let Some(q) = req.uri().query() {
        let lower = q.to_ascii_lowercase();
        if lower.contains("tfe_token=") || lower.contains("access_token=") {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "ok": false,
                    "error": {
                        "code": "BAD_REQUEST",
                        "message": "Tokens must not be passed in query parameters"
                    }
                })),
            )
                .into_response();
        }
    }

    // 4. Bearer / x-mcp-auth enforcement on protected MCP paths
    let path = req.uri().path().to_string();
    let is_public_path = matches!(
        path.as_str(),
        "/" | "/health" | "/ready" | "/metrics" | "/.well-known/oauth-protected-resource"
    ) || path.starts_with("/.well-known/oauth-protected-resource/");

    if !is_public_path
        && let Some(ref expected) = cfg.auth_secret
        && req.method() != axum::http::Method::OPTIONS
    {
        match extract_auth_token(req.headers()) {
            Some(provided) if constant_time_secret_eq(provided, expected) => {}
            _ => {
                let meta_url = match cfg.public_base_url.as_deref() {
                    Some(base) => format!(
                        "{}/.well-known/oauth-protected-resource",
                        base.trim_end_matches('/')
                    ),
                    None => "/.well-known/oauth-protected-resource".to_string(),
                };
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(json!({
                        "ok": false,
                        "error": {
                            "code": "UNAUTHORIZED",
                            "message": "Missing or invalid Bearer token / x-mcp-auth header",
                            "hint": "Provide Authorization: Bearer <MCP_AUTH_SECRET> or x-mcp-auth header."
                        }
                    })),
                )
                    .into_response();
                if let Ok(hv) =
                    HeaderValue::from_str(&format!("Bearer resource_metadata=\"{meta_url}\""))
                {
                    resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
                }
                return resp;
            }
        }
    }

    // 5. Build per-request context from path + headers
    let mut ctx = RequestContext::from_config(&cfg);
    if path.starts_with("/readonly/")
        || header_str(req.headers(), "x-mcp-readonly")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        ctx.permission_mode = PermissionMode::Read;
        ctx.client_id = "readonly".to_string();
    }

    if let Some(rest) = path.strip_prefix("/x/")
        && let Some(slug) = rest.split('/').next()
    {
        let mut set = HashSet::new();
        set.insert(Toolset::Core);
        for part in slug.split(',') {
            if let Some(ts) = Toolset::parse(part) {
                set.insert(ts);
            }
        }
        ctx.toolset_filter = Some(set);
        ctx.client_id = format!("toolset:{slug}");
    } else if let Some(ts_hdr) = header_str(req.headers(), "x-mcp-toolsets") {
        let mut set = HashSet::new();
        set.insert(Toolset::Core);
        for part in ts_hdr.split(',') {
            if let Some(ts) = Toolset::parse(part) {
                set.insert(ts);
            }
        }
        if set.len() > 1 {
            ctx.toolset_filter = Some(set);
        }
    }

    ctx.tfe_token_override = extract_tfe_token_header(req.headers());
    if let Some(dir) = header_str(req.headers(), "x-tf-working-dir") {
        ctx.working_dir_override = Some(PathBuf::from(dir));
    }
    if let Some(org) = header_str(req.headers(), "x-tf-org") {
        ctx.org_override = Some(org);
    }

    let request_id = ctx.request_id.clone();
    let mut resp = CURRENT_REQUEST_CTX.scope(ctx, next.run(req)).await;
    if let Ok(hv) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("x-request-id", hv);
    }
    resp
}
