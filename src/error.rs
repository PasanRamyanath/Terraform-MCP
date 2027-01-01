use serde_json::{Value, json};
use thiserror::Error;

/// Unified application error type mapped to structured MCP tool error envelopes.
#[derive(Debug, Error)]
pub enum McpAppError {
    #[error("Invalid parameters: {0}")]
    InvalidParams(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Rate limited: {0}")]
    RateLimited(String),

    #[error("Upstream unavailable: {0}")]
    Unavailable(String),

    #[error("Safety gate blocked: {0}")]
    SafetyGate(String),

    #[error("Command execution failed: {0}")]
    CommandFailed(String),

    #[error("Tool execution timed out after {0}s")]
    Timeout(u64),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl McpAppError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidParams(_) => "invalid_params",
            Self::NotFound(_) => "not_found",
            Self::Unauthorized(_) => "unauthorized",
            Self::PermissionDenied(_) => "permission_denied",
            Self::Conflict(_) => "conflict",
            Self::RateLimited(_) => "rate_limited",
            Self::Unavailable(_) => "unavailable",
            Self::SafetyGate(_) => "safety_gate_blocked",
            Self::CommandFailed(_) => "command_failed",
            Self::Timeout(_) => "timeout",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn http_status(&self) -> Option<u16> {
        match self {
            Self::InvalidParams(_) => Some(400),
            Self::Unauthorized(_) => Some(401),
            Self::PermissionDenied(_) | Self::SafetyGate(_) => Some(403),
            Self::NotFound(_) => Some(404),
            Self::Conflict(_) => Some(409),
            Self::RateLimited(_) => Some(429),
            Self::Unavailable(_) => Some(503),
            Self::Timeout(_) => Some(504),
            Self::CommandFailed(_) | Self::Internal(_) => None,
        }
    }

    pub fn to_json_envelope(&self) -> Value {
        let mut meta = serde_json::Map::new();
        meta.insert("error_code".to_string(), json!(self.error_code()));
        if let Some(status) = self.http_status() {
            meta.insert("http_status".to_string(), json!(status));
        }
        json!({
            "ok": false,
            "error": {
                "code": self.error_code(),
                "message": self.to_string(),
            },
            "_meta": Value::Object(meta),
        })
    }

    pub fn from_http_status(status: u16, context: &str, body: &str) -> Self {
        let snippet: String = body.chars().take(500).collect();
        match status {
            401 => Self::Unauthorized(format!("{context}: {snippet}")),
            403 => Self::PermissionDenied(format!("{context}: {snippet}")),
            404 => Self::NotFound(format!("{context}: {snippet}")),
            409 => Self::Conflict(format!("{context}: {snippet}")),
            429 => Self::RateLimited(format!("{context}: {snippet}")),
            500..=599 => Self::Unavailable(format!("{context} (HTTP {status}): {snippet}")),
            _ => Self::Internal(format!("{context} (HTTP {status}): {snippet}")),
        }
    }
}

pub type AppResult<T> = Result<T, McpAppError>;
