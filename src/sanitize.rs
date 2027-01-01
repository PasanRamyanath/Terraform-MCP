use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::error::{AppResult, McpAppError};

static AWS_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(AKIA|ASIA)[0-9A-Z]{16}").expect("valid regex"));
static GITHUB_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b").expect("valid regex")
});
static PEM_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("valid regex")
});
static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        .expect("valid regex")
});
static SECRET_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(password|passwd|secret|token|api_key|private_key|access_key|client_secret|connection_string)\s*[:=]\s*["']?([^\s"',}]+)["']?"#,
    )
    .expect("valid regex")
});
static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*").expect("valid regex"));

/// Multi-layer redaction of likely secrets, tokens, keys, and credentials before returning to LLMs.
pub fn redact_secrets(input: &str) -> String {
    let s = PEM_KEY_RE.replace_all(input, "[REDACTED_PRIVATE_KEY]");
    let s = AWS_KEY_RE.replace_all(&s, "[REDACTED_AWS_KEY]");
    let s = GITHUB_TOKEN_RE.replace_all(&s, "[REDACTED_GITHUB_TOKEN]");
    let s = JWT_RE.replace_all(&s, "[REDACTED_JWT]");
    let s = BEARER_RE.replace_all(&s, "Bearer [REDACTED]");
    SECRET_ASSIGN_RE
        .replace_all(&s, "$1=[REDACTED]")
        .into_owned()
}

/// Recursively redact sensitive fields from JSON objects (e.g., Terraform outputs / state / plans).
pub fn redact_json_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            let is_marked_sensitive = map
                .get("sensitive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if is_marked_sensitive && map.contains_key("value") {
                map.insert(
                    "value".to_string(),
                    Value::String("[REDACTED_SENSITIVE]".to_string()),
                );
            }
            // Redact attributes marked in Terraform state/plan `sensitive_values`
            let sensitive_keys: Vec<String> = map
                .get("sensitive_values")
                .and_then(Value::as_object)
                .map(|sv| {
                    sv.iter()
                        .filter_map(|(k, v)| {
                            if v.as_bool() == Some(true) {
                                Some(k.clone())
                            } else {
                                None
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();

            for key in &sensitive_keys {
                if let Some(attrs) = map.get_mut("attributes").and_then(Value::as_object_mut)
                    && attrs.contains_key(key)
                {
                    attrs.insert(
                        key.clone(),
                        Value::String("[REDACTED_SENSITIVE]".to_string()),
                    );
                }
                if let Some(vals) = map.get_mut("values").and_then(Value::as_object_mut)
                    && vals.contains_key(key)
                {
                    vals.insert(
                        key.clone(),
                        Value::String("[REDACTED_SENSITIVE]".to_string()),
                    );
                }
            }

            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if lower.contains("token")
                    || lower.contains("secret")
                    || lower.contains("password")
                    || lower.contains("passwd")
                    || lower.contains("private_key")
                    || lower.contains("connection_string")
                    || lower.contains("kubeconfig")
                    || lower == "key_material"
                {
                    if matches!(v, Value::String(s) if !s.is_empty()) {
                        *v = Value::String("[REDACTED]".to_string());
                    }
                } else {
                    redact_json_value(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        Value::String(s)
            if s.contains("AKIA")
                || s.contains("ASIA")
                || s.contains("Bearer ")
                || s.contains("PRIVATE KEY")
                || s.contains("ghp_")
                || s.contains("eyJ") =>
        {
            *s = redact_secrets(s);
        }
        _ => {}
    }
}

/// Validate that a directory path does not escape via traversal or target sensitive system paths.
pub fn validate_project_dir(path: &Path) -> AppResult<PathBuf> {
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(McpAppError::InvalidParams(
                "Path traversal ('..') is not allowed in directory paths".to_string(),
            ));
        }
    }
    let resolved = if path.exists() {
        path.canonicalize()
            .map_err(|e| McpAppError::InvalidParams(format!("Invalid directory path: {e}")))?
    } else {
        return Err(McpAppError::NotFound(format!(
            "Directory does not exist: {}",
            path.display()
        )));
    };
    if !resolved.is_dir() {
        return Err(McpAppError::InvalidParams(format!(
            "Path is not a directory: {}",
            resolved.display()
        )));
    }
    let blocked_prefixes = ["/etc", "/root", "/proc", "/sys", "/dev"];
    let path_str = resolved.to_string_lossy();
    for prefix in blocked_prefixes {
        if path_str == prefix || path_str.starts_with(&format!("{prefix}/")) {
            return Err(McpAppError::PermissionDenied(format!(
                "Access to system path '{path_str}' is blocked"
            )));
        }
    }
    Ok(resolved)
}

/// Truncate long text payloads safely to prevent context window blowups.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n... [truncated {} bytes]",
        &s[..end],
        s.len().saturating_sub(end)
    )
}
