use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::process::Command;

use crate::error::{AppResult, McpAppError};
use crate::sanitize::{redact_secrets, truncate_utf8};

pub const MAX_RETAINED_PLANS: usize = 64;
const MAX_CLI_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedPlanRecord {
    pub plan_id: String,
    pub directory: PathBuf,
    pub plan_file: PathBuf,
    pub destroy: bool,
    pub refresh_only: bool,
    pub has_changes: bool,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub summary: String,
    pub plan_json: Option<String>,
    pub apply_result: Option<Value>,
}

/// Manages up to 64 saved Terraform binary plans for safe plan-then-apply/destroy workflows.
#[derive(Default)]
pub struct SavedPlanStore {
    plans: DashMap<String, SavedPlanRecord>,
}

impl SavedPlanStore {
    pub fn insert(&self, record: SavedPlanRecord) -> AppResult<()> {
        if self.plans.len() >= MAX_RETAINED_PLANS {
            return Err(McpAppError::Conflict(format!(
                "Maximum retained saved plan capacity ({MAX_RETAINED_PLANS}) reached. Discard an old plan with `tf_local_plan(action='discard_plan')`."
            )));
        }
        self.plans.insert(record.plan_id.clone(), record);
        Ok(())
    }

    pub fn get(&self, plan_id: &str) -> Option<SavedPlanRecord> {
        self.plans.get(plan_id).map(|r| r.value().clone())
    }

    pub fn update_status(&self, plan_id: &str, status: &str, apply_result: Option<Value>) {
        if let Some(mut entry) = self.plans.get_mut(plan_id) {
            entry.status = status.to_string();
            entry.apply_result = apply_result;
        }
    }

    pub fn list(&self) -> Vec<Value> {
        self.plans
            .iter()
            .map(|r| {
                let p = r.value();
                json!({
                    "plan_id": p.plan_id,
                    "directory": p.directory.display().to_string(),
                    "destroy": p.destroy,
                    "refresh_only": p.refresh_only,
                    "has_changes": p.has_changes,
                    "status": p.status,
                    "created_at": p.created_at,
                })
            })
            .collect()
    }

    pub fn discard(&self, plan_id: &str) -> AppResult<Value> {
        let Some((_, rec)) = self.plans.remove(plan_id) else {
            return Err(McpAppError::NotFound(format!(
                "Saved plan '{plan_id}' not found"
            )));
        };
        let _ = std::fs::remove_file(&rec.plan_file);
        Ok(json!({
            "ok": true,
            "discarded_plan_id": plan_id,
            "remaining_plans": self.plans.len(),
        }))
    }

    pub fn count(&self) -> usize {
        self.plans.len()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CliOutput {
    pub binary: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run an external IaC CLI (`terraform`, `terragrunt`, `tflint`, `checkov`, `trivy`, `kics`, `infracost`)
/// with non-interactive environment, timeout guard, secret redaction, and graceful missing-binary guidance.
pub async fn run_cli(
    binary: &str,
    args: &[String],
    cwd: &Path,
    timeout_secs: u64,
    extra_env: &[(&str, &str)],
) -> AppResult<CliOutput> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("TF_IN_AUTOMATION", "1")
        .env("TF_INPUT", "0")
        .env("NO_COLOR", "1");

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            McpAppError::NotFound(format!(
                "CLI binary '{binary}' was not found on PATH. Install '{binary}' to run local CLI operations, or use the pure-Rust HCL analysis & Registry/Cloud tools."
            ))
        } else {
            McpAppError::CommandFailed(format!("Failed to spawn '{binary}': {e}"))
        }
    })?;

    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| McpAppError::Timeout(timeout_secs))?
        .map_err(|e| McpAppError::CommandFailed(format!("Failed waiting for '{binary}': {e}")))?;

    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = truncate_utf8(
        &redact_secrets(&String::from_utf8_lossy(&output.stdout)),
        MAX_CLI_OUTPUT_BYTES,
    );
    let stderr = truncate_utf8(
        &redact_secrets(&String::from_utf8_lossy(&output.stderr)),
        MAX_CLI_OUTPUT_BYTES,
    );

    Ok(CliOutput {
        binary: binary.to_string(),
        args: args.to_vec(),
        exit_code,
        success: output.status.success(),
        stdout,
        stderr,
    })
}
