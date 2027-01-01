use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{Map, Value, json};

use crate::auth::effective_working_dir;
use crate::cli_runner::{SavedPlanRecord, run_cli};
use crate::config::Toolset;
use crate::error::{AppResult, McpAppError};
use crate::guidance::{
    provider_best_practices, suggest_architecture, suggest_testing_strategy,
    terraform_best_practices,
};
use crate::hcl_analyzer::{
    analyze_hcl_code, analyze_module_health, analyze_performance, analyze_state_management,
    build_dependency_graph, generate_compliance_summary, generate_cost_report,
    generate_module_docs, inspect_local_project,
};
use crate::mcp::server::AppState;
use crate::plan_and_terragrunt::{
    analyze_plan_json, build_terragrunt_config, compute_blast_radius, diagnose_terragrunt_error,
    extract_module_interface, graph_to_mermaid, inspect_lockfile, validate_terragrunt_hcl,
};
use crate::sanitize::{redact_json_value, redact_secrets, validate_project_dir};

fn opt_str<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn opt_bool(args: &Map<String, Value>, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn opt_str_vec(args: &Map<String, Value>, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_dir(state: &AppState, args: &Map<String, Value>) -> AppResult<PathBuf> {
    let raw = opt_str(args, "directory")
        .map(PathBuf::from)
        .unwrap_or_else(|| effective_working_dir(&state.config));
    validate_project_dir(&raw)
}

fn read_all_tf_in_dir(dir: &Path) -> String {
    let mut combined = String::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension().and_then(|e| e.to_str()) == Some("tf")
                && let Ok(text) = std::fs::read_to_string(&p)
            {
                combined.push_str(&format!("\n# --- {} ---\n{}\n", p.display(), text));
            }
        }
    }
    combined
}

fn resolve_hcl_code(state: &AppState, args: &Map<String, Value>) -> AppResult<String> {
    if let Some(code) = opt_str(args, "code") {
        return Ok(code.to_string());
    }
    let dir = resolve_dir(state, args)?;
    let code = read_all_tf_in_dir(&dir);
    if code.trim().is_empty() {
        return Err(McpAppError::NotFound(format!(
            "No .tf files found in '{}'",
            dir.display()
        )));
    }
    Ok(code)
}

fn require_dangerous(state: &AppState, op: &str) -> AppResult<()> {
    if !state.config.allow_dangerous_ops {
        return Err(McpAppError::SafetyGate(format!(
            "Operation '{op}' is blocked. Set TFMCP_ALLOW_DANGEROUS_OPS=true to allow mutating local Terraform/Terragrunt CLI operations."
        )));
    }
    Ok(())
}

/// Dispatch Core meta, Local CLI, State, Schema, Terragrunt, HCL Analysis, Plan, Security, Cost & Guidance tools.
pub async fn dispatch_local_tool(
    state: &AppState,
    tool: &str,
    action: &str,
    args: &Map<String, Value>,
) -> Option<AppResult<Value>> {
    let res = match tool {
        // 1. Core meta
        "terraform_tools" => match action {
            "list_toolsets" => {
                let items: Vec<Value> = Toolset::ALL
                    .iter()
                    .map(|t| {
                        json!({
                            "name": t.as_str(),
                            "description": t.description(),
                            "active": state.is_toolset_active(*t),
                        })
                    })
                    .collect();
                Ok(json!({ "ok": true, "toolsets": items }))
            }
            "activate_group" => {
                let name = opt_str(args, "toolset").unwrap_or("");
                match Toolset::parse(name) {
                    Some(ts) => {
                        state.set_toolset_active(ts, true);
                        Ok(json!({ "ok": true, "activated": ts.as_str() }))
                    }
                    None => Err(McpAppError::InvalidParams(format!(
                        "Unknown toolset '{name}'"
                    ))),
                }
            }
            "deactivate_group" => {
                let name = opt_str(args, "toolset").unwrap_or("");
                match Toolset::parse(name) {
                    Some(Toolset::Core) => Err(McpAppError::InvalidParams(
                        "Cannot deactivate the 'core' toolset".to_string(),
                    )),
                    Some(ts) => {
                        state.set_toolset_active(ts, false);
                        Ok(json!({ "ok": true, "deactivated": ts.as_str() }))
                    }
                    None => Err(McpAppError::InvalidParams(format!(
                        "Unknown toolset '{name}'"
                    ))),
                }
            }
            "reset_groups" => {
                state.reset_toolsets();
                Ok(json!({ "ok": true, "message": "All 16 toolsets re-enabled" }))
            }
            "search_tools" => {
                let needle = opt_str(args, "query").unwrap_or("").to_ascii_lowercase();
                let matches: Vec<Value> = state
                    .catalog
                    .iter()
                    .filter(|t| {
                        needle.is_empty()
                            || t.name.to_ascii_lowercase().contains(&needle)
                            || t.description.to_ascii_lowercase().contains(&needle)
                            || t.toolset.as_str().contains(&needle)
                    })
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "title": t.title,
                            "toolset": t.toolset.as_str(),
                            "permission": t.min_permission.as_str(),
                            "description": t.description,
                        })
                    })
                    .collect();
                Ok(json!({ "ok": true, "count": matches.len(), "tools": matches }))
            }
            "server_status" => Ok(state.status_json()),
            "get_metrics" => Ok(state.metrics_json()),
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for terraform_tools"
            ))),
        },

        // 19. Local Terraform CLI Workflow
        "tf_local_workflow" => {
            let dir = match resolve_dir(state, args) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            let timeout = state.config.command_timeout_secs;
            match action {
                "version" => run_cli(
                    "terraform",
                    &["version".into(), "-json".into()],
                    &dir,
                    30,
                    &[],
                )
                .await
                .map(|o| json!(o)),
                "init" => {
                    let mut cli = vec!["init".into(), "-input=false".into()];
                    if opt_bool(args, "upgrade", false) {
                        cli.push("-upgrade".into());
                    }
                    run_cli("terraform", &cli, &dir, timeout, &[])
                        .await
                        .map(|o| json!(o))
                }
                "validate" => run_cli(
                    "terraform",
                    &["validate".into(), "-json".into()],
                    &dir,
                    timeout,
                    &[],
                )
                .await
                .map(|o| json!(o)),
                "fmt" => {
                    let mut cli = vec!["fmt".into()];
                    if opt_bool(args, "check", true) {
                        cli.push("-check".into());
                        cli.push("-diff".into());
                    }
                    if opt_bool(args, "recursive", true) {
                        cli.push("-recursive".into());
                    }
                    run_cli("terraform", &cli, &dir, timeout, &[])
                        .await
                        .map(|o| json!(o))
                }
                "providers" => run_cli("terraform", &["providers".into()], &dir, timeout, &[])
                    .await
                    .map(|o| json!(o)),
                "graph" => run_cli("terraform", &["graph".into()], &dir, timeout, &[])
                    .await
                    .map(|o| json!(o)),
                "output" => {
                    let out = match run_cli(
                        "terraform",
                        &["output".into(), "-json".into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    if let Ok(mut parsed) = serde_json::from_str::<Value>(&out.stdout) {
                        redact_json_value(&mut parsed);
                        Ok(json!({ "ok": out.success, "outputs": parsed, "stderr": out.stderr }))
                    } else {
                        Ok(json!(out))
                    }
                }
                "refresh" => {
                    if let Err(e) = require_dangerous(state, "terraform refresh") {
                        return Some(Err(e));
                    }
                    run_cli(
                        "terraform",
                        &[
                            "apply".into(),
                            "-refresh-only".into(),
                            "-input=false".into(),
                        ],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "apply" | "destroy" => {
                    if let Err(e) = require_dangerous(state, &format!("terraform {action}")) {
                        return Some(Err(e));
                    }
                    if action == "destroy" && !state.config.delete_enabled {
                        return Some(Err(McpAppError::SafetyGate(
                            "Local destroy is blocked. Set TFMCP_DELETE_ENABLED=true.".to_string(),
                        )));
                    }
                    let auto_approve = opt_bool(args, "auto_approve", false);
                    if auto_approve && !state.config.allow_auto_approve {
                        return Some(Err(McpAppError::SafetyGate(
                            "auto_approve is blocked. Set TFMCP_ALLOW_AUTO_APPROVE=true or use `tf_local_plan` saved-plan workflow.".to_string(),
                        )));
                    }
                    let mut cli = vec![action.to_string(), "-input=false".into()];
                    if auto_approve {
                        cli.push("-auto-approve".into());
                    }
                    for vf in opt_str_vec(args, "var_files") {
                        cli.push(format!("-var-file={vf}"));
                    }
                    for t in opt_str_vec(args, "targets") {
                        cli.push(format!("-target={t}"));
                    }
                    run_cli("terraform", &cli, &dir, timeout, &[])
                        .await
                        .map(|o| json!(o))
                }
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for tf_local_workflow"
                ))),
            }
        }

        // 20. Local Saved Plans
        "tf_local_plan" => match action {
            "list_plans" => Ok(json!({ "ok": true, "plans": state.saved_plans.list() })),
            "discard_plan" => {
                let pid = opt_str(args, "plan_id").unwrap_or("");
                state.saved_plans.discard(pid)
            }
            "show_plan" => {
                let pid = opt_str(args, "plan_id").unwrap_or("");
                match state.saved_plans.get(pid) {
                    Some(rec) => Ok(json!({
                        "ok": true,
                        "plan_id": rec.plan_id,
                        "directory": rec.directory.display().to_string(),
                        "status": rec.status,
                        "destroy": rec.destroy,
                        "has_changes": rec.has_changes,
                        "summary": rec.summary,
                        "analysis": rec.plan_json.as_deref().map(analyze_plan_json),
                    })),
                    None => Err(McpAppError::NotFound(format!(
                        "Saved plan '{pid}' not found"
                    ))),
                }
            }
            "create_plan" | "prepare_change" => {
                let dir = match resolve_dir(state, args) {
                    Ok(d) => d,
                    Err(e) => return Some(Err(e)),
                };
                let plan_id = format!("plan-{}", &uuid::Uuid::new_v4().to_string()[..8]);
                let plan_file = std::env::temp_dir().join(format!("tfmcp-{plan_id}.tfplan"));
                let destroy = opt_bool(args, "destroy", false);
                let refresh_only = opt_bool(args, "refresh_only", false);
                let mut cli = vec![
                    "plan".into(),
                    "-input=false".into(),
                    "-detailed-exitcode".into(),
                    format!("-out={}", plan_file.display()),
                ];
                if destroy {
                    cli.push("-destroy".into());
                }
                if refresh_only {
                    cli.push("-refresh-only".into());
                }
                for vf in opt_str_vec(args, "var_files") {
                    cli.push(format!("-var-file={vf}"));
                }
                for t in opt_str_vec(args, "targets") {
                    cli.push(format!("-target={t}"));
                }
                let out = match run_cli(
                    "terraform",
                    &cli,
                    &dir,
                    state.config.command_timeout_secs,
                    &[],
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let has_changes = out.exit_code == 2;
                let plan_json = if out.exit_code == 0 || out.exit_code == 2 {
                    run_cli(
                        "terraform",
                        &[
                            "show".into(),
                            "-json".into(),
                            plan_file.display().to_string(),
                        ],
                        &dir,
                        120,
                        &[],
                    )
                    .await
                    .ok()
                    .map(|s| s.stdout)
                } else {
                    None
                };
                let analysis = plan_json.as_deref().map(analyze_plan_json);
                let record = SavedPlanRecord {
                    plan_id: plan_id.clone(),
                    directory: dir,
                    plan_file,
                    destroy,
                    refresh_only,
                    has_changes,
                    status: if out.exit_code == 0 || out.exit_code == 2 {
                        "planned".to_string()
                    } else {
                        "failed".to_string()
                    },
                    created_at: Utc::now(),
                    summary: out.stdout.clone(),
                    plan_json,
                    apply_result: None,
                };
                if let Err(e) = state.saved_plans.insert(record) {
                    return Some(Err(e));
                }
                Ok(json!({
                    "ok": out.exit_code == 0 || out.exit_code == 2,
                    "plan_id": plan_id,
                    "has_changes": has_changes,
                    "exit_code": out.exit_code,
                    "analysis": analysis,
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                }))
            }
            "apply_saved_plan" => {
                if let Err(e) = require_dangerous(state, "apply_saved_plan") {
                    return Some(Err(e));
                }
                let pid = opt_str(args, "plan_id").unwrap_or("");
                let Some(rec) = state.saved_plans.get(pid) else {
                    return Some(Err(McpAppError::NotFound(format!(
                        "Saved plan '{pid}' not found"
                    ))));
                };
                if rec.destroy && !state.config.delete_enabled {
                    return Some(Err(McpAppError::SafetyGate(
                        "Applying a destroy plan requires TFMCP_DELETE_ENABLED=true".to_string(),
                    )));
                }
                let out = match run_cli(
                    "terraform",
                    &[
                        "apply".into(),
                        "-input=false".into(),
                        rec.plan_file.display().to_string(),
                    ],
                    &rec.directory,
                    state.config.command_timeout_secs,
                    &[],
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let val = json!(out);
                state.saved_plans.update_status(
                    pid,
                    if out.success {
                        "applied"
                    } else {
                        "apply_failed"
                    },
                    Some(val.clone()),
                );
                Ok(val)
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_local_plan"
            ))),
        },

        // 21. Local Terraform Workspaces
        "tf_local_workspace" => {
            let dir = match resolve_dir(state, args) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            let mut cli = vec!["workspace".into(), action.to_string()];
            if matches!(action, "select" | "new" | "delete") {
                if action == "delete" {
                    if let Err(e) = require_dangerous(state, "workspace delete") {
                        return Some(Err(e));
                    }
                    if !state.config.delete_enabled {
                        return Some(Err(McpAppError::SafetyGate(
                            "Workspace deletion requires TFMCP_DELETE_ENABLED=true".to_string(),
                        )));
                    }
                }
                let Some(name) = opt_str(args, "name") else {
                    return Some(Err(McpAppError::InvalidParams(
                        "Missing required 'name' parameter".to_string(),
                    )));
                };
                cli.push(name.to_string());
            }
            run_cli("terraform", &cli, &dir, 60, &[])
                .await
                .map(|o| json!(o))
        }

        // 22. Local State & Drift
        "tf_local_state" => {
            let dir = match resolve_dir(state, args) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            let timeout = state.config.command_timeout_secs;
            match action {
                "list" => run_cli(
                    "terraform",
                    &["state".into(), "list".into()],
                    &dir,
                    timeout,
                    &[],
                )
                .await
                .map(|o| json!(o)),
                "show" => {
                    let Some(addr) = opt_str(args, "address") else {
                        return Some(Err(McpAppError::InvalidParams("Missing 'address'".into())));
                    };
                    run_cli(
                        "terraform",
                        &["state".into(), "show".into(), addr.into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "pull" => {
                    let out = match run_cli(
                        "terraform",
                        &["state".into(), "pull".into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    if let Ok(mut parsed) = serde_json::from_str::<Value>(&out.stdout) {
                        redact_json_value(&mut parsed);
                        Ok(json!({ "ok": out.success, "state": parsed }))
                    } else {
                        Ok(json!(out))
                    }
                }
                "mv" => {
                    if let Err(e) = require_dangerous(state, "state mv") {
                        return Some(Err(e));
                    }
                    let (Some(src), Some(dst)) =
                        (opt_str(args, "address"), opt_str(args, "destination"))
                    else {
                        return Some(Err(McpAppError::InvalidParams(
                            "Missing 'address' or 'destination'".into(),
                        )));
                    };
                    run_cli(
                        "terraform",
                        &["state".into(), "mv".into(), src.into(), dst.into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "rm" => {
                    if let Err(e) = require_dangerous(state, "state rm") {
                        return Some(Err(e));
                    }
                    if !state.config.delete_enabled {
                        return Some(Err(McpAppError::SafetyGate(
                            "state rm requires TFMCP_DELETE_ENABLED=true".into(),
                        )));
                    }
                    let Some(addr) = opt_str(args, "address") else {
                        return Some(Err(McpAppError::InvalidParams("Missing 'address'".into())));
                    };
                    run_cli(
                        "terraform",
                        &["state".into(), "rm".into(), addr.into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "import" => {
                    if let Err(e) = require_dangerous(state, "import") {
                        return Some(Err(e));
                    }
                    let (Some(addr), Some(id)) =
                        (opt_str(args, "address"), opt_str(args, "import_id"))
                    else {
                        return Some(Err(McpAppError::InvalidParams(
                            "Missing 'address' or 'import_id'".into(),
                        )));
                    };
                    run_cli(
                        "terraform",
                        &[
                            "import".into(),
                            "-input=false".into(),
                            addr.into(),
                            id.into(),
                        ],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "taint" | "untaint" => {
                    if let Err(e) = require_dangerous(state, action) {
                        return Some(Err(e));
                    }
                    let Some(addr) = opt_str(args, "address") else {
                        return Some(Err(McpAppError::InvalidParams("Missing 'address'".into())));
                    };
                    run_cli(
                        "terraform",
                        &[action.into(), addr.into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "inspect_safety" => {
                    let code = read_all_tf_in_dir(&dir);
                    let has_local_state = dir.join("terraform.tfstate").exists();
                    let mut analysis = analyze_state_management(&code, 2, 2, "auto", false);
                    analysis["local_tfstate_present"] = json!(has_local_state);
                    Ok(analysis)
                }
                "detect_drift" => run_cli(
                    "terraform",
                    &[
                        "plan".into(),
                        "-refresh-only".into(),
                        "-detailed-exitcode".into(),
                        "-input=false".into(),
                    ],
                    &dir,
                    timeout,
                    &[],
                )
                .await
                .map(|o| {
                    json!({
                        "drift_detected": o.exit_code == 2,
                        "exit_code": o.exit_code,
                        "stdout": o.stdout,
                        "stderr": o.stderr,
                    })
                }),
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for tf_local_state"
                ))),
            }
        }

        // 23. Local Provider Schema & Lockfile
        "tf_local_schema" => {
            let dir = match resolve_dir(state, args) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            match action {
                "inspect_lockfile" => Ok(inspect_lockfile(&dir)),
                "providers_schema" => {
                    let out = match run_cli(
                        "terraform",
                        &["providers".into(), "schema".into(), "-json".into()],
                        &dir,
                        120,
                        &[],
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    if let Ok(val) = serde_json::from_str::<Value>(&out.stdout) {
                        if let Some(rt) = opt_str(args, "resource_type") {
                            let found = val
                                .pointer("/provider_schemas")
                                .and_then(Value::as_object)
                                .and_then(|providers| {
                                    providers.iter().find_map(|(pname, pval)| {
                                        pval.pointer(&format!("/resource_schemas/{rt}"))
                                            .map(|schema| json!({ "provider": pname, "resource_type": rt, "schema": schema }))
                                    })
                                });
                            Ok(found
                                .unwrap_or_else(|| json!({ "found": false, "resource_type": rt })))
                        } else {
                            let provider_names: Vec<String> = val
                                .pointer("/provider_schemas")
                                .and_then(Value::as_object)
                                .map(|m| m.keys().cloned().collect())
                                .unwrap_or_default();
                            Ok(json!({ "ok": true, "providers": provider_names }))
                        }
                    } else {
                        Ok(json!(out))
                    }
                }
                "check_arguments" => {
                    let rt = opt_str(args, "resource_type").unwrap_or("");
                    let check_args = opt_str_vec(args, "arguments");
                    let out = match run_cli(
                        "terraform",
                        &["providers".into(), "schema".into(), "-json".into()],
                        &dir,
                        120,
                        &[],
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    let val: Value = serde_json::from_str(&out.stdout).unwrap_or(Value::Null);
                    let attrs = val
                        .pointer("/provider_schemas")
                        .and_then(Value::as_object)
                        .and_then(|providers| {
                            providers.values().find_map(|pval| {
                                pval.pointer(&format!("/resource_schemas/{rt}/block/attributes"))
                                    .and_then(Value::as_object)
                            })
                        });
                    if let Some(attr_map) = attrs {
                        let valid: Vec<&String> = check_args
                            .iter()
                            .filter(|a| attr_map.contains_key(*a))
                            .collect();
                        let unknown: Vec<&String> = check_args
                            .iter()
                            .filter(|a| !attr_map.contains_key(*a))
                            .collect();
                        Ok(json!({ "resource_type": rt, "valid": valid, "unknown": unknown }))
                    } else {
                        Err(McpAppError::NotFound(format!(
                            "Resource schema '{rt}' not found in local provider schemas"
                        )))
                    }
                }
                "upgrade_impact" => {
                    let lock = inspect_lockfile(&dir);
                    let code = read_all_tf_in_dir(&dir);
                    let analysis = analyze_hcl_code(&code, "upgrade");
                    Ok(json!({
                        "target_provider": opt_str(args, "target_provider"),
                        "target_version": opt_str(args, "target_version"),
                        "lockfile": lock,
                        "resource_count": analysis.pointer("/inventory/resources").and_then(Value::as_array).map_or(0, Vec::len),
                        "checklist": [
                            "1. Compare current pinned version in `.terraform.lock.hcl` against target version changelog.",
                            "2. Run `terraform init -upgrade` in an isolated branch.",
                            "3. Run `terraform plan -out=upgrade.tfplan` and inspect with `hcl_plan_analyzer` for unexpected replacements."
                        ]
                    }))
                }
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for tf_local_schema"
                ))),
            }
        }

        // 24. Terragrunt CLI
        "terragrunt_cli" => {
            let dir = match resolve_dir(state, args) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            let timeout = state.config.command_timeout_secs;
            match action {
                "version" => run_cli("terragrunt", &["--version".into()], &dir, 30, &[])
                    .await
                    .map(|o| json!(o)),
                "init" | "validate" | "hclfmt" | "plan" | "output" => run_cli(
                    "terragrunt",
                    &[action.into(), "--non-interactive".into()],
                    &dir,
                    timeout,
                    &[],
                )
                .await
                .map(|o| json!(o)),
                "apply" | "destroy" => {
                    if let Err(e) = require_dangerous(state, &format!("terragrunt {action}")) {
                        return Some(Err(e));
                    }
                    if action == "destroy" && !state.config.delete_enabled {
                        return Some(Err(McpAppError::SafetyGate(
                            "terragrunt destroy requires TFMCP_DELETE_ENABLED=true".into(),
                        )));
                    }
                    let mut cli = vec![action.into(), "--non-interactive".into()];
                    if opt_bool(args, "auto_approve", false) {
                        if !state.config.allow_auto_approve {
                            return Some(Err(McpAppError::SafetyGate(
                                "auto_approve requires TFMCP_ALLOW_AUTO_APPROVE=true".into(),
                            )));
                        }
                        cli.push("-auto-approve".into());
                    }
                    run_cli("terragrunt", &cli, &dir, timeout, &[])
                        .await
                        .map(|o| json!(o))
                }
                "run_all" => {
                    let sub = opt_str(args, "subcommand").unwrap_or("plan");
                    if matches!(sub, "apply" | "destroy") {
                        if let Err(e) =
                            require_dangerous(state, &format!("terragrunt run --all {sub}"))
                        {
                            return Some(Err(e));
                        }
                        if sub == "destroy" && !state.config.delete_enabled {
                            return Some(Err(McpAppError::SafetyGate(
                                "run_all destroy requires TFMCP_DELETE_ENABLED=true".into(),
                            )));
                        }
                    }
                    let mut cli = vec![
                        "run".into(),
                        "--all".into(),
                        sub.into(),
                        "--non-interactive".into(),
                    ];
                    for inc in opt_str_vec(args, "include_dirs") {
                        cli.push(format!("--queue-include-dir={inc}"));
                    }
                    for exc in opt_str_vec(args, "exclude_dirs") {
                        cli.push(format!("--queue-exclude-dir={exc}"));
                    }
                    run_cli("terragrunt", &cli, &dir, timeout, &[])
                        .await
                        .map(|o| json!(o))
                }
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for terragrunt_cli"
                ))),
            }
        }

        // 25. Terragrunt Config, Validator, Docs & Diagnostics
        "terragrunt_config" => match action {
            "build_config" => {
                let tmpl = opt_str(args, "template").unwrap_or("remote_state");
                let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
                Ok(build_terragrunt_config(tmpl, &params))
            }
            "validate_config" => {
                let hcl = opt_str(args, "hcl").unwrap_or("");
                Ok(validate_terragrunt_hcl(hcl))
            }
            "diff_preview" => {
                let old = opt_str(args, "hcl").unwrap_or("");
                let new = opt_str(args, "proposed_hcl").unwrap_or("");
                let old_lines: Vec<&str> = old.lines().collect();
                let new_lines: Vec<&str> = new.lines().collect();
                let mut diff =
                    String::from("--- current/terragrunt.hcl\n+++ proposed/terragrunt.hcl\n");
                for l in &old_lines {
                    if !new_lines.contains(l) {
                        diff.push_str(&format!("-{l}\n"));
                    }
                }
                for l in &new_lines {
                    if !old_lines.contains(l) {
                        diff.push_str(&format!("+{l}\n"));
                    }
                }
                Ok(json!({ "unified_diff": diff, "validation": validate_terragrunt_hcl(new) }))
            }
            "diagnose_error" => {
                let err = opt_str(args, "error_text").unwrap_or("");
                Ok(diagnose_terragrunt_error(err))
            }
            "function_reference" => Ok(json!({
                "functions": [
                    {"name": "find_in_parent_folders(filename)", "desc": "Locate parent root.hcl file up the directory tree"},
                    {"name": "path_relative_to_include(name)", "desc": "Relative path from included root config for state keys"},
                    {"name": "read_terragrunt_config(path)", "desc": "Load locals/inputs from another .hcl file"},
                    {"name": "get_env(name, default)", "desc": "Read environment variable with fallback"},
                    {"name": "get_aws_account_id()", "desc": "Query active AWS STS account ID"}
                ]
            })),
            "cli_reference" => Ok(json!({
                "commands": [
                    {"cmd": "terragrunt run --all plan", "desc": "Run plan across all units in dependency order (1.0+)"},
                    {"cmd": "terragrunt hcl fmt", "desc": "Format terragrunt.hcl files"},
                    {"cmd": "terragrunt hcl validate", "desc": "Validate HCL syntax and config blocks"},
                    {"cmd": "terragrunt dag graph", "desc": "Print unit dependency DAG in DOT format"}
                ]
            })),
            "hcl_reference" => Ok(json!({
                "blocks": ["include", "terraform", "remote_state", "generate", "dependency", "dependencies", "inputs", "locals", "errors"]
            })),
            "search_docs" => {
                let q = opt_str(args, "query").unwrap_or("remote_state");
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
                state.opentofu.search_terragrunt_docs(q, limit).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for terragrunt_config"
            ))),
        },

        // 26. HCL Static Analysis
        "hcl_code_analysis" => match action {
            "analyze_code" => {
                let code = match resolve_hcl_code(state, args) {
                    Ok(c) => c,
                    Err(e) => return Some(Err(e)),
                };
                Ok(analyze_hcl_code(
                    &code,
                    opt_str(args, "focus_area").unwrap_or("general"),
                ))
            }
            "module_health" | "refactoring_suggestions" => {
                let code = match resolve_hcl_code(state, args) {
                    Ok(c) => c,
                    Err(e) => return Some(Err(e)),
                };
                Ok(analyze_module_health(&code))
            }
            "module_interface" => {
                let code = match resolve_hcl_code(state, args) {
                    Ok(c) => c,
                    Err(e) => return Some(Err(e)),
                };
                Ok(extract_module_interface(&code))
            }
            "inspect_project" => {
                let dir = match resolve_dir(state, args) {
                    Ok(d) => d,
                    Err(e) => return Some(Err(e)),
                };
                Ok(inspect_local_project(&dir))
            }
            "performance" => {
                let code = resolve_hcl_code(state, args).unwrap_or_default();
                Ok(analyze_performance(
                    &code,
                    args.get("state_size_mb").and_then(Value::as_f64),
                    args.get("workspace_count").and_then(Value::as_u64),
                    opt_bool(args, "provider_rate_limit_sensitive", false),
                ))
            }
            "state_management" => {
                let code = resolve_hcl_code(state, args).unwrap_or_default();
                Ok(analyze_state_management(
                    &code,
                    args.get("team_size").and_then(Value::as_u64).unwrap_or(2),
                    args.get("environment_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(3),
                    opt_str(args, "current_backend").unwrap_or("auto"),
                    opt_bool(args, "use_workspaces", false),
                ))
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for hcl_code_analysis"
            ))),
        },

        // 27. HCL Dependency Graph & Blast Radius
        "hcl_dependency_graph" => {
            let code = match resolve_hcl_code(state, args) {
                Ok(c) => c,
                Err(e) => return Some(Err(e)),
            };
            let graph = build_dependency_graph(&code);
            match action {
                "build_graph" => Ok(graph),
                "blast_radius" => {
                    let target = opt_str(args, "target_resource").unwrap_or("");
                    Ok(compute_blast_radius(&graph, target))
                }
                "mermaid_diagram" => Ok(json!({
                    "node_count": graph.get("node_count"),
                    "edge_count": graph.get("edge_count"),
                    "mermaid": graph_to_mermaid(&graph),
                })),
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for hcl_dependency_graph"
                ))),
            }
        }

        // 28. Plan Analyzer
        "hcl_plan_analyzer" => {
            let plan_str = opt_str(args, "plan_json").unwrap_or("");
            match action {
                "summarize_plan" | "risk_score" | "policy_check" | "suggest_rollback"
                | "pr_summary" => Ok(analyze_plan_json(plan_str)),
                "explain_change" => {
                    let addr = opt_str(args, "resource_address").unwrap_or("");
                    let mut parsed: Value = serde_json::from_str(plan_str)
                        .map_err(|e| McpAppError::InvalidParams(format!("Invalid plan_json: {e}")))
                        .unwrap_or(Value::Null);
                    redact_json_value(&mut parsed);
                    let found = parsed
                        .get("resource_changes")
                        .and_then(Value::as_array)
                        .and_then(|arr| {
                            arr.iter()
                                .find(|r| r.get("address").and_then(Value::as_str) == Some(addr))
                        })
                        .cloned();
                    Ok(json!({ "resource_address": addr, "change": found }))
                }
                "diff_plans" => {
                    let a = analyze_plan_json(plan_str);
                    let b = analyze_plan_json(opt_str(args, "plan_json_b").unwrap_or(""));
                    Ok(json!({
                        "plan_a": { "risk_score": a.get("risk_score"), "counts": a.get("counts") },
                        "plan_b": { "risk_score": b.get("risk_score"), "counts": b.get("counts") },
                    }))
                }
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for hcl_plan_analyzer"
                ))),
            }
        }

        // 29. HCL Codegen
        "hcl_codegen" => match action {
            "generate_import" => {
                let to = opt_str(args, "to_address").unwrap_or("aws_s3_bucket.imported");
                let id = opt_str(args, "resource_id").unwrap_or("example-id");
                Ok(json!({ "hcl": format!("import {{\n  to = {to}\n  id = \"{id}\"\n}}\n") }))
            }
            "generate_moved" => {
                let from = opt_str(args, "from_address").unwrap_or("aws_s3_bucket.old");
                let to = opt_str(args, "to_address").unwrap_or("aws_s3_bucket.new");
                Ok(json!({ "hcl": format!("moved {{\n  from = {from}\n  to   = {to}\n}}\n") }))
            }
            "generate_removed" => {
                let from = opt_str(args, "from_address").unwrap_or("aws_s3_bucket.legacy");
                Ok(json!({
                    "hcl": format!("removed {{\n  from = {from}\n  lifecycle {{\n    destroy = false\n  }}\n}}\n")
                }))
            }
            "generate_backend" => {
                let btype = opt_str(args, "backend_type").unwrap_or("s3");
                let bucket = opt_str(args, "bucket").unwrap_or("my-terraform-state");
                let region = opt_str(args, "region").unwrap_or("us-east-1");
                let hcl = match btype {
                    "gcs" => format!(
                        "terraform {{\n  backend \"gcs\" {{\n    bucket = \"{bucket}\"\n    prefix = \"terraform/state\"\n  }}\n}}\n"
                    ),
                    "azurerm" => format!(
                        "terraform {{\n  backend \"azurerm\" {{\n    storage_account_name = \"{bucket}\"\n    container_name       = \"tfstate\"\n    key                  = \"terraform.tfstate\"\n    use_azuread_auth     = true\n  }}\n}}\n"
                    ),
                    "remote" => format!(
                        "terraform {{\n  cloud {{\n    organization = \"{bucket}\"\n    workspaces {{\n      name = \"app-prod\"\n    }}\n  }}\n}}\n"
                    ),
                    _ => format!(
                        "terraform {{\n  backend \"s3\" {{\n    bucket       = \"{bucket}\"\n    key          = \"terraform.tfstate\"\n    region       = \"{region}\"\n    encrypt      = true\n    use_lockfile = true\n  }}\n}}\n"
                    ),
                };
                Ok(json!({ "backend_type": btype, "hcl": hcl }))
            }
            "aztfexport_command" => {
                let rg = opt_str(args, "resource_group").unwrap_or("my-rg");
                Ok(json!({
                    "command": format!("aztfexport resource-group --non-interactive --hcl-only \"{rg}\""),
                    "note": "Review generated HCL before committing or applying."
                }))
            }
            "conftest_command" => {
                let pdir = opt_str(args, "policy_dir").unwrap_or("policy/");
                let pfile = opt_str(args, "plan_file").unwrap_or("tfplan.json");
                Ok(json!({ "command": format!("conftest test --policy \"{pdir}\" \"{pfile}\"") }))
            }
            "generate_module_docs" => {
                let code = match resolve_hcl_code(state, args) {
                    Ok(c) => c,
                    Err(e) => return Some(Err(e)),
                };
                Ok(generate_module_docs(
                    &code,
                    opt_str(args, "module_name").unwrap_or("Terraform Module"),
                    opt_bool(args, "include_usage", true),
                    opt_bool(args, "include_tables", true),
                ))
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for hcl_codegen"
            ))),
        },

        // 30. Security Scanners
        "tf_security_scan" => {
            let dir = match resolve_dir(state, args) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            let timeout = state.config.command_timeout_secs;
            match action {
                "builtin_scan" => {
                    let code = read_all_tf_in_dir(&dir);
                    Ok(analyze_hcl_code(&code, "security"))
                }
                "tflint" => run_cli("tflint", &["--format=json".into()], &dir, timeout, &[])
                    .await
                    .map(|o| json!(o)),
                "checkov" => {
                    let fw = opt_str(args, "framework").unwrap_or("terraform");
                    run_cli(
                        "checkov",
                        &[
                            "-d".into(),
                            ".".into(),
                            "--framework".into(),
                            fw.into(),
                            "-o".into(),
                            "json".into(),
                        ],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "trivy" => {
                    let sev = opt_str(args, "severity").unwrap_or("MEDIUM,HIGH,CRITICAL");
                    run_cli(
                        "trivy",
                        &[
                            "config".into(),
                            ".".into(),
                            "--severity".into(),
                            sev.into(),
                            "--format".into(),
                            "json".into(),
                        ],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                "kics" => run_cli(
                    "kics",
                    &[
                        "scan".into(),
                        "-p".into(),
                        ".".into(),
                        "--no-progress".into(),
                    ],
                    &dir,
                    timeout,
                    &[],
                )
                .await
                .map(|o| json!(o)),
                "conftest" => {
                    let pdir = opt_str(args, "policy_dir").unwrap_or("policy");
                    let target = opt_str(args, "plan_json_path").unwrap_or("tfplan.json");
                    run_cli(
                        "conftest",
                        &["test".into(), "--policy".into(), pdir.into(), target.into()],
                        &dir,
                        timeout,
                        &[],
                    )
                    .await
                    .map(|o| json!(o))
                }
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for tf_security_scan"
                ))),
            }
        }

        // 31. Security Compliance & Secret Audit
        "tf_security_compliance" => match action {
            "compliance_summary" => Ok(generate_compliance_summary(
                opt_str(args, "checkov_output"),
                opt_str(args, "trivy_output"),
                opt_str(args, "kics_output"),
                opt_str(args, "framework").unwrap_or("CIS"),
            )),
            "hardening_checklist" => Ok(terraform_best_practices(Some("security"))),
            "secret_scan" => {
                let raw = opt_str(args, "content").unwrap_or("");
                let redacted = redact_secrets(raw);
                Ok(json!({
                    "secrets_detected": redacted != raw,
                    "redacted_preview": redacted,
                }))
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_security_compliance"
            ))),
        },

        // 32. Cost Estimation
        "tf_cost_estimate" => match action {
            "cost_report" => Ok(generate_cost_report(
                opt_str(args, "infracost_json").unwrap_or("{}"),
                opt_bool(args, "include_optimizations", true),
            )),
            "infracost_breakdown" | "infracost_diff" => {
                let dir = match resolve_dir(state, args) {
                    Ok(d) => d,
                    Err(e) => return Some(Err(e)),
                };
                let mut cli = vec![
                    if action == "infracost_diff" {
                        "diff"
                    } else {
                        "breakdown"
                    }
                    .into(),
                    "--path".into(),
                    ".".into(),
                    "--format".into(),
                    "json".into(),
                ];
                if let Some(base) = opt_str(args, "compare_to") {
                    cli.push("--compare-to".into());
                    cli.push(base.into());
                }
                let mut env_pairs: Vec<(&str, &str)> = Vec::new();
                if let Some(ref key) = state.config.infracost_api_key {
                    env_pairs.push(("INFRACOST_API_KEY", key.as_str()));
                }
                run_cli(
                    "infracost",
                    &cli,
                    &dir,
                    state.config.command_timeout_secs,
                    &env_pairs,
                )
                .await
                .map(|o| json!(o))
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_cost_estimate"
            ))),
        },

        // 33. Best Practices
        "tf_best_practices" => match action {
            "provider" => Ok(provider_best_practices(
                opt_str(args, "provider").unwrap_or("aws"),
                opt_str(args, "topic"),
            )),
            "opentofu" => Ok(json!({
                "source": "OpenTofu Best Practices",
                "recommendations": [
                    "Enable native client-side state encryption (`encryption {}` block in OpenTofu 1.7+).",
                    "Use `api.opentofu.org` registry mirrors and commit `.terraform.lock.hcl`.",
                    "Use ephemeral variables and early variable evaluation in module `source` and `backend` blocks."
                ]
            })),
            "terragrunt" => Ok(json!({
                "source": "Terragrunt 1.0+ Best Practices",
                "recommendations": [
                    "Use labeled `include \"root\" { path = find_in_parent_folders(\"root.hcl\") }`.",
                    "Use `terragrunt run --all` instead of deprecated `run-all`.",
                    "Always supply `mock_outputs` on `dependency` blocks for clean PR `plan` and `validate` runs."
                ]
            })),
            "security" => Ok(terraform_best_practices(Some("security"))),
            _ => Ok(terraform_best_practices(opt_str(args, "topic"))),
        },

        // 34. Architecture & Testing
        "tf_architecture_testing" => match action {
            "suggest_architecture" => Ok(suggest_architecture(
                opt_str(args, "workload_type").unwrap_or("microservices"),
                &opt_str_vec(args, "environments"),
                opt_bool(args, "multi_region", false),
                opt_str(args, "compliance_profile").unwrap_or("standard"),
                args.get("team_size").and_then(Value::as_u64).unwrap_or(5),
                opt_bool(args, "include_layout", true),
            )),
            "suggest_testing_strategy" => Ok(suggest_testing_strategy(
                opt_str(args, "criticality").unwrap_or("high"),
                opt_str(args, "change_frequency").unwrap_or("daily"),
                opt_str(args, "ci_system").unwrap_or("github-actions"),
                opt_bool(args, "include_pipeline", true),
            )),
            "ci_pipeline_template" => {
                let ci = opt_str(args, "ci_system").unwrap_or("github-actions");
                Ok(json!({
                    "ci_system": ci,
                    "stages": ["fmt", "validate", "tflint", "trivy", "infracost", "terraform test", "plan", "apply"],
                    "snippet": "terraform fmt -check -recursive && terraform validate && tflint && trivy config . && terraform test"
                }))
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_architecture_testing"
            ))),
        },

        _ => return None,
    };

    Some(res)
}
