use serde_json::{Map, Value, json};

use crate::auth::effective_default_org;
use crate::error::{AppResult, McpAppError};
use crate::mcp::server::AppState;

fn req_str<'a>(args: &'a Map<String, Value>, key: &str) -> AppResult<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpAppError::InvalidParams(format!("Missing required string parameter '{key}'"))
        })
}

fn opt_str<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn opt_bool(args: &Map<String, Value>, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn opt_usize(args: &Map<String, Value>, key: &str, default: usize) -> usize {
    args.get(key)
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(default)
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

fn resolve_org(state: &AppState, args: &Map<String, Value>) -> AppResult<String> {
    if let Some(o) = opt_str(args, "organization") {
        return Ok(o.to_string());
    }
    effective_default_org(&state.config).ok_or_else(|| {
        McpAppError::InvalidParams(
            "Missing required 'organization' parameter (and TF_CLOUD_ORGANIZATION / X-TF-Org is not set)".to_string(),
        )
    })
}

/// Dispatch all Registry, OpenTofu, Cloud Docs, and HCP Terraform / TFE tools (#2–#18).
pub async fn dispatch_cloud_tool(
    state: &AppState,
    tool: &str,
    action: &str,
    args: &Map<String, Value>,
) -> Option<AppResult<Value>> {
    let res = match tool {
        "tf_registry_providers" => match action {
            "get_latest_version" => {
                let ns = match req_str(args, "namespace") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.registry.get_latest_provider_version(ns, name).await
            }
            "get_details" => {
                let ns = match req_str(args, "namespace") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .registry
                    .get_provider_details(ns, name, opt_str(args, "version"))
                    .await
            }
            "search_docs" => {
                let ns = match req_str(args, "namespace") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let slug = opt_str(args, "service_slug").unwrap_or("");
                state
                    .registry
                    .search_provider_docs(
                        ns,
                        name,
                        slug,
                        opt_str(args, "category"),
                        opt_str(args, "version"),
                    )
                    .await
            }
            "get_doc" => {
                let id = match req_str(args, "doc_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.registry.get_provider_doc_by_id(id).await
            }
            "get_capabilities" => {
                let ns = match req_str(args, "namespace") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .registry
                    .get_provider_capabilities(ns, name, opt_str(args, "version"))
                    .await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_registry_providers"
            ))),
        },

        "tf_registry_modules" => match action {
            "search" => {
                let q = opt_str(args, "query").unwrap_or("");
                state
                    .registry
                    .search_modules(q, opt_str(args, "provider"), opt_usize(args, "limit", 15))
                    .await
            }
            "get_details" => {
                let (ns, name, prov) = match (
                    req_str(args, "namespace"),
                    req_str(args, "name"),
                    req_str(args, "provider"),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .registry
                    .get_module_details(ns, name, prov, opt_str(args, "version"))
                    .await
            }
            "get_latest_version" => {
                let (ns, name, prov) = match (
                    req_str(args, "namespace"),
                    req_str(args, "name"),
                    req_str(args, "provider"),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .registry
                    .get_latest_module_version(ns, name, prov)
                    .await
            }
            "inspect_github_module" => {
                let (owner, repo) = match (req_str(args, "namespace"), req_str(args, "name")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state
                    .opentofu
                    .inspect_github_module(owner, repo, opt_str(args, "version"))
                    .await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_registry_modules"
            ))),
        },

        "tf_registry_policies" => match action {
            "search" => {
                let q = opt_str(args, "query").unwrap_or("");
                state
                    .registry
                    .search_policies(q, opt_usize(args, "limit", 15))
                    .await
            }
            "get_details" => {
                let (ns, name) = match (req_str(args, "namespace"), req_str(args, "name")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state
                    .registry
                    .get_policy_details(ns, name, opt_str(args, "version"))
                    .await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tf_registry_policies"
            ))),
        },

        "opentofu_registry" => match action {
            "search_docs" => {
                let q = match req_str(args, "query") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.opentofu.opentofu_search(q).await
            }
            "get_provider" => {
                let (ns, name) = match (req_str(args, "namespace"), req_str(args, "name")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state
                    .opentofu
                    .opentofu_get_provider(ns, name, opt_str(args, "version"))
                    .await
            }
            "get_provider_doc" => {
                let (ns, name, ver, kind, doc) = match (
                    req_str(args, "namespace"),
                    req_str(args, "name"),
                    req_str(args, "version"),
                    req_str(args, "kind"),
                    req_str(args, "doc_name"),
                ) {
                    (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => (a, b, c, d, e),
                    (Err(e), _, _, _, _)
                    | (_, Err(e), _, _, _)
                    | (_, _, Err(e), _, _)
                    | (_, _, _, Err(e), _)
                    | (_, _, _, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .opentofu
                    .opentofu_get_provider_doc(ns, name, ver, kind, doc)
                    .await
            }
            "get_module" => {
                let (ns, name, target) = match (
                    req_str(args, "namespace"),
                    req_str(args, "name"),
                    req_str(args, "target"),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .opentofu
                    .opentofu_get_module(ns, name, target, opt_str(args, "version"))
                    .await
            }
            "get_module_readme" => {
                let (ns, name, target, ver) = match (
                    req_str(args, "namespace"),
                    req_str(args, "name"),
                    req_str(args, "target"),
                    req_str(args, "version"),
                ) {
                    (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
                    (Err(e), _, _, _)
                    | (_, Err(e), _, _)
                    | (_, _, Err(e), _)
                    | (_, _, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .opentofu
                    .opentofu_get_module_readme(ns, name, target, ver)
                    .await
            }
            "top_providers" => state.opentofu.opentofu_top_providers().await,
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for opentofu_registry"
            ))),
        },

        "cloud_provider_docs" => match action {
            "search_aws" | "search_awscc" | "search_azurerm" | "search_azapi" | "search_gcp" => {
                let provider = action.trim_start_matches("search_");
                let asset = match req_str(args, "asset_name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let asset_type = opt_str(args, "asset_type").unwrap_or("resource");
                state
                    .opentofu
                    .fetch_github_provider_doc(provider, asset, asset_type)
                    .await
            }
            "search_avm" => {
                let q = opt_str(args, "query").unwrap_or("");
                let cat = opt_str(args, "category").unwrap_or("resource");
                state.opentofu.search_avm_modules(q, cat).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for cloud_provider_docs"
            ))),
        },

        "tfe_private_registry" => {
            let org = match resolve_org(state, args) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            match action {
                "search_modules" => {
                    state
                        .tfe
                        .search_private_modules(&org, opt_str(args, "query"))
                        .await
                }
                "get_module_details" => {
                    let (ns, name, prov) = match (
                        req_str(args, "namespace"),
                        req_str(args, "name"),
                        req_str(args, "provider"),
                    ) {
                        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
                    };
                    state
                        .tfe
                        .get_private_module_details(&org, ns, name, prov)
                        .await
                }
                "search_providers" => {
                    state
                        .tfe
                        .search_private_providers(&org, opt_str(args, "query"))
                        .await
                }
                "get_provider_details" => {
                    let (ns, name) = match (req_str(args, "namespace"), req_str(args, "name")) {
                        (Ok(a), Ok(b)) => (a, b),
                        (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                    };
                    state.tfe.get_private_provider_details(&org, ns, name).await
                }
                _ => Err(McpAppError::InvalidParams(format!(
                    "Unknown action '{action}' for tfe_private_registry"
                ))),
            }
        }

        "tfe_account_orgs" => match action {
            "whoami" => state.tfe.whoami().await,
            "get_token_permissions" => {
                state
                    .tfe
                    .get_token_permissions(opt_str(args, "organization"))
                    .await
            }
            "list_orgs" => state.tfe.list_orgs(opt_usize(args, "page_size", 50)).await,
            "get_org_entitlements" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_org_entitlements(&org).await
            }
            "explorer_query" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let qtype = opt_str(args, "query_type").unwrap_or("workspaces");
                state
                    .tfe
                    .explorer_query(&org, qtype, opt_str(args, "query"))
                    .await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_account_orgs"
            ))),
        },

        "tfe_projects" => match action {
            "list" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_projects(&org, opt_str(args, "query")).await
            }
            "get" => {
                let pid = match req_str(args, "project_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_project(pid).await
            }
            "create" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.create_project(&org, name).await
            }
            "update" => {
                let (pid, name) = match (req_str(args, "project_id"), req_str(args, "name")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state.tfe.update_project(pid, name).await
            }
            "move_workspaces" => {
                let pid = match req_str(args, "project_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let ws_ids = opt_str_vec(args, "workspace_ids");
                state.tfe.move_workspaces_to_project(pid, &ws_ids).await
            }
            "delete" => {
                let pid = match req_str(args, "project_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.delete_project(pid).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_projects"
            ))),
        },

        "tfe_teams" => match action {
            "list" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_teams(&org).await
            }
            "get" => {
                let tid = match req_str(args, "team_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_team(tid).await
            }
            "create" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let vis = opt_str(args, "visibility").unwrap_or("secret");
                state.tfe.create_team(&org, name, vis).await
            }
            "add_member" => {
                let tid = match req_str(args, "team_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let users = opt_str_vec(args, "usernames");
                state.tfe.add_team_member(tid, &users).await
            }
            "grant_access" => {
                let (tid, wid) = match (req_str(args, "team_id"), req_str(args, "workspace_id")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                let access = opt_str(args, "access").unwrap_or("read");
                state.tfe.grant_team_access(tid, wid, access).await
            }
            "delete" => {
                let tid = match req_str(args, "team_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.delete_team(tid).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_teams"
            ))),
        },

        "tfe_workspaces" => match action {
            "list" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .list_workspaces(&org, opt_str(args, "search"))
                    .await
            }
            "get" => {
                let org = opt_str(args, "organization")
                    .map(str::to_string)
                    .or_else(|| effective_default_org(&state.config));
                state
                    .tfe
                    .get_workspace(
                        opt_str(args, "workspace_id"),
                        org.as_deref(),
                        opt_str(args, "workspace_name"),
                    )
                    .await
            }
            "create" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let attrs = args
                    .get("attributes")
                    .cloned()
                    .unwrap_or_else(|| json!({ "name": opt_str(args, "workspace_name").unwrap_or("new-workspace") }));
                state.tfe.create_workspace(&org, attrs).await
            }
            "create_no_code" => {
                let (mid, name) = match (
                    req_str(args, "no_code_module_id"),
                    req_str(args, "workspace_name"),
                ) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state
                    .tfe
                    .create_no_code_workspace(
                        mid,
                        name,
                        opt_str(args, "project_id"),
                        args.get("attributes").cloned(),
                    )
                    .await
            }
            "update" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let attrs = args.get("attributes").cloned().unwrap_or_else(|| json!({}));
                state.tfe.update_workspace(wid, attrs).await
            }
            "lock" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.lock_workspace(wid, opt_str(args, "reason")).await
            }
            "unlock" | "force_unlock" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .unlock_workspace(wid, action == "force_unlock")
                    .await
            }
            "list_resources" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_workspace_resources(wid).await
            }
            "delete_safely" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.delete_workspace_safely(wid).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_workspaces"
            ))),
        },

        "tfe_runs" => match action {
            "list" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .list_runs(wid, opt_usize(args, "page_size", 20))
                    .await
            }
            "get" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_run(rid).await
            }
            "comments" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_run_comments(rid).await
            }
            "create" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .create_run(
                        wid,
                        opt_str(args, "message").unwrap_or("Triggered via terraform-mcp-rs"),
                        opt_bool(args, "is_destroy", false),
                        opt_bool(args, "auto_apply", false),
                        opt_bool(args, "refresh_only", false),
                    )
                    .await
            }
            "apply" | "discard" | "cancel" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .action_run(rid, action, opt_str(args, "message"))
                    .await
            }
            "force_cancel" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .force_cancel_run(rid, opt_str(args, "message"))
                    .await
            }
            "force_execute" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.force_execute_run(rid).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_runs"
            ))),
        },

        "tfe_plans_applies" => match action {
            "get_plan" => {
                let id = match req_str(args, "plan_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_plan(id).await
            }
            "get_plan_logs" => {
                let id = match req_str(args, "plan_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_plan_logs(id).await
            }
            "get_plan_json" => {
                let id = match req_str(args, "plan_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_plan_json_output(id).await
            }
            "get_sentinel_mock" => {
                let id = match req_str(args, "plan_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_plan_sentinel_mock(id).await
            }
            "get_apply" => {
                let id = match req_str(args, "apply_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_apply(id).await
            }
            "get_apply_logs" => {
                let id = match req_str(args, "apply_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_apply_logs(id).await
            }
            "get_cost_estimate" => {
                let id = match req_str(args, "cost_estimate_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_cost_estimate(id).await
            }
            "get_assessment_result" => {
                let id = match req_str(args, "assessment_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_assessment_result(id).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_plans_applies"
            ))),
        },

        "tfe_workspace_vars" => match action {
            "list" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_workspace_vars(wid).await
            }
            "create" => {
                let (wid, key, val) = match (
                    req_str(args, "workspace_id"),
                    req_str(args, "key"),
                    req_str(args, "value"),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .tfe
                    .create_workspace_var(
                        wid,
                        key,
                        val,
                        opt_str(args, "category").unwrap_or("terraform"),
                        opt_bool(args, "hcl", false),
                        opt_bool(args, "sensitive", false),
                        opt_str(args, "description").unwrap_or(""),
                    )
                    .await
            }
            "update" => {
                let (wid, vid) = match (req_str(args, "workspace_id"), req_str(args, "var_id")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                let mut attrs = serde_json::Map::new();
                if let Some(k) = opt_str(args, "key") {
                    attrs.insert("key".into(), json!(k));
                }
                if let Some(v) = opt_str(args, "value") {
                    attrs.insert("value".into(), json!(v));
                }
                if let Some(d) = opt_str(args, "description") {
                    attrs.insert("description".into(), json!(d));
                }
                if let Some(h) = args.get("hcl").and_then(Value::as_bool) {
                    attrs.insert("hcl".into(), json!(h));
                }
                if let Some(sv) = args.get("sensitive").and_then(Value::as_bool) {
                    attrs.insert("sensitive".into(), json!(sv));
                }
                state
                    .tfe
                    .update_workspace_var(wid, vid, Value::Object(attrs))
                    .await
            }
            "delete" => {
                let (wid, vid) = match (req_str(args, "workspace_id"), req_str(args, "var_id")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state.tfe.delete_workspace_var(wid, vid).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_workspace_vars"
            ))),
        },

        "tfe_varsets" => match action {
            "list" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_varsets(&org).await
            }
            "get" => {
                let id = match req_str(args, "varset_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_varset(id).await
            }
            "create" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let name = match req_str(args, "name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .create_varset(
                        &org,
                        name,
                        opt_str(args, "description").unwrap_or(""),
                        opt_bool(args, "global", false),
                    )
                    .await
            }
            "update" => {
                let id = match req_str(args, "varset_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state
                    .tfe
                    .update_varset(
                        id,
                        opt_str(args, "name"),
                        opt_str(args, "description"),
                        args.get("global").and_then(Value::as_bool),
                    )
                    .await
            }
            "delete" => {
                let id = match req_str(args, "varset_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.delete_varset(id).await
            }
            "list_vars" => {
                let id = match req_str(args, "varset_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_varset_vars(id).await
            }
            "create_var" => {
                let (id, key, val) = match (
                    req_str(args, "varset_id"),
                    req_str(args, "key"),
                    req_str(args, "value"),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
                };
                state
                    .tfe
                    .create_var_in_varset(
                        id,
                        key,
                        val,
                        opt_str(args, "category").unwrap_or("terraform"),
                        opt_bool(args, "hcl", false),
                        opt_bool(args, "sensitive", false),
                    )
                    .await
            }
            "update_var" => {
                let (id, vid) = match (req_str(args, "varset_id"), req_str(args, "var_id")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state
                    .tfe
                    .update_var_in_varset(
                        id,
                        vid,
                        opt_str(args, "key"),
                        opt_str(args, "value"),
                        opt_str(args, "description"),
                        args.get("sensitive").and_then(Value::as_bool),
                        args.get("hcl").and_then(Value::as_bool),
                    )
                    .await
            }
            "delete_var" => {
                let (id, vid) = match (req_str(args, "varset_id"), req_str(args, "var_id")) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                state.tfe.delete_var_in_varset(id, vid).await
            }
            "attach_workspaces" | "detach_workspaces" => {
                let id = match req_str(args, "varset_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let ws_ids = opt_str_vec(args, "workspace_ids");
                state
                    .tfe
                    .modify_varset_workspaces(id, &ws_ids, action == "detach_workspaces")
                    .await
            }
            "assign_projects" | "unassign_projects" => {
                let id = match req_str(args, "varset_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let p_ids = opt_str_vec(args, "project_ids");
                state
                    .tfe
                    .modify_varset_projects(id, &p_ids, action == "unassign_projects")
                    .await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_varsets"
            ))),
        },

        "tfe_tags_policies" => match action {
            "read_tags" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.read_workspace_tags(wid).await
            }
            "create_tags" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let tags = opt_str_vec(args, "tags");
                state.tfe.create_workspace_tags(wid, &tags).await
            }
            "delete_tags" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let tags = opt_str_vec(args, "tags");
                state.tfe.delete_workspace_tags(wid, &tags).await
            }
            "list_policy_sets" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_workspace_policy_sets(wid).await
            }
            "attach_policy_set" => {
                let pid = match req_str(args, "policy_set_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let ws_ids = opt_str_vec(args, "workspace_ids");
                state.tfe.attach_policy_set(pid, &ws_ids).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_tags_policies"
            ))),
        },

        "tfe_stacks_state" => match action {
            "list_stacks" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_stacks(&org).await
            }
            "get_stack" => {
                let sid = match req_str(args, "stack_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_stack(sid).await
            }
            "list_state_versions" => {
                let org = match resolve_org(state, args) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let ws = match req_str(args, "workspace_name") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_state_versions(&org, ws).await
            }
            "get_state_version" => {
                let id = match req_str(args, "state_version_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_state_version(id).await
            }
            "list_state_outputs" => {
                let id = match req_str(args, "state_version_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.list_state_version_outputs(id).await
            }
            "get_state_output" => {
                let id = match req_str(args, "output_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_state_version_output(id).await
            }
            "get_errored_state" => {
                let wid = match req_str(args, "workspace_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_errored_state(wid).await
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_stacks_state"
            ))),
        },

        "tfe_search_import" => match action {
            "generate_query" => {
                let provider = opt_str(args, "provider").unwrap_or("aws");
                let rtype = opt_str(args, "resource_type").unwrap_or("aws_s3_bucket");
                let region = opt_str(args, "region").unwrap_or("us-east-1");
                let filter = opt_str(args, "filter").unwrap_or("");
                Ok(json!({
                    "provider": provider,
                    "resource_type": rtype,
                    "query_hcl": format!(
                        "list \"{rtype}\" \"discovered\" {{\n  provider = {provider}\n  config {{\n    region = \"{region}\"\n  }}\n}}\n"
                    ),
                    "filter_note": filter,
                }))
            }
            "get_schemas" => {
                let provider = opt_str(args, "provider").unwrap_or("aws");
                state
                    .registry
                    .search_provider_docs("hashicorp", provider, "", Some("list-resources"), None)
                    .await
            }
            "execute_query" => {
                let wid = opt_str(args, "workspace_id")
                    .map(str::to_string)
                    .or_else(|| state.config.default_query_workspace.clone())
                    .ok_or_else(|| {
                        McpAppError::InvalidParams(
                            "Provide 'workspace_id' or configure TF_MCP_QUERY_WORKSPACE"
                                .to_string(),
                        )
                    });
                match wid {
                    Ok(w) => {
                        state
                            .tfe
                            .create_run(
                                &w,
                                "HCP Terraform search query run via terraform-mcp-rs",
                                false,
                                false,
                                false,
                            )
                            .await
                    }
                    Err(e) => Err(e),
                }
            }
            "get_status" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                state.tfe.get_run(rid).await
            }
            "get_summary" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let run = match state.tfe.get_run(rid).await {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                Ok(json!({
                    "run_id": rid,
                    "status": run.pointer("/data/attributes/status"),
                    "has_changes": run.pointer("/data/attributes/has-changes"),
                    "resource_additions": run.pointer("/data/attributes/resource-additions"),
                    "resource_changes": run.pointer("/data/attributes/resource-changes"),
                    "resource_destructions": run.pointer("/data/attributes/resource-destructions"),
                }))
            }
            "prepare_import" => {
                let rtype = opt_str(args, "resource_type").unwrap_or("aws_s3_bucket");
                let ids = opt_str_vec(args, "resource_ids");
                let blocks: Vec<String> = ids
                    .iter()
                    .enumerate()
                    .map(|(i, id)| {
                        format!("import {{\n  to = {rtype}.imported_{i}\n  id = \"{id}\"\n}}")
                    })
                    .collect();
                Ok(json!({
                    "resource_type": rtype,
                    "count": blocks.len(),
                    "import_hcl": blocks.join("\n\n"),
                    "next_step": "Run `terraform plan -generate-config-out=generated.tf` to generate matching resource HCL."
                }))
            }
            "verify_import_plan" => {
                let rid = match req_str(args, "run_id") {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let run = match state.tfe.get_run(rid).await {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let destructions = run
                    .pointer("/data/attributes/resource-destructions")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                Ok(json!({
                    "run_id": rid,
                    "safe_to_import": destructions == 0,
                    "resource_destructions": destructions,
                    "status": run.pointer("/data/attributes/status"),
                }))
            }
            _ => Err(McpAppError::InvalidParams(format!(
                "Unknown action '{action}' for tfe_search_import"
            ))),
        },

        _ => return None,
    };

    Some(res)
}
