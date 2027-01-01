use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::{Value, json};
use urlencoding::encode;

use crate::auth::{current_request_id, effective_tfe_token};
use crate::config::AppConfig;
use crate::error::{AppResult, McpAppError};
use crate::sanitize::truncate_utf8;

const BREAKER_THRESHOLD: u32 = 5;
const BREAKER_COOLDOWN_SECS: u64 = 30;

struct CircuitBreakerState {
    consecutive_failures: u32,
    opened_until: Option<Instant>,
}

/// HCP Terraform / Terraform Enterprise REST API v2 client with circuit breaker & org allowlist.
pub struct TfeClient {
    http: reqwest::Client,
    config: AppConfig,
    breaker: Mutex<CircuitBreakerState>,
}

impl TfeClient {
    pub fn new(config: AppConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .danger_accept_invalid_certs(config.tfe_skip_tls_verify)
            .user_agent(format!("terraform-mcp-rs/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            http,
            config,
            breaker: Mutex::new(CircuitBreakerState {
                consecutive_failures: 0,
                opened_until: None,
            }),
        }
    }

    pub fn require_tf_operations(&self, op_name: &str) -> AppResult<()> {
        if !self.config.enable_tf_operations {
            return Err(McpAppError::SafetyGate(format!(
                "Operation '{op_name}' is disabled. Set ENABLE_TF_OPERATIONS=true to enable gated HCP Terraform / TFE write operations."
            )));
        }
        Ok(())
    }

    pub fn check_org_allowed(&self, org: &str) -> AppResult<()> {
        if !self.config.is_org_allowed(org) {
            return Err(McpAppError::PermissionDenied(format!(
                "Organization '{org}' is not permitted by MCP_ORGANIZATION_ALLOWLIST"
            )));
        }
        Ok(())
    }

    fn check_breaker(&self) -> AppResult<()> {
        if let Ok(state) = self.breaker.lock()
            && let Some(until) = state.opened_until
            && Instant::now() < until
        {
            let remaining = until.saturating_duration_since(Instant::now()).as_secs();
            return Err(McpAppError::Unavailable(format!(
                "HCP Terraform / TFE circuit breaker is open; retry in {remaining}s"
            )));
        }
        Ok(())
    }

    fn record_success(&self) {
        if let Ok(mut state) = self.breaker.lock() {
            state.consecutive_failures = 0;
            state.opened_until = None;
        }
    }

    fn record_failure(&self) {
        if let Ok(mut state) = self.breaker.lock() {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            if state.consecutive_failures >= BREAKER_THRESHOLD {
                state.opened_until =
                    Some(Instant::now() + Duration::from_secs(BREAKER_COOLDOWN_SECS));
            }
        }
    }

    fn resolve_token(&self) -> AppResult<String> {
        effective_tfe_token(&self.config).ok_or_else(|| {
            McpAppError::Unauthorized(
                "TFE_TOKEN is not configured. Set TFE_TOKEN env var or pass X-TFE-Token header."
                    .to_string(),
            )
        })
    }

    pub async fn request(
        &self,
        method: Method,
        api_path: &str,
        body: Option<Value>,
        ctx: &str,
    ) -> AppResult<Value> {
        self.check_breaker()?;
        let token = self.resolve_token()?;
        let url = format!("{}/api/v2{}", self.config.tfe_address, api_path);

        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(token)
            .header("Content-Type", "application/vnd.api+json")
            .header("Accept", "application/vnd.api+json")
            .header("X-Request-Id", current_request_id());

        if let Some(ref shared) = self.config.tfe_shared_secret {
            req = req.header("X-Tf-Mcp-Secret", shared);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                self.record_failure();
                return Err(McpAppError::Unavailable(format!(
                    "{ctx} network error: {e}"
                )));
            }
        };

        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| McpAppError::Internal(format!("{ctx} body read failed: {e}")))?;

        if status >= 500 {
            self.record_failure();
            return Err(McpAppError::from_http_status(status, ctx, &text));
        }
        self.record_success();

        if status == 204 || text.trim().is_empty() {
            return Ok(json!({ "ok": true, "status": status }));
        }
        if !(200..300).contains(&status) {
            return Err(McpAppError::from_http_status(status, ctx, &text));
        }

        serde_json::from_str(&text).map_err(|_| {
            McpAppError::Internal(format!(
                "{ctx} returned non-JSON response: {}",
                truncate_utf8(&text, 400)
            ))
        })
    }

    pub async fn fetch_text_url(&self, url: &str, ctx: &str) -> AppResult<String> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| McpAppError::Unavailable(format!("{ctx} fetch failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| McpAppError::Internal(format!("{ctx} read failed: {e}")))?;
        if !(200..300).contains(&status) {
            return Err(McpAppError::from_http_status(status, ctx, &text));
        }
        Ok(truncate_utf8(&text, self.config.tfe_max_response_bytes))
    }

    // --- Identity & Organizations ---

    pub async fn whoami(&self) -> AppResult<Value> {
        self.request(Method::GET, "/account/details", None, "whoami")
            .await
    }

    pub async fn list_orgs(&self, page_size: usize) -> AppResult<Value> {
        let mut res = self
            .request(
                Method::GET,
                &format!("/organizations?page[size]={}", page_size.clamp(1, 100)),
                None,
                "list_terraform_orgs",
            )
            .await?;
        if !self.config.organization_allowlist.is_empty()
            && let Some(arr) = res.get_mut("data").and_then(Value::as_array_mut)
        {
            arr.retain(|item| {
                item.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| self.config.is_org_allowed(id))
            });
        }
        Ok(res)
    }

    pub async fn explorer_query(
        &self,
        org: &str,
        query_type: &str,
        filter: Option<&str>,
    ) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let mut path = format!(
            "/organizations/{}/explorer?type={}",
            encode(org),
            encode(query_type)
        );
        if let Some(f) = filter
            && !f.is_empty()
        {
            path.push_str(&format!("&filter={}", encode(f)));
        }
        self.request(Method::GET, &path, None, "explorer_query")
            .await
    }

    // --- Private Registry ---

    pub async fn search_private_modules(&self, org: &str, query: Option<&str>) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let mut path = format!("/organizations/{}/registry-modules", encode(org));
        if let Some(q) = query
            && !q.is_empty()
        {
            path.push_str(&format!("?q={}", encode(q)));
        }
        self.request(Method::GET, &path, None, "search_private_modules")
            .await
    }

    pub async fn get_private_module_details(
        &self,
        org: &str,
        namespace: &str,
        name: &str,
        provider: &str,
    ) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let path = format!(
            "/organizations/{}/registry-modules/private/{}/{}/{}",
            encode(org),
            encode(namespace),
            encode(name),
            encode(provider)
        );
        self.request(Method::GET, &path, None, "get_private_module_details")
            .await
    }

    pub async fn search_private_providers(
        &self,
        org: &str,
        query: Option<&str>,
    ) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let mut path = format!("/organizations/{}/registry-providers", encode(org));
        if let Some(q) = query
            && !q.is_empty()
        {
            path.push_str(&format!("?q={}", encode(q)));
        }
        self.request(Method::GET, &path, None, "search_private_providers")
            .await
    }

    pub async fn get_private_provider_details(
        &self,
        org: &str,
        namespace: &str,
        name: &str,
    ) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let path = format!(
            "/organizations/{}/registry-providers/private/{}/{}",
            encode(org),
            encode(namespace),
            encode(name)
        );
        self.request(Method::GET, &path, None, "get_private_provider_details")
            .await
    }

    // --- Projects ---

    pub async fn list_projects(&self, org: &str, query: Option<&str>) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let mut path = format!("/organizations/{}/projects", encode(org));
        if let Some(q) = query
            && !q.is_empty()
        {
            path.push_str(&format!("?q={}", encode(q)));
        }
        self.request(Method::GET, &path, None, "list_terraform_projects")
            .await
    }

    pub async fn get_project(&self, project_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/projects/{}", encode(project_id)),
            None,
            "get_project",
        )
        .await
    }

    pub async fn create_project(&self, org: &str, name: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let body = json!({
            "data": {
                "type": "projects",
                "attributes": { "name": name }
            }
        });
        self.request(
            Method::POST,
            &format!("/organizations/{}/projects", encode(org)),
            Some(body),
            "create_project",
        )
        .await
    }

    pub async fn delete_project(&self, project_id: &str) -> AppResult<Value> {
        self.require_tf_operations("delete_project")?;
        self.request(
            Method::DELETE,
            &format!("/projects/{}", encode(project_id)),
            None,
            "delete_project",
        )
        .await
    }

    // --- Teams ---

    pub async fn list_teams(&self, org: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        self.request(
            Method::GET,
            &format!("/organizations/{}/teams", encode(org)),
            None,
            "list_teams",
        )
        .await
    }

    pub async fn get_team(&self, team_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/teams/{}", encode(team_id)),
            None,
            "get_team",
        )
        .await
    }

    pub async fn create_team(&self, org: &str, name: &str, visibility: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let body = json!({
            "data": {
                "type": "teams",
                "attributes": {
                    "name": name,
                    "visibility": visibility,
                }
            }
        });
        self.request(
            Method::POST,
            &format!("/organizations/{}/teams", encode(org)),
            Some(body),
            "create_team",
        )
        .await
    }

    pub async fn add_team_member(&self, team_id: &str, usernames: &[String]) -> AppResult<Value> {
        let users: Vec<Value> = usernames
            .iter()
            .map(|u| json!({ "type": "users", "id": u }))
            .collect();
        self.request(
            Method::POST,
            &format!("/teams/{}/relationships/users", encode(team_id)),
            Some(json!({ "data": users })),
            "add_team_member",
        )
        .await
    }

    pub async fn grant_team_access(
        &self,
        team_id: &str,
        workspace_id: &str,
        access: &str,
    ) -> AppResult<Value> {
        let body = json!({
            "data": {
                "type": "team-workspaces",
                "attributes": { "access": access },
                "relationships": {
                    "workspace": { "data": { "type": "workspaces", "id": workspace_id } },
                    "team": { "data": { "type": "teams", "id": team_id } }
                }
            }
        });
        self.request(
            Method::POST,
            "/team-workspaces",
            Some(body),
            "grant_team_access",
        )
        .await
    }

    pub async fn delete_team(&self, team_id: &str) -> AppResult<Value> {
        self.require_tf_operations("delete_team")?;
        self.request(
            Method::DELETE,
            &format!("/teams/{}", encode(team_id)),
            None,
            "delete_team",
        )
        .await
    }

    // --- Workspaces ---

    pub async fn list_workspaces(&self, org: &str, search: Option<&str>) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let mut path = format!("/organizations/{}/workspaces", encode(org));
        if let Some(s) = search
            && !s.is_empty()
        {
            path.push_str(&format!("?search[name]={}", encode(s)));
        }
        self.request(Method::GET, &path, None, "list_workspaces")
            .await
    }

    pub async fn get_workspace(
        &self,
        workspace_id: Option<&str>,
        org: Option<&str>,
        name: Option<&str>,
    ) -> AppResult<Value> {
        if let Some(id) = workspace_id
            && !id.is_empty()
        {
            return self
                .request(
                    Method::GET,
                    &format!("/workspaces/{}", encode(id)),
                    None,
                    "get_workspace_details",
                )
                .await;
        }
        let org = org.ok_or_else(|| {
            McpAppError::InvalidParams("Provide either workspace_id or (org + name)".to_string())
        })?;
        let name = name.ok_or_else(|| {
            McpAppError::InvalidParams("Provide either workspace_id or (org + name)".to_string())
        })?;
        self.check_org_allowed(org)?;
        self.request(
            Method::GET,
            &format!("/organizations/{}/workspaces/{}", encode(org), encode(name)),
            None,
            "get_workspace_details",
        )
        .await
    }

    pub async fn create_workspace(&self, org: &str, attrs: Value) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let body = json!({
            "data": {
                "type": "workspaces",
                "attributes": attrs
            }
        });
        self.request(
            Method::POST,
            &format!("/organizations/{}/workspaces", encode(org)),
            Some(body),
            "create_workspace",
        )
        .await
    }

    pub async fn update_workspace(&self, workspace_id: &str, attrs: Value) -> AppResult<Value> {
        let body = json!({
            "data": {
                "type": "workspaces",
                "attributes": attrs
            }
        });
        self.request(
            Method::PATCH,
            &format!("/workspaces/{}", encode(workspace_id)),
            Some(body),
            "update_workspace",
        )
        .await
    }

    pub async fn delete_workspace_safely(&self, workspace_id: &str) -> AppResult<Value> {
        self.require_tf_operations("delete_workspace_safely")?;
        self.request(
            Method::POST,
            &format!("/workspaces/{}/actions/safe-delete", encode(workspace_id)),
            None,
            "delete_workspace_safely",
        )
        .await
    }

    pub async fn lock_workspace(
        &self,
        workspace_id: &str,
        reason: Option<&str>,
    ) -> AppResult<Value> {
        let body = json!({ "reason": reason.unwrap_or("Locked via terraform-mcp-rs") });
        self.request(
            Method::POST,
            &format!("/workspaces/{}/actions/lock", encode(workspace_id)),
            Some(body),
            "lock_workspace",
        )
        .await
    }

    pub async fn unlock_workspace(&self, workspace_id: &str, force: bool) -> AppResult<Value> {
        let action = if force {
            self.require_tf_operations("force_unlock_workspace")?;
            "force-unlock"
        } else {
            "unlock"
        };
        self.request(
            Method::POST,
            &format!("/workspaces/{}/actions/{action}", encode(workspace_id)),
            None,
            action,
        )
        .await
    }

    pub async fn list_workspace_resources(&self, workspace_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/workspaces/{}/resources", encode(workspace_id)),
            None,
            "list_workspace_resources",
        )
        .await
    }

    // --- Runs, Plans & Applies ---

    pub async fn list_runs(&self, workspace_id: &str, page_size: usize) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!(
                "/workspaces/{}/runs?page[size]={}",
                encode(workspace_id),
                page_size.clamp(1, 50)
            ),
            None,
            "list_runs",
        )
        .await
    }

    pub async fn get_run(&self, run_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/runs/{}", encode(run_id)),
            None,
            "get_run_details",
        )
        .await
    }

    pub async fn get_run_comments(&self, run_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/runs/{}/comments", encode(run_id)),
            None,
            "get_run_comments",
        )
        .await
    }

    pub async fn create_run(
        &self,
        workspace_id: &str,
        message: &str,
        plan_only: bool,
        is_destroy: bool,
        refresh_only: bool,
    ) -> AppResult<Value> {
        if is_destroy {
            self.require_tf_operations("create_destroy_run")?;
        }
        let body = json!({
            "data": {
                "type": "runs",
                "attributes": {
                    "message": message,
                    "plan-only": plan_only,
                    "is-destroy": is_destroy,
                    "refresh-only": refresh_only
                },
                "relationships": {
                    "workspace": {
                        "data": { "type": "workspaces", "id": workspace_id }
                    }
                }
            }
        });
        self.request(Method::POST, "/runs", Some(body), "create_run")
            .await
    }

    pub async fn action_run(
        &self,
        run_id: &str,
        action: &str,
        comment: Option<&str>,
    ) -> AppResult<Value> {
        self.require_tf_operations("action_run")?;
        let allowed = [
            "apply",
            "discard",
            "cancel",
            "force-cancel",
            "force-execute",
        ];
        if !allowed.contains(&action) {
            return Err(McpAppError::InvalidParams(format!(
                "Invalid run action '{action}'; expected one of: {}",
                allowed.join(", ")
            )));
        }
        let body = comment.map(|c| json!({ "comment": c }));
        self.request(
            Method::POST,
            &format!("/runs/{}/actions/{action}", encode(run_id)),
            body,
            "action_run",
        )
        .await
    }

    pub async fn get_plan(&self, plan_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/plans/{}", encode(plan_id)),
            None,
            "get_plan_details",
        )
        .await
    }

    pub async fn get_plan_logs(&self, plan_id: &str) -> AppResult<Value> {
        let plan = self.get_plan(plan_id).await?;
        let log_url = plan
            .pointer("/data/attributes/log-read-url")
            .and_then(Value::as_str)
            .ok_or_else(|| McpAppError::NotFound("Plan has no log-read-url".to_string()))?;
        let logs = self.fetch_text_url(log_url, "get_plan_logs").await?;
        Ok(json!({ "plan_id": plan_id, "logs": logs }))
    }

    pub async fn get_plan_json_output(&self, plan_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/plans/{}/json-output", encode(plan_id)),
            None,
            "get_plan_json_output",
        )
        .await
    }

    pub async fn get_apply(&self, apply_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/applies/{}", encode(apply_id)),
            None,
            "get_apply_details",
        )
        .await
    }

    pub async fn get_apply_logs(&self, apply_id: &str) -> AppResult<Value> {
        let apply = self.get_apply(apply_id).await?;
        let log_url = apply
            .pointer("/data/attributes/log-read-url")
            .and_then(Value::as_str)
            .ok_or_else(|| McpAppError::NotFound("Apply has no log-read-url".to_string()))?;
        let logs = self.fetch_text_url(log_url, "get_apply_logs").await?;
        Ok(json!({ "apply_id": apply_id, "logs": logs }))
    }

    // --- Variables & Variable Sets ---

    pub async fn list_workspace_vars(&self, workspace_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/workspaces/{}/vars", encode(workspace_id)),
            None,
            "list_workspace_variables",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_workspace_var(
        &self,
        workspace_id: &str,
        key: &str,
        value: &str,
        category: &str,
        hcl: bool,
        sensitive: bool,
        description: &str,
    ) -> AppResult<Value> {
        let body = json!({
            "data": {
                "type": "vars",
                "attributes": {
                    "key": key,
                    "value": value,
                    "category": category,
                    "hcl": hcl,
                    "sensitive": sensitive,
                    "description": description
                }
            }
        });
        self.request(
            Method::POST,
            &format!("/workspaces/{}/vars", encode(workspace_id)),
            Some(body),
            "create_workspace_variable",
        )
        .await
    }

    pub async fn update_workspace_var(
        &self,
        workspace_id: &str,
        var_id: &str,
        attrs: Value,
    ) -> AppResult<Value> {
        let body = json!({
            "data": {
                "id": var_id,
                "type": "vars",
                "attributes": attrs
            }
        });
        self.request(
            Method::PATCH,
            &format!(
                "/workspaces/{}/vars/{}",
                encode(workspace_id),
                encode(var_id)
            ),
            Some(body),
            "update_workspace_variable",
        )
        .await
    }

    pub async fn delete_workspace_var(&self, workspace_id: &str, var_id: &str) -> AppResult<Value> {
        self.request(
            Method::DELETE,
            &format!(
                "/workspaces/{}/vars/{}",
                encode(workspace_id),
                encode(var_id)
            ),
            None,
            "delete_workspace_variable",
        )
        .await
    }

    pub async fn list_varsets(&self, org: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        self.request(
            Method::GET,
            &format!("/organizations/{}/varsets", encode(org)),
            None,
            "list_variable_sets",
        )
        .await
    }

    pub async fn create_varset(
        &self,
        org: &str,
        name: &str,
        description: &str,
        global: bool,
    ) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        let body = json!({
            "data": {
                "type": "varsets",
                "attributes": {
                    "name": name,
                    "description": description,
                    "global": global
                }
            }
        });
        self.request(
            Method::POST,
            &format!("/organizations/{}/varsets", encode(org)),
            Some(body),
            "create_variable_set",
        )
        .await
    }

    pub async fn create_var_in_varset(
        &self,
        varset_id: &str,
        key: &str,
        value: &str,
        category: &str,
        hcl: bool,
        sensitive: bool,
    ) -> AppResult<Value> {
        let body = json!({
            "data": {
                "type": "vars",
                "attributes": {
                    "key": key,
                    "value": value,
                    "category": category,
                    "hcl": hcl,
                    "sensitive": sensitive
                }
            }
        });
        self.request(
            Method::POST,
            &format!("/varsets/{}/relationships/vars", encode(varset_id)),
            Some(body),
            "create_variable_in_variable_set",
        )
        .await
    }

    pub async fn delete_var_in_varset(&self, varset_id: &str, var_id: &str) -> AppResult<Value> {
        self.request(
            Method::DELETE,
            &format!(
                "/varsets/{}/relationships/vars/{}",
                encode(varset_id),
                encode(var_id)
            ),
            None,
            "delete_variable_in_variable_set",
        )
        .await
    }

    pub async fn modify_varset_workspaces(
        &self,
        varset_id: &str,
        workspace_ids: &[String],
        attach: bool,
    ) -> AppResult<Value> {
        let method = if attach { Method::POST } else { Method::DELETE };
        let data: Vec<Value> = workspace_ids
            .iter()
            .map(|id| json!({ "type": "workspaces", "id": id }))
            .collect();
        self.request(
            method,
            &format!("/varsets/{}/relationships/workspaces", encode(varset_id)),
            Some(json!({ "data": data })),
            if attach {
                "attach_variable_set_to_workspaces"
            } else {
                "detach_variable_set_from_workspaces"
            },
        )
        .await
    }

    // --- Tags, Policy Sets, Stacks, State Versions ---

    pub async fn read_workspace_tags(&self, workspace_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/workspaces/{}/relationships/tags", encode(workspace_id)),
            None,
            "read_workspace_tags",
        )
        .await
    }

    pub async fn create_workspace_tags(
        &self,
        workspace_id: &str,
        tags: &[String],
    ) -> AppResult<Value> {
        let data: Vec<Value> = tags
            .iter()
            .map(|t| json!({ "type": "tags", "attributes": { "name": t } }))
            .collect();
        self.request(
            Method::POST,
            &format!("/workspaces/{}/relationships/tags", encode(workspace_id)),
            Some(json!({ "data": data })),
            "create_workspace_tags",
        )
        .await
    }

    pub async fn list_workspace_policy_sets(&self, workspace_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/workspaces/{}/policy-sets", encode(workspace_id)),
            None,
            "list_workspace_policy_sets",
        )
        .await
    }

    pub async fn attach_policy_set(
        &self,
        policy_set_id: &str,
        workspace_ids: &[String],
    ) -> AppResult<Value> {
        let data: Vec<Value> = workspace_ids
            .iter()
            .map(|id| json!({ "type": "workspaces", "id": id }))
            .collect();
        self.request(
            Method::POST,
            &format!(
                "/policy-sets/{}/relationships/workspaces",
                encode(policy_set_id)
            ),
            Some(json!({ "data": data })),
            "attach_policy_set_to_workspaces",
        )
        .await
    }

    pub async fn list_stacks(&self, org: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        self.request(
            Method::GET,
            &format!("/organizations/{}/stacks", encode(org)),
            None,
            "list_stacks",
        )
        .await
    }

    pub async fn get_stack(&self, stack_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/stacks/{}", encode(stack_id)),
            None,
            "get_stack_details",
        )
        .await
    }

    pub async fn list_state_versions(&self, org: &str, workspace_name: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        self.request(
            Method::GET,
            &format!(
                "/state-versions?filter[organization][name]={}&filter[workspace][name]={}",
                encode(org),
                encode(workspace_name)
            ),
            None,
            "list_state_versions",
        )
        .await
    }

    pub async fn get_state_version(&self, state_version_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/state-versions/{}", encode(state_version_id)),
            None,
            "get_state_version",
        )
        .await
    }
}
