use reqwest::Method;
use serde_json::{Value, json};
use urlencoding::encode;

use crate::error::AppResult;
use crate::tfe_client::TfeClient;

impl TfeClient {
    // --- Extended Account, Org Entitlements & Token Permissions ---

    pub async fn get_token_permissions(&self, org: Option<&str>) -> AppResult<Value> {
        let account = self.whoami().await?;
        let org_info = if let Some(o) = org {
            self.check_org_allowed(o)?;
            self.request(
                Method::GET,
                &format!("/organizations/{}", encode(o)),
                None,
                "get_org_permissions",
            )
            .await
            .ok()
        } else {
            None
        };
        Ok(json!({
            "account": account,
            "organization_permissions": org_info
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes/permissions")),
        }))
    }

    pub async fn get_org_entitlements(&self, org: &str) -> AppResult<Value> {
        self.check_org_allowed(org)?;
        self.request(
            Method::GET,
            &format!("/organizations/{}/entitlement-set", encode(org)),
            None,
            "get_org_entitlements",
        )
        .await
    }

    // --- Extended Projects (Update + Move Workspaces) ---

    pub async fn update_project(&self, project_id: &str, name: &str) -> AppResult<Value> {
        self.require_tf_operations("update_project")?;
        self.request(
            Method::PATCH,
            &format!("/projects/{}", encode(project_id)),
            Some(json!({
                "data": {
                    "type": "projects",
                    "attributes": { "name": name }
                }
            })),
            "update_project",
        )
        .await
    }

    pub async fn move_workspaces_to_project(
        &self,
        project_id: &str,
        workspace_ids: &[String],
    ) -> AppResult<Value> {
        self.require_tf_operations("move_workspaces_to_project")?;
        let data: Vec<Value> = workspace_ids
            .iter()
            .map(|id| json!({ "type": "workspaces", "id": id }))
            .collect();
        self.request(
            Method::POST,
            &format!("/projects/{}/relationships/workspaces", encode(project_id)),
            Some(json!({ "data": data })),
            "move_workspaces_to_project",
        )
        .await
    }

    // --- No-Code Workspace Creation ---

    pub async fn create_no_code_workspace(
        &self,
        no_code_module_id: &str,
        name: &str,
        project_id: Option<&str>,
        vars: Option<Value>,
    ) -> AppResult<Value> {
        self.require_tf_operations("create_no_code_workspace")?;
        let mut attrs = json!({ "name": name });
        if let Some(v) = vars {
            attrs["vars"] = v;
        }
        let mut data = json!({
            "type": "workspaces",
            "attributes": attrs,
        });
        if let Some(pid) = project_id {
            data["relationships"] = json!({
                "project": { "data": { "type": "projects", "id": pid } }
            });
        }
        self.request(
            Method::POST,
            &format!("/no-code-modules/{}/workspaces", encode(no_code_module_id)),
            Some(json!({ "data": data })),
            "create_no_code_workspace",
        )
        .await
    }

    // --- Extended Runs (Force Cancel & Force Execute) ---

    pub async fn force_cancel_run(&self, run_id: &str, comment: Option<&str>) -> AppResult<Value> {
        self.require_tf_operations("force_cancel_run")?;
        self.request(
            Method::POST,
            &format!("/runs/{}/actions/force-cancel", encode(run_id)),
            Some(json!({ "comment": comment.unwrap_or("Force canceled via terraform-mcp-rs") })),
            "force_cancel_run",
        )
        .await
    }

    pub async fn force_execute_run(&self, run_id: &str) -> AppResult<Value> {
        self.require_tf_operations("force_execute_run")?;
        self.request(
            Method::POST,
            &format!("/runs/{}/actions/force-execute", encode(run_id)),
            None,
            "force_execute_run",
        )
        .await
    }

    // --- Sentinel Mocks, Cost Estimates & Health Assessments ---

    pub async fn get_plan_sentinel_mock(&self, plan_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/plans/{}/json-output-redacted", encode(plan_id)),
            None,
            "get_plan_sentinel_mock",
        )
        .await
    }

    pub async fn get_cost_estimate(&self, cost_estimate_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/cost-estimates/{}", encode(cost_estimate_id)),
            None,
            "get_cost_estimate",
        )
        .await
    }

    pub async fn get_assessment_result(&self, assessment_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/assessment-results/{}", encode(assessment_id)),
            None,
            "get_assessment_result",
        )
        .await
    }

    // --- Extended Variable Sets ---

    pub async fn get_varset(&self, varset_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/varsets/{}", encode(varset_id)),
            None,
            "get_varset",
        )
        .await
    }

    pub async fn update_varset(
        &self,
        varset_id: &str,
        name: Option<&str>,
        description: Option<&str>,
        global: Option<bool>,
    ) -> AppResult<Value> {
        self.require_tf_operations("update_varset")?;
        let mut attrs = serde_json::Map::new();
        if let Some(n) = name {
            attrs.insert("name".to_string(), json!(n));
        }
        if let Some(d) = description {
            attrs.insert("description".to_string(), json!(d));
        }
        if let Some(g) = global {
            attrs.insert("global".to_string(), json!(g));
        }
        self.request(
            Method::PATCH,
            &format!("/varsets/{}", encode(varset_id)),
            Some(json!({ "data": { "type": "varsets", "attributes": Value::Object(attrs) } })),
            "update_varset",
        )
        .await
    }

    pub async fn delete_varset(&self, varset_id: &str) -> AppResult<Value> {
        self.require_tf_operations("delete_varset")?;
        self.request(
            Method::DELETE,
            &format!("/varsets/{}", encode(varset_id)),
            None,
            "delete_varset",
        )
        .await
    }

    pub async fn list_varset_vars(&self, varset_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/varsets/{}/relationships/vars", encode(varset_id)),
            None,
            "list_varset_vars",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_var_in_varset(
        &self,
        varset_id: &str,
        var_id: &str,
        key: Option<&str>,
        value: Option<&str>,
        description: Option<&str>,
        sensitive: Option<bool>,
        hcl: Option<bool>,
    ) -> AppResult<Value> {
        self.require_tf_operations("update_var_in_varset")?;
        let mut attrs = serde_json::Map::new();
        if let Some(k) = key {
            attrs.insert("key".to_string(), json!(k));
        }
        if let Some(v) = value {
            attrs.insert("value".to_string(), json!(v));
        }
        if let Some(d) = description {
            attrs.insert("description".to_string(), json!(d));
        }
        if let Some(s) = sensitive {
            attrs.insert("sensitive".to_string(), json!(s));
        }
        if let Some(h) = hcl {
            attrs.insert("hcl".to_string(), json!(h));
        }
        self.request(
            Method::PATCH,
            &format!(
                "/varsets/{}/relationships/vars/{}",
                encode(varset_id),
                encode(var_id)
            ),
            Some(json!({ "data": { "type": "vars", "id": var_id, "attributes": Value::Object(attrs) } })),
            "update_var_in_varset",
        )
        .await
    }

    pub async fn modify_varset_projects(
        &self,
        varset_id: &str,
        project_ids: &[String],
        detach: bool,
    ) -> AppResult<Value> {
        self.require_tf_operations("modify_varset_projects")?;
        let data: Vec<Value> = project_ids
            .iter()
            .map(|id| json!({ "type": "projects", "id": id }))
            .collect();
        self.request(
            if detach { Method::DELETE } else { Method::POST },
            &format!("/varsets/{}/relationships/projects", encode(varset_id)),
            Some(json!({ "data": data })),
            if detach {
                "unassign_varset_projects"
            } else {
                "assign_varset_projects"
            },
        )
        .await
    }

    // --- Workspace Tag Deletion & State Outputs / Errored State ---

    pub async fn delete_workspace_tags(
        &self,
        workspace_id: &str,
        tags: &[String],
    ) -> AppResult<Value> {
        self.require_tf_operations("delete_workspace_tags")?;
        let data: Vec<Value> = tags
            .iter()
            .map(|name| json!({ "type": "tags", "attributes": { "name": name } }))
            .collect();
        self.request(
            Method::DELETE,
            &format!("/workspaces/{}/relationships/tags", encode(workspace_id)),
            Some(json!({ "data": data })),
            "delete_workspace_tags",
        )
        .await
    }

    pub async fn list_state_version_outputs(&self, state_version_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/state-versions/{}/outputs", encode(state_version_id)),
            None,
            "list_state_version_outputs",
        )
        .await
    }

    pub async fn get_state_version_output(&self, output_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/state-version-outputs/{}", encode(output_id)),
            None,
            "get_state_version_output",
        )
        .await
    }

    pub async fn get_errored_state(&self, workspace_id: &str) -> AppResult<Value> {
        self.request(
            Method::GET,
            &format!("/workspaces/{}/current-state-version", encode(workspace_id)),
            None,
            "get_errored_state",
        )
        .await
    }
}
