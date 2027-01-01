use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, GetPromptRequestParams,
    GetPromptResponse, Implementation, ListPromptsResult, ListResourceTemplatesResult,
    ListResourcesResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ReadResourceRequestParams, ReadResourceResponse, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext as RmcpRequestContext, RoleServer};
use rmcp::{ErrorData as McpError, ServerHandler};
use serde_json::{Map, Value, json};

use crate::auth::{current_permission_mode, current_toolset_filter};
use crate::cli_runner::SavedPlanStore;
use crate::config::{AppConfig, PermissionMode, Toolset};
use crate::error::McpAppError;
use crate::mcp::dispatch_cloud::dispatch_cloud_tool;
use crate::mcp::dispatch_local::dispatch_local_tool;
use crate::mcp::prompts::{get_prompt, list_prompts};
use crate::mcp::resources::{list_resource_templates, list_static_resources, read_resource_uri};
use crate::mcp::tools::{ToolDef, build_tool_catalog};
use crate::opentofu_cloud_docs::OpenTofuAndCloudDocsClient;
use crate::registry_client::RegistryClient;
use crate::tfe_client::TfeClient;

pub struct AppState {
    pub config: AppConfig,
    pub catalog: Vec<ToolDef>,
    pub registry: RegistryClient,
    pub opentofu: OpenTofuAndCloudDocsClient,
    pub tfe: TfeClient,
    pub saved_plans: SavedPlanStore,
    active_toolsets: RwLock<HashSet<Toolset>>,
    pub total_calls: AtomicU64,
    pub total_errors: AtomicU64,
    pub started_at: chrono::DateTime<chrono::Utc>,
}

impl AppState {
    pub fn new(config: AppConfig) -> Self {
        let registry = RegistryClient::new(config.registry_url.clone());
        let opentofu = OpenTofuAndCloudDocsClient::new(config.opentofu_registry_url.clone());
        let tfe = TfeClient::new(config.clone());
        let active: HashSet<Toolset> = Toolset::ALL.iter().copied().collect();
        Self {
            config,
            catalog: build_tool_catalog(),
            registry,
            opentofu,
            tfe,
            saved_plans: SavedPlanStore::default(),
            active_toolsets: RwLock::new(active),
            total_calls: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
            started_at: chrono::Utc::now(),
        }
    }

    pub fn is_toolset_active(&self, ts: Toolset) -> bool {
        if ts == Toolset::Core {
            return true;
        }
        self.active_toolsets
            .read()
            .map(|g| g.contains(&ts))
            .unwrap_or(true)
    }

    pub fn set_toolset_active(&self, ts: Toolset, active: bool) {
        if let Ok(mut guard) = self.active_toolsets.write() {
            if active {
                guard.insert(ts);
            } else if ts != Toolset::Core {
                guard.remove(&ts);
            }
        }
    }

    pub fn reset_toolsets(&self) {
        if let Ok(mut guard) = self.active_toolsets.write() {
            *guard = Toolset::ALL.iter().copied().collect();
        }
    }

    pub fn status_json(&self) -> Value {
        json!({
            "ok": true,
            "server": "terraform-mcp-rs",
            "version": env!("CARGO_PKG_VERSION"),
            "started_at": self.started_at,
            "permission_mode": self.config.permission_mode.as_str(),
            "tool_count": self.catalog.len(),
            "toolset_count": Toolset::ALL.len(),
            "tfe_configured": self.config.tfe_token.is_some(),
            "tfe_address": self.config.tfe_address,
            "registry_url": self.config.registry_url,
            "opentofu_registry_url": self.config.opentofu_registry_url,
            "safety_gates": {
                "enable_tf_operations": self.config.enable_tf_operations,
                "allow_dangerous_ops": self.config.allow_dangerous_ops,
                "delete_enabled": self.config.delete_enabled,
                "allow_auto_approve": self.config.allow_auto_approve,
            }
        })
    }

    pub fn metrics_json(&self) -> Value {
        json!({
            "ok": true,
            "total_tool_calls": self.total_calls.load(Ordering::Relaxed),
            "total_tool_errors": self.total_errors.load(Ordering::Relaxed),
            "retained_saved_plans": self.saved_plans.count(),
            "uptime_secs": (chrono::Utc::now() - self.started_at).num_seconds().max(0),
        })
    }

    pub fn visible_tools(&self) -> Vec<&ToolDef> {
        let perm = current_permission_mode(&self.config);
        let req_filter = current_toolset_filter();
        self.catalog
            .iter()
            .filter(|t| {
                if self.config.disabled_tools.contains(t.name) {
                    return false;
                }
                if t.min_permission > perm {
                    return false;
                }
                if !self.is_toolset_active(t.toolset) {
                    return false;
                }
                if let Some(ref allowed) = req_filter
                    && !allowed.contains(&t.toolset)
                {
                    return false;
                }
                true
            })
            .collect()
    }
}

#[derive(Clone)]
pub struct TerraformMcpServer {
    pub state: Arc<AppState>,
    pub force_readonly: bool,
}

impl TerraformMcpServer {
    pub fn new(state: Arc<AppState>, force_readonly: bool) -> Self {
        Self {
            state,
            force_readonly,
        }
    }

    fn effective_permission(&self) -> PermissionMode {
        if self.force_readonly {
            PermissionMode::Read
        } else {
            current_permission_mode(&self.state.config)
        }
    }

    pub async fn execute_tool(&self, name: &str, args: Map<String, Value>) -> CallToolResult {
        self.state.total_calls.fetch_add(1, Ordering::Relaxed);

        let Some(def) = self.state.catalog.iter().find(|t| t.name == name) else {
            self.state.total_errors.fetch_add(1, Ordering::Relaxed);
            return err_result(&McpAppError::NotFound(format!("Unknown tool '{name}'")));
        };

        if self.state.config.disabled_tools.contains(name) {
            self.state.total_errors.fetch_add(1, Ordering::Relaxed);
            return err_result(&McpAppError::PermissionDenied(format!(
                "Tool '{name}' is disabled by MCP_DISABLED_TOOLS"
            )));
        }

        let perm = self.effective_permission();
        if def.min_permission > perm {
            self.state.total_errors.fetch_add(1, Ordering::Relaxed);
            return err_result(&McpAppError::PermissionDenied(format!(
                "Tool '{name}' requires permission '{}' but active mode is '{}'",
                def.min_permission.as_str(),
                perm.as_str()
            )));
        }

        let action = args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if action.is_empty() {
            self.state.total_errors.fetch_add(1, Ordering::Relaxed);
            return err_result(&McpAppError::InvalidParams(
                "Missing required 'action' parameter".to_string(),
            ));
        }

        let timeout_secs = self.state.config.tool_timeout_secs;
        let fut = async {
            if let Some(res) = dispatch_local_tool(&self.state, name, action, &args).await {
                return res;
            }
            if let Some(res) = dispatch_cloud_tool(&self.state, name, action, &args).await {
                return res;
            }
            Err(McpAppError::NotFound(format!(
                "No handler registered for tool '{name}'"
            )))
        };

        let result = match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
            Ok(r) => r,
            Err(_) => Err(McpAppError::Timeout(timeout_secs)),
        };

        match result {
            Ok(val) => {
                let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Err(e) => {
                self.state.total_errors.fetch_add(1, Ordering::Relaxed);
                err_result(&e)
            }
        }
    }
}

fn err_result(e: &McpAppError) -> CallToolResult {
    let envelope = e.to_json_envelope();
    let text = serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| envelope.to_string());
    CallToolResult::error(vec![ContentBlock::text(text)])
}

impl ServerHandler for TerraformMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        );
        info.protocol_version = ProtocolVersion::V_2025_06_18;
        info.server_info = Implementation::new("terraform-mcp-rs", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(
            "Comprehensive Terraform, OpenTofu, Terragrunt, and HCP Terraform / TFE MCP server in Rust. \
             Use `terraform_tools` to inspect or filter toolsets, `tf_registry_*` / `opentofu_registry` / `cloud_provider_docs` for docs, \
             `tfe_*` for HCP Terraform/TFE, `tf_local_*` / `terragrunt_*` for local CLI workflows, and `hcl_*` / `tf_security_*` / `tf_cost_*` for analysis."
                .to_string(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let perm = self.effective_permission();
        let req_filter = current_toolset_filter();
        let tools = self
            .state
            .catalog
            .iter()
            .filter(|t| {
                !self.state.config.disabled_tools.contains(t.name)
                    && t.min_permission <= perm
                    && self.state.is_toolset_active(t.toolset)
                    && req_filter
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(&t.toolset))
            })
            .map(ToolDef::to_mcp_tool)
            .collect();

        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        Ok(CallToolResponse::Complete(
            self.execute_tool(request.name.as_ref(), args).await,
        ))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(list_static_resources())
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        Ok(list_resource_templates())
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        read_resource_uri(&self.state, &request.uri)
            .await
            .map(ReadResourceResponse::Complete)
            .map_err(|msg| McpError::resource_not_found(msg, None))
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(list_prompts())
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RmcpRequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        get_prompt(&request.name, request.arguments.as_ref())
            .map(GetPromptResponse::Complete)
            .map_err(|msg| McpError::invalid_params(msg, None))
    }
}
