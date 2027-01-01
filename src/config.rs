use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::Result;

/// Ordered permission tier for MCP tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionMode {
    Read = 0,
    Write = 1,
    Destructive = 2,
}

impl PermissionMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" | "readonly" | "read-only" => Some(Self::Read),
            "write" => Some(Self::Write),
            "destructive" | "admin" | "all" => Some(Self::Destructive),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }
}

/// Domain toolsets exposed over `/x/{toolset}/mcp` and runtime toggling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Toolset {
    Core,
    Registry,
    RegistryPrivate,
    CloudAdmin,
    CloudWorkspaces,
    CloudRuns,
    CloudVariables,
    CloudGovernance,
    CloudSearch,
    LocalCli,
    LocalState,
    Terragrunt,
    Analysis,
    Security,
    Cost,
    Guidance,
}

impl Toolset {
    pub const ALL: &'static [Toolset] = &[
        Toolset::Core,
        Toolset::Registry,
        Toolset::RegistryPrivate,
        Toolset::CloudAdmin,
        Toolset::CloudWorkspaces,
        Toolset::CloudRuns,
        Toolset::CloudVariables,
        Toolset::CloudGovernance,
        Toolset::CloudSearch,
        Toolset::LocalCli,
        Toolset::LocalState,
        Toolset::Terragrunt,
        Toolset::Analysis,
        Toolset::Security,
        Toolset::Cost,
        Toolset::Guidance,
    ];

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "registry" | "opentofu" => Some(Self::Registry),
            "registry-private" | "registry_private" => Some(Self::RegistryPrivate),
            "cloud-admin" | "cloud_admin" | "admin" => Some(Self::CloudAdmin),
            "cloud-workspaces" | "cloud_workspaces" | "workspaces" => Some(Self::CloudWorkspaces),
            "cloud-runs" | "cloud_runs" | "runs" => Some(Self::CloudRuns),
            "cloud-variables" | "cloud_variables" | "variables" => Some(Self::CloudVariables),
            "cloud-governance" | "cloud_governance" | "governance" => Some(Self::CloudGovernance),
            "cloud-search" | "cloud_search" | "search" => Some(Self::CloudSearch),
            "local-cli" | "local_cli" | "local" | "terraform" => Some(Self::LocalCli),
            "local-state" | "local_state" | "state" => Some(Self::LocalState),
            "terragrunt" => Some(Self::Terragrunt),
            "analysis" | "hcl" | "plan" => Some(Self::Analysis),
            "security" | "scanners" => Some(Self::Security),
            "cost" | "infracost" => Some(Self::Cost),
            "guidance" | "docs" | "best-practices" => Some(Self::Guidance),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Registry => "registry",
            Self::RegistryPrivate => "registry-private",
            Self::CloudAdmin => "cloud-admin",
            Self::CloudWorkspaces => "cloud-workspaces",
            Self::CloudRuns => "cloud-runs",
            Self::CloudVariables => "cloud-variables",
            Self::CloudGovernance => "cloud-governance",
            Self::CloudSearch => "cloud-search",
            Self::LocalCli => "local-cli",
            Self::LocalState => "local-state",
            Self::Terragrunt => "terragrunt",
            Self::Analysis => "analysis",
            Self::Security => "security",
            Self::Cost => "cost",
            Self::Guidance => "guidance",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Core => "Server metadata, dynamic toolsets, tool search, and metrics",
            Self::Registry => {
                "Public Terraform Registry, OpenTofu Registry, and AWS/Azure/GCP provider & module docs"
            }
            Self::RegistryPrivate => "HCP Terraform / TFE private registry modules and providers",
            Self::CloudAdmin => {
                "HCP Terraform / TFE identity, orgs, entitlements, explorer, projects, and teams"
            }
            Self::CloudWorkspaces => {
                "HCP Terraform / TFE workspace lifecycle, locking, no-code, and resources"
            }
            Self::CloudRuns => {
                "HCP Terraform / TFE runs, plans, logs, applies, cost estimates, health assessments, and Sentinel mocks"
            }
            Self::CloudVariables => {
                "HCP Terraform / TFE workspace variables and variable sets (incl. project assignment)"
            }
            Self::CloudGovernance => {
                "HCP Terraform / TFE tags, policy sets, stacks, state versions, and state outputs"
            }
            Self::CloudSearch => "HCP Terraform no-code resource search and import preparation",
            Self::LocalCli => {
                "Local Terraform CLI init, validate, fmt, plan/saved-plans, apply, destroy, schema, and lockfile"
            }
            Self::LocalState => {
                "Local state inspection, drift detection, workspaces, import, mv, rm, and taint"
            }
            Self::Terragrunt => {
                "Terragrunt CLI workflows, HCL config templates, 1.0 validator, docs search, and error diagnostics"
            }
            Self::Analysis => {
                "Pure-Rust HCL analysis, plan risk scoring, 19+ policy rules, blast radius, dependency graphs, and HCL codegen"
            }
            Self::Security => {
                "tflint, checkov, trivy, kics, conftest runners, built-in scanner, hardening, and compliance reports"
            }
            Self::Cost => "Infracost breakdown/diff runner and cost optimization reporting",
            Self::Guidance => {
                "Terraform/OpenTofu/Terragrunt best practices, architecture, and CI testing strategy"
            }
        }
    }
}

/// Application configuration loaded from environment variables and CLI flags.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub public_base_url: Option<String>,
    pub auth_secret: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub legacy_session_mode: bool,
    pub permission_mode: PermissionMode,
    pub request_timeout_secs: u64,
    pub tool_timeout_secs: u64,
    pub command_timeout_secs: u64,
    pub disabled_tools: HashSet<String>,

    // Public Registries
    pub registry_url: String,
    pub opentofu_registry_url: String,

    // HCP Terraform / TFE
    pub tfe_address: String,
    pub tfe_token: Option<String>,
    pub tfe_skip_tls_verify: bool,
    pub tfe_max_response_bytes: usize,
    pub tfe_shared_secret: Option<String>,
    pub organization_allowlist: Vec<String>,
    pub default_organization: Option<String>,
    pub default_query_workspace: Option<String>,
    pub default_import_workspace: Option<String>,

    // Safety gates (matching hashicorp/terraform-mcp-server & nwiizo/tfmcp)
    pub enable_tf_operations: bool,
    pub allow_dangerous_ops: bool,
    pub delete_enabled: bool,
    pub allow_auto_approve: bool,
    pub max_resources: usize,

    // Local Terraform workspace
    pub terraform_dir: PathBuf,
    pub infracost_api_key: Option<String>,
}

impl AppConfig {
    pub fn try_from_env() -> Result<Self> {
        let host = std::env::var("MCP_HOST")
            .or_else(|_| std::env::var("TRANSPORT_HOST"))
            .unwrap_or_else(|_| "127.0.0.1".to_string());

        let port = std::env::var("PORT")
            .or_else(|_| std::env::var("TRANSPORT_PORT"))
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(8082);

        let public_base_url = env_non_empty("PUBLIC_BASE_URL");
        let auth_secret = env_non_empty("MCP_AUTH_SECRET");

        let allowed_hosts = env_csv("MCP_ALLOWED_HOSTS");
        let allowed_origins = env_csv("MCP_ALLOWED_ORIGINS");
        let legacy_session_mode = env_bool("MCP_LEGACY_SESSION_MODE", true);

        let permission_mode = std::env::var("MCP_PERMISSION_MODE")
            .ok()
            .and_then(|v| PermissionMode::parse(&v))
            .unwrap_or(PermissionMode::Write);

        let request_timeout_secs = std::env::var("MCP_REQUEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(24)
            .clamp(5, 28);

        let tool_timeout_secs = std::env::var("MCP_TOOL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(120);

        let command_timeout_secs = std::env::var("TFMCP_COMMAND_TIMEOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(900);

        let disabled_tools: HashSet<String> = env_csv("MCP_DISABLED_TOOLS").into_iter().collect();

        let registry_url = env_non_empty("TERRAFORM_REGISTRY_URL")
            .unwrap_or_else(|| "https://registry.terraform.io".to_string())
            .trim_end_matches('/')
            .to_string();

        let opentofu_registry_url = env_non_empty("OPENTOFU_REGISTRY_URL")
            .unwrap_or_else(|| "https://api.opentofu.org".to_string())
            .trim_end_matches('/')
            .to_string();

        let tfe_address = env_non_empty("TFE_ADDRESS")
            .unwrap_or_else(|| "https://app.terraform.io".to_string())
            .trim_end_matches('/')
            .to_string();

        let tfe_token = env_non_empty("TFE_TOKEN").or_else(|| env_non_empty("TFC_TOKEN"));
        let tfe_skip_tls_verify = env_bool("TFE_SKIP_TLS_VERIFY", false);
        let tfe_max_response_bytes = std::env::var("TFE_MAX_RESPONSE_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v >= 1024)
            .unwrap_or(65_536);

        let tfe_shared_secret = env_non_empty("TF_MCP_SHARED_SECRET");
        let organization_allowlist: Vec<String> = env_csv("MCP_ORGANIZATION_ALLOWLIST")
            .into_iter()
            .map(|o| o.to_ascii_lowercase())
            .collect();

        let default_organization = env_non_empty("TF_CLOUD_ORGANIZATION");
        let fallback_workspace = env_non_empty("TF_WORKSPACE");
        let default_query_workspace =
            env_non_empty("TF_MCP_QUERY_WORKSPACE").or_else(|| fallback_workspace.clone());
        let default_import_workspace =
            env_non_empty("TF_MCP_IMPORT_WORKSPACE").or(fallback_workspace);

        let enable_tf_operations = env_bool("ENABLE_TF_OPERATIONS", false);
        let allow_dangerous_ops = env_bool("TFMCP_ALLOW_DANGEROUS_OPS", false);
        let delete_enabled = env_bool("TFMCP_DELETE_ENABLED", false);
        let allow_auto_approve = env_bool("TFMCP_ALLOW_AUTO_APPROVE", false);
        let max_resources = std::env::var("TFMCP_MAX_RESOURCES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(50);

        let terraform_dir = env_non_empty("TERRAFORM_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        let infracost_api_key = env_non_empty("INFRACOST_API_KEY");

        Ok(Self {
            host,
            port,
            public_base_url,
            auth_secret,
            allowed_hosts,
            allowed_origins,
            legacy_session_mode,
            permission_mode,
            request_timeout_secs,
            tool_timeout_secs,
            command_timeout_secs,
            disabled_tools,
            registry_url,
            opentofu_registry_url,
            tfe_address,
            tfe_token,
            tfe_skip_tls_verify,
            tfe_max_response_bytes,
            tfe_shared_secret,
            organization_allowlist,
            default_organization,
            default_query_workspace,
            default_import_workspace,
            enable_tf_operations,
            allow_dangerous_ops,
            delete_enabled,
            allow_auto_approve,
            max_resources,
            terraform_dir,
            infracost_api_key,
        })
    }

    pub fn is_org_allowed(&self, org: &str) -> bool {
        if self.organization_allowlist.is_empty() {
            return true;
        }
        let needle = org.trim().to_ascii_lowercase();
        self.organization_allowlist.iter().any(|o| o == &needle)
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(default)
}

fn env_csv(key: &str) -> Vec<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
