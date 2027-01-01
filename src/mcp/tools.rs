use std::sync::Arc;

use rmcp::model::{Tool, ToolAnnotations};
use serde_json::{Map, Value};

use crate::config::{PermissionMode, Toolset};
use crate::mcp::schema::{
    action_schema, bool_prop, int_prop, num_prop, obj_prop, str_array_prop, str_enum_prop, str_prop,
};

#[derive(Clone)]
pub struct ToolDef {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub toolset: Toolset,
    pub min_permission: PermissionMode,
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub schema: Arc<Map<String, Value>>,
}

impl ToolDef {
    pub fn to_mcp_tool(&self) -> Tool {
        let annotations = ToolAnnotations::with_title(self.title)
            .read_only(self.read_only)
            .destructive(self.destructive)
            .idempotent(self.idempotent)
            .open_world(true);

        Tool::new(self.name, self.description, self.schema.clone())
            .with_title(self.title)
            .with_annotations(annotations)
    }
}

/// Complete catalog of 34 consolidated action-dispatched Terraform/OpenTofu/Terragrunt MCP tools
/// (well below Google Gemini Web Console's 128-tool cap).
pub fn build_tool_catalog() -> Vec<ToolDef> {
    vec![
        // 1. Core meta
        ToolDef {
            name: "terraform_tools",
            title: "Terraform MCP Toolsets & Server Control",
            description: "List/activate/deactivate/reset domain toolsets, search available tools, inspect server status, safety gates, and live metrics.",
            toolset: Toolset::Core,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "list_toolsets",
                    "activate_group",
                    "deactivate_group",
                    "reset_groups",
                    "search_tools",
                    "server_status",
                    "get_metrics",
                ],
                vec![
                    (
                        "toolset",
                        str_prop(
                            "Toolset name to activate or deactivate (e.g. registry, cloud-runs, local-cli, terragrunt, analysis, security)",
                        ),
                    ),
                    ("query", str_prop("Search query for search_tools")),
                ],
                &[],
            ),
        },
        // 2. Public Terraform Registry Providers
        ToolDef {
            name: "tf_registry_providers",
            title: "Terraform Registry Providers & Docs",
            description: "Query public Terraform Registry providers: latest version, provider metadata, search resource/data-source/function/guide docs, fetch doc by ID, and inspect capabilities.",
            toolset: Toolset::Registry,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "get_latest_version",
                    "get_details",
                    "search_docs",
                    "get_doc",
                    "get_capabilities",
                ],
                vec![
                    ("namespace", str_prop("Provider namespace (e.g. hashicorp)")),
                    (
                        "name",
                        str_prop("Provider name (e.g. aws, azurerm, google)"),
                    ),
                    ("version", str_prop("Optional provider version or 'latest'")),
                    (
                        "service_slug",
                        str_prop("Resource/data-source slug for search_docs (e.g. s3_bucket)"),
                    ),
                    (
                        "category",
                        str_enum_prop(
                            "Doc category filter",
                            &[
                                "resources",
                                "data-sources",
                                "functions",
                                "guides",
                                "overview",
                                "actions",
                                "list-resources",
                            ],
                        ),
                    ),
                    (
                        "doc_id",
                        str_prop("Document ID returned by search_docs for get_doc"),
                    ),
                ],
                &[],
            ),
        },
        // 3. Public Terraform Registry Modules (+ GitHub Deep Introspection)
        ToolDef {
            name: "tf_registry_modules",
            title: "Terraform Registry & GitHub Modules",
            description: "Search public Terraform Registry modules, get module details/latest version, or deeply inspect any GitHub module's variables.tf, outputs.tf, submodules, and releases.",
            toolset: Toolset::Registry,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "search",
                    "get_details",
                    "get_latest_version",
                    "inspect_github_module",
                ],
                vec![
                    ("query", str_prop("Search query for modules")),
                    (
                        "namespace",
                        str_prop("Module namespace (e.g. terraform-aws-modules) or GitHub owner"),
                    ),
                    (
                        "name",
                        str_prop("Module name (e.g. vpc) or GitHub repository name"),
                    ),
                    (
                        "provider",
                        str_prop("Target cloud provider (e.g. aws, azurerm, google)"),
                    ),
                    (
                        "version",
                        str_prop("Optional module version or Git ref/branch"),
                    ),
                    ("limit", int_prop("Max search results (1-50)")),
                ],
                &[],
            ),
        },
        // 4. Public Terraform Registry Policies
        ToolDef {
            name: "tf_registry_policies",
            title: "Terraform Registry Policies",
            description: "Search and inspect Sentinel and OPA policy libraries published on the public Terraform Registry.",
            toolset: Toolset::Registry,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &["search", "get_details"],
                vec![
                    ("query", str_prop("Search query for policies")),
                    ("namespace", str_prop("Policy namespace")),
                    ("name", str_prop("Policy library name")),
                    ("version", str_prop("Optional policy version")),
                    ("limit", int_prop("Max search results (1-50)")),
                ],
                &[],
            ),
        },
        // 5. OpenTofu Registry
        ToolDef {
            name: "opentofu_registry",
            title: "OpenTofu Registry (api.opentofu.org)",
            description: "Search OpenTofu Registry documentation, inspect OpenTofu providers and markdown docs, fetch modules and READMEs, and list top providers.",
            toolset: Toolset::Registry,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "search_docs",
                    "get_provider",
                    "get_provider_doc",
                    "get_module",
                    "get_module_readme",
                    "top_providers",
                ],
                vec![
                    ("query", str_prop("Search query for OpenTofu registry")),
                    ("namespace", str_prop("Provider or module namespace")),
                    ("name", str_prop("Provider or module name")),
                    ("target", str_prop("Module target provider (e.g. aws)")),
                    ("version", str_prop("Version string (e.g. v5.70.0)")),
                    (
                        "kind",
                        str_enum_prop(
                            "Provider doc kind",
                            &["resources", "datasources", "functions", "guides"],
                        ),
                    ),
                    (
                        "doc_name",
                        str_prop("Document filename stem (e.g. s3_bucket)"),
                    ),
                ],
                &[],
            ),
        },
        // 6. Direct Cloud Provider Docs (AWS, AWSCC, AzureRM, AzAPI, AVM, GCP)
        ToolDef {
            name: "cloud_provider_docs",
            title: "AWS, Azure & GCP Provider Docs & AVM",
            description: "Fetch direct upstream provider documentation for AWS, AWSCC, AzureRM, AzAPI, and GCP, or search Azure Verified Modules (AVM) indexes.",
            toolset: Toolset::Registry,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "search_aws",
                    "search_awscc",
                    "search_azurerm",
                    "search_azapi",
                    "search_avm",
                    "search_gcp",
                ],
                vec![
                    (
                        "asset_name",
                        str_prop(
                            "Resource or data-source name (e.g. aws_s3_bucket, azurerm_storage_account, google_compute_instance)",
                        ),
                    ),
                    (
                        "asset_type",
                        str_enum_prop("Asset type", &["resource", "data_source"]),
                    ),
                    ("query", str_prop("Search query for AVM modules")),
                    (
                        "category",
                        str_enum_prop("AVM module category", &["resource", "pattern"]),
                    ),
                ],
                &[],
            ),
        },
        // 7. HCP Terraform / TFE Private Registry
        ToolDef {
            name: "tfe_private_registry",
            title: "HCP Terraform / TFE Private Registry",
            description: "Search and inspect private modules and private providers in an HCP Terraform or Terraform Enterprise organization.",
            toolset: Toolset::RegistryPrivate,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "search_modules",
                    "get_module_details",
                    "search_providers",
                    "get_provider_details",
                ],
                vec![
                    (
                        "organization",
                        str_prop("HCP Terraform / TFE organization name"),
                    ),
                    ("query", str_prop("Optional search filter")),
                    ("namespace", str_prop("Module/provider namespace")),
                    ("name", str_prop("Module or provider name")),
                    ("provider", str_prop("Module target provider (e.g. aws)")),
                    (
                        "registry_name",
                        str_enum_prop("Registry visibility", &["private", "public"]),
                    ),
                    ("version", str_prop("Optional module version")),
                ],
                &[],
            ),
        },
        // 8. HCP Terraform / TFE Account, Orgs, Entitlements & Explorer
        ToolDef {
            name: "tfe_account_orgs",
            title: "HCP Terraform Account, Orgs & Explorer",
            description: "Inspect authenticated HCP Terraform / TFE identity, token permissions, organizations, entitlements, and run Explorer fleet queries.",
            toolset: Toolset::CloudAdmin,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "whoami",
                    "get_token_permissions",
                    "list_orgs",
                    "get_org_entitlements",
                    "explorer_query",
                ],
                vec![
                    ("organization", str_prop("Organization name")),
                    (
                        "query_type",
                        str_enum_prop(
                            "Explorer view type",
                            &["workspaces", "tf_versions", "providers", "modules"],
                        ),
                    ),
                    ("page_size", int_prop("Page size (1-100)")),
                ],
                &[],
            ),
        },
        // 9. HCP Terraform / TFE Projects
        ToolDef {
            name: "tfe_projects",
            title: "HCP Terraform Projects",
            description: "List, inspect, create, update, move workspaces into, or delete HCP Terraform / TFE projects.",
            toolset: Toolset::CloudAdmin,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "list",
                    "get",
                    "create",
                    "update",
                    "move_workspaces",
                    "delete",
                ],
                vec![
                    ("organization", str_prop("Organization name")),
                    ("project_id", str_prop("Project ID (prj-...)")),
                    ("name", str_prop("Project name")),
                    ("query", str_prop("Optional filter query")),
                    (
                        "workspace_ids",
                        str_array_prop("Workspace IDs to move into project"),
                    ),
                ],
                &[],
            ),
        },
        // 10. HCP Terraform / TFE Teams
        ToolDef {
            name: "tfe_teams",
            title: "HCP Terraform Teams & RBAC",
            description: "List, inspect, create, add members, grant workspace/project access, or delete HCP Terraform / TFE teams.",
            toolset: Toolset::CloudAdmin,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "list",
                    "get",
                    "create",
                    "add_member",
                    "grant_access",
                    "delete",
                ],
                vec![
                    ("organization", str_prop("Organization name")),
                    ("team_id", str_prop("Team ID (team-...)")),
                    ("name", str_prop("Team name")),
                    (
                        "visibility",
                        str_enum_prop("Team visibility", &["secret", "organization"]),
                    ),
                    ("usernames", str_array_prop("Usernames to add to team")),
                    ("workspace_id", str_prop("Workspace ID for grant_access")),
                    (
                        "access",
                        str_enum_prop("Access level", &["read", "plan", "write", "admin"]),
                    ),
                ],
                &[],
            ),
        },
        // 11. HCP Terraform / TFE Workspaces
        ToolDef {
            name: "tfe_workspaces",
            title: "HCP Terraform Workspaces",
            description: "List, inspect, create (standard or no-code), update, lock/unlock/force-unlock, list managed resources, or safely delete HCP Terraform workspaces.",
            toolset: Toolset::CloudWorkspaces,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "list",
                    "get",
                    "create",
                    "create_no_code",
                    "update",
                    "lock",
                    "unlock",
                    "force_unlock",
                    "list_resources",
                    "delete_safely",
                ],
                vec![
                    ("organization", str_prop("Organization name")),
                    ("workspace_id", str_prop("Workspace ID (ws-...)")),
                    ("workspace_name", str_prop("Workspace name")),
                    ("search", str_prop("Optional search filter")),
                    (
                        "no_code_module_id",
                        str_prop("No-code module ID (nocode-...)"),
                    ),
                    ("project_id", str_prop("Optional project ID")),
                    ("reason", str_prop("Optional lock reason")),
                    (
                        "attributes",
                        obj_prop("Workspace attributes JSON object for create/update"),
                    ),
                ],
                &[],
            ),
        },
        // 12. HCP Terraform / TFE Runs
        ToolDef {
            name: "tfe_runs",
            title: "HCP Terraform Runs",
            description: "List, inspect, read comments, create, apply, discard, cancel, force-cancel, or force-execute HCP Terraform runs.",
            toolset: Toolset::CloudRuns,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "list",
                    "get",
                    "comments",
                    "create",
                    "apply",
                    "discard",
                    "cancel",
                    "force_cancel",
                    "force_execute",
                ],
                vec![
                    ("workspace_id", str_prop("Workspace ID (ws-...)")),
                    ("run_id", str_prop("Run ID (run-...)")),
                    ("message", str_prop("Run message or action comment")),
                    (
                        "is_destroy",
                        bool_prop("Create a destroy run (requires ENABLE_TF_OPERATIONS)"),
                    ),
                    (
                        "auto_apply",
                        bool_prop("Auto-apply run (requires ENABLE_TF_OPERATIONS)"),
                    ),
                    ("refresh_only", bool_prop("Create a refresh-only run")),
                    ("page_size", int_prop("Page size (1-100)")),
                ],
                &[],
            ),
        },
        // 13. HCP Terraform / TFE Plans, Applies, Cost & Health Assessments
        ToolDef {
            name: "tfe_plans_applies",
            title: "HCP Terraform Plans, Applies, Cost & Drift",
            description: "Inspect plan details, plan logs, plan JSON, Sentinel mocks, apply details/logs, cost estimates, and health/drift assessment results.",
            toolset: Toolset::CloudRuns,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "get_plan",
                    "get_plan_logs",
                    "get_plan_json",
                    "get_sentinel_mock",
                    "get_apply",
                    "get_apply_logs",
                    "get_cost_estimate",
                    "get_assessment_result",
                ],
                vec![
                    ("plan_id", str_prop("Plan ID (plan-...)")),
                    ("apply_id", str_prop("Apply ID (apply-...)")),
                    ("cost_estimate_id", str_prop("Cost estimate ID (ce-...)")),
                    (
                        "assessment_id",
                        str_prop("Assessment result ID (asmtres-...)"),
                    ),
                ],
                &[],
            ),
        },
        // 14. HCP Terraform / TFE Workspace Variables
        ToolDef {
            name: "tfe_workspace_vars",
            title: "HCP Terraform Workspace Variables",
            description: "List, create, update, or delete Terraform and environment variables on an HCP Terraform workspace.",
            toolset: Toolset::CloudVariables,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &["list", "create", "update", "delete"],
                vec![
                    ("workspace_id", str_prop("Workspace ID (ws-...)")),
                    ("var_id", str_prop("Variable ID (var-...)")),
                    ("key", str_prop("Variable key")),
                    ("value", str_prop("Variable value")),
                    (
                        "category",
                        str_enum_prop("Variable category", &["terraform", "env"]),
                    ),
                    ("description", str_prop("Variable description")),
                    ("hcl", bool_prop("Parse value as HCL")),
                    ("sensitive", bool_prop("Mark variable as sensitive")),
                ],
                &[],
            ),
        },
        // 15. HCP Terraform / TFE Variable Sets
        ToolDef {
            name: "tfe_varsets",
            title: "HCP Terraform Variable Sets",
            description: "Manage organization variable sets: list, get, create, update, delete, manage variables inside sets, and attach/detach workspaces or projects.",
            toolset: Toolset::CloudVariables,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "list",
                    "get",
                    "create",
                    "update",
                    "delete",
                    "list_vars",
                    "create_var",
                    "update_var",
                    "delete_var",
                    "attach_workspaces",
                    "detach_workspaces",
                    "assign_projects",
                    "unassign_projects",
                ],
                vec![
                    ("organization", str_prop("Organization name")),
                    ("varset_id", str_prop("Variable set ID (varset-...)")),
                    ("var_id", str_prop("Variable ID (var-...)")),
                    ("name", str_prop("Variable set name")),
                    ("description", str_prop("Description")),
                    ("global", bool_prop("Apply globally to all workspaces")),
                    ("key", str_prop("Variable key")),
                    ("value", str_prop("Variable value")),
                    (
                        "category",
                        str_enum_prop("Variable category", &["terraform", "env"]),
                    ),
                    ("hcl", bool_prop("Parse value as HCL")),
                    ("sensitive", bool_prop("Mark variable sensitive")),
                    (
                        "workspace_ids",
                        str_array_prop("Workspace IDs to attach/detach"),
                    ),
                    (
                        "project_ids",
                        str_array_prop("Project IDs to assign/unassign"),
                    ),
                ],
                &[],
            ),
        },
        // 16. HCP Terraform / TFE Tags & Policy Sets
        ToolDef {
            name: "tfe_tags_policies",
            title: "HCP Terraform Workspace Tags & Policy Sets",
            description: "Read, add, or remove workspace tags, list workspace policy sets, and attach Sentinel/OPA policy sets to workspaces.",
            toolset: Toolset::CloudGovernance,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: false,
            idempotent: false,
            schema: action_schema(
                &[
                    "read_tags",
                    "create_tags",
                    "delete_tags",
                    "list_policy_sets",
                    "attach_policy_set",
                ],
                vec![
                    ("workspace_id", str_prop("Workspace ID (ws-...)")),
                    ("policy_set_id", str_prop("Policy set ID (polset-...)")),
                    ("tags", str_array_prop("Tag names")),
                    (
                        "workspace_ids",
                        str_array_prop("Workspace IDs for attach_policy_set"),
                    ),
                ],
                &[],
            ),
        },
        // 17. HCP Terraform / TFE Stacks & State Versions
        ToolDef {
            name: "tfe_stacks_state",
            title: "HCP Terraform Stacks & State Versions",
            description: "List/inspect HCP Terraform Stacks, list/get state versions, list/get state version outputs, and inspect errored state.",
            toolset: Toolset::CloudGovernance,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "list_stacks",
                    "get_stack",
                    "list_state_versions",
                    "get_state_version",
                    "list_state_outputs",
                    "get_state_output",
                    "get_errored_state",
                ],
                vec![
                    ("organization", str_prop("Organization name")),
                    ("workspace_name", str_prop("Workspace name")),
                    ("workspace_id", str_prop("Workspace ID (ws-...)")),
                    ("stack_id", str_prop("Stack ID (st-...)")),
                    ("state_version_id", str_prop("State version ID (sv-...)")),
                    ("output_id", str_prop("State version output ID (wsout-...)")),
                ],
                &[],
            ),
        },
        // 18. HCP Terraform No-Code Resource Search & Import Preparation
        ToolDef {
            name: "tfe_search_import",
            title: "HCP Terraform Resource Search & Import",
            description: "Generate Terraform list-resource search queries, inspect list-resource schemas, execute search queries, check status/summary, and prepare/verify HCL import blocks.",
            toolset: Toolset::CloudSearch,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: false,
            idempotent: false,
            schema: action_schema(
                &[
                    "generate_query",
                    "get_schemas",
                    "execute_query",
                    "get_status",
                    "get_summary",
                    "prepare_import",
                    "verify_import_plan",
                ],
                vec![
                    (
                        "provider",
                        str_prop("Provider name (e.g. aws, azurerm, google)"),
                    ),
                    (
                        "resource_type",
                        str_prop("Resource type (e.g. aws_s3_bucket)"),
                    ),
                    ("region", str_prop("Target cloud region")),
                    ("filter", str_prop("Optional tag or attribute filter")),
                    ("workspace_id", str_prop("HCP Terraform workspace ID")),
                    ("run_id", str_prop("Search or import run ID")),
                    (
                        "resource_ids",
                        str_array_prop("Cloud resource IDs to prepare import blocks for"),
                    ),
                ],
                &[],
            ),
        },
        // 19. Local Terraform CLI Workflow
        ToolDef {
            name: "tf_local_workflow",
            title: "Local Terraform CLI Workflow",
            description: "Run local Terraform CLI operations: version, init, validate, fmt, providers, graph, output (secret-redacted), refresh, apply, and destroy (safety-gated).",
            toolset: Toolset::LocalCli,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "version",
                    "init",
                    "validate",
                    "fmt",
                    "providers",
                    "graph",
                    "output",
                    "refresh",
                    "apply",
                    "destroy",
                ],
                vec![
                    (
                        "directory",
                        str_prop("Working directory (defaults to TERRAFORM_DIR)"),
                    ),
                    (
                        "check",
                        bool_prop("For fmt: check formatting without writing"),
                    ),
                    (
                        "recursive",
                        bool_prop("For fmt: format subdirectories recursively"),
                    ),
                    ("upgrade", bool_prop("For init: upgrade providers/modules")),
                    (
                        "auto_approve",
                        bool_prop(
                            "For apply/destroy: auto-approve (requires TFMCP_ALLOW_AUTO_APPROVE)",
                        ),
                    ),
                    ("var_files", str_array_prop("Optional -var-file paths")),
                    (
                        "targets",
                        str_array_prop("Optional -target resource addresses"),
                    ),
                ],
                &[],
            ),
        },
        // 20. Local Saved Plans Workflow
        ToolDef {
            name: "tf_local_plan",
            title: "Local Saved Terraform Plans",
            description: "Safe plan-then-apply workflow: create binary saved plans with tracked plan IDs, inspect JSON plans, list/discard saved plans, apply a verified plan ID, or prepare a full change preview.",
            toolset: Toolset::LocalCli,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "create_plan",
                    "show_plan",
                    "list_plans",
                    "discard_plan",
                    "apply_saved_plan",
                    "prepare_change",
                ],
                vec![
                    ("directory", str_prop("Working directory")),
                    ("plan_id", str_prop("Saved plan ID")),
                    ("destroy", bool_prop("Generate a destroy plan")),
                    (
                        "refresh_only",
                        bool_prop("Generate a refresh-only drift plan"),
                    ),
                    ("var_files", str_array_prop("Optional -var-file paths")),
                    (
                        "targets",
                        str_array_prop("Optional -target resource addresses"),
                    ),
                ],
                &[],
            ),
        },
        // 21. Local Terraform Workspaces
        ToolDef {
            name: "tf_local_workspace",
            title: "Local Terraform CLI Workspaces",
            description: "List, show, select, create, or delete local Terraform CLI workspaces.",
            toolset: Toolset::LocalState,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &["list", "show", "select", "new", "delete"],
                vec![
                    ("directory", str_prop("Working directory")),
                    ("name", str_prop("Workspace name for select/new/delete")),
                ],
                &[],
            ),
        },
        // 22. Local Terraform State & Drift
        ToolDef {
            name: "tf_local_state",
            title: "Local Terraform State & Drift Inspection",
            description: "Inspect local state (list/show/pull with multi-layer secret redaction), move/remove/import/taint/untaint state addresses, audit state safety, and detect drift candidates.",
            toolset: Toolset::LocalState,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "list",
                    "show",
                    "pull",
                    "mv",
                    "rm",
                    "import",
                    "taint",
                    "untaint",
                    "inspect_safety",
                    "detect_drift",
                ],
                vec![
                    ("directory", str_prop("Working directory")),
                    (
                        "address",
                        str_prop("Resource address (e.g. aws_s3_bucket.logs)"),
                    ),
                    ("destination", str_prop("Destination address for mv")),
                    ("import_id", str_prop("Cloud resource ID for import")),
                ],
                &[],
            ),
        },
        // 23. Local Provider Schema & Lockfile Inspection
        ToolDef {
            name: "tf_local_schema",
            title: "Local Provider Schemas & Lockfile Audit",
            description: "Run `terraform providers schema -json`, parse `.terraform.lock.hcl`, validate resource arguments against pinned schemas, and assess provider upgrade impact.",
            toolset: Toolset::LocalCli,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "providers_schema",
                    "inspect_lockfile",
                    "check_arguments",
                    "upgrade_impact",
                ],
                vec![
                    ("directory", str_prop("Working directory")),
                    (
                        "resource_type",
                        str_prop("Optional resource type filter (e.g. aws_s3_bucket)"),
                    ),
                    (
                        "arguments",
                        str_array_prop("Argument names to verify in check_arguments"),
                    ),
                    (
                        "target_provider",
                        str_prop("Provider source for upgrade_impact"),
                    ),
                    (
                        "target_version",
                        str_prop("Target version for upgrade_impact"),
                    ),
                ],
                &[],
            ),
        },
        // 24. Terragrunt CLI Runner
        ToolDef {
            name: "terragrunt_cli",
            title: "Terragrunt CLI Workflows",
            description: "Run Terragrunt CLI commands: version, init, validate, hclfmt, plan, apply, destroy, output, and run_all with --queue-include-dir / --queue-exclude-dir filters.",
            toolset: Toolset::Terragrunt,
            min_permission: PermissionMode::Write,
            read_only: false,
            destructive: true,
            idempotent: false,
            schema: action_schema(
                &[
                    "version", "init", "validate", "hclfmt", "plan", "apply", "destroy", "output",
                    "run_all",
                ],
                vec![
                    ("directory", str_prop("Working directory")),
                    (
                        "subcommand",
                        str_enum_prop(
                            "Subcommand for run_all",
                            &["init", "validate", "plan", "apply", "destroy", "output"],
                        ),
                    ),
                    (
                        "include_dirs",
                        str_array_prop("Directories to include (--queue-include-dir)"),
                    ),
                    (
                        "exclude_dirs",
                        str_array_prop("Directories to exclude (--queue-exclude-dir)"),
                    ),
                    (
                        "auto_approve",
                        bool_prop("Auto-approve apply/destroy (requires TFMCP_ALLOW_AUTO_APPROVE)"),
                    ),
                ],
                &[],
            ),
        },
        // 25. Terragrunt Config Generator, Validator, Docs & Diagnostics
        ToolDef {
            name: "terragrunt_config",
            title: "Terragrunt Config, Validator & Docs",
            description: "Generate Terragrunt HCL templates (remote_state, provider_generation, dependencies, hooks, inputs, cicd), validate Terragrunt 1.0 syntax/deprecations, preview diffs, search docs.terragrunt.com/llms.txt, and diagnose errors.",
            toolset: Toolset::Terragrunt,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "build_config",
                    "validate_config",
                    "diff_preview",
                    "diagnose_error",
                    "function_reference",
                    "cli_reference",
                    "hcl_reference",
                    "search_docs",
                ],
                vec![
                    (
                        "template",
                        str_enum_prop(
                            "Config template for build_config",
                            &[
                                "remote_state",
                                "provider_generation",
                                "dependencies",
                                "hooks",
                                "inputs",
                                "cicd",
                            ],
                        ),
                    ),
                    (
                        "params",
                        obj_prop(
                            "Template parameters JSON object (bucket, region, provider, name, config_path)",
                        ),
                    ),
                    (
                        "hcl",
                        str_prop("Terragrunt HCL content for validate_config or diff_preview"),
                    ),
                    (
                        "proposed_hcl",
                        str_prop("Proposed HCL content for diff_preview"),
                    ),
                    ("error_text", str_prop("Error log text for diagnose_error")),
                    (
                        "query",
                        str_prop("Search query for search_docs or reference filter"),
                    ),
                    ("limit", int_prop("Max search results")),
                ],
                &[],
            ),
        },
        // 26. Pure-Rust HCL Code Analysis
        ToolDef {
            name: "hcl_code_analysis",
            title: "HCL Static Analysis & Module Health",
            description: "Pure-Rust HCL static code analysis, module health & cohesion/coupling grading, module interface & unused variable extraction, local project discovery, performance analysis, and state backend review.",
            toolset: Toolset::Analysis,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "analyze_code",
                    "module_health",
                    "module_interface",
                    "inspect_project",
                    "performance",
                    "state_management",
                    "refactoring_suggestions",
                ],
                vec![
                    ("code", str_prop("Raw HCL code to analyze")),
                    (
                        "directory",
                        str_prop("Local directory to inspect or read .tf files from"),
                    ),
                    (
                        "focus_area",
                        str_prop("Analysis focus (general, security, modularity, performance)"),
                    ),
                    (
                        "state_size_mb",
                        num_prop("Optional state file size in MB for performance analysis"),
                    ),
                    ("workspace_count", int_prop("Optional workspace count")),
                    (
                        "team_size",
                        int_prop("Team size for state_management assessment"),
                    ),
                    (
                        "environment_count",
                        int_prop("Environment count for state_management"),
                    ),
                    (
                        "current_backend",
                        str_prop("Backend type (auto, local, s3, gcs, azurerm, remote)"),
                    ),
                    (
                        "use_workspaces",
                        bool_prop("Whether CLI workspaces are used for environments"),
                    ),
                    (
                        "provider_rate_limit_sensitive",
                        bool_prop("Whether cloud provider API rate limits are a concern"),
                    ),
                ],
                &[],
            ),
        },
        // 27. HCL Dependency Graph & Blast Radius
        ToolDef {
            name: "hcl_dependency_graph",
            title: "HCL Dependency Graph & Blast Radius",
            description: "Build implicit/explicit Terraform resource dependency graphs (Graphviz DOT & Mermaid), and compute 1-hop and transitive blast radius for any resource.",
            toolset: Toolset::Analysis,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &["build_graph", "blast_radius", "mermaid_diagram"],
                vec![
                    (
                        "code",
                        str_prop("Raw HCL code (or omit and pass directory)"),
                    ),
                    (
                        "directory",
                        str_prop("Local directory containing .tf files"),
                    ),
                    (
                        "target_resource",
                        str_prop("Resource address for blast_radius (e.g. aws_vpc.main)"),
                    ),
                ],
                &[],
            ),
        },
        // 28. Plan Analyzer (Risk Score, 19+ Policy Rules, PR Summary, Diff)
        ToolDef {
            name: "hcl_plan_analyzer",
            title: "Terraform Plan Risk & Policy Analyzer",
            description: "Analyze Terraform JSON plans (`terraform show -json`): destroys-first summary, 0-100 risk score, 19+ built-in AWS/Azure/GCP policy checks, rename/moved detection, rollback guidance, PR markdown summary, and plan-vs-plan diff.",
            toolset: Toolset::Analysis,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "summarize_plan",
                    "risk_score",
                    "policy_check",
                    "explain_change",
                    "suggest_rollback",
                    "pr_summary",
                    "diff_plans",
                ],
                vec![
                    ("plan_json", str_prop("Terraform JSON plan string")),
                    (
                        "plan_json_b",
                        str_prop("Second Terraform JSON plan string for diff_plans"),
                    ),
                    (
                        "resource_address",
                        str_prop("Specific resource address for explain_change"),
                    ),
                ],
                &[],
            ),
        },
        // 29. HCL Codegen & Safe Command Builders
        ToolDef {
            name: "hcl_codegen",
            title: "HCL Block & Module Docs Generator",
            description: "Generate HCL `import {}`, `moved {}`, `removed {}`, and remote backend blocks, safe `aztfexport` / `conftest` commands, and Markdown module documentation.",
            toolset: Toolset::Analysis,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "generate_import",
                    "generate_moved",
                    "generate_removed",
                    "generate_backend",
                    "aztfexport_command",
                    "conftest_command",
                    "generate_module_docs",
                ],
                vec![
                    (
                        "to_address",
                        str_prop("Target resource address (e.g. aws_s3_bucket.logs)"),
                    ),
                    (
                        "from_address",
                        str_prop("Source resource address for moved/removed"),
                    ),
                    ("resource_id", str_prop("Cloud resource ID for import")),
                    (
                        "backend_type",
                        str_enum_prop("Backend type", &["s3", "gcs", "azurerm", "remote"]),
                    ),
                    (
                        "bucket",
                        str_prop("Bucket / storage account / organization name"),
                    ),
                    ("region", str_prop("Cloud region")),
                    (
                        "resource_group",
                        str_prop("Azure resource group for aztfexport"),
                    ),
                    (
                        "policy_dir",
                        str_prop("OPA/Rego policy directory for conftest"),
                    ),
                    ("plan_file", str_prop("Plan JSON file path for conftest")),
                    ("code", str_prop("HCL code for generate_module_docs")),
                    (
                        "module_name",
                        str_prop("Module title for generate_module_docs"),
                    ),
                    (
                        "include_usage",
                        bool_prop("Include HCL usage block in module docs"),
                    ),
                    (
                        "include_tables",
                        bool_prop("Include inputs/outputs tables in module docs"),
                    ),
                ],
                &[],
            ),
        },
        // 30. Security Scanners (tflint, checkov, trivy, kics, conftest, built-in)
        ToolDef {
            name: "tf_security_scan",
            title: "Terraform Security & Policy Scanners",
            description: "Run local security/lint scanners (`tflint`, `checkov`, `trivy`, `kics`, `conftest`) or execute the built-in zero-dependency Rust security & secret scanner on any Terraform directory.",
            toolset: Toolset::Security,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "tflint",
                    "checkov",
                    "trivy",
                    "kics",
                    "conftest",
                    "builtin_scan",
                ],
                vec![
                    ("directory", str_prop("Target Terraform directory")),
                    (
                        "framework",
                        str_prop("Optional framework filter (terraform, secrets)"),
                    ),
                    (
                        "severity",
                        str_prop("Minimum severity filter (HIGH,CRITICAL)"),
                    ),
                    ("policy_dir", str_prop("OPA policy directory for conftest")),
                    ("plan_json_path", str_prop("Plan JSON path for conftest")),
                ],
                &[],
            ),
        },
        // 31. Security Compliance & Secret Audit
        ToolDef {
            name: "tf_security_compliance",
            title: "Compliance Summary & Secret Audit",
            description: "Aggregate Checkov/Trivy/KICS outputs into a compliance summary (CIS, SOC2, HIPAA, PCI-DSS), generate hardening checklists, or scan raw text/HCL for leaked secrets.",
            toolset: Toolset::Security,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &["compliance_summary", "hardening_checklist", "secret_scan"],
                vec![
                    ("checkov_output", str_prop("Raw Checkov output")),
                    ("trivy_output", str_prop("Raw Trivy output")),
                    ("kics_output", str_prop("Raw KICS output")),
                    (
                        "framework",
                        str_prop("Compliance framework (CIS, SOC2, HIPAA, PCI-DSS)"),
                    ),
                    ("content", str_prop("Raw text/HCL to scan for secrets")),
                ],
                &[],
            ),
        },
        // 32. Cost Estimation (Infracost & FinOps Report)
        ToolDef {
            name: "tf_cost_estimate",
            title: "Infracost & Terraform FinOps",
            description: "Run Infracost breakdown or diff on a local Terraform directory, or parse Infracost JSON into an actionable FinOps optimization report.",
            toolset: Toolset::Cost,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &["infracost_breakdown", "infracost_diff", "cost_report"],
                vec![
                    ("directory", str_prop("Target Terraform directory")),
                    (
                        "infracost_json",
                        str_prop("Infracost JSON output for cost_report"),
                    ),
                    (
                        "compare_to",
                        str_prop("Baseline Infracost JSON file for infracost_diff"),
                    ),
                    (
                        "include_optimizations",
                        bool_prop("Include cloud FinOps optimization tips"),
                    ),
                ],
                &[],
            ),
        },
        // 33. Best Practices Guidance
        ToolDef {
            name: "tf_best_practices",
            title: "Terraform, OpenTofu & Cloud Best Practices",
            description: "Retrieve curated best practices for Terraform, OpenTofu, Terragrunt, security, and cloud providers (AWS, Azure, GCP).",
            toolset: Toolset::Guidance,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "terraform",
                    "provider",
                    "opentofu",
                    "terragrunt",
                    "security",
                ],
                vec![
                    (
                        "topic",
                        str_prop("Topic (general, state, modules, security)"),
                    ),
                    ("provider", str_prop("Cloud provider (aws, azure, gcp)")),
                ],
                &[],
            ),
        },
        // 34. Architecture & Testing Strategy
        ToolDef {
            name: "tf_architecture_testing",
            title: "IaC Architecture & CI Testing Strategy",
            description: "Generate multi-environment Terraform architecture blueprints, CI/CD testing pyramids, and GitHub Actions/GitLab CI pipeline templates.",
            toolset: Toolset::Guidance,
            min_permission: PermissionMode::Read,
            read_only: true,
            destructive: false,
            idempotent: true,
            schema: action_schema(
                &[
                    "suggest_architecture",
                    "suggest_testing_strategy",
                    "ci_pipeline_template",
                ],
                vec![
                    (
                        "workload_type",
                        str_prop("Workload type (e.g. microservices, data-platform, saas)"),
                    ),
                    (
                        "environments",
                        str_array_prop("Environment names (e.g. dev, staging, prod)"),
                    ),
                    (
                        "multi_region",
                        bool_prop("Whether multi-region deployment is required"),
                    ),
                    (
                        "compliance_profile",
                        str_prop("Compliance profile (standard, soc2, hipaa, pci)"),
                    ),
                    ("team_size", int_prop("Engineering team size")),
                    (
                        "criticality",
                        str_enum_prop(
                            "Deployment criticality",
                            &["low", "medium", "high", "mission-critical"],
                        ),
                    ),
                    (
                        "change_frequency",
                        str_enum_prop(
                            "Change frequency",
                            &["low", "weekly", "daily", "continuous"],
                        ),
                    ),
                    (
                        "ci_system",
                        str_enum_prop(
                            "CI system",
                            &[
                                "github-actions",
                                "gitlab-ci",
                                "azure-devops",
                                "hcp-terraform",
                            ],
                        ),
                    ),
                    (
                        "include_layout",
                        bool_prop("Include reference directory layout"),
                    ),
                    (
                        "include_pipeline",
                        bool_prop("Include pipeline stage summary"),
                    ),
                ],
                &[],
            ),
        },
    ]
}
