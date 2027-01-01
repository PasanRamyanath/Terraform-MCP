use rmcp::model::{
    ListResourceTemplatesResult, ListResourcesResult, ReadResourceResult, Resource,
    ResourceContents, ResourceTemplate,
};
use serde_json::json;

use crate::config::Toolset;
use crate::guidance::{provider_best_practices, terraform_best_practices};
use crate::mcp::server::AppState;

pub fn list_static_resources() -> ListResourcesResult {
    let entries = [
        (
            "terraform://style-guide",
            "Terraform HCL Style Guide",
            "HashiCorp & community HCL formatting, naming, variable, and block conventions",
            "text/markdown",
        ),
        (
            "terraform://module-development",
            "Terraform Module Development Guide",
            "Standard module layout, composition, version pinning, and testing standards",
            "text/markdown",
        ),
        (
            "terraform://aws-best-practices",
            "AWS Terraform Best Practices",
            "AWS provider default_tags, OIDC auth, S3 lockfile backend, and vetted modules",
            "application/json",
        ),
        (
            "terraform://azure-best-practices",
            "Azure Terraform Best Practices",
            "AzureRM/AzAPI backend, Managed Identity, and Azure Verified Modules (AVM)",
            "application/json",
        ),
        (
            "terraform://gcp-best-practices",
            "GCP Terraform Best Practices",
            "Workload Identity Federation, GCS remote state, and Cloud Foundation Toolkit",
            "application/json",
        ),
        (
            "terraform://terragrunt-guide",
            "Terragrunt 1.0+ Reference Guide",
            "Terragrunt root.hcl includes, dependency mock_outputs, and run --all patterns",
            "text/markdown",
        ),
        (
            "terraform://security-checklist",
            "Terraform Security & Policy Checklist",
            "Pre-apply security gates, secret redaction, lockfile integrity, and Checkov/Trivy/OPA",
            "application/json",
        ),
        (
            "terraform://server/status",
            "Terraform MCP Server Status",
            "Live server configuration, permission tier, safety gates, and active endpoints",
            "application/json",
        ),
        (
            "terraform://server/toolsets",
            "Terraform MCP Toolsets Catalog",
            "All 16 domain toolsets and active runtime toggle status",
            "application/json",
        ),
        (
            "terraform://server/metrics",
            "Terraform MCP Server Metrics",
            "Live tool call counters, error counts, and saved plan inventory",
            "application/json",
        ),
    ];

    let resources = entries
        .into_iter()
        .map(|(uri, name, desc, mime)| {
            Resource::new(uri, name)
                .with_description(desc)
                .with_mime_type(mime)
        })
        .collect();

    ListResourcesResult::with_all_items(resources)
}

pub fn list_resource_templates() -> ListResourceTemplatesResult {
    let templates = [
        (
            "terraform://registry/provider/{namespace}/{name}",
            "Terraform Registry Provider Summary",
            "Fetch latest metadata and documentation links for a Terraform Registry provider",
            "application/json",
        ),
        (
            "terraform://opentofu/provider/{namespace}/{name}",
            "OpenTofu Registry Provider Summary",
            "Fetch provider index metadata from api.opentofu.org",
            "application/json",
        ),
        (
            "terraform://guidance/{topic}",
            "Terraform Best Practices by Topic",
            "Curated guidance for topics: general, state, modules, security",
            "application/json",
        ),
    ]
    .into_iter()
    .map(|(uri_template, name, desc, mime)| {
        ResourceTemplate::new(uri_template, name)
            .with_description(desc)
            .with_mime_type(mime)
    })
    .collect();

    ListResourceTemplatesResult::with_all_items(templates)
}

pub async fn read_resource_uri(state: &AppState, uri: &str) -> Result<ReadResourceResult, String> {
    let (mime, text) = match uri {
        "terraform://style-guide" => (
            "text/markdown",
            "# Terraform HCL Style Guide\n\n\
             - Format all files with `terraform fmt -recursive` (2-space indentation, aligned `=`).\n\
             - Use `snake_case` for all resource, variable, local, and output identifiers.\n\
             - Do not repeat the resource type in the resource name (use `aws_vpc.main`, not `aws_vpc.main_vpc`).\n\
             - Order top-level blocks: `terraform`, `provider`, `data`, `resource`, `module`, `variable`, `output`.\n\
             - Prefer `for_each` over `count` for collections to prevent destructive index shifting.\n\
             - Always declare explicit `type` and `description` on every `variable` and `output`.\n"
                .to_string(),
        ),
        "terraform://module-development" => (
            "text/markdown",
            "# Terraform Module Development Guide\n\n\
             - Standard files: `main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`, `README.md`, `examples/`.\n\
             - Pin `required_version` and `required_providers` with pessimistic constraints (`~> X.Y`).\n\
             - Keep module trees shallow (max 1–2 nesting levels); pass dependencies via explicit inputs.\n\
             - Never place `provider {}` blocks inside reusable child modules.\n\
             - Add native `tests/*.tftest.hcl` using mock providers (Terraform 1.7+).\n"
                .to_string(),
        ),
        "terraform://aws-best-practices" => (
            "application/json",
            serde_json::to_string_pretty(&provider_best_practices("aws", Some("general")))
                .unwrap_or_default(),
        ),
        "terraform://azure-best-practices" => (
            "application/json",
            serde_json::to_string_pretty(&provider_best_practices("azure", Some("general")))
                .unwrap_or_default(),
        ),
        "terraform://gcp-best-practices" => (
            "application/json",
            serde_json::to_string_pretty(&provider_best_practices("gcp", Some("general")))
                .unwrap_or_default(),
        ),
        "terraform://terragrunt-guide" => (
            "text/markdown",
            "# Terragrunt 1.0+ Reference Guide\n\n\
             - Use labeled includes: `include \"root\" { path = find_in_parent_folders(\"root.hcl\") }`.\n\
             - Prefer `terragrunt run --all plan` over deprecated `run-all`.\n\
             - Always define `mock_outputs` with `mock_outputs_allowed_terraform_commands = [\"validate\", \"plan\"]` on `dependency` blocks.\n\
             - Use `remote_state` with `generate = { path = \"backend.tf\", if_exists = \"overwrite_terragrunt\" }`.\n"
                .to_string(),
        ),
        "terraform://security-checklist" => (
            "application/json",
            serde_json::to_string_pretty(&terraform_best_practices(Some("security")))
                .unwrap_or_default(),
        ),
        "terraform://server/status" => (
            "application/json",
            serde_json::to_string_pretty(&state.status_json()).unwrap_or_default(),
        ),
        "terraform://server/toolsets" => {
            let list: Vec<_> = Toolset::ALL
                .iter()
                .map(|t| {
                    json!({
                        "name": t.as_str(),
                        "description": t.description(),
                        "active": state.is_toolset_active(*t),
                    })
                })
                .collect();
            (
                "application/json",
                serde_json::to_string_pretty(&json!({ "toolsets": list })).unwrap_or_default(),
            )
        }
        "terraform://server/metrics" => (
            "application/json",
            serde_json::to_string_pretty(&state.metrics_json()).unwrap_or_default(),
        ),
        _ if uri.starts_with("terraform://guidance/") => {
            let topic = uri.trim_start_matches("terraform://guidance/");
            (
                "application/json",
                serde_json::to_string_pretty(&terraform_best_practices(Some(topic)))
                    .unwrap_or_default(),
            )
        }
        _ if uri.starts_with("terraform://registry/provider/") => {
            let rest = uri.trim_start_matches("terraform://registry/provider/");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 2 {
                return Err(format!("Invalid provider resource URI: {uri}"));
            }
            let data = state
                .registry
                .get_latest_provider_version(parts[0], parts[1])
                .await
                .map_err(|e| e.to_string())?;
            (
                "application/json",
                serde_json::to_string_pretty(&data).unwrap_or_default(),
            )
        }
        _ if uri.starts_with("terraform://opentofu/provider/") => {
            let rest = uri.trim_start_matches("terraform://opentofu/provider/");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 2 {
                return Err(format!("Invalid OpenTofu provider resource URI: {uri}"));
            }
            let data = state
                .opentofu
                .opentofu_get_provider(parts[0], parts[1], None)
                .await
                .map_err(|e| e.to_string())?;
            (
                "application/json",
                serde_json::to_string_pretty(&data).unwrap_or_default(),
            )
        }
        _ => return Err(format!("Resource not found: {uri}")),
    };

    Ok(ReadResourceResult::new(vec![
        ResourceContents::text(text, uri).with_mime_type(mime),
    ]))
}
