use rmcp::model::{
    GetPromptResult, ListPromptsResult, Prompt, PromptArgument, PromptMessage, Role,
};
use serde_json::{Map, Value};

pub fn list_prompts() -> ListPromptsResult {
    let prompts = vec![
        make_prompt(
            "review_terraform_plan",
            "Analyze a Terraform plan JSON for destructive changes, blast radius, policy risks, and PR summary",
            vec![("plan_context", "Plan JSON or directory path", true)],
        ),
        make_prompt(
            "audit_terraform_security",
            "Run a comprehensive security, secret, and compliance audit on a Terraform workspace",
            vec![
                ("directory", "Target Terraform directory", true),
                (
                    "framework",
                    "Compliance framework (CIS, SOC2, HIPAA, PCI-DSS)",
                    false,
                ),
            ],
        ),
        make_prompt(
            "scaffold_terraform_module",
            "Design and scaffold a production-ready Terraform module with tests and documentation",
            vec![
                ("cloud", "Target cloud provider (aws, azure, gcp)", true),
                ("purpose", "Module purpose (e.g., vpc, eks, rds)", true),
            ],
        ),
        make_prompt(
            "migrate_to_opentofu",
            "Plan and verify a safe migration from Terraform to OpenTofu using registry and lockfile checks",
            vec![("directory", "Target IaC directory", true)],
        ),
        make_prompt(
            "setup_terragrunt_stack",
            "Generate a DRY Terragrunt 1.0+ multi-environment stack with remote_state and dependencies",
            vec![
                ("cloud", "Cloud provider (aws, azure, gcp)", true),
                (
                    "environments",
                    "Comma-separated environments (e.g., dev,staging,prod)",
                    false,
                ),
            ],
        ),
        make_prompt(
            "triage_tfe_run_failure",
            "Investigate a failed HCP Terraform / TFE run, plan logs, apply logs, and policy checks",
            vec![("run_id", "HCP Terraform Run ID (run-...)", true)],
        ),
        make_prompt(
            "prepare_hcp_import",
            "Discover unmanaged cloud resources and prepare safe HCP Terraform import blocks",
            vec![
                ("provider", "Cloud provider (aws, azurerm, google)", true),
                ("resource_type", "Resource type to discover/import", true),
            ],
        ),
        make_prompt(
            "optimize_terraform_cost",
            "Run Infracost breakdown and produce actionable FinOps cost-reduction recommendations",
            vec![("directory", "Target Terraform directory", true)],
        ),
        make_prompt(
            "upgrade_provider_safely",
            "Assess lockfile constraints, breaking changes, and upgrade path for a Terraform provider",
            vec![
                (
                    "provider",
                    "Provider namespace/name (e.g., hashicorp/aws)",
                    true,
                ),
                ("target_version", "Desired target version", false),
            ],
        ),
        make_prompt(
            "design_multi_env_architecture",
            "Recommend layered state boundaries, CI/CD testing pyramid, and governance guardrails",
            vec![
                (
                    "workload_type",
                    "Workload description (e.g., microservices, data-platform)",
                    true,
                ),
                ("team_size", "Number of engineers", false),
            ],
        ),
    ];

    ListPromptsResult::with_all_items(prompts)
}

fn make_prompt(name: &str, description: &str, args: Vec<(&str, &str, bool)>) -> Prompt {
    let arguments = args
        .into_iter()
        .map(|(k, desc, req)| {
            PromptArgument::new(k)
                .with_description(desc)
                .with_required(req)
        })
        .collect();
    Prompt::new(name, Some(description), Some(arguments))
}

pub fn get_prompt(
    name: &str,
    args: Option<&Map<String, Value>>,
) -> Result<GetPromptResult, String> {
    let arg = |k: &str, default: &str| -> String {
        args.and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    };

    let (desc, text) = match name {
        "review_terraform_plan" => (
            "Review Terraform plan with risk scoring and blast radius",
            format!(
                "Analyze the following Terraform plan ({}):\n\
                 1. Run `hcl_plan_analyzer(action='summarize_plan')` to get destroys-first counts, risk score, and 19+ policy findings.\n\
                 2. Identify any potential renames that should use `moved` blocks.\n\
                 3. Produce a concise PR review summary and rollback plan.",
                arg("plan_context", ".")
            ),
        ),
        "audit_terraform_security" => (
            "Audit Terraform workspace security and compliance",
            format!(
                "Audit Terraform directory `{}` against `{}`:\n\
                 1. Run `hcl_code_analysis(action='inspect_project')` and `tf_security_scan(action='builtin_scan')`.\n\
                 2. If installed, run `checkov`, `trivy`, and `tflint` via `tf_security_scan`.\n\
                 3. Generate a prioritized remediation report via `tf_security_compliance(action='compliance_summary')`.",
                arg("directory", "."),
                arg("framework", "CIS")
            ),
        ),
        "scaffold_terraform_module" => (
            "Scaffold production Terraform module",
            format!(
                "Design a reusable `{}` Terraform module for `{}`:\n\
                 1. Check latest provider docs with `tf_registry_providers` and `cloud_provider_docs`.\n\
                 2. Follow `terraform://module-development` and `terraform://style-guide`.\n\
                 3. Generate variables, outputs, validations, and module docs with `hcl_codegen(action='generate_module_docs')`.",
                arg("cloud", "aws"),
                arg("purpose", "vpc")
            ),
        ),
        "migrate_to_opentofu" => (
            "Plan Terraform to OpenTofu migration",
            format!(
                "Prepare a safe OpenTofu migration plan for `{}`:\n\
                 1. Inspect `.terraform.lock.hcl` with `tf_local_schema(action='inspect_lockfile')`.\n\
                 2. Verify every provider on `opentofu_registry(action='get_provider')`.\n\
                 3. Check state safety with `tf_local_state(action='inspect_safety')` and outline zero-downtime cutover steps.",
                arg("directory", ".")
            ),
        ),
        "setup_terragrunt_stack" => (
            "Generate Terragrunt 1.0+ stack",
            format!(
                "Build a Terragrunt 1.0+ stack for `{}` across environments `{}`:\n\
                 1. Generate `remote_state`, `provider_generation`, `dependencies`, and `inputs` via `terragrunt_config(action='build_config')`.\n\
                 2. Validate each file with `terragrunt_config(action='validate_config')`.\n\
                 3. Provide the `terragrunt run --all plan` CI command.",
                arg("cloud", "aws"),
                arg("environments", "dev,staging,prod")
            ),
        ),
        "triage_tfe_run_failure" => (
            "Triage HCP Terraform run failure",
            format!(
                "Investigate HCP Terraform run `{}`:\n\
                 1. Fetch run metadata and comments with `tfe_runs(action='get')` and `tfe_runs(action='comments')`.\n\
                 2. Inspect plan/apply logs with `tfe_plans_applies`.\n\
                 3. Diagnose root cause and recommend exact HCL or variable fixes.",
                arg("run_id", "run-unknown")
            ),
        ),
        "prepare_hcp_import" => (
            "Prepare HCP Terraform resource import",
            format!(
                "Discover and prepare import for `{}` (`{}`):\n\
                 1. Generate a query configuration via `tfe_search_import(action='generate_query')`.\n\
                 2. Generate HCL `import {{}}` blocks via `hcl_codegen(action='generate_import')`.\n\
                 3. Verify zero unintended changes before applying.",
                arg("provider", "aws"),
                arg("resource_type", "aws_s3_bucket")
            ),
        ),
        "optimize_terraform_cost" => (
            "Optimize Terraform cloud cost",
            format!(
                "Analyze cloud cost for `{}`:\n\
                 1. Run `tf_cost_estimate(action='infracost_breakdown')`.\n\
                 2. Produce right-sizing and lifecycle optimizations via `tf_cost_estimate(action='cost_report')`.",
                arg("directory", ".")
            ),
        ),
        "upgrade_provider_safely" => (
            "Plan safe Terraform provider upgrade",
            format!(
                "Plan upgrade for provider `{}` to `{}`:\n\
                 1. Check latest version with `tf_registry_providers(action='get_latest_version')`.\n\
                 2. Audit current lockfile with `tf_local_schema(action='inspect_lockfile')` and `upgrade_impact`.\n\
                 3. List breaking changes and verification steps.",
                arg("provider", "hashicorp/aws"),
                arg("target_version", "latest")
            ),
        ),
        "design_multi_env_architecture" => (
            "Design multi-environment Terraform architecture",
            format!(
                "Design a scalable Terraform architecture for `{}` (team size: {}):\n\
                 1. Call `tf_architecture_testing(action='suggest_architecture')` and `suggest_testing_strategy`.\n\
                 2. Define state isolation boundaries, RBAC, and CI/CD guardrails.",
                arg("workload_type", "microservices"),
                arg("team_size", "5")
            ),
        ),
        _ => return Err(format!("Prompt not found: {name}")),
    };

    Ok(
        GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
            .with_description(desc),
    )
}
