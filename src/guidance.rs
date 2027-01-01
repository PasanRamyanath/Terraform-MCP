use serde_json::{Value, json};

/// Curated Terraform best practices (modeled on terraform-best-practices.com).
pub fn terraform_best_practices(topic: Option<&str>) -> Value {
    let topic_lower = topic.unwrap_or("general").to_ascii_lowercase();
    let items: Vec<Value> = match topic_lower.as_str() {
        "state" => vec![
            json!({"area": "Remote State", "guidance": "Always store state remotely (HCP Terraform, S3 with native lockfile/DynamoDB, GCS, AzureRM) with encryption and versioning enabled."}),
            json!({"area": "State Isolation", "guidance": "Split state by environment and blast radius (network, data, app) rather than one monolithic state file."}),
            json!({"area": "No Manual Edits", "guidance": "Never hand-edit `.tfstate`. Use `moved`, `import`, and `removed` blocks in HCL."}),
        ],
        "modules" => vec![
            json!({"area": "Standard Layout", "guidance": "Include `main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`, and `README.md` in every reusable module."}),
            json!({"area": "Version Pinning", "guidance": "Pin module sources to immutable Git tags or Registry semantic versions (`~> 5.0`)."}),
            json!({"area": "Composition", "guidance": "Keep modules shallow (max 1-2 levels of nesting) and pass dependencies explicitly via inputs."}),
        ],
        "security" => vec![
            json!({"area": "Secrets", "guidance": "Never hardcode secrets in `.tf` or `.tfvars`. Use OIDC workload identity and ephemeral/sensitive variables."}),
            json!({"area": "Policy as Code", "guidance": "Enforce Sentinel or OPA/Rego policies in CI and scan with Checkov/Trivy/KICS before apply."}),
            json!({"area": "Lockfile", "guidance": "Commit `.terraform.lock.hcl` to version control to prevent supply-chain provider substitution."}),
        ],
        _ => vec![
            json!({"area": "Naming", "guidance": "Use snake_case for all Terraform identifiers; avoid repeating the resource type in the resource name."}),
            json!({"area": "Variables", "guidance": "Always declare explicit `type`, `description`, and `validation` blocks on input variables."}),
            json!({"area": "Collections", "guidance": "Prefer `for_each` over `count` for resources to avoid destructive index shifting."}),
            json!({"area": "Formatting", "guidance": "Enforce `terraform fmt -check -recursive` and `terraform validate` in every PR."}),
        ],
    };

    json!({
        "source": "terraform-best-practices.com (curated)",
        "topic": topic_lower,
        "recommendations": items,
    })
}

/// Cloud provider-specific Terraform best practices (AWS, Azure, GCP).
pub fn provider_best_practices(provider: &str, topic: Option<&str>) -> Value {
    let p = provider.trim().to_ascii_lowercase();
    let topic = topic.unwrap_or("general");
    let tips = match p.as_str() {
        "aws" => vec![
            "Use `default_tags` in the `aws` provider block for consistent FinOps cost allocation.",
            "Authenticate CI via GitHub Actions OIDC (`aws_iam_openid_connect_provider`) instead of static IAM keys.",
            "Use S3 backend with `use_lockfile = true` (Terraform 1.10+) and `encrypt = true`.",
            "Prefer official `terraform-aws-modules/*` (vpc, eks, rds, s3-bucket) for vetted baselines.",
        ],
        "azure" | "azurerm" => vec![
            "Use AzureRM backend with `use_azuread_auth = true` and Managed Identity / OIDC federation.",
            "Organize resources by lifecycle into dedicated Resource Groups and apply Azure Policy assignments.",
            "Leverage Azure Verified Modules (`Azure/avm-res-*`) for Well-Architected compliance.",
        ],
        "gcp" | "google" => vec![
            "Use Workload Identity Federation for CI/CD instead of exported JSON service account keys.",
            "Store remote state in a dedicated GCS bucket with Object Versioning and uniform bucket-level access.",
            "Use `terraform-google-modules/*` (network, kubernetes-engine, project-factory) for landing zones.",
        ],
        _ => vec![
            "Pin provider versions with pessimistic constraints (`~> X.Y`) and commit `.terraform.lock.hcl`.",
            "Use short-lived OIDC credentials rather than long-lived static API keys.",
        ],
    };

    json!({
        "provider": p,
        "topic": topic,
        "best_practices": tips,
    })
}

/// Suggest multi-environment, multi-region Terraform architecture patterns.
pub fn suggest_architecture(
    workload_type: &str,
    environments: &[String],
    multi_region: bool,
    compliance_profile: &str,
    team_size: u64,
    include_layout: bool,
) -> Value {
    let envs = if environments.is_empty() {
        vec!["dev".to_string(), "staging".to_string(), "prod".to_string()]
    } else {
        environments.to_vec()
    };

    let layout = if include_layout {
        Some(json!({
            "root": "infra/",
            "directories": [
                "modules/ (versioned reusable building blocks)",
                "environments/{env}/foundation/ (VPC, IAM, DNS, KMS)",
                "environments/{env}/data/ (RDS/CloudSQL, Redis, Storage)",
                "environments/{env}/app/ (EKS/ECS/Cloud Run, ALB, WAF)",
                "policies/ (Sentinel / OPA Rego guardrails)"
            ]
        }))
    } else {
        None
    };

    json!({
        "workload_type": workload_type,
        "environments": envs,
        "multi_region": multi_region,
        "compliance_profile": compliance_profile,
        "team_size": team_size,
        "recommended_pattern": if team_size >= 10 || multi_region {
            "Layered root stacks per environment & region with HCP Terraform Projects/Stacks or Terragrunt"
        } else {
            "Directory-per-environment root modules consuming pinned Registry/Git modules"
        },
        "reference_layout": layout,
    })
}

/// Recommend a CI-driven Terraform testing strategy by risk profile.
pub fn suggest_testing_strategy(
    criticality: &str,
    change_frequency: &str,
    ci_system: &str,
    include_pipeline: bool,
) -> Value {
    let stages = vec![
        "1. Static checks: `terraform fmt -check -recursive`, `terraform validate`, `tflint`",
        "2. Security & policy: `checkov` / `trivy config` + OPA/Sentinel policy checks",
        "3. Cost gate: `infracost diff` posted as PR comment",
        "4. Unit tests: `terraform test` (mock providers in Terraform 1.7+)",
        "5. Speculative plan: `terraform plan -out=tfplan` reviewed in PR",
        "6. Ephemeral integration test (for high/mission-critical): apply & destroy in sandbox account",
    ];

    json!({
        "deployment_criticality": criticality,
        "change_frequency": change_frequency,
        "ci_system": ci_system,
        "testing_pyramid": stages,
        "example_pipeline": if include_pipeline {
            Some("PR -> fmt + validate + tflint + trivy + infracost -> terraform test -> terraform plan -> Human Approval -> terraform apply")
        } else {
            None
        }
    })
}
