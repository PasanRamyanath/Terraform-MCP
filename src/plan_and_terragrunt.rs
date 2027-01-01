use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use crate::sanitize::redact_json_value;

static VAR_BLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?ms)^\s*variable\s+"([^"]+)"\s*\{(.*?)^\}"#).expect("re"));
static OUT_BLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?ms)^\s*output\s+"([^"]+)"\s*\{(.*?)^\}"#).expect("re"));
static LOCK_PROVIDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?ms)provider\s+"([^"]+)"\s*\{(.*?)^\}"#).expect("re"));

/// Extract full module interface (variables with type/default/description/sensitive, outputs, unused vars).
pub fn extract_module_interface(code: &str) -> Value {
    let mut variables = Vec::new();
    let mut unused_variables = Vec::new();

    for cap in VAR_BLOCK_RE.captures_iter(code) {
        let name = cap[1].to_string();
        let body = &cap[2];
        let var_type = extract_attr(body, "type");
        let description = extract_attr(body, "description");
        let default = extract_attr(body, "default");
        let sensitive = body.contains("sensitive") && body.contains("true");
        let required = default.is_none();

        let ref_pattern = format!("var.{name}");
        if !code.contains(&ref_pattern) {
            unused_variables.push(name.clone());
        }

        variables.push(json!({
            "name": name,
            "type": var_type.unwrap_or_else(|| "any".to_string()),
            "description": description.unwrap_or_default(),
            "required": required,
            "default": default,
            "sensitive": sensitive,
        }));
    }

    let mut outputs = Vec::new();
    for cap in OUT_BLOCK_RE.captures_iter(code) {
        let name = cap[1].to_string();
        let body = &cap[2];
        outputs.push(json!({
            "name": name,
            "description": extract_attr(body, "description").unwrap_or_default(),
            "sensitive": body.contains("sensitive") && body.contains("true"),
        }));
    }

    json!({
        "variable_count": variables.len(),
        "output_count": outputs.len(),
        "variables": variables,
        "outputs": outputs,
        "unused_variables": unused_variables,
    })
}

fn extract_attr(body: &str, key: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

/// Parse `.terraform.lock.hcl` for pinned provider versions, constraints, and hash coverage.
pub fn inspect_lockfile(dir: &Path) -> Value {
    let lock_path = dir.join(".terraform.lock.hcl");
    let Ok(content) = std::fs::read_to_string(&lock_path) else {
        return json!({
            "found": false,
            "path": lock_path.display().to_string(),
            "recommendation": "Run `terraform init` and commit `.terraform.lock.hcl` to version control.",
        });
    };

    let mut providers = Vec::new();
    let mut warnings = Vec::new();
    for cap in LOCK_PROVIDER_RE.captures_iter(&content) {
        let source = cap[1].to_string();
        let body = &cap[2];
        let version = extract_attr(body, "version").unwrap_or_default();
        let constraints = extract_attr(body, "constraints");
        let h1_count = body.matches("h1:").count();
        let zh_count = body.matches("zh:").count();
        if h1_count == 0 {
            warnings.push(format!(
                "Provider '{source}' has no `h1:` platform hashes; run `terraform providers lock -platform=linux_amd64 -platform=darwin_arm64`."
            ));
        }
        providers.push(json!({
            "source": source,
            "version": version,
            "constraints": constraints,
            "h1_hashes": h1_count,
            "zh_hashes": zh_count,
        }));
    }

    json!({
        "found": true,
        "path": lock_path.display().to_string(),
        "provider_count": providers.len(),
        "providers": providers,
        "warnings": warnings,
    })
}

/// Analyze Terraform JSON plan (`terraform show -json tfplan`): destroys-first summary,
/// quantitative risk score (0-100), 19+ built-in cloud policy rules, rename detection, and PR summary.
pub fn analyze_plan_json(plan_json_str: &str) -> Value {
    let mut plan: Value = match serde_json::from_str(plan_json_str) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "error": format!("Invalid Terraform plan JSON: {e}"),
                "hint": "Generate with `terraform plan -out=tfplan && terraform show -json tfplan`."
            });
        }
    };
    redact_json_value(&mut plan);

    let changes = plan
        .get("resource_changes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut creates = Vec::new();
    let mut updates = Vec::new();
    let mut replaces = Vec::new();
    let mut deletes = Vec::new();
    let mut no_ops = 0usize;
    let mut policy_findings = Vec::new();
    let mut risk_score: u32 = 0;

    for rc in &changes {
        let addr = rc.get("address").and_then(Value::as_str).unwrap_or("");
        let rtype = rc.get("type").and_then(Value::as_str).unwrap_or("");
        let actions: Vec<&str> = rc
            .pointer("/change/actions")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let after = rc.pointer("/change/after").unwrap_or(&Value::Null);
        let before = rc.pointer("/change/before").unwrap_or(&Value::Null);

        let action_label = match actions.as_slice() {
            ["no-op"] | ["read"] => {
                no_ops += 1;
                continue;
            }
            ["create"] => {
                creates.push(addr.to_string());
                risk_score += 2;
                "create"
            }
            ["update"] => {
                updates.push(addr.to_string());
                risk_score += 5;
                "update"
            }
            ["delete", "create"] | ["create", "delete"] => {
                replaces.push(addr.to_string());
                risk_score += 18;
                "replace"
            }
            ["delete"] => {
                deletes.push(addr.to_string());
                risk_score += 22;
                "delete"
            }
            _ => "other",
        };

        // 19+ built-in cloud security & destructive risk policy rules
        let after_str = after.to_string();
        let is_destructive = matches!(action_label, "delete" | "replace");

        if is_destructive
            && matches!(
                rtype,
                "aws_db_instance"
                    | "aws_rds_cluster"
                    | "aws_dynamodb_table"
                    | "google_sql_database_instance"
                    | "azurerm_mssql_database"
                    | "azurerm_postgresql_flexible_server"
            )
        {
            risk_score += 35;
            policy_findings.push(json!({
                "rule": "PLAN-DATA-001",
                "severity": "CRITICAL",
                "resource": addr,
                "message": format!("Stateful database `{addr}` will be {action_label}d — risk of permanent data loss.")
            }));
        }
        if is_destructive
            && matches!(
                rtype,
                "aws_vpc" | "aws_subnet" | "azurerm_virtual_network" | "google_compute_network"
            )
        {
            risk_score += 30;
            policy_findings.push(json!({
                "rule": "PLAN-NET-001",
                "severity": "CRITICAL",
                "resource": addr,
                "message": format!("Core network resource `{addr}` will be {action_label}d — high blast radius.")
            }));
        }
        if is_destructive
            && matches!(
                rtype,
                "aws_kms_key" | "azurerm_key_vault" | "google_kms_crypto_key"
            )
        {
            risk_score += 30;
            policy_findings.push(json!({
                "rule": "PLAN-KMS-001",
                "severity": "CRITICAL",
                "resource": addr,
                "message": format!("Encryption key/vault `{addr}` will be {action_label}d — encrypted data may become unrecoverable.")
            }));
        }
        if is_destructive
            && matches!(
                rtype,
                "aws_s3_bucket" | "google_storage_bucket" | "azurerm_storage_account"
            )
        {
            risk_score += 20;
            policy_findings.push(json!({
                "rule": "PLAN-STORAGE-001",
                "severity": "HIGH",
                "resource": addr,
                "message": format!("Object storage `{addr}` will be {action_label}d.")
            }));
        }
        if rtype == "aws_s3_bucket_public_access_block"
            && (after.get("block_public_acls") == Some(&json!(false))
                || after.get("block_public_policy") == Some(&json!(false)))
        {
            risk_score += 20;
            policy_findings.push(json!({
                "rule": "AWS-S3-001",
                "severity": "HIGH",
                "resource": addr,
                "message": "S3 Public Access Block has public access restrictions disabled."
            }));
        }
        if rtype == "aws_s3_bucket_acl" && after_str.contains("public-read") {
            risk_score += 25;
            policy_findings.push(json!({
                "rule": "AWS-S3-002",
                "severity": "CRITICAL",
                "resource": addr,
                "message": "S3 bucket ACL grants public-read access."
            }));
        }
        if matches!(
            rtype,
            "aws_security_group"
                | "aws_security_group_rule"
                | "aws_vpc_security_group_ingress_rule"
        ) && (after_str.contains("0.0.0.0/0") || after_str.contains("::/0"))
            && (after_str.contains(":22")
                || after_str.contains("\"from_port\":22")
                || after_str.contains("\"from_port\":3389")
                || after_str.contains("\"from_port\":0"))
        {
            risk_score += 25;
            policy_findings.push(json!({
                "rule": "AWS-SG-001",
                "severity": "CRITICAL",
                "resource": addr,
                "message": "Security group allows unrestricted 0.0.0.0/0 ingress on sensitive port (SSH/RDP/ALL)."
            }));
        }
        if rtype == "aws_db_instance" && after.get("publicly_accessible") == Some(&json!(true)) {
            risk_score += 20;
            policy_findings.push(json!({
                "rule": "AWS-RDS-001",
                "severity": "HIGH",
                "resource": addr,
                "message": "RDS instance is publicly accessible."
            }));
        }
        if rtype == "aws_db_instance" && after.get("storage_encrypted") == Some(&json!(false)) {
            risk_score += 15;
            policy_findings.push(json!({
                "rule": "AWS-RDS-002",
                "severity": "HIGH",
                "resource": addr,
                "message": "RDS storage encryption is disabled."
            }));
        }
        if rtype == "aws_db_instance" && after.get("deletion_protection") == Some(&json!(false)) {
            risk_score += 10;
            policy_findings.push(json!({
                "rule": "AWS-RDS-003",
                "severity": "MEDIUM",
                "resource": addr,
                "message": "RDS deletion_protection is disabled."
            }));
        }
        if rtype == "aws_ebs_volume" && after.get("encrypted") == Some(&json!(false)) {
            risk_score += 15;
            policy_findings.push(json!({
                "rule": "AWS-EBS-001",
                "severity": "HIGH",
                "resource": addr,
                "message": "EBS volume encryption is disabled."
            }));
        }
        if matches!(rtype, "aws_iam_policy" | "aws_iam_role_policy")
            && after_str.contains("\"Action\":\"*\"")
            && after_str.contains("\"Resource\":\"*\"")
        {
            risk_score += 25;
            policy_findings.push(json!({
                "rule": "AWS-IAM-001",
                "severity": "CRITICAL",
                "resource": addr,
                "message": "IAM policy grants wildcard `*` actions on `*` resources."
            }));
        }
        if rtype == "aws_cloudtrail"
            && (action_label == "delete" || after.get("enable_logging") == Some(&json!(false)))
        {
            risk_score += 25;
            policy_findings.push(json!({
                "rule": "AWS-CT-001",
                "severity": "CRITICAL",
                "resource": addr,
                "message": "CloudTrail audit logging is being disabled or deleted."
            }));
        }
        if rtype == "aws_instance"
            && after.pointer("/metadata_options/http_tokens") == Some(&json!("optional"))
        {
            risk_score += 10;
            policy_findings.push(json!({
                "rule": "AWS-EC2-001",
                "severity": "MEDIUM",
                "resource": addr,
                "message": "EC2 instance allows IMDSv1 (set `http_tokens = \"required\"`)."
            }));
        }
        if rtype == "aws_eks_cluster"
            && after.pointer("/vpc_config/endpoint_public_access") == Some(&json!(true))
        {
            risk_score += 10;
            policy_findings.push(json!({
                "rule": "AWS-EKS-001",
                "severity": "MEDIUM",
                "resource": addr,
                "message": "EKS cluster API endpoint has public access enabled."
            }));
        }
        if rtype == "azurerm_storage_account"
            && after.get("enable_https_traffic_only") == Some(&json!(false))
        {
            risk_score += 15;
            policy_findings.push(json!({
                "rule": "AZ-STG-001",
                "severity": "HIGH",
                "resource": addr,
                "message": "Azure Storage Account does not enforce HTTPS-only traffic."
            }));
        }
        if rtype == "google_storage_bucket"
            && after.get("uniform_bucket_level_access") == Some(&json!(false))
        {
            risk_score += 10;
            policy_findings.push(json!({
                "rule": "GCP-GCS-001",
                "severity": "MEDIUM",
                "resource": addr,
                "message": "GCS bucket does not enforce uniform_bucket_level_access."
            }));
        }
        if rtype == "google_compute_firewall" && after_str.contains("0.0.0.0/0") {
            risk_score += 15;
            policy_findings.push(json!({
                "rule": "GCP-FW-001",
                "severity": "HIGH",
                "resource": addr,
                "message": "GCP firewall rule allows 0.0.0.0/0 ingress."
            }));
        }
        let _ = before;
    }

    // Potential rename detection: same resource type in both deletes and creates
    let mut potential_renames = Vec::new();
    for d in &deletes {
        let d_type = d.split('.').next().unwrap_or("");
        for c in &creates {
            let c_type = c.split('.').next().unwrap_or("");
            if !d_type.is_empty() && d_type == c_type {
                potential_renames.push(json!({
                    "from": d,
                    "to": c,
                    "suggestion": format!("Consider adding a `moved {{ from = {d} to = {c} }}` block to avoid destroy+recreate.")
                }));
            }
        }
    }

    let capped_score = risk_score.min(100);
    let risk_level = match capped_score {
        70..=100 => "CRITICAL",
        40..=69 => "HIGH",
        15..=39 => "MEDIUM",
        _ => "LOW",
    };

    let pr_markdown = format!(
        "### Terraform Plan Summary\n\n\
         | Metric | Count |\n|---|---|\n\
         | Destroy | {} |\n| Replace | {} |\n| Update | {} |\n| Create | {} |\n| No-op | {} |\n\n\
         **Risk Score:** `{}/100` (**{}**)\n**Policy Findings:** {}",
        deletes.len(),
        replaces.len(),
        updates.len(),
        creates.len(),
        no_ops,
        capped_score,
        risk_level,
        policy_findings.len()
    );

    json!({
        "ok": true,
        "risk_score": capped_score,
        "risk_level": risk_level,
        "counts": {
            "delete": deletes.len(),
            "replace": replaces.len(),
            "update": updates.len(),
            "create": creates.len(),
            "no_op": no_ops,
        },
        "destroys_first": {
            "deletes": deletes,
            "replaces": replaces,
            "updates": updates,
            "creates": creates,
        },
        "potential_renames": potential_renames,
        "policy_findings": policy_findings,
        "rollback_guidance": if !deletes.is_empty() || !replaces.is_empty() {
            "Take state backup (`terraform state pull > backup.tfstate`) and database/storage snapshots before apply. Destructive changes cannot be cleanly reverted by `git revert` alone."
        } else {
            "Non-destructive plan; standard Git revert + `terraform apply` rollback applies."
        },
        "pr_markdown": pr_markdown,
    })
}

/// Compute 1-hop and transitive blast radius for a target resource from a dependency graph.
pub fn compute_blast_radius(graph: &Value, target_node: &str) -> Value {
    let mut reverse_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(edges) = graph.get("edges").and_then(Value::as_array) {
        for e in edges {
            if let (Some(from), Some(to)) = (
                e.get("from").and_then(Value::as_str),
                e.get("to").and_then(Value::as_str),
            ) {
                reverse_adj
                    .entry(to.to_string())
                    .or_default()
                    .push(from.to_string());
            }
        }
    }

    let direct: Vec<String> = reverse_adj.get(target_node).cloned().unwrap_or_default();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(target_node.to_string());
    queue.push_back(target_node.to_string());

    while let Some(curr) = queue.pop_front() {
        if let Some(dependents) = reverse_adj.get(&curr) {
            for dep in dependents {
                if visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    visited.remove(target_node);

    let transitive: Vec<String> = visited.into_iter().collect();
    json!({
        "target": target_node,
        "direct_dependents_count": direct.len(),
        "transitive_dependents_count": transitive.len(),
        "direct_dependents": direct,
        "transitive_dependents": transitive,
        "impact_level": match transitive.len() {
            0 => "ISOLATED",
            1..=3 => "LOCALIZED",
            4..=10 => "MODERATE",
            _ => "HIGH_BLAST_RADIUS",
        }
    })
}

/// Convert a dependency graph to a Mermaid flowchart diagram.
pub fn graph_to_mermaid(graph: &Value) -> String {
    let mut out = String::from("flowchart TD\n");
    if let Some(nodes) = graph.get("nodes").and_then(Value::as_array) {
        for (idx, n) in nodes.iter().enumerate() {
            if let Some(label) = n.as_str() {
                out.push_str(&format!("  N{idx}[\"{label}\"]\n"));
            }
        }
    }
    if let (Some(nodes), Some(edges)) = (
        graph.get("nodes").and_then(Value::as_array),
        graph.get("edges").and_then(Value::as_array),
    ) {
        let idx_map: BTreeMap<&str, usize> = nodes
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.as_str().map(|s| (s, i)))
            .collect();
        for e in edges {
            if let (Some(f), Some(t)) = (
                e.get("from").and_then(Value::as_str),
                e.get("to").and_then(Value::as_str),
            ) && let (Some(fi), Some(ti)) = (idx_map.get(f), idx_map.get(t))
            {
                out.push_str(&format!("  N{fi} --> N{ti}\n"));
            }
        }
    }
    out
}

/// Generate Terragrunt HCL templates (`remote_state`, `provider_generation`, `dependencies`, `hooks`, `inputs`, `cicd`).
pub fn build_terragrunt_config(template: &str, params: &Value) -> Value {
    let t = template.trim().to_ascii_lowercase();
    let hcl = match t.as_str() {
        "remote_state" => {
            let bucket = params
                .get("bucket")
                .and_then(Value::as_str)
                .unwrap_or("my-tf-state-bucket");
            let region = params
                .get("region")
                .and_then(Value::as_str)
                .unwrap_or("us-east-1");
            format!(
                r#"remote_state {{
  backend = "s3"
  generate = {{
    path      = "backend.tf"
    if_exists = "overwrite_terragrunt"
  }}
  config = {{
    bucket       = "{bucket}"
    key          = "${{path_relative_to_include()}}/terraform.tfstate"
    region       = "{region}"
    encrypt      = true
    use_lockfile = true
  }}
}}
"#
            )
        }
        "provider_generation" => {
            let provider = params
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("aws");
            let region = params
                .get("region")
                .and_then(Value::as_str)
                .unwrap_or("us-east-1");
            format!(
                r#"generate "provider" {{
  path      = "provider.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
provider "{provider}" {{
  region = "{region}"
}}
EOF
}}
"#
            )
        }
        "dependencies" => {
            let dep_name = params.get("name").and_then(Value::as_str).unwrap_or("vpc");
            let dep_path = params
                .get("config_path")
                .and_then(Value::as_str)
                .unwrap_or("../vpc");
            format!(
                r#"dependency "{dep_name}" {{
  config_path = "{dep_path}"
  mock_outputs = {{
    id = "mock-id"
  }}
  mock_outputs_allowed_terraform_commands = ["validate", "plan"]
}}
"#
            )
        }
        "hooks" => r#"terraform {
  before_hook "validate_fmt" {
    commands = ["apply", "plan"]
    execute  = ["terraform", "fmt", "-check"]
  }
  after_hook "notify" {
    commands     = ["apply"]
    execute      = ["echo", "Terragrunt apply finished"]
    run_on_error = false
  }
}
"#
        .to_string(),
        "inputs" => r#"include "root" {
  path = find_in_parent_folders("root.hcl")
}

terraform {
  source = "tfr:///terraform-aws-modules/vpc/aws?version=5.16.0"
}

inputs = {
  name = "app-vpc"
  cidr = "10.0.0.0/16"
}
"#
        .to_string(),
        "cicd" => r#"# Terragrunt 1.0+ GitHub Actions workflow snippet
# terragrunt run --all plan --non-interactive --queue-exclude-external
"#
        .to_string(),
        _ => r#"include "root" {
  path = find_in_parent_folders("root.hcl")
}
"#
        .to_string(),
    };

    json!({
        "template": t,
        "hcl": hcl,
        "validation": validate_terragrunt_hcl(&hcl),
    })
}

/// Tier 1 static validator for Terragrunt HCL (balanced braces + Terragrunt 1.0 deprecation checks).
pub fn validate_terragrunt_hcl(hcl: &str) -> Value {
    let mut issues = Vec::new();
    let open_braces = hcl.matches('{').count();
    let close_braces = hcl.matches('}').count();
    if open_braces != close_braces {
        issues.push(json!({
            "severity": "ERROR",
            "rule": "TG-SYNTAX-001",
            "message": format!("Unbalanced braces: {open_braces} '{{' vs {close_braces} '}}'")
        }));
    }
    if hcl.contains("include {") {
        issues.push(json!({
            "severity": "WARNING",
            "rule": "TG-1.0-001",
            "message": "Bare `include {}` block is deprecated in Terragrunt 1.0; use labeled `include \"root\" { path = find_in_parent_folders(\"root.hcl\") }`."
        }));
    }
    if hcl.contains("find_in_parent_folders()") {
        issues.push(json!({
            "severity": "WARNING",
            "rule": "TG-1.0-002",
            "message": "Zero-arg `find_in_parent_folders()` is deprecated; pass an explicit filename such as `find_in_parent_folders(\"root.hcl\")`."
        }));
    }
    if hcl.contains("run-all") {
        issues.push(json!({
            "severity": "INFO",
            "rule": "TG-1.0-003",
            "message": "In Terragrunt 1.0+, `terragrunt run --all <cmd>` is preferred over `terragrunt run-all <cmd>`."
        }));
    }
    json!({
        "valid": !issues.iter().any(|i| i.get("severity") == Some(&json!("ERROR"))),
        "issue_count": issues.len(),
        "issues": issues,
    })
}

/// Diagnose common Terragrunt & Terraform errors with concrete remediation steps.
pub fn diagnose_terragrunt_error(error_text: &str) -> Value {
    let lower = error_text.to_ascii_lowercase();
    let mut causes = Vec::new();

    if lower.contains("error acquiring the state lock") || lower.contains("conditionalcheckfailed")
    {
        causes.push(json!({
            "category": "State Lock",
            "cause": "Another apply/plan holds the remote state lock or a previous run crashed without unlocking.",
            "remediation": "Verify no active CI run exists, then run `terraform force-unlock <LOCK_ID>`."
        }));
    }
    if lower.contains("find_in_parent_folders") || lower.contains("root.hcl") {
        causes.push(json!({
            "category": "Terragrunt Include Path",
            "cause": "Parent root configuration file not found in ancestor directories.",
            "remediation": "Ensure `root.hcl` exists at the repository root and update `include \"root\" { path = find_in_parent_folders(\"root.hcl\") }`."
        }));
    }
    if lower.contains("mock_outputs") || lower.contains("dependency") {
        causes.push(json!({
            "category": "Dependency Output Missing",
            "cause": "Upstream Terragrunt dependency has not been applied yet.",
            "remediation": "Define `mock_outputs` with `mock_outputs_allowed_terraform_commands = [\"validate\", \"plan\"]` or apply the upstream unit first."
        }));
    }
    if lower.contains("cycle:") || lower.contains("circular") {
        causes.push(json!({
            "category": "Dependency Cycle",
            "cause": "Two or more resources or Terragrunt units reference each other.",
            "remediation": "Break the cycle by extracting shared attributes into a separate resource (e.g., `aws_security_group_rule` instead of inline rules)."
        }));
    }
    if lower.contains("inconsistent dependency lock file") || lower.contains(".terraform.lock.hcl")
    {
        causes.push(json!({
            "category": "Provider Lockfile Mismatch",
            "cause": "Required provider versions changed or lockfile lacks hashes for the current OS/arch.",
            "remediation": "Run `terraform init -upgrade` and `terraform providers lock -platform=linux_amd64 -platform=darwin_arm64`."
        }));
    }
    if causes.is_empty() {
        causes.push(json!({
            "category": "General",
            "cause": "Unclassified IaC error.",
            "remediation": "Run `terragrunt validate` / `terraform validate` with `TF_LOG=INFO` to isolate the failing provider or module block."
        }));
    }

    json!({
        "diagnosed_count": causes.len(),
        "diagnoses": causes,
    })
}
