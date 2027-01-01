use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

static RESOURCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{"#).expect("re"));
static DATA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*data\s+"([^"]+)"\s+"([^"]+)"\s*\{"#).expect("re"));
static MODULE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*module\s+"([^"]+)"\s*\{"#).expect("re"));
static VARIABLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*variable\s+"([^"]+)"\s*\{"#).expect("re"));
static OUTPUT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*output\s+"([^"]+)"\s*\{"#).expect("re"));
static PROVIDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*provider\s+"([^"]+)"\s*\{"#).expect("re"));
static BACKEND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*backend\s+"([^"]+)"\s*\{"#).expect("re"));
static HARDCODED_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(AKIA[0-9A-Z]{16}|password\s*=\s*"[^"$]{4,}"|secret_key\s*=\s*"[^"$]{4,}"|private_key\s*=\s*"[^"$]{8,}")"#)
        .expect("re")
});
static OPEN_CIDR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"0\.0\.0\.0/0|::/0"#).expect("re"));

/// Pure-Rust HCL static code analysis (structure, modularity, variables, outputs, security).
pub fn analyze_hcl_code(code: &str, focus_area: &str) -> Value {
    let resources: Vec<String> = RESOURCE_RE
        .captures_iter(code)
        .map(|c| format!("{}.{}", &c[1], &c[2]))
        .collect();
    let data_sources: Vec<String> = DATA_RE
        .captures_iter(code)
        .map(|c| format!("data.{}.{}", &c[1], &c[2]))
        .collect();
    let modules: Vec<String> = MODULE_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();
    let variables: Vec<String> = VARIABLE_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();
    let outputs: Vec<String> = OUTPUT_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();
    let providers: Vec<String> = PROVIDER_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();
    let backends: Vec<String> = BACKEND_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();

    let mut findings = Vec::new();
    if HARDCODED_SECRET_RE.is_match(code) {
        findings.push(json!({
            "severity": "CRITICAL",
            "rule": "TF-SEC-001",
            "message": "Potential hardcoded secret or AWS access key detected in HCL code",
            "recommendation": "Use variables marked `sensitive = true` and secret managers (Vault, AWS Secrets Manager, GCP Secret Manager)."
        }));
    }
    if OPEN_CIDR_RE.is_match(code) {
        findings.push(json!({
            "severity": "HIGH",
            "rule": "TF-SEC-002",
            "message": "Unrestricted CIDR block (0.0.0.0/0 or ::/0) found",
            "recommendation": "Restrict ingress/egress rules to specific CIDR ranges or security group references."
        }));
    }
    if code.contains("count =") && !code.contains("for_each") {
        findings.push(json!({
            "severity": "MEDIUM",
            "rule": "TF-MOD-001",
            "message": "Uses `count` meta-argument without `for_each`",
            "recommendation": "Prefer `for_each` over `count` for collections to prevent index-shift resource recreation."
        }));
    }
    if !variables.is_empty() && !code.contains("description") {
        findings.push(json!({
            "severity": "LOW",
            "rule": "TF-DOC-001",
            "message": "Variables declared without `description` attributes",
            "recommendation": "Add `description` and `type` constraints to every input variable."
        }));
    }
    if !code.contains("required_version") && !resources.is_empty() {
        findings.push(json!({
            "severity": "LOW",
            "rule": "TF-VER-001",
            "message": "Missing `terraform { required_version = ... }` block",
            "recommendation": "Pin Terraform and provider versions in `versions.tf` for reproducible applies."
        }));
    }

    let score = 100i32
        - (findings
            .iter()
            .map(|f| match f.get("severity").and_then(Value::as_str) {
                Some("CRITICAL") => 30,
                Some("HIGH") => 20,
                Some("MEDIUM") => 10,
                _ => 5,
            })
            .sum::<i32>());

    json!({
        "focus_area": focus_area,
        "quality_score": score.clamp(0, 100),
        "inventory": {
            "resources": resources,
            "data_sources": data_sources,
            "modules": modules,
            "variables": variables,
            "outputs": outputs,
            "providers": providers,
            "backends": backends,
        },
        "findings": findings,
    })
}

/// Build an implicit/explicit resource dependency graph from HCL text.
pub fn build_dependency_graph(code: &str) -> Value {
    let nodes: Vec<String> = RESOURCE_RE
        .captures_iter(code)
        .map(|c| format!("{}.{}", &c[1], &c[2]))
        .collect();

    let mut edges = Vec::new();
    for cap in RESOURCE_RE.captures_iter(code) {
        let from = format!("{}.{}", &cap[1], &cap[2]);
        let start = cap.get(0).map_or(0, |m| m.end());
        let mut depth: i32 = 1;
        let mut end = code.len();
        for (offset, ch) in code[start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + offset;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body = &code[start..end];
        for target in &nodes {
            if target != &from && body.contains(target.as_str()) {
                edges.push(json!({ "from": from, "to": target }));
            }
        }
    }

    let mut dot = String::from("digraph terraform {\n");
    for n in &nodes {
        dot.push_str(&format!("  \"{n}\";\n"));
    }
    for e in &edges {
        if let (Some(f), Some(t)) = (
            e.get("from").and_then(Value::as_str),
            e.get("to").and_then(Value::as_str),
        ) {
            dot.push_str(&format!("  \"{f}\" -> \"{t}\";\n"));
        }
    }
    dot.push('}');

    json!({
        "node_count": nodes.len(),
        "edge_count": edges.len(),
        "nodes": nodes,
        "edges": edges,
        "graphviz_dot": dot,
    })
}

/// Compute module health metrics (cohesion, coupling, refactoring recommendations).
pub fn analyze_module_health(code: &str) -> Value {
    let analysis = analyze_hcl_code(code, "modularity");
    let res_count = analysis
        .pointer("/inventory/resources")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let var_count = analysis
        .pointer("/inventory/variables")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let out_count = analysis
        .pointer("/inventory/outputs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let mut suggestions = Vec::new();
    if res_count > 20 {
        suggestions.push("Split monolithic configuration (>20 resources) into focused child modules by lifecycle boundary (networking, compute, data).");
    }
    if var_count > 15 {
        suggestions.push("Group related input variables into typed `object({...})` structures with `optional()` defaults.");
    }
    if res_count > 0 && out_count == 0 {
        suggestions.push("Expose key resource IDs/ARNs as `output` blocks so downstream modules can compose cleanly.");
    }

    let cohesion = if res_count == 0 {
        1.0
    } else {
        (1.0 - (res_count as f64 / 60.0)).clamp(0.25, 1.0)
    };
    let coupling = if var_count == 0 {
        0.1
    } else {
        (var_count as f64 / 30.0).clamp(0.1, 1.0)
    };

    json!({
        "resource_count": res_count,
        "variable_count": var_count,
        "output_count": out_count,
        "cohesion_score": (cohesion * 100.0).round() / 100.0,
        "coupling_score": (coupling * 100.0).round() / 100.0,
        "health_grade": if cohesion >= 0.75 && coupling <= 0.5 { "A" } else if cohesion >= 0.5 { "B" } else { "C" },
        "refactoring_suggestions": suggestions,
    })
}

/// Analyze Terraform performance bottlenecks and state scale.
pub fn analyze_performance(
    code: &str,
    state_size_mb: Option<f64>,
    workspace_count: Option<u64>,
    provider_rate_limit_sensitive: bool,
) -> Value {
    let mut bottlenecks = Vec::new();
    let data_count = DATA_RE.captures_iter(code).count();
    let res_count = RESOURCE_RE.captures_iter(code).count();

    if let Some(mb) = state_size_mb
        && mb > 10.0
    {
        bottlenecks.push(format!(
            "Large state file ({mb:.1} MB) increases plan/refresh latency and blast radius; decompose into smaller state roots."
        ));
    }
    if data_count > 10 {
        bottlenecks.push(format!(
            "High data source count ({data_count}) triggers many read API calls on every plan; cache shared lookups via remote state or outputs."
        ));
    }
    if provider_rate_limit_sensitive && res_count > 30 {
        bottlenecks.push(
            "Consider tuning `-parallelism=5` (default 10) to avoid cloud provider API throttling."
                .to_string(),
        );
    }
    if workspace_count.unwrap_or(1) > 10 {
        bottlenecks.push(
            "High workspace fan-out; prefer isolated root stacks or Terragrunt/HCP Terraform Stacks for environment separation."
                .to_string(),
        );
    }

    json!({
        "resource_count": res_count,
        "data_source_count": data_count,
        "state_size_mb": state_size_mb,
        "workspace_count": workspace_count,
        "bottlenecks": bottlenecks,
        "recommendations": [
            "Use `-refresh=false` only for read-only local iteration; keep full refresh in CI.",
            "Enable provider plugin caching (`TF_PLUGIN_CACHE_DIR`) in CI runners.",
            "Split volatile application resources from foundational VPC/IAM state."
        ]
    })
}

/// Assess Terraform state backend strategy and collaboration safety.
pub fn analyze_state_management(
    code: &str,
    team_size: u64,
    environment_count: u64,
    current_backend: &str,
    use_workspaces: bool,
) -> Value {
    let detected = if current_backend == "auto" {
        BACKEND_RE
            .captures(code)
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| {
                if code.contains("cloud {") {
                    "remote".to_string()
                } else {
                    "local".to_string()
                }
            })
    } else {
        current_backend.to_string()
    };

    let mut risks = Vec::new();
    if detected == "local" && team_size > 1 {
        risks.push("CRITICAL: Local state with multiple engineers causes state corruption and lost changes.");
    }
    if detected == "s3" && !code.contains("use_lockfile") && !code.contains("dynamodb_table") {
        risks.push("HIGH: S3 backend missing state locking (`use_lockfile = true` in Terraform 1.10+ or `dynamodb_table`).");
    }
    if detected == "s3" && !code.contains("encrypt") {
        risks.push("HIGH: S3 backend should explicitly set `encrypt = true`.");
    }
    if use_workspaces && environment_count >= 3 {
        risks.push("MEDIUM: Using CLI workspaces for 3+ environments shares backend IAM permissions; consider directory-per-environment or separate HCP Terraform workspaces.");
    }

    json!({
        "detected_backend": detected,
        "team_size": team_size,
        "environment_count": environment_count,
        "use_workspaces": use_workspaces,
        "risks": risks,
        "recommended_controls": [
            "Enable remote state locking and encryption at rest.",
            "Enable bucket versioning and MFA delete / retention policies on state storage.",
            "Restrict state read permissions (state files contain sensitive attributes)."
        ]
    })
}

/// Generate Markdown documentation (inputs/outputs/resources/usage) from HCL code.
pub fn generate_module_docs(
    code: &str,
    module_name: &str,
    include_usage: bool,
    include_tables: bool,
) -> Value {
    let variables: Vec<String> = VARIABLE_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();
    let outputs: Vec<String> = OUTPUT_RE
        .captures_iter(code)
        .map(|c| c[1].to_string())
        .collect();
    let resources: Vec<String> = RESOURCE_RE
        .captures_iter(code)
        .map(|c| format!("{}.{}", &c[1], &c[2]))
        .collect();

    let mut md = format!("# {module_name}\n\n");
    if include_usage {
        md.push_str("## Usage\n\n```hcl\nmodule \"example\" {\n  source = \"./\"\n");
        for v in &variables {
            md.push_str(&format!("  {v} = \"...\"\n"));
        }
        md.push_str("}\n```\n\n");
    }
    if include_tables {
        md.push_str("## Inputs\n\n| Name | Description |\n|---|---|\n");
        for v in &variables {
            md.push_str(&format!("| `{v}` | Input variable `{v}` |\n"));
        }
        md.push_str("\n## Outputs\n\n| Name | Description |\n|---|---|\n");
        for o in &outputs {
            md.push_str(&format!("| `{o}` | Module output `{o}` |\n"));
        }
        md.push_str("\n## Managed Resources\n\n");
        for r in &resources {
            md.push_str(&format!("- `{r}`\n"));
        }
    }

    json!({
        "module_name": module_name,
        "inputs_count": variables.len(),
        "outputs_count": outputs.len(),
        "resources_count": resources.len(),
        "markdown": md,
    })
}

/// Inspect a local Terraform project directory for `.tf` files, submodules, and root entrypoints.
pub fn inspect_local_project(root: &Path) -> Value {
    let mut tf_files = Vec::new();
    let mut entrypoints = BTreeSet::new();
    let mut has_lockfile = false;

    fn walk(
        dir: &Path,
        depth: usize,
        tf_files: &mut Vec<String>,
        entrypoints: &mut BTreeSet<String>,
        has_lockfile: &mut bool,
    ) {
        if depth > 4 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".git") || name == ".terraform" || name == "target" {
                continue;
            }
            if path.is_dir() {
                walk(&path, depth + 1, tf_files, entrypoints, has_lockfile);
            } else if name == ".terraform.lock.hcl" {
                *has_lockfile = true;
            } else if name.ends_with(".tf") {
                tf_files.push(path.display().to_string());
                if let Ok(content) = std::fs::read_to_string(&path)
                    && (content.contains("backend ")
                        || content.contains("cloud {")
                        || content.contains("provider "))
                {
                    entrypoints.insert(dir.display().to_string());
                }
            }
        }
    }

    walk(root, 0, &mut tf_files, &mut entrypoints, &mut has_lockfile);

    json!({
        "root": root.display().to_string(),
        "tf_file_count": tf_files.len(),
        "has_provider_lockfile": has_lockfile,
        "entrypoints": entrypoints.into_iter().collect::<Vec<_>>(),
        "tf_files": tf_files.into_iter().take(200).collect::<Vec<_>>(),
    })
}

/// Generate a cost report with optimization suggestions from Infracost JSON output.
pub fn generate_cost_report(infracost_json: &str, include_optimizations: bool) -> Value {
    let parsed: Result<Value, _> = serde_json::from_str(infracost_json);
    match parsed {
        Ok(val) => {
            let total_monthly = val
                .get("totalMonthlyCost")
                .and_then(Value::as_str)
                .unwrap_or("0");
            let diff_monthly = val
                .get("diffTotalMonthlyCost")
                .and_then(Value::as_str)
                .unwrap_or("0");
            let projects = val
                .get("projects")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);

            let optimizations = if include_optimizations {
                vec![
                    "Right-size over-provisioned compute instances and use Graviton/ARM families where compatible.",
                    "Apply lifecycle policies to object storage (S3 Intelligent-Tiering / GCS Autoclass).",
                    "Use Savings Plans / Committed Use Discounts for steady-state baseline workloads.",
                    "Ensure non-production environments scale to zero or stop outside business hours.",
                ]
            } else {
                vec![]
            };

            json!({
                "currency": val.get("currency").and_then(Value::as_str).unwrap_or("USD"),
                "total_monthly_cost": total_monthly,
                "diff_total_monthly_cost": diff_monthly,
                "projects_analyzed": projects,
                "optimizations": optimizations,
            })
        }
        Err(e) => json!({
            "error": format!("Invalid Infracost JSON: {e}"),
            "hint": "Run `infracost breakdown --path . --format json` and pass the JSON output."
        }),
    }
}

/// Generate security hardening recommendations and compliance summaries from scan outputs.
pub fn generate_compliance_summary(
    checkov_output: Option<&str>,
    trivy_output: Option<&str>,
    kics_output: Option<&str>,
    framework: &str,
) -> Value {
    let mut tool_counts = BTreeMap::new();
    let mut total_findings = 0usize;

    for (name, opt) in [
        ("checkov", checkov_output),
        ("trivy", trivy_output),
        ("kics", kics_output),
    ] {
        if let Some(out) = opt
            && !out.trim().is_empty()
        {
            let failed = out
                .lines()
                .filter(|l| {
                    let u = l.to_ascii_uppercase();
                    u.contains("FAILED") || u.contains("HIGH") || u.contains("CRITICAL")
                })
                .count();
            tool_counts.insert(name, failed);
            total_findings += failed;
        }
    }

    json!({
        "framework": framework,
        "total_flagged_lines": total_findings,
        "scanner_breakdown": tool_counts,
        "status": if total_findings == 0 { "PASS" } else { "ACTION_REQUIRED" },
        "remediation_priorities": [
            "1. Eliminate CRITICAL/HIGH public exposure (0.0.0.0/0, public S3/GCS buckets, unencrypted databases).",
            "2. Enforce least-privilege IAM policies and remove wildcard actions/resources.",
            "3. Enable audit logging, KMS encryption at rest, and TLS 1.2+ in transit.",
            "4. Gate pull requests with automated `terraform validate`, `tflint`, and `checkov`/`trivy` checks."
        ]
    })
}
