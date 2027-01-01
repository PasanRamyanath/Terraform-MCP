use std::collections::HashSet;
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::tempdir;

use terraform_mcp_rs::config::{AppConfig, PermissionMode, Toolset};
use terraform_mcp_rs::hcl_analyzer::{
    analyze_hcl_code, analyze_module_health, build_dependency_graph, generate_compliance_summary,
    generate_cost_report, generate_module_docs, inspect_local_project,
};
use terraform_mcp_rs::mcp::server::{AppState, TerraformMcpServer};
use terraform_mcp_rs::mcp::tools::build_tool_catalog;
use terraform_mcp_rs::plan_and_terragrunt::{
    analyze_plan_json, build_terragrunt_config, compute_blast_radius, diagnose_terragrunt_error,
    extract_module_interface, graph_to_mermaid, inspect_lockfile, validate_terragrunt_hcl,
};
use terraform_mcp_rs::sanitize::{redact_json_value, redact_secrets, validate_project_dir};

fn check_gemini_schema(val: &Value, path: &str, inside_any_of: bool) {
    if let Some(obj) = val.as_object() {
        assert!(
            !obj.contains_key("$schema"),
            "Gemini schema violation: '$schema' found at {path}"
        );
        if inside_any_of {
            assert!(
                !obj.contains_key("additionalProperties"),
                "Gemini schema violation: 'additionalProperties' inside anyOf at {path}"
            );
        }
        for (k, v) in obj {
            let next_any_of = inside_any_of || k == "anyOf";
            check_gemini_schema(v, &format!("{path}.{k}"), next_any_of);
        }
    } else if let Some(arr) = val.as_array() {
        for (i, item) in arr.iter().enumerate() {
            check_gemini_schema(item, &format!("{path}[{i}]"), inside_any_of);
        }
    }
}

#[test]
fn catalog_meets_gemini_128_cap_and_schema_rules() {
    let catalog = build_tool_catalog();
    assert!(
        catalog.len() <= 128,
        "Tool count {} exceeds Gemini 128-tool cap",
        catalog.len()
    );
    assert!(
        catalog.len() >= 30,
        "Expected at least 30 consolidated tools"
    );

    let mut seen = HashSet::new();
    for def in &catalog {
        assert!(seen.insert(def.name), "Duplicate tool name: {}", def.name);
        assert!(!def.title.is_empty());
        assert!(!def.description.is_empty());

        let tool = def.to_mcp_tool();
        assert!(tool.annotations.is_some());

        let schema_val = Value::Object((*def.schema).clone());
        assert_eq!(
            schema_val.get("type").and_then(Value::as_str),
            Some("object"),
            "Root schema must be object for {}",
            def.name
        );
        assert!(
            schema_val
                .pointer("/properties/action/enum")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty()),
            "Tool {} must define non-empty action enum",
            def.name
        );
        check_gemini_schema(&schema_val, def.name, false);
    }
}

#[test]
fn multi_layer_secret_redaction_works() {
    let raw = "AKIAIOSFODNN7EXAMPLE Bearer secretTok123 password=\"supersecret\" ghp_1234567890abcdefghij123456";
    let clean = redact_secrets(raw);
    assert!(!clean.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!clean.contains("secretTok123"));
    assert!(!clean.contains("supersecret"));
    assert!(!clean.contains("ghp_1234567890"));
    assert!(clean.contains("[REDACTED_AWS_KEY]"));
    assert!(clean.contains("[REDACTED_GITHUB_TOKEN]"));

    let mut state_val = json!({
        "sensitive": true,
        "value": "db-master-password",
        "attributes": { "db_pass": "secret123", "engine": "postgres" },
        "sensitive_values": { "db_pass": true }
    });
    redact_json_value(&mut state_val);
    assert_eq!(state_val["value"], "[REDACTED_SENSITIVE]");
    assert_eq!(state_val["attributes"]["db_pass"], "[REDACTED_SENSITIVE]");
    assert_eq!(state_val["attributes"]["engine"], "postgres");
}

#[test]
fn path_traversal_and_system_dirs_blocked() {
    assert!(validate_project_dir(std::path::Path::new("../etc")).is_err());
    assert!(validate_project_dir(std::path::Path::new("/etc")).is_err());
}

#[test]
fn hcl_analysis_graph_blast_radius_and_interface_work() {
    let hcl = r#"
variable "vpc_cidr" {
  type        = string
  description = "VPC CIDR block"
  default     = "10.0.0.0/16"
}

variable "unused_flag" {
  type = bool
}

resource "aws_vpc" "main" {
  cidr_block = var.vpc_cidr
}

resource "aws_subnet" "app" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_instance" "web" {
  subnet_id = aws_subnet.app.id
}

output "vpc_id" {
  value = aws_vpc.main.id
}
"#;

    let analysis = analyze_hcl_code(hcl, "general");
    assert_eq!(
        analysis
            .pointer("/inventory/resources")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(3)
    );

    let health = analyze_module_health(hcl);
    assert_eq!(health["health_grade"], "A");

    let iface = extract_module_interface(hcl);
    assert_eq!(iface["variable_count"], 2);
    assert_eq!(iface["output_count"], 1);
    assert_eq!(iface["unused_variables"], json!(["unused_flag"]));

    let graph = build_dependency_graph(hcl);
    assert_eq!(graph["node_count"], 3);
    assert_eq!(graph["edge_count"], 2);

    let blast = compute_blast_radius(&graph, "aws_vpc.main");
    assert_eq!(blast["direct_dependents_count"], 1);
    assert_eq!(blast["transitive_dependents_count"], 2);

    let mermaid = graph_to_mermaid(&graph);
    assert!(mermaid.starts_with("flowchart TD"));
    assert!(mermaid.contains("aws_vpc.main"));

    let docs = generate_module_docs(hcl, "Network Module", true, true);
    assert!(
        docs["markdown"]
            .as_str()
            .unwrap()
            .contains("# Network Module")
    );
}

#[test]
fn plan_analyzer_detects_destroys_policy_violations_and_renames() {
    let plan_json = json!({
        "resource_changes": [
            {
                "address": "aws_db_instance.prod",
                "type": "aws_db_instance",
                "change": {
                    "actions": ["delete"],
                    "before": { "identifier": "prod-db" },
                    "after": null
                }
            },
            {
                "address": "aws_security_group.open",
                "type": "aws_security_group",
                "change": {
                    "actions": ["create"],
                    "before": null,
                    "after": { "ingress": [{ "from_port": 22, "cidr_blocks": ["0.0.0.0/0"] }] }
                }
            },
            {
                "address": "aws_s3_bucket.old_logs",
                "type": "aws_s3_bucket",
                "change": { "actions": ["delete"], "before": {}, "after": null }
            },
            {
                "address": "aws_s3_bucket.new_logs",
                "type": "aws_s3_bucket",
                "change": { "actions": ["create"], "before": null, "after": {} }
            }
        ]
    })
    .to_string();

    let report = analyze_plan_json(&plan_json);
    assert_eq!(report["ok"], true);
    assert_eq!(report["risk_level"], "CRITICAL");
    assert_eq!(report["counts"]["delete"], 2);
    assert_eq!(report["counts"]["create"], 2);
    assert!(report["policy_findings"].as_array().unwrap().len() >= 3);
    assert_eq!(report["potential_renames"].as_array().unwrap().len(), 1);
    assert!(report["pr_markdown"].as_str().unwrap().contains("CRITICAL"));
}

#[test]
fn terragrunt_builder_validator_and_diagnostics_work() {
    let built = build_terragrunt_config(
        "remote_state",
        &json!({ "bucket": "acme-tfstate", "region": "eu-west-1" }),
    );
    let hcl = built["hcl"].as_str().unwrap();
    assert!(hcl.contains("acme-tfstate"));
    assert!(hcl.contains("use_lockfile = true"));
    assert_eq!(built["validation"]["valid"], true);

    let legacy = validate_terragrunt_hcl("include {\n  path = find_in_parent_folders()\n}\n");
    assert!(legacy["issue_count"].as_u64().unwrap() >= 2);

    let diag = diagnose_terragrunt_error("Error acquiring the state lock: ConditionalCheckFailed");
    assert_eq!(diag["diagnoses"][0]["category"], "State Lock");
}

#[test]
fn lockfile_and_local_project_inspection_work() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("main.tf"),
        "provider \"aws\" {}\nresource \"aws_s3_bucket\" \"b\" {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".terraform.lock.hcl"),
        r#"provider "registry.terraform.io/hashicorp/aws" {
  version     = "5.80.0"
  constraints = "~> 5.0"
  hashes = [
    "h1:abc123",
    "zh:def456",
  ]
}
"#,
    )
    .unwrap();

    let proj = inspect_local_project(dir.path());
    assert_eq!(proj["tf_file_count"], 1);
    assert_eq!(proj["has_provider_lockfile"], true);

    let lock = inspect_lockfile(dir.path());
    assert_eq!(lock["found"], true);
    assert_eq!(lock["provider_count"], 1);
    assert_eq!(lock["providers"][0]["version"], "5.80.0");

    let cost = generate_cost_report(
        r#"{"currency":"USD","totalMonthlyCost":"142.50","diffTotalMonthlyCost":"12.00","projects":[{}]}"#,
        true,
    );
    assert_eq!(cost["total_monthly_cost"], "142.50");

    let comp = generate_compliance_summary(Some("FAILED: CKV_AWS_1"), None, None, "SOC2");
    assert_eq!(comp["status"], "ACTION_REQUIRED");
}

#[tokio::test]
async fn server_permission_and_dynamic_toolsets_work() {
    let mut cfg = AppConfig::try_from_env().unwrap();
    cfg.permission_mode = PermissionMode::Read;
    let state = Arc::new(AppState::new(cfg));
    let server = TerraformMcpServer::new(state.clone(), false);

    // Calling a write tool in read-only mode must be rejected
    let res = server
        .execute_tool(
            "tf_local_workflow",
            serde_json::from_value(json!({ "action": "apply" })).unwrap(),
        )
        .await;
    assert_eq!(res.is_error, Some(true));

    // Toggle toolset dynamically
    state.set_toolset_active(Toolset::Cost, false);
    assert!(!state.is_toolset_active(Toolset::Cost));
    state.reset_toolsets();
    assert!(state.is_toolset_active(Toolset::Cost));
}
