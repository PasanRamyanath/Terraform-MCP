# Terraform MCP Server (Rust) — `terraform-mcp-rs`

A comprehensive, high-performance **Model Context Protocol (MCP)** server in Rust for **Terraform**, **OpenTofu**, **Terragrunt**, and **HCP Terraform / Terraform Enterprise**, designed for **Google Gemini Web Console custom connectors** (Streamable HTTP + `stdio`), Heroku, and GHCR container deployments.

Consolidates capabilities from the official HashiCorp Terraform MCP Server, AWS Labs Terraform MCP, Microsoft Azure / GCP Terraform MCPs, OpenTofu Registry MCP, Terragrunt MCP, `tfmcp`, `terraform-cwd-mcp`, `terraspin`, `severity1/terraform-cloud-mcp`, `briccolo`, and `trivy-mcp` into **34 action-dispatched, Gemini-safe tools** across **16 domain toolsets** (well below Gemini's 128-tool limit), plus **10 static resources**, **3 dynamic resource templates**, and **10 guided workflow prompts**.

---

## Highlights

- **Google Gemini Web Console Ready**:
  - Built on official `rmcp 3.x` with Streamable HTTP (`/mcp`, `/readonly/mcp`, `/x/{toolset}/mcp`), `20s` SSE keep-alive, legacy session support, and `/.well-known/oauth-protected-resource` (RFC 9728).
  - Hand-built, draft-agnostic JSON Schemas (zero `$schema`, zero `additionalProperties` inside `anyOf`) and full `ToolAnnotations` on every tool.
  - Constant-time Bearer / `x-mcp-auth` verification, DNS-rebinding protection, SSRF `TFE_ADDRESS` header blocking, and multi-layer secret redaction.
- **Full Reference Ecosystem Parity (34 Consolidated Tools, 16 Toolsets)**:
  - **Public & OpenTofu Registries + Cloud Docs**: Terraform Registry v1/v2 (providers, docs, modules, policies), OpenTofu Registry (`api.opentofu.org`), direct AWS / AWSCC / AzureRM / AzAPI / GCP docs, Azure Verified Modules (AVM CSV indexes), and deep GitHub module introspection (`variables.tf`, `outputs.tf`, submodules, releases).
  - **HCP Terraform / TFE (Private Registry + Full API v2)**: Account/permissions/entitlements/Explorer, Projects (CRUD + workspace moves), Teams & RBAC, Workspaces (incl. no-code, lock/unlock/force-unlock, safe delete), Runs (incl. force-cancel/force-execute), Plans/Applies/Logs/Sentinel mocks/Cost estimates/Health assessments, Workspace Variables & Variable Sets (incl. project assignment), Tags & Policy Sets, Stacks, State Versions & Outputs, and HCP Search/Import preparation.
  - **Local CLI, Saved Plans & State**: `init`, `validate`, `fmt`, `providers`, `graph`, `output` (redacted), `apply`, `destroy`, tracked binary saved-plan workflow (`create_plan`/`show_plan`/`apply_saved_plan`/`discard_plan`), local workspaces, state `list`/`show`/`pull`/`mv`/`rm`/`import`/`taint`/`untaint`/drift detection, provider schemas, and `.terraform.lock.hcl` auditing.
  - **Terragrunt 1.0+**: CLI runner (incl. `run --all` with `--queue-include-dir`/`--queue-exclude-dir`), HCL config generator (`remote_state`, `provider_generation`, `dependencies`, `hooks`, `inputs`, `cicd`), Tier 1 + Terragrunt 1.0 deprecation validator, diff preview, `docs.terragrunt.com/llms.txt` search, and error diagnostics.
  - **Pure-Rust HCL & Plan Intelligence**: Static code analysis, module health & cohesion/coupling grading, module interface & unused variable extraction, brace-balanced dependency graph (DOT + Mermaid) with 1-hop & transitive blast-radius BFS, **Plan Analyzer** (destroys-first summary, 0–100 quantitative risk score, 19+ built-in AWS/Azure/GCP policy rules, rename/`moved` detection, rollback guidance, PR Markdown summary, plan diff), and HCL block/docs codegen (`import`, `moved`, `removed`, `backend`, `aztfexport`, `conftest`).
  - **Security, Compliance & FinOps**: `tflint`, `checkov`, `trivy`, `kics`, `conftest`, built-in zero-dependency Rust scanner, compliance summaries, secret scanner, and Infracost breakdown/diff/optimization reports.

---

## Quick Start

### 1. Run Locally (`stdio`)
```bash
cargo run -- --transport stdio
```

### 2. Run Streamable HTTP (Google Gemini Web Console / Cloud)
```bash
export MCP_TRANSPORT=http
export MCP_HOST=0.0.0.0
export PORT=8082
export MCP_AUTH_SECRET="your-strong-random-secret"
export PUBLIC_BASE_URL="https://your-host.example.com"
export TFE_TOKEN="your-hcp-terraform-token" # optional

cargo run -- --transport http
```

### 3. Connect to Google Gemini Web Console (Custom Connector)
- **Endpoint URL**: `https://<your-host>/mcp` (or `/readonly/mcp` for strict read-only access, or `/x/registry,analysis/mcp` for scoped toolsets)
- **Authentication**: Bearer Token (`Authorization: Bearer <MCP_AUTH_SECRET>`) or `x-mcp-auth` header
- **Optional per-request headers**:
  - `X-TFE-Token`: Per-request HCP Terraform / TFE token passthrough
  - `X-TF-Org`: Default organization override
  - `X-TF-Working-Dir`: Local working directory override
  - `X-MCP-Readonly: true`: Force read-only permission tier for the request
  - `X-MCP-Toolsets: registry,analysis`: Scope visible toolsets for the request

---

## Safety Controls

All mutating operations are **off by default** and require explicit opt-in environment variables:

| Environment Variable | Default | Purpose |
|---|---|---|
| `MCP_PERMISSION_MODE` | `write` | Global tier: `read` \| `write` \| `destructive` |
| `ENABLE_TF_OPERATIONS` | `false` | Enables gated HCP Terraform / TFE write/apply/destroy API calls |
| `TFMCP_ALLOW_DANGEROUS_OPS` | `false` | Enables local `terraform` / `terragrunt` apply, refresh, state mutations |
| `TFMCP_DELETE_ENABLED` | `false` | Enables local `destroy`, `state rm`, and workspace delete |
| `TFMCP_ALLOW_AUTO_APPROVE` | `false` | Enables `-auto-approve` on local CLI apply/destroy |
| `MCP_ORGANIZATION_ALLOWLIST` | *(all)* | Comma-separated allowlist of permitted HCP/TFE organizations |

---

## Development & Testing

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run -- --dry
cargo run -- list-tools
```

## License

MIT — see [LICENSE](LICENSE).
