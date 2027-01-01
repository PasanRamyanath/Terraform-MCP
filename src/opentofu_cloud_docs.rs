use std::time::Duration;

use serde_json::{Value, json};
use urlencoding::encode;

use crate::auth::current_request_id;
use crate::error::{AppResult, McpAppError};
use crate::plan_and_terragrunt::extract_module_interface;
use crate::sanitize::truncate_utf8;

/// Client for OpenTofu Registry (`api.opentofu.org`), AWS/Azure/GCP provider docs,
/// Terragrunt `llms.txt` docs, and GitHub module introspection.
#[derive(Clone)]
pub struct OpenTofuAndCloudDocsClient {
    http: reqwest::Client,
    opentofu_base: String,
}

impl OpenTofuAndCloudDocsClient {
    pub fn new(opentofu_base: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .user_agent(format!("terraform-mcp-rs/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            opentofu_base: opentofu_base.trim_end_matches('/').to_string(),
        }
    }

    async fn get_json(&self, url: &str, ctx: &str) -> AppResult<Value> {
        let resp = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .header("X-Request-Id", current_request_id())
            .send()
            .await
            .map_err(|e| McpAppError::Unavailable(format!("{ctx} request failed: {e}")))?;

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| McpAppError::Internal(format!("{ctx} read body failed: {e}")))?;

        if !(200..300).contains(&status) {
            return Err(McpAppError::from_http_status(status, ctx, &body));
        }

        serde_json::from_str(&body)
            .map_err(|e| McpAppError::Internal(format!("{ctx} invalid JSON: {e}")))
    }

    async fn get_text(&self, url: &str, ctx: &str, max_bytes: usize) -> AppResult<String> {
        let resp = self
            .http
            .get(url)
            .header("X-Request-Id", current_request_id())
            .send()
            .await
            .map_err(|e| McpAppError::Unavailable(format!("{ctx} request failed: {e}")))?;

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| McpAppError::Internal(format!("{ctx} read body failed: {e}")))?;

        if !(200..300).contains(&status) {
            return Err(McpAppError::from_http_status(status, ctx, &body));
        }
        Ok(truncate_utf8(&body, max_bytes))
    }

    // --- OpenTofu Registry API (api.opentofu.org) ---

    pub async fn opentofu_search(&self, query: &str) -> AppResult<Value> {
        let url = format!(
            "{}/registry/docs/search?q={}",
            self.opentofu_base,
            encode(query)
        );
        self.get_json(&url, "opentofu_search").await
    }

    pub async fn opentofu_get_provider(
        &self,
        namespace: &str,
        name: &str,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let url = match version {
            Some(v) if !v.is_empty() && v != "latest" => format!(
                "{}/registry/docs/providers/{}/{}/{}/index.json",
                self.opentofu_base,
                encode(namespace),
                encode(name),
                encode(v)
            ),
            _ => format!(
                "{}/registry/docs/providers/{}/{}/index.json",
                self.opentofu_base,
                encode(namespace),
                encode(name)
            ),
        };
        self.get_json(&url, "opentofu_get_provider").await
    }

    pub async fn opentofu_get_provider_doc(
        &self,
        namespace: &str,
        name: &str,
        version: &str,
        kind: &str,
        doc_name: &str,
    ) -> AppResult<Value> {
        let kind_lower = kind.trim().to_ascii_lowercase();
        let folder = match kind_lower.as_str() {
            "resource" | "resources" => "resources",
            "datasource" | "data-source" | "data-sources" | "datasources" => "datasources",
            "function" | "functions" => "functions",
            "guide" | "guides" => "guides",
            other => other,
        };
        let url = format!(
            "{}/registry/docs/providers/{}/{}/{}/{}/{}.md",
            self.opentofu_base,
            encode(namespace),
            encode(name),
            encode(version),
            encode(folder),
            encode(doc_name)
        );
        let markdown = self
            .get_text(&url, "opentofu_get_provider_doc", 48_000)
            .await?;
        Ok(json!({
            "registry": "opentofu",
            "provider": format!("{namespace}/{name}"),
            "version": version,
            "kind": folder,
            "doc_name": doc_name,
            "url": url,
            "markdown": markdown,
        }))
    }

    pub async fn opentofu_get_module(
        &self,
        namespace: &str,
        name: &str,
        target: &str,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let url = match version {
            Some(v) if !v.is_empty() && v != "latest" => format!(
                "{}/registry/docs/modules/{}/{}/{}/{}/index.json",
                self.opentofu_base,
                encode(namespace),
                encode(name),
                encode(target),
                encode(v)
            ),
            _ => format!(
                "{}/registry/docs/modules/{}/{}/{}/index.json",
                self.opentofu_base,
                encode(namespace),
                encode(name),
                encode(target)
            ),
        };
        self.get_json(&url, "opentofu_get_module").await
    }

    pub async fn opentofu_get_module_readme(
        &self,
        namespace: &str,
        name: &str,
        target: &str,
        version: &str,
    ) -> AppResult<Value> {
        let url = format!(
            "{}/registry/docs/modules/{}/{}/{}/{}/README.md",
            self.opentofu_base,
            encode(namespace),
            encode(name),
            encode(target),
            encode(version)
        );
        let markdown = self
            .get_text(&url, "opentofu_get_module_readme", 48_000)
            .await?;
        Ok(json!({
            "registry": "opentofu",
            "module": format!("{namespace}/{name}/{target}"),
            "version": version,
            "url": url,
            "readme": markdown,
        }))
    }

    pub async fn opentofu_top_providers(&self) -> AppResult<Value> {
        let url = format!("{}/top/providers", self.opentofu_base);
        self.get_json(&url, "opentofu_top_providers").await
    }

    // --- Cloud Provider Direct Docs (AWS / AWSCC / AzureRM / AzAPI / AVM / GCP) ---

    pub async fn fetch_github_provider_doc(
        &self,
        provider: &str,
        asset_name: &str,
        asset_type: &str,
    ) -> AppResult<Value> {
        let (repo, branch, subdir, ext) = match provider.to_ascii_lowercase().as_str() {
            "aws" => (
                "hashicorp/terraform-provider-aws",
                "main",
                if asset_type == "data_source" {
                    "website/docs/d"
                } else {
                    "website/docs/r"
                },
                "html.markdown",
            ),
            "awscc" => (
                "hashicorp/terraform-provider-awscc",
                "main",
                if asset_type == "data_source" {
                    "docs/data-sources"
                } else {
                    "docs/resources"
                },
                "md",
            ),
            "azurerm" | "azure" => (
                "hashicorp/terraform-provider-azurerm",
                "main",
                if asset_type == "data_source" {
                    "website/docs/d"
                } else {
                    "website/docs/r"
                },
                "html.markdown",
            ),
            "azapi" => (
                "Azure/terraform-provider-azapi",
                "main",
                if asset_type == "data_source" {
                    "docs/data-sources"
                } else {
                    "docs/resources"
                },
                "md",
            ),
            "gcp" | "google" => (
                "hashicorp/terraform-provider-google",
                "main",
                if asset_type == "data_source" {
                    "website/docs/d"
                } else {
                    "website/docs/r"
                },
                "html.markdown",
            ),
            other => {
                return Err(McpAppError::InvalidParams(format!(
                    "Unsupported direct cloud provider '{other}'. Use aws, awscc, azurerm, azapi, or gcp."
                )));
            }
        };

        let clean = asset_name
            .trim()
            .trim_start_matches("aws_")
            .trim_start_matches("awscc_")
            .trim_start_matches("azurerm_")
            .trim_start_matches("azapi_")
            .trim_start_matches("google_");

        let url =
            format!("https://raw.githubusercontent.com/{repo}/{branch}/{subdir}/{clean}.{ext}");
        let markdown = self
            .get_text(&url, "fetch_github_provider_doc", 48_000)
            .await?;

        Ok(json!({
            "provider": provider,
            "asset_type": asset_type,
            "asset_name": asset_name,
            "source_url": url,
            "documentation": markdown,
        }))
    }

    /// Search Azure Verified Modules (AVM) official CSV index.
    pub async fn search_avm_modules(&self, query: &str, category: &str) -> AppResult<Value> {
        let csv_name = match category.to_ascii_lowercase().as_str() {
            "pattern" | "patterns" | "ptn" => "TerraformPatternModules.csv",
            _ => "TerraformResourceModules.csv",
        };
        let url = format!(
            "https://raw.githubusercontent.com/Azure/Azure-Verified-Modules/main/docs/static/module-indexes/{csv_name}"
        );
        let csv = self.get_text(&url, "search_avm_modules", 128_000).await?;
        let needle = query.trim().to_ascii_lowercase();
        let mut lines = csv.lines();
        let header: Vec<&str> = lines
            .next()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .collect();

        let mut matches = Vec::new();
        for line in lines {
            if needle.is_empty() || line.to_ascii_lowercase().contains(&needle) {
                let cols: Vec<&str> = line.split(',').map(str::trim).collect();
                let mut obj = serde_json::Map::new();
                for (i, h) in header.iter().enumerate() {
                    if let Some(val) = cols.get(i) {
                        obj.insert((*h).to_string(), json!(*val));
                    }
                }
                matches.push(Value::Object(obj));
                if matches.len() >= 25 {
                    break;
                }
            }
        }

        Ok(json!({
            "source": url,
            "category": category,
            "query": query,
            "count": matches.len(),
            "modules": matches,
        }))
    }

    /// Deeply inspect a GitHub-hosted Terraform module (`variables.tf`, `outputs.tf`, `README.md`, submodules, releases).
    pub async fn inspect_github_module(
        &self,
        owner: &str,
        repo: &str,
        git_ref: Option<&str>,
    ) -> AppResult<Value> {
        let branch = git_ref.unwrap_or("main");
        let raw_base = format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}");
        let api_base = format!("https://api.github.com/repos/{owner}/{repo}");

        let variables_tf = self
            .get_text(
                &format!("{raw_base}/variables.tf"),
                "github_variables_tf",
                32_000,
            )
            .await
            .ok();
        let outputs_tf = self
            .get_text(
                &format!("{raw_base}/outputs.tf"),
                "github_outputs_tf",
                16_000,
            )
            .await
            .ok();
        let readme = self
            .get_text(&format!("{raw_base}/README.md"), "github_readme", 24_000)
            .await
            .ok();
        let submodules = self
            .get_json(&format!("{api_base}/contents/modules"), "github_submodules")
            .await
            .ok()
            .and_then(|v| {
                v.as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            item.get("name").and_then(Value::as_str).map(str::to_string)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .unwrap_or_default();
        let releases = self
            .get_json(
                &format!("{api_base}/releases?per_page=10"),
                "github_releases",
            )
            .await
            .ok()
            .and_then(|v| {
                v.as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            Some(json!({
                                "tag_name": r.get("tag_name")?,
                                "published_at": r.get("published_at"),
                            }))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .unwrap_or_default();

        let combined_hcl = format!(
            "{}\n{}",
            variables_tf.as_deref().unwrap_or(""),
            outputs_tf.as_deref().unwrap_or("")
        );
        let interface = extract_module_interface(&combined_hcl);

        Ok(json!({
            "repository": format!("{owner}/{repo}"),
            "ref": branch,
            "interface": interface,
            "submodules": submodules,
            "recent_releases": releases,
            "has_readme": readme.is_some(),
            "readme_excerpt": readme.map(|r| truncate_utf8(&r, 4000)),
        }))
    }

    /// Search Terragrunt official documentation via `https://docs.terragrunt.com/llms.txt`.
    pub async fn search_terragrunt_docs(&self, query: &str, limit: usize) -> AppResult<Value> {
        let url = "https://docs.terragrunt.com/llms.txt";
        let text = self
            .get_text(url, "search_terragrunt_docs", 256_000)
            .await?;
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        let mut scored: Vec<(usize, String)> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|line| {
                let lower = line.to_ascii_lowercase();
                let score: usize = if terms.is_empty() {
                    1
                } else {
                    terms.iter().filter(|t| lower.contains(t.as_str())).count()
                };
                if score > 0 {
                    Some((score, line.trim().to_string()))
                } else {
                    None
                }
            })
            .collect();

        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        let results: Vec<Value> = scored
            .into_iter()
            .take(limit.clamp(1, 30))
            .map(|(score, line)| json!({ "score": score, "entry": line }))
            .collect();

        Ok(json!({
            "source": url,
            "query": query,
            "count": results.len(),
            "results": results,
        }))
    }
}
