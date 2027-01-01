use std::time::Duration;

use serde_json::{Value, json};
use urlencoding::encode;

use crate::auth::current_request_id;
use crate::error::{AppResult, McpAppError};

/// Client for the public Terraform Registry API (v1 and v2).
#[derive(Clone)]
pub struct RegistryClient {
    http: reqwest::Client,
    base_url: String,
}

impl RegistryClient {
    pub fn new(base_url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(format!("terraform-mcp-rs/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    async fn get_json(&self, path_and_query: &str, ctx: &str) -> AppResult<Value> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let resp = self
            .http
            .get(&url)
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

    pub async fn get_latest_provider_version(
        &self,
        namespace: &str,
        name: &str,
    ) -> AppResult<Value> {
        let path = format!(
            "/v1/providers/{}/{}",
            encode(namespace),
            encode(name)
        );
        let data = self.get_json(&path, "get_latest_provider_version").await?;
        Ok(json!({
            "namespace": namespace,
            "name": name,
            "latest_version": data.get("version").and_then(Value::as_str).unwrap_or(""),
            "published_at": data.get("published_at"),
            "source": data.get("source"),
            "downloads": data.get("downloads"),
            "tier": data.get("tier"),
        }))
    }

    pub async fn get_provider_details(
        &self,
        namespace: &str,
        name: &str,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let path = match version {
            Some(v) if !v.is_empty() && v != "latest" => format!(
                "/v1/providers/{}/{}/{}",
                encode(namespace),
                encode(name),
                encode(v)
            ),
            _ => format!("/v1/providers/{}/{}", encode(namespace), encode(name)),
        };
        self.get_json(&path, "get_provider_details").await
    }

    pub async fn search_provider_docs(
        &self,
        namespace: &str,
        name: &str,
        service_slug: &str,
        category: Option<&str>,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let resolved_version = match version {
            Some(v) if !v.is_empty() && v != "latest" => v.to_string(),
            _ => {
                let latest = self.get_latest_provider_version(namespace, name).await?;
                latest
                    .get("latest_version")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            }
        };

        let ver_list = self
            .get_json(
                &format!(
                    "/v2/providers/{}/{}?include=provider-versions",
                    encode(namespace),
                    encode(name)
                ),
                "resolve_provider_version_id",
            )
            .await?;

        let version_id = ver_list
            .get("included")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find_map(|item| {
                    let v = item
                        .pointer("/attributes/version")
                        .and_then(Value::as_str)?;
                    if v == resolved_version || resolved_version.is_empty() {
                        item.get("id").and_then(Value::as_str).map(str::to_string)
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| {
                McpAppError::NotFound(format!(
                    "Provider version '{resolved_version}' not found for {namespace}/{name}"
                ))
            })?;

        let mut query = format!(
            "/v2/provider-docs?filter[provider-version]={}&filter[language]=hcl&page[size]=50",
            encode(&version_id)
        );
        if let Some(cat) = category
            && !cat.is_empty()
        {
            query.push_str(&format!("&filter[category]={}", encode(cat)));
        }
        if !service_slug.is_empty() {
            query.push_str(&format!("&filter[slug]={}", encode(service_slug)));
        }

        let docs = self.get_json(&query, "search_provider_docs").await?;
        let items: Vec<Value> = docs
            .get("data")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|d| {
                        json!({
                            "id": d.get("id"),
                            "title": d.pointer("/attributes/title"),
                            "slug": d.pointer("/attributes/slug"),
                            "category": d.pointer("/attributes/category"),
                            "subcategory": d.pointer("/attributes/subcategory"),
                            "path": d.pointer("/attributes/path"),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "provider": format!("{namespace}/{name}"),
            "version": resolved_version,
            "provider_version_id": version_id,
            "count": items.len(),
            "docs": items,
        }))
    }

    pub async fn get_provider_doc_by_id(&self, doc_id: &str) -> AppResult<Value> {
        let path = format!("/v2/provider-docs/{}", encode(doc_id));
        self.get_json(&path, "get_provider_doc_by_id").await
    }

    pub async fn get_provider_capabilities(
        &self,
        namespace: &str,
        name: &str,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let details = self.get_provider_details(namespace, name, version).await?;
        let docs_list = details
            .get("docs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut resources = Vec::new();
        let mut data_sources = Vec::new();
        let mut functions = Vec::new();
        let mut guides = Vec::new();

        for doc in &docs_list {
            let cat = doc.get("category").and_then(Value::as_str).unwrap_or("");
            let title = doc
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match cat {
                "resources" => resources.push(title),
                "data-sources" => data_sources.push(title),
                "functions" => functions.push(title),
                "guides" => guides.push(title),
                _ => {}
            }
        }

        Ok(json!({
            "provider": format!("{namespace}/{name}"),
            "version": details.get("version"),
            "counts": {
                "resources": resources.len(),
                "data_sources": data_sources.len(),
                "functions": functions.len(),
                "guides": guides.len(),
            },
            "resources": resources.into_iter().take(100).collect::<Vec<_>>(),
            "data_sources": data_sources.into_iter().take(100).collect::<Vec<_>>(),
            "functions": functions.into_iter().take(100).collect::<Vec<_>>(),
            "guides": guides.into_iter().take(100).collect::<Vec<_>>(),
        }))
    }

    pub async fn search_modules(
        &self,
        query: &str,
        provider: Option<&str>,
        limit: usize,
    ) -> AppResult<Value> {
        let mut path = format!(
            "/v1/modules/search?q={}&limit={}",
            encode(query),
            limit.clamp(1, 50)
        );
        if let Some(p) = provider
            && !p.is_empty()
        {
            path.push_str(&format!("&provider={}", encode(p)));
        }
        self.get_json(&path, "search_modules").await
    }

    pub async fn get_module_details(
        &self,
        namespace: &str,
        name: &str,
        provider: &str,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let path = match version {
            Some(v) if !v.is_empty() && v != "latest" => format!(
                "/v1/modules/{}/{}/{}/{}",
                encode(namespace),
                encode(name),
                encode(provider),
                encode(v)
            ),
            _ => format!(
                "/v1/modules/{}/{}/{}",
                encode(namespace),
                encode(name),
                encode(provider)
            ),
        };
        self.get_json(&path, "get_module_details").await
    }

    pub async fn get_latest_module_version(
        &self,
        namespace: &str,
        name: &str,
        provider: &str,
    ) -> AppResult<Value> {
        let details = self
            .get_module_details(namespace, name, provider, None)
            .await?;
        Ok(json!({
            "module": format!("{namespace}/{name}/{provider}"),
            "latest_version": details.get("version"),
            "published_at": details.get("published_at"),
            "downloads": details.get("downloads"),
            "verified": details.get("verified"),
            "source": details.get("source"),
        }))
    }

    pub async fn search_policies(&self, query: &str, limit: usize) -> AppResult<Value> {
        let path = format!(
            "/v2/policies?filter[search]={}&page[size]={}",
            encode(query),
            limit.clamp(1, 50)
        );
        self.get_json(&path, "search_policies").await
    }

    pub async fn get_policy_details(
        &self,
        namespace: &str,
        name: &str,
        version: Option<&str>,
    ) -> AppResult<Value> {
        let path = match version {
            Some(v) if !v.is_empty() && v != "latest" => format!(
                "/v2/policies/{}/{}/{}?include=policies",
                encode(namespace),
                encode(name),
                encode(v)
            ),
            _ => format!(
                "/v2/policies/{}/{}?include=latest-version",
                encode(namespace),
                encode(name)
            ),
        };
        self.get_json(&path, "get_policy_details").await
    }
}
