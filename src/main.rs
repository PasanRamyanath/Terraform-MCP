use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use rmcp::ServiceExt;
use tracing_subscriber::EnvFilter;

use terraform_mcp_rs::config::{AppConfig, PermissionMode};
use terraform_mcp_rs::mcp::http::serve_http;
use terraform_mcp_rs::mcp::server::{AppState, TerraformMcpServer};

#[derive(Parser, Debug)]
#[command(
    name = "terraform-mcp-rs",
    version,
    about = "Comprehensive Terraform, OpenTofu, Terragrunt & HCP Terraform MCP Server in Rust"
)]
struct Cli {
    /// Transport mode: stdio | http
    #[arg(long, env = "MCP_TRANSPORT", default_value = "stdio")]
    transport: String,

    /// HTTP bind host (when --transport http)
    #[arg(long, env = "MCP_HOST")]
    host: Option<String>,

    /// HTTP bind port (when --transport http)
    #[arg(long, env = "PORT")]
    port: Option<u16>,

    /// Permission tier: read | write | destructive
    #[arg(long, env = "MCP_PERMISSION_MODE")]
    permission_mode: Option<String>,

    /// Validate configuration and exit without starting transport
    #[arg(long)]
    dry: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Print all registered MCP tools and their toolsets as JSON
    ListTools,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();

    let cli = Cli::parse();
    let mut cfg = AppConfig::try_from_env()?;
    if let Some(h) = cli.host {
        cfg.host = h;
    }
    if let Some(p) = cli.port {
        cfg.port = p;
    }
    if let Some(pm) = cli.permission_mode
        && let Some(parsed) = PermissionMode::parse(&pm)
    {
        cfg.permission_mode = parsed;
    }

    let state = Arc::new(AppState::new(cfg.clone()));

    if let Some(Commands::ListTools) = cli.command {
        let tools: Vec<_> = state
            .catalog
            .iter()
            .map(|t| {
                serde_json::json!({
                    "name": t.name,
                    "title": t.title,
                    "toolset": t.toolset.as_str(),
                    "permission": t.min_permission.as_str(),
                    "read_only": t.read_only,
                    "destructive": t.destructive,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&tools)?);
        return Ok(());
    }

    if cli.dry {
        println!("{}", serde_json::to_string_pretty(&state.status_json())?);
        return Ok(());
    }

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,terraform_mcp_rs=info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .init();

    match cli.transport.trim().to_ascii_lowercase().as_str() {
        "http" | "streamable-http" => serve_http(state).await,
        _ => {
            tracing::info!("Starting Terraform MCP server over stdio");
            let server = TerraformMcpServer::new(state, false);
            let service = server.serve(rmcp::transport::stdio()).await?;
            service.waiting().await?;
            Ok(())
        }
    }
}
