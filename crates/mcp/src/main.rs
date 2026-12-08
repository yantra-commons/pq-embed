//! pq-embed MCP server binary: stdio by default, streamable HTTP with `--http`.

use clap::Parser;
use pq_embed_core::data::Dataset;
use pq_embed_mcp::PqEmbedServer;
use rmcp::ServiceExt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "pq-embed-mcp",
    version,
    about = "pq-embed MCP server (read-only tools)"
)]
struct Args {
    /// Directory the tools may read from; all path arguments are confined to it.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Extra data directory with benchmarks/ and profiles/ overlays.
    #[arg(long, env = "PQ_EMBED_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Serve streamable HTTP on this address instead of stdio (loopback recommended).
    #[arg(long)]
    http: Option<SocketAddr>,
}

fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(a) => a,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match rt.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

async fn run(args: Args) -> anyhow::Result<()> {
    let ds = match &args.data_dir {
        Some(d) => Dataset::with_overlay(d)?,
        None => Dataset::embedded()?,
    };
    let server = PqEmbedServer::new(&args.root, ds)?;
    eprintln!("pq-embed-mcp: root {}", server.root().display());
    match args.http {
        None => {
            let running = server.serve(rmcp::transport::stdio()).await?;
            running.waiting().await?;
        }
        Some(addr) => {
            use rmcp::transport::streamable_http_server::{
                StreamableHttpServerConfig, StreamableHttpService,
                session::local::LocalSessionManager,
            };
            if !addr.ip().is_loopback() {
                eprintln!(
                    "pq-embed-mcp: WARNING: listening on non-loopback {addr}; there is no authentication. Host header checks stay limited to loopback names unless you put a proxy in front."
                );
            }
            let service = StreamableHttpService::new(
                move || Ok(server.clone()),
                LocalSessionManager::default().into(),
                StreamableHttpServerConfig::default(),
            );
            let router = axum::Router::new().nest_service("/mcp", service);
            let listener = tokio::net::TcpListener::bind(addr).await?;
            eprintln!(
                "pq-embed-mcp: streamable HTTP on http://{}/mcp",
                listener.local_addr()?
            );
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
        }
    }
    Ok(())
}
