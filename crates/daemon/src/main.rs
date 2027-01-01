//! Local privileged J.A.R.V.I.S. daemon (`jarvis-daemon`).

mod actions;
mod engine;
mod ipc;
mod live_canvas;
mod map_atlas;
mod updater;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use jarvis_core::DEFAULT_IPC_PIPE;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::engine::{DEFAULT_OLLAMA_ENDPOINT, DaemonEngine};

fn resolve_data_dir() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("Cargo.toml").exists() {
        return cwd.join("data");
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("jarvis").join("data");
    }
    cwd.join("data")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let (token_path, token) = ipc::write_fresh_session_token()
        .context("failed to initialize IPC session token")?;
    let engine = DaemonEngine::initialize(resolve_data_dir())
        .await
        .context("failed to initialize daemon engine")?;

    info!(
        pipe = DEFAULT_IPC_PIPE,
        token_path = %token_path.display(),
        ollama_endpoint = DEFAULT_OLLAMA_ENDPOINT,
        "jarvis-daemon online (air-gap locked, WinCred + encrypted vault active)"
    );

    // Background 1 Hz telemetry loop.
    let telemetry_engine = Arc::clone(&engine);
    let telemetry_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let _ = telemetry_engine.sample_and_broadcast_telemetry().await;
        }
    });

    // Background Windows Named Pipe IPC server.
    let pipe_engine = Arc::clone(&engine);
    let token_arc = Arc::new(token);
    let pipe_task = tokio::spawn(async move {
        if let Err(err) = ipc::run_pipe_server(pipe_engine, token_arc).await {
            error!("named pipe server terminated: {err}");
        }
    });

    tokio::signal::ctrl_c()
        .await
        .context("failed to listen for shutdown signal")?;
    info!("shutdown signal received, stopping jarvis-daemon cleanly");

    telemetry_task.abort();
    pipe_task.abort();
    let _ = std::fs::remove_file(&token_path);
    Ok(())
}
