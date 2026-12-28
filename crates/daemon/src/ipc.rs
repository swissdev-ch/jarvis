//! Windows Named Pipe IPC server (`\\.\pipe\jarvis-daemon-v1`).
//!
//! Security properties (zero `unsafe`):
//! - `reject_remote_clients(true)` blocks all SMB/network pipe connections at OS level.
//! - Generates a fresh 256-bit cryptographic session token on every daemon launch in
//!   `%LOCALAPPDATA%\jarvis\session.token`.
//! - Every connecting HUD client must present the exact token in `IpcRequest::Handshake`
//!   (constant-time check) before any command or telemetry event is accepted.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use jarvis_core::{DEFAULT_IPC_PIPE, IpcEvent, IpcRequest, decode_ipc_line, encode_ipc_line};
use rand::RngCore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::engine::DaemonEngine;

/// Returns `%LOCALAPPDATA%\jarvis\session.token` (or local fallback if unset).
#[must_use]
pub fn session_token_path() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data)
            .join("jarvis")
            .join("session.token")
    } else {
        PathBuf::from("data").join("session.token")
    }
}

/// Creates a fresh 256-bit hex session token and writes it to the user's local app-data folder.
pub fn write_fresh_session_token() -> anyhow::Result<(PathBuf, Zeroizing<String>)> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = Zeroizing::new(hex::encode(bytes));
    let path = session_token_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, token.as_bytes())
        .with_context(|| format!("failed to write session token to {}", path.display()))?;
    Ok((path, token))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Runs the Named Pipe accept loop, serving multiple sequential/concurrent HUD clients cleanly.
pub async fn run_pipe_server(
    engine: Arc<DaemonEngine>,
    expected_token: Arc<Zeroizing<String>>,
) -> anyhow::Result<()> {
    let mut first = true;

    loop {
        let server = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create(DEFAULT_IPC_PIPE)
            .with_context(|| format!("failed to create named pipe {DEFAULT_IPC_PIPE}"))?;
        first = false;

        server
            .connect()
            .await
            .context("named pipe client connect failed")?;

        let engine_clone = Arc::clone(&engine);
        let token_clone = Arc::clone(&expected_token);
        tokio::spawn(async move {
            if let Err(err) = handle_client(server, engine_clone, token_clone).await {
                warn!("IPC client session ended: {err}");
            }
        });
    }
}

async fn handle_client(
    pipe: NamedPipeServer,
    engine: Arc<DaemonEngine>,
    expected_token: Arc<Zeroizing<String>>,
) -> anyhow::Result<()> {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut lines = BufReader::new(read_half).lines();

    // Step 1: Mandatory authenticated Handshake before exposing any events or tools.
    let first_line = lines
        .next_line()
        .await?
        .context("client disconnected before handshake")?;
    let handshake: IpcRequest = decode_ipc_line(&first_line)?;
    match handshake {
        IpcRequest::Handshake {
            client_version,
            session_token,
        } => {
            if !constant_time_eq(session_token.as_bytes(), expected_token.as_bytes()) {
                let err_frame = encode_ipc_line(&IpcEvent::SecurityBlocked {
                    reason: "Invalid IPC session token — connection rejected".to_owned(),
                })?;
                let _ = write_half.write_all(err_frame.as_bytes()).await;
                let _ = write_half.flush().await;
                anyhow::bail!("rejected IPC client with invalid session token");
            }
            info!(client_version, "authenticated HUD client connected via Named Pipe");
        }
        _ => {
            anyhow::bail!("rejected IPC client: first frame must be Handshake");
        }
    }

    // Send HandshakeAck + immediate Telemetry snapshot + Encrypted Memory list.
    let ack = engine.handshake_ack().await;
    write_half
        .write_all(encode_ipc_line(&ack)?.as_bytes())
        .await?;
    let snap = engine.sample_and_broadcast_telemetry().await;
    write_half
        .write_all(encode_ipc_line(&IpcEvent::Telemetry(snap))?.as_bytes())
        .await?;
    write_half.flush().await?;

    let mut rx = engine.subscribe();
    engine.broadcast_memories("").await;
    engine.broadcast_byok_config().await;
    engine.broadcast_lan_gpu_status().await;

    loop {
        tokio::select! {
            maybe_line = lines.next_line() => {
                match maybe_line {
                    Ok(Some(line)) if !line.trim().is_empty() => {
                        match decode_ipc_line::<IpcRequest>(&line) {
                            Ok(req) => engine.handle_request(req).await,
                            Err(err) => {
                                let frame = encode_ipc_line(&IpcEvent::Error {
                                    message: format!("Malformed IPC request: {err}"),
                                })?;
                                write_half.write_all(frame.as_bytes()).await?;
                                write_half.flush().await?;
                            }
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        info!("HUD client disconnected cleanly");
                        break;
                    }
                    Err(err) => {
                        warn!("IPC read error: {err}");
                        break;
                    }
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(ev) => {
                        let frame = encode_ipc_line(&ev)?;
                        if write_half.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                        if write_half.flush().await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "HUD client lagged behind event stream");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    Ok(())
}
