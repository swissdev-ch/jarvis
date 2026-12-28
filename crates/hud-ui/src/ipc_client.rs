//! Background Windows Named Pipe client connecting the unprivileged HUD to `jarvis-daemon`.
//!
//! Automatically reads `%LOCALAPPDATA%\jarvis\session.token`, authenticates via `Handshake`,
//! forwards typed `IpcEvent`s into the UI thread, and reconnects smoothly if the daemon restarts.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

use eframe::egui;
use jarvis_core::{DEFAULT_IPC_PIPE, IpcEvent, IpcRequest, decode_ipc_line, encode_ipc_line};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::sync::mpsc as tokio_mpsc;

#[derive(Debug, Clone)]
pub enum UiBridgeMessage {
    Connected,
    Disconnected(String),
    Event(IpcEvent),
}

pub struct IpcBridge {
    tx_req: tokio_mpsc::UnboundedSender<IpcRequest>,
    rx_ui: std_mpsc::Receiver<UiBridgeMessage>,
}

impl IpcBridge {
    #[must_use]
    pub fn spawn(ctx: egui::Context) -> Self {
        let (tx_req, rx_req) = tokio_mpsc::unbounded_channel();
        let (tx_ui, rx_ui) = std_mpsc::channel();

        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = tx_ui.send(UiBridgeMessage::Disconnected(
                    "failed to build IPC runtime".to_owned(),
                ));
                return;
            };
            rt.block_on(run_client_loop(rx_req, tx_ui, ctx));
        });

        Self { tx_req, rx_ui }
    }

    pub fn send(&self, req: IpcRequest) -> bool {
        self.tx_req.send(req).is_ok()
    }

    pub fn drain_messages(&self) -> Vec<UiBridgeMessage> {
        let mut out = Vec::new();
        while let Ok(msg) = self.rx_ui.try_recv() {
            out.push(msg);
        }
        out
    }
}

fn session_token_path() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data)
            .join("jarvis")
            .join("session.token")
    } else {
        PathBuf::from("data").join("session.token")
    }
}

/// Attempts to auto-start a sibling `jarvis-daemon.exe` cleanly in the background
/// so launching `jarvis-hud-ui.exe` alone works as a single desktop application.
fn try_autostart_sibling_daemon() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let daemon_exe = dir.join("jarvis-daemon.exe");
    if !daemon_exe.exists() {
        return false;
    }
    let mut cmd = Command::new(&daemon_exe);
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    cmd.spawn().is_ok()
}

async fn run_client_loop(
    mut rx_req: tokio_mpsc::UnboundedReceiver<IpcRequest>,
    tx_ui: std_mpsc::Sender<UiBridgeMessage>,
    ctx: egui::Context,
) {
    let mut attempted_autostart = false;

    loop {
        let token_path = session_token_path();
        let client_attempt = std::fs::read_to_string(&token_path)
            .ok()
            .and_then(|raw| {
                ClientOptions::new()
                    .open(DEFAULT_IPC_PIPE)
                    .ok()
                    .map(|c| (c, raw.trim().to_owned()))
            });

        let Some((client, session_token)) = client_attempt else {
            if !attempted_autostart {
                attempted_autostart = true;
                if try_autostart_sibling_daemon() {
                    let _ = tx_ui.send(UiBridgeMessage::Disconnected(
                        "STARTING LOCAL DAEMON...".to_owned(),
                    ));
                    ctx.request_repaint();
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    continue;
                }
            }
            let _ = tx_ui.send(UiBridgeMessage::Disconnected(
                "DAEMON OFFLINE (start jarvis-daemon)".to_owned(),
            ));
            ctx.request_repaint();
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };

        let (read_half, mut write_half) = tokio::io::split(client);
        let handshake = IpcRequest::Handshake {
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            session_token,
        };
        if let Ok(wire) = encode_ipc_line(&handshake)
            && write_half.write_all(wire.as_bytes()).await.is_ok()
            && write_half.flush().await.is_ok()
        {
            let _ = tx_ui.send(UiBridgeMessage::Connected);
            ctx.request_repaint();
        } else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        let mut lines = BufReader::new(read_half).lines();
        loop {
            tokio::select! {
                maybe_req = rx_req.recv() => {
                    match maybe_req {
                        Some(req) => {
                            if let Ok(wire) = encode_ipc_line(&req) {
                                if write_half.write_all(wire.as_bytes()).await.is_err()
                                    || write_half.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        None => return,
                    }
                }
                maybe_line = lines.next_line() => {
                    match maybe_line {
                        Ok(Some(line)) if !line.trim().is_empty() => {
                            if let Ok(ev) = decode_ipc_line::<IpcEvent>(&line) {
                                let _ = tx_ui.send(UiBridgeMessage::Event(ev));
                                ctx.request_repaint();
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }

        let _ = tx_ui.send(UiBridgeMessage::Disconnected(
            "PIPE LOST — RECONNECTING...".to_owned(),
        ));
        ctx.request_repaint();
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
