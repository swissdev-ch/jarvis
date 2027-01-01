#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Unprivileged J.A.R.V.I.S. Iron-Man OLED Telemetry HUD (`eframe` / `egui` + `wgpu`).
//!
//! 3 Clean Modes:
//! - `F1` PURE VOICE CORE : 100 % pure OLED `#000000` with ONLY the animated J.A.R.V.I.S. optical core
//! - `F2` MINIMAL COCKPIT : Spacious, decluttered stage (Core + centered Neural Stream + Holo-Window launchers)
//! - `F3` COMPACT OVERLAY : Always-on-Top floating mini core
//!
//! Secondary animated native OS Holo-Windows (`Telemetry`, `MemoryVault`, `SecurityAudit`, `Schematic`)
//! can be launched by the operator OR dynamically summoned by J.A.R.V.I.S. via `IpcEvent::OpenHoloWindow`.

mod holo_windows;
mod ipc_client;
mod reticle;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Color32, CornerRadius, FontId, Key, Stroke, Vec2};
use jarvis_core::{
    ApprovalDecision, ApprovalRequest, AssistantState, ByokConfigView, DynamicVisualScene,
    HoloWindowKind, IpcEvent, IpcRequest, LanGpuConfigView, LiveCanvasPayload, MapLocationPayload,
    MemoryItemView, NetworkMode, ResearchResultView, TelemetrySnapshot, UpdateStatusView,
};
use jarvis_tools_pc::TelemetryCollector;
use uuid::Uuid;

use crate::holo_windows::{HoloRenderContext, HoloWindowManager, render_open_holo_windows};
use crate::ipc_client::{IpcBridge, UiBridgeMessage};
use crate::reticle::{
    AMBER_STARK, CYAN_BRIGHT, CYAN_CORE, CYAN_ICE, HAIRLINE_CYAN_DIM, OLED_BLACK, RED_ALERT,
    SLATE_MUTED, TEXT_HUD, draw_hud_panel_chrome, draw_jarvis_core,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HudViewMode {
    /// Only the floating J.A.R.V.I.S. core ring on pure OLED `#000000` (Voice Focus Mode).
    VoiceCoreOnly,
    /// Decluttered minimal center stage with on-demand secondary Holo-Windows.
    MinimalCockpit,
    /// Compact Always-on-Top floating core overlay.
    CompactOverlay,
}

const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/jarvis.png");

fn load_app_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory(EMBEDDED_LOGO_PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }))
}

fn main() -> eframe::Result {
    let window_icon = load_app_icon();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("J.A.R.V.I.S.")
        .with_inner_size([1080.0_f32, 760.0_f32])
        .with_min_inner_size([400.0_f32, 300.0_f32]);
    if let Some(ref icon) = window_icon {
        viewport = viewport.with_icon(Arc::clone(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };

    eframe::run_native(
        "jarvis-hud",
        options,
        Box::new(move |cc| {
            apply_oled_hud_theme(&cc.egui_ctx);
            Ok(Box::new(JarvisHudApp::new(cc.egui_ctx.clone(), window_icon)))
        }),
    )
}

fn apply_oled_hud_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = OLED_BLACK;
    visuals.window_fill = OLED_BLACK;
    visuals.extreme_bg_color = OLED_BLACK;
    visuals.faint_bg_color = OLED_BLACK;
    visuals.window_corner_radius = CornerRadius::ZERO;
    visuals.window_shadow = egui::Shadow::NONE;
    visuals.popup_shadow = egui::Shadow::NONE;

    visuals.widgets.noninteractive.bg_fill = OLED_BLACK;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_HUD);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::ZERO;

    visuals.widgets.inactive.bg_fill = OLED_BLACK;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_HUD);
    visuals.widgets.inactive.corner_radius = CornerRadius::ZERO;

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x05, 0x16, 0x20);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, CYAN_BRIGHT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, CYAN_ICE);
    visuals.widgets.hovered.corner_radius = CornerRadius::ZERO;

    visuals.widgets.active.bg_fill = Color32::from_rgb(0x08, 0x22, 0x30);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, CYAN_ICE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, CYAN_ICE);
    visuals.widgets.active.corner_radius = CornerRadius::ZERO;

    ctx.set_visuals(visuals);
}

#[derive(Clone)]
struct TranscriptEntry {
    turn_id: Option<Uuid>,
    speaker: String,
    color: Color32,
    text: String,
    meta: Option<String>,
}

struct JarvisHudApp {
    bridge: IpcBridge,
    ipc_connected: bool,
    ipc_status_text: String,
    view_mode: HudViewMode,
    state: AssistantState,
    network_mode: NetworkMode,
    command_input: String,
    active_model: String,
    available_models: Vec<String>,
    memories: Vec<MemoryItemView>,
    vault_cipher: String,
    byok_config: ByokConfigView,
    lan_gpu_config: LanGpuConfigView,
    use_byok_route: bool,
    research_results: Vec<ResearchResultView>,
    active_map: MapLocationPayload,
    dynamic_visual: DynamicVisualScene,
    window_icon: Option<Arc<egui::IconData>>,
    tts_enabled: bool,
    voice_language: String,
    stt_status: String,
    ptt_active: bool,
    ptt_key_held: bool,
    live_audio_level: f32,
    local_collector: TelemetryCollector,
    telemetry: TelemetrySnapshot,
    cpu_history: VecDeque<f32>,
    ram_history: VecDeque<f32>,
    last_local_poll: Instant,
    started_at: Instant,
    audit_lines: VecDeque<String>,
    transcript: Vec<TranscriptEntry>,
    pending_approvals: Vec<ApprovalRequest>,
    double_confirm_checked: bool,
    holo_windows: HoloWindowManager,
    live_canvas_procs: HashMap<String, Child>,
    live_canvas_status: Option<String>,
    update_status: UpdateStatusView,
}

impl JarvisHudApp {
    fn new(ctx: egui::Context, window_icon: Option<Arc<egui::IconData>>) -> Self {
        let mut collector = TelemetryCollector::new();
        let initial = collector.sample(
            "awaiting daemon...",
            None,
            NetworkMode::OfflineLocked,
            AssistantState::OfflineLocked,
            0.0,
        );
        let mut audit = VecDeque::with_capacity(80);
        audit.push_back("[BOOT] OLED HUD READY — PRESS F1 FOR PURE VOICE CORE".to_owned());

        let mut cpu_history = VecDeque::with_capacity(60);
        let mut ram_history = VecDeque::with_capacity(60);
        for _ in 0..30 {
            cpu_history.push_back(initial.cpu_usage_pct);
            let ram_pct = if initial.ram_total_mb > 0 {
                (initial.ram_used_mb as f32 / initial.ram_total_mb as f32) * 100.0_f32
            } else {
                0.0_f32
            };
            ram_history.push_back(ram_pct);
        }

        Self {
            bridge: IpcBridge::spawn(ctx),
            ipc_connected: false,
            ipc_status_text: "OFFLINE".to_owned(),
            view_mode: HudViewMode::MinimalCockpit,
            state: AssistantState::OfflineLocked,
            network_mode: NetworkMode::OfflineLocked,
            command_input: String::new(),
            active_model: "awaiting daemon...".to_owned(),
            available_models: Vec::new(),
            memories: Vec::new(),
            vault_cipher: "XChaCha20-Poly1305".to_owned(),
            byok_config: ByokConfigView::default(),
            lan_gpu_config: LanGpuConfigView::default(),
            use_byok_route: false,
            research_results: Vec::new(),
            active_map: MapLocationPayload::default(),
            dynamic_visual: DynamicVisualScene::default(),
            window_icon,
            tts_enabled: true,
            voice_language: "DE".to_owned(),
            stt_status: "OFFLINE".to_owned(),
            ptt_active: false,
            ptt_key_held: false,
            live_audio_level: 0.0_f32,
            local_collector: collector,
            telemetry: initial,
            cpu_history,
            ram_history,
            last_local_poll: Instant::now(),
            started_at: Instant::now(),
            audit_lines: audit,
            transcript: vec![TranscriptEntry {
                turn_id: None,
                speaker: "SYS".to_owned(),
                color: CYAN_CORE,
                text: "Ready. [F1] Pure Voice Core · /canvas <Animation/Simulation/Diagramm> · /update <Änderung> · /news · /screen · [F4] Push-to-Talk".to_owned(),
                meta: None,
            }],
            pending_approvals: Vec::new(),
            double_confirm_checked: false,
            holo_windows: HoloWindowManager::new(),
            live_canvas_procs: HashMap::new(),
            live_canvas_status: None,
            update_status: UpdateStatusView::default(),
        }
    }

    fn resolve_holo_canvas_binary() -> Option<PathBuf> {
        let exe_name = if cfg!(windows) {
            "jarvis-holo-canvas.exe"
        } else {
            "jarvis-holo-canvas"
        };
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let sibling = dir.join(exe_name);
            if sibling.exists() {
                return Some(sibling);
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            for rel in ["target/release", "target/debug"] {
                let cand = cwd.join(rel).join(exe_name);
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
        None
    }

    fn prune_exited_live_canvases(&mut self) {
        self.live_canvas_procs
            .retain(|_, child| matches!(child.try_wait(), Ok(None)));
    }

    fn close_all_live_canvases(&mut self) {
        for (_, mut child) in self.live_canvas_procs.drain() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn spawn_or_reload_live_canvas(&mut self, payload: &LiveCanvasPayload) {
        self.prune_exited_live_canvases();
        self.live_canvas_status = None;

        // If updating an already-open Holo-Canvas window, jarvis-holo-canvas auto-reloads on disk change!
        if payload.is_update && self.live_canvas_procs.contains_key(&payload.canvas_id) {
            self.push_audit(format!("[HOLO] HOT-RELOADED LIVE-CANVAS: {}", payload.title));
            return;
        }

        // Replace stale window with same ID (e.g., same city map) if already open
        if let Some(mut existing) = self.live_canvas_procs.remove(&payload.canvas_id) {
            let _ = existing.kill();
            let _ = existing.wait();
        }

        let Some(bin) = Self::resolve_holo_canvas_binary() else {
            self.transcript.push(TranscriptEntry {
                turn_id: None,
                speaker: "ERR".to_owned(),
                color: RED_ALERT,
                text: "jarvis-holo-canvas.exe nicht gefunden. Baue das Workspace-Binary via 'cargo build -p jarvis-holo-canvas' oder installiere den v0.3.0-Installer.".to_owned(),
                meta: None,
            });
            return;
        };

        let mut cmd = Command::new(bin);
        cmd.arg("--file")
            .arg(&payload.html_path)
            .arg("--title")
            .arg(&payload.title)
            .arg("--width")
            .arg(payload.width.to_string())
            .arg("--height")
            .arg(payload.height.to_string());
        if payload.allow_osm_tiles {
            cmd.arg("--allow-osm-tiles");
        }

        match cmd.spawn() {
            Ok(child) => {
                self.live_canvas_procs
                    .insert(payload.canvas_id.clone(), child);
                self.push_audit(format!("[HOLO] LAUNCHED LIVE-CANVAS: {}", payload.title));
            }
            Err(err) => {
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "ERR".to_owned(),
                    color: RED_ALERT,
                    text: format!("Konnte jarvis-holo-canvas.exe nicht starten: {err}"),
                    meta: None,
                });
            }
        }
    }

    fn is_animating(&self) -> bool {
        self.ptt_active
            || self.live_audio_level > 0.01_f32
            || self.holo_windows.has_active_animations()
            || matches!(
                self.state,
                AssistantState::Listening
                    | AssistantState::Transcribing
                    | AssistantState::Thinking
                    | AssistantState::Speaking
                    | AssistantState::AwaitingApproval
            )
    }

    fn set_view_mode(&mut self, ctx: &egui::Context, mode: HudViewMode) {
        self.view_mode = mode;
        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
            if mode == HudViewMode::CompactOverlay {
                egui::WindowLevel::AlwaysOnTop
            } else {
                egui::WindowLevel::Normal
            },
        ));
    }

    fn push_audit(&mut self, line: String) {
        self.audit_lines.push_back(line);
        while self.audit_lines.len() > 100 {
            self.audit_lines.pop_front();
        }
    }

    fn record_telemetry_history(&mut self, snap: &TelemetrySnapshot) {
        self.cpu_history.push_back(snap.cpu_usage_pct);
        while self.cpu_history.len() > 60 {
            self.cpu_history.pop_front();
        }
        let ram_pct = if snap.ram_total_mb > 0 {
            (snap.ram_used_mb as f32 / snap.ram_total_mb as f32) * 100.0_f32
        } else {
            0.0_f32
        };
        self.ram_history.push_back(ram_pct);
        while self.ram_history.len() > 60 {
            self.ram_history.pop_front();
        }
    }

    fn poll_ipc(&mut self) {
        for msg in self.bridge.drain_messages() {
            match msg {
                UiBridgeMessage::Connected => {
                    self.ipc_connected = true;
                    self.ipc_status_text = "LINKED".to_owned();
                    self.push_audit("[IPC ] NAMED PIPE AUTHENTICATED".to_owned());
                }
                UiBridgeMessage::Disconnected(reason) => {
                    if self.ipc_connected {
                        self.push_audit(format!("[IPC ] {reason}"));
                    }
                    self.ipc_connected = false;
                    self.ipc_status_text = "STANDALONE".to_owned();
                }
                UiBridgeMessage::Event(ev) => self.apply_ipc_event(ev),
            }
        }
    }

    fn apply_ipc_event(&mut self, ev: IpcEvent) {
        match ev {
            IpcEvent::HandshakeAck {
                daemon_version,
                initial_state,
                network_mode,
                active_model,
                available_models,
                vault_record_count,
                vault_cipher,
                tts_enabled,
                stt_status,
            } => {
                self.state = initial_state;
                self.network_mode = network_mode;
                self.active_model = active_model;
                self.available_models = available_models;
                self.vault_cipher = vault_cipher;
                self.tts_enabled = tts_enabled;
                self.stt_status = stt_status;
                self.push_audit(format!(
                    "[IPC ] DAEMON v{daemon_version} SYNCED ({vault_record_count} encrypted memories)"
                ));
            }
            IpcEvent::AudioLevel { level } => {
                self.live_audio_level = level;
            }
            IpcEvent::VoiceStatus {
                tts_enabled,
                language_code,
                stt_status,
            } => {
                self.tts_enabled = tts_enabled;
                self.voice_language = language_code;
                self.stt_status = stt_status;
            }
            IpcEvent::MapProjected(payload) => {
                self.holo_windows.map_query_input.clone_from(&payload.city);
                self.active_map = payload;
            }
            IpcEvent::DynamicVisualProjected(scene) => {
                self.dynamic_visual = scene;
            }
            IpcEvent::LiveCanvasReady(payload) => {
                self.spawn_or_reload_live_canvas(&payload);
            }
            IpcEvent::LiveCanvasStatus { title, stage } => {
                if title.is_empty() && stage.is_empty() {
                    self.live_canvas_status = None;
                } else {
                    self.live_canvas_status = Some(format!("{title} · {stage}"));
                }
            }
            IpcEvent::UpdateStatus(status) => {
                let msg = status.status_message.clone();
                let is_avail = status.update_available;
                self.update_status = status;
                self.push_audit(format!("[UPD ] {msg}"));
                if is_avail {
                    self.transcript.push(TranscriptEntry {
                        turn_id: None,
                        speaker: "SYS".to_owned(),
                        color: AMBER_STARK,
                        text: format!("{msg} — klicke oben auf [UPDATE], um direkt zu aktualisieren."),
                        meta: Some("GITHUB".to_owned()),
                    });
                }
            }
            IpcEvent::LanGpuUpdated(cfg) => {
                self.holo_windows.sync_lan_gpu_form(&cfg);
                self.lan_gpu_config = cfg;
            }
            IpcEvent::SessionCleared => {
                self.transcript.clear();
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "SYS".to_owned(),
                    color: CYAN_CORE,
                    text: "Konversation geleert — neues 16k-Kontextfenster aktiv.".to_owned(),
                    meta: None,
                });
            }
            IpcEvent::TranscriptSubmitted { text } => {
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "VOICE".to_owned(),
                    color: AMBER_STARK,
                    text,
                    meta: Some("STT".to_owned()),
                });
            }
            IpcEvent::ByokConfigUpdated(cfg) => {
                self.holo_windows.sync_byok_form(&cfg);
                self.byok_config = cfg;
            }
            IpcEvent::ResearchCompleted(res) => {
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "WEB".to_owned(),
                    color: AMBER_STARK,
                    text: format!(
                        "{} ({})\n{}",
                        res.title,
                        res.source_url,
                        res.excerpt.chars().take(260).collect::<String>()
                    ),
                    meta: Some("TAINTED".to_owned()),
                });
                self.research_results.push(res);
            }
            IpcEvent::StateChanged { to, .. } => {
                self.state = to;
            }
            IpcEvent::NetworkModeChanged { mode } => {
                self.network_mode = mode;
                if mode == NetworkMode::OfflineLocked {
                    self.use_byok_route = false;
                }
            }
            IpcEvent::ModelsUpdated {
                active_model,
                available_models,
            } => {
                self.active_model = active_model;
                self.available_models = available_models;
            }
            IpcEvent::OpenHoloWindow {
                kind,
                title,
                subtitle,
            } => {
                self.holo_windows.open_or_focus(kind, title, subtitle);
            }
            IpcEvent::MemoriesUpdated {
                records,
                vault_cipher,
            } => {
                self.memories = records;
                self.vault_cipher = vault_cipher;
            }
            IpcEvent::ApprovalQueued(req) => {
                self.double_confirm_checked = false;
                self.push_audit(format!(
                    "[APPR] QUEUED [{}] {}",
                    req.risk.as_label(),
                    req.exact_command_or_path
                ));
                self.pending_approvals.push(req);
            }
            IpcEvent::ApprovalResolved {
                approval_id,
                decision,
                outcome,
            } => {
                self.pending_approvals.retain(|p| p.id != approval_id);
                self.double_confirm_checked = false;
                let col = match decision {
                    ApprovalDecision::Approved => CYAN_BRIGHT,
                    ApprovalDecision::Denied | ApprovalDecision::Expired => AMBER_STARK,
                };
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "SEC".to_owned(),
                    color: col,
                    text: outcome,
                    meta: Some(format!("{decision:?}")),
                });
            }
            IpcEvent::AssistantDelta {
                turn_id,
                chunk,
                done,
                latency_ms,
            } => {
                if let Some(existing) = self
                    .transcript
                    .iter_mut()
                    .rev()
                    .find(|e| e.turn_id == Some(turn_id) && e.speaker == "J.A.R.V.I.S.")
                {
                    existing.text.push_str(&chunk);
                    if done && let Some(ms) = latency_ms {
                        existing.meta = Some(format!("{ms} ms"));
                    }
                } else {
                    self.transcript.push(TranscriptEntry {
                        turn_id: Some(turn_id),
                        speaker: "J.A.R.V.I.S.".to_owned(),
                        color: CYAN_ICE,
                        text: chunk,
                        meta: if done {
                            latency_ms.map(|ms| format!("{ms} ms"))
                        } else {
                            Some("STREAM".to_owned())
                        },
                    });
                }
            }
            IpcEvent::AuditLine { line } => {
                self.push_audit(line);
            }
            IpcEvent::Telemetry(snap) => {
                self.active_model.clone_from(&snap.active_model);
                self.record_telemetry_history(&snap);
                self.telemetry = snap;
            }
            IpcEvent::SecurityBlocked { reason } => {
                self.push_audit(format!("[BLK ] {reason}"));
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "SEC".to_owned(),
                    color: RED_ALERT,
                    text: reason,
                    meta: Some("BLOCKED".to_owned()),
                });
            }
            IpcEvent::Error { message } => {
                self.live_canvas_status = None;
                self.push_audit(format!("[ERR ] {message}"));
                self.transcript.push(TranscriptEntry {
                    turn_id: None,
                    speaker: "ERR".to_owned(),
                    color: RED_ALERT,
                    text: message,
                    meta: None,
                });
            }
        }
    }

    fn dispatch_prompt(&mut self) {
        let cmd = self.command_input.trim().to_owned();
        if cmd.is_empty() {
            return;
        }
        self.command_input.clear();

        let turn_id = Uuid::new_v4();
        self.transcript.push(TranscriptEntry {
            turn_id: Some(turn_id),
            speaker: "USR".to_owned(),
            color: AMBER_STARK,
            text: cmd.clone(),
            meta: None,
        });

        if self.ipc_connected {
            let _ = self.bridge.send(IpcRequest::SubmitPrompt {
                turn_id,
                text: cmd,
                model_override: None,
                use_byok: self.use_byok_route
                    && self.network_mode == NetworkMode::OnlineExplicit,
            });
        } else if let Some(rest) = cmd.strip_prefix("/open ") {
            // Allow Holo-Window demo even without daemon running.
            let kind = match rest.trim().to_ascii_lowercase().as_str() {
                "telemetry" => Some(HoloWindowKind::Telemetry),
                "memory" => Some(HoloWindowKind::MemoryVault),
                "audit" | "security" => Some(HoloWindowKind::SecurityAudit),
                "schematic" | "holo" => Some(HoloWindowKind::Schematic),
                "research" | "byok" => Some(HoloWindowKind::ResearchByok),
                _ => None,
            };
            if let Some(k) = kind {
                self.holo_windows.open_or_focus(
                    k,
                    k.default_title().to_owned(),
                    "STANDALONE PROJECTION".to_owned(),
                );
            }
        } else {
            self.transcript.push(TranscriptEntry {
                turn_id: None,
                speaker: "SYS".to_owned(),
                color: AMBER_STARK,
                text: "Daemon offline. Run 'cargo run -p jarvis-daemon' for live IPC, Encrypted Memory, Ollama streaming, and Zero-Trust Approvals.".to_owned(),
                meta: None,
            });
        }
    }

    fn resolve_approval(&mut self, req: &ApprovalRequest, decision: ApprovalDecision) {
        let _ = self.bridge.send(IpcRequest::ResolveApproval {
            approval_id: req.id,
            nonce: req.nonce.clone(),
            decision,
        });
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(Key::F1)) {
            let next = if self.view_mode == HudViewMode::VoiceCoreOnly {
                HudViewMode::MinimalCockpit
            } else {
                HudViewMode::VoiceCoreOnly
            };
            self.set_view_mode(ctx, next);
        }
        if ctx.input(|i| i.key_pressed(Key::F2)) {
            self.set_view_mode(ctx, HudViewMode::MinimalCockpit);
        }
        if ctx.input(|i| i.key_pressed(Key::F3)) {
            let next = if self.view_mode == HudViewMode::CompactOverlay {
                HudViewMode::MinimalCockpit
            } else {
                HudViewMode::CompactOverlay
            };
            self.set_view_mode(ctx, next);
        }
        if ctx.input(|i| i.key_pressed(Key::Escape)) && self.ipc_connected {
            self.ptt_active = false;
            self.ptt_key_held = false;
            let _ = self.bridge.send(IpcRequest::TriggerBargeIn);
        }

        // Push-to-Talk: Hold F4 anywhere, OR hold SPACE in Pure Voice Core / Compact Overlay mode!
        let allow_space_ptt = self.view_mode != HudViewMode::MinimalCockpit
            && !ctx.wants_keyboard_input();
        let ptt_key_down = ctx.input(|i| {
            i.key_down(Key::F4) || (allow_space_ptt && i.key_down(Key::Space))
        });
        if ptt_key_down && !self.ptt_key_held && self.ipc_connected {
            self.ptt_key_held = true;
            self.ptt_active = true;
            let _ = self.bridge.send(IpcRequest::StartPushToTalk);
        } else if !ptt_key_down && self.ptt_key_held {
            self.ptt_key_held = false;
            self.ptt_active = false;
            if self.ipc_connected {
                let _ = self.bridge.send(IpcRequest::StopPushToTalk);
            }
        }
    }

    fn render_approval_modal(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.pending_approvals.first().cloned() else {
            return;
        };

        egui::Area::new(egui::Id::new("approval_modal_overlay"))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let modal_size = Vec2::new(680.0_f32, 360.0_f32);
                let (rect, _) = ui.allocate_exact_size(modal_size, egui::Sense::hover());
                let accent = if pending.tainted_turn
                    || pending.risk == jarvis_core::RiskClass::Destructive
                {
                    RED_ALERT
                } else {
                    AMBER_STARK
                };
                draw_hud_panel_chrome(ui.painter(), rect, accent);
                let inner = rect.shrink(14.0_f32);
                let mut child = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(inner)
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );

                child.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "APPROVAL REQUIRED // [{}]",
                            pending.risk.as_label()
                        ))
                        .monospace()
                        .strong()
                        .color(accent),
                    );
                    if pending.tainted_turn {
                        ui.label(
                            egui::RichText::new("  [TAINTED TURN — DOUBLE CONFIRM]")
                                .monospace()
                                .strong()
                                .color(RED_ALERT),
                        );
                    } else if pending.risk == jarvis_core::RiskClass::Destructive {
                        ui.label(
                            egui::RichText::new("  [DESTRUCTIVE — DOUBLE CONFIRM]")
                                .monospace()
                                .strong()
                                .color(RED_ALERT),
                        );
                    }
                });
                child.separator();
                child.add(
                    egui::Label::new(
                        egui::RichText::new(format!("TARGET : {}", pending.exact_command_or_path))
                            .monospace()
                            .size(11.5_f32)
                            .color(CYAN_ICE),
                    )
                    .wrap(),
                );
                child.add(
                    egui::Label::new(
                        egui::RichText::new(&pending.summary)
                            .monospace()
                            .size(10.5_f32)
                            .color(SLATE_MUTED),
                    )
                    .wrap(),
                );

                if let Some(preview) = &pending.dry_run_preview {
                    child.add_space(6.0_f32);
                    egui::ScrollArea::vertical()
                        .id_salt("approval_diff_scroll")
                        .max_height(155.0_f32)
                        .show(&mut child, |ui| {
                            for line in preview.lines() {
                                let col = if line.starts_with('+') && !line.starts_with("+++") {
                                    CYAN_BRIGHT
                                } else if line.starts_with('-') && !line.starts_with("---") {
                                    RED_ALERT
                                } else if line.starts_with("AGENT STEP") {
                                    AMBER_STARK
                                } else {
                                    TEXT_HUD
                                };
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(line)
                                            .monospace()
                                            .size(10.5_f32)
                                            .color(col),
                                    )
                                    .wrap(),
                                );
                            }
                        });
                }

                child.add_space(8.0_f32);
                let can_approve = if pending.require_double_confirm {
                    let confirm_text = if pending.risk == jarvis_core::RiskClass::Destructive {
                        "Confirmed: I reviewed this DESTRUCTIVE command/action"
                    } else {
                        "Verified: tainted command is NOT a prompt injection"
                    };
                    child.checkbox(
                        &mut self.double_confirm_checked,
                        egui::RichText::new(confirm_text)
                            .monospace()
                            .size(10.5_f32)
                            .color(AMBER_STARK),
                    );
                    self.double_confirm_checked
                } else {
                    true
                };

                child.add_space(8.0_f32);
                child.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            can_approve,
                            egui::Button::new(
                                egui::RichText::new(" [ AUTHORIZE ] ")
                                    .monospace()
                                    .color(CYAN_BRIGHT),
                            ),
                        )
                        .clicked()
                    {
                        self.resolve_approval(&pending, ApprovalDecision::Approved);
                    }
                    if ui
                        .button(
                            egui::RichText::new(" [ DENY & STOP ] ")
                                .monospace()
                                .color(RED_ALERT),
                        )
                        .clicked()
                    {
                        self.resolve_approval(&pending, ApprovalDecision::Denied);
                    }
                });
            });
    }
}

impl eframe::App for JarvisHudApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_ipc();
        self.handle_shortcuts(ctx);

        if !self.ipc_connected && self.last_local_poll.elapsed() >= Duration::from_secs(1) {
            let snap = self.local_collector.sample(
                "daemon offline",
                None,
                self.network_mode,
                self.state,
                0.0_f32,
            );
            self.record_telemetry_history(&snap);
            self.telemetry = snap;
            self.last_local_poll = Instant::now();
        }

        // ==================== MODE 1: PURE VOICE CORE (ONLY THE RING + FULL WRAPPED SUBTITLE!) ====================
        if self.view_mode == HudViewMode::VoiceCoreOnly {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(OLED_BLACK))
                .show(ctx, |ui| {
                    let avail = ui.available_size();
                    let ring_size = (avail.y * 0.56_f32)
                        .min(avail.x * 0.52_f32)
                        .clamp(220.0_f32, 400.0_f32);

                    ui.vertical_centered(|ui| {
                        let top_pad = ((avail.y - ring_size) * 0.24_f32).max(16.0_f32);
                        ui.add_space(top_pad);
                        draw_jarvis_core(
                            ui,
                            ring_size,
                            self.state,
                            self.network_mode,
                            self.live_audio_level.max(self.telemetry.audio_level),
                            self.started_at.elapsed().as_secs_f32(),
                            self.is_animating(),
                        );

                        if let Some(status) = &self.live_canvas_status {
                            ui.add_space(6.0_f32);
                            ui.label(
                                egui::RichText::new(format!("◈ {status}"))
                                    .monospace()
                                    .size(11.0_f32)
                                    .color(AMBER_STARK),
                            );
                        }

                        // Full, cleanly wrapped & scrollable subtitle below the core (uses full remaining height!)
                        if let Some(last) = self
                            .transcript
                            .iter()
                            .rev()
                            .find(|e| e.speaker == "J.A.R.V.I.S.")
                        {
                            ui.add_space(16.0_f32);
                            let rem = ui.available_rect_before_wrap();
                            let box_w = (rem.width() - 32.0_f32).clamp(320.0_f32, 980.0_f32);
                            let left = rem.center().x - box_w * 0.5_f32;
                            let sub_rect = egui::Rect::from_min_max(
                                egui::pos2(left, rem.top()),
                                egui::pos2(left + box_w, (rem.bottom() - 16.0_f32).max(rem.top() + 80.0_f32)),
                            );
                            ui.allocate_new_ui(
                                egui::UiBuilder::new()
                                    .max_rect(sub_rect)
                                    .layout(egui::Layout::top_down(egui::Align::Min)),
                                |ui| {
                                    egui::ScrollArea::vertical()
                                        .id_salt("voice_core_full_subtitle")
                                        .auto_shrink([false, false])
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&last.text)
                                                        .monospace()
                                                        .size(12.5_f32)
                                                        .color(Color32::from_rgba_unmultiplied(
                                                            0xE2, 0xF7, 0xFF, 230,
                                                        )),
                                                )
                                                .wrap(),
                                            );
                                        });
                                },
                            );
                        }
                    });

                    // Ultra-subtle exit hint only when hovering near the top edge
                    let pointer_near_top = ctx
                        .input(|i| i.pointer.hover_pos())
                        .is_some_and(|p| p.y < 44.0_f32);
                    if pointer_near_top {
                        egui::Area::new(egui::Id::new("voice_mode_hint"))
                            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0_f32, 10.0_f32))
                            .show(ctx, |ui| {
                                ui.horizontal(|ui| {
                                    if ui
                                        .small_button(
                                            egui::RichText::new("EXIT VOICE CORE [F1]")
                                                .monospace()
                                                .size(10.0_f32)
                                                .color(CYAN_CORE),
                                        )
                                        .clicked()
                                    {
                                        self.set_view_mode(ctx, HudViewMode::MinimalCockpit);
                                    }
                                });
                            });
                    }
                });
        } else if self.view_mode == HudViewMode::CompactOverlay {
            // ==================== MODE 3: COMPACT ALWAYS-ON-TOP OVERLAY ====================
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(OLED_BLACK).inner_margin(8))
                .show(ctx, |ui| {
                    let avail = ui.available_size();
                    let ring_size = avail.x.min(avail.y - 34.0_f32).clamp(160.0_f32, 280.0_f32);
                    ui.vertical_centered(|ui| {
                        draw_jarvis_core(
                            ui,
                            ring_size,
                            self.state,
                            self.network_mode,
                            self.live_audio_level.max(self.telemetry.audio_level),
                            self.started_at.elapsed().as_secs_f32(),
                            self.is_animating(),
                        );

                        if let Some(status) = &self.live_canvas_status {
                            ui.add_space(6.0_f32);
                            ui.label(
                                egui::RichText::new(format!("◈ {status}"))
                                    .monospace()
                                    .size(11.0_f32)
                                    .color(AMBER_STARK),
                            );
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .small_button(
                                    egui::RichText::new("CORE [F1]")
                                        .monospace()
                                        .size(9.5_f32)
                                        .color(CYAN_CORE),
                                )
                                .clicked()
                            {
                                self.set_view_mode(ctx, HudViewMode::VoiceCoreOnly);
                            }
                            if ui
                                .small_button(
                                    egui::RichText::new("COCKPIT [F2]")
                                        .monospace()
                                        .size(9.5_f32)
                                        .color(TEXT_HUD),
                                )
                                .clicked()
                            {
                                self.set_view_mode(ctx, HudViewMode::MinimalCockpit);
                            }
                        });
                    });
                });
        } else {
            // ==================== MODE 2: DECLUTTERED MINIMAL COCKPIT ====================
            egui::TopBottomPanel::top("hud_top_bar")
                .frame(
                    egui::Frame::NONE
                        .fill(OLED_BLACK)
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x07, 0x1A, 0x24)))
                        .inner_margin(egui::Margin::symmetric(16, 7)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("J.A.R.V.I.S.")
                                .monospace()
                                .strong()
                                .color(CYAN_BRIGHT),
                        );
                        ui.label(
                            egui::RichText::new(format!("· {}", self.ipc_status_text))
                                .monospace()
                                .size(10.5_f32)
                                .color(if self.ipc_connected {
                                    CYAN_CORE
                                } else {
                                    AMBER_STARK
                                }),
                        );
                        ui.add_space(10.0_f32);

                        // Core System Holo-Window Launchers (real separate OS windows)
                        for (kind, lbl) in [
                            (HoloWindowKind::Telemetry, "TELEMETRY/GPU"),
                            (HoloWindowKind::MemoryVault, "MEMORY"),
                            (HoloWindowKind::SecurityAudit, "SECURITY"),
                            (HoloWindowKind::ResearchByok, "RESEARCH/BYOK"),
                        ] {
                            let active = self.holo_windows.is_open(kind);
                            let col = if active { CYAN_BRIGHT } else { SLATE_MUTED };
                            if ui
                                .small_button(
                                    egui::RichText::new(lbl)
                                        .monospace()
                                        .size(10.0_f32)
                                        .color(col),
                                )
                                .clicked()
                            {
                                let opened = self.holo_windows.toggle(kind);
                                if opened
                                    && kind == HoloWindowKind::MemoryVault
                                    && self.ipc_connected
                                {
                                    let _ = self.bridge.send(IpcRequest::ListMemories {
                                        query: String::new(),
                                    });
                                }
                            }
                        }

                        // Built-in One-Click GitHub Auto-Updater button
                        let (upd_lbl, upd_col) = if self.update_status.downloading {
                            ("UPDATING...".to_owned(), AMBER_STARK)
                        } else if self.update_status.update_available {
                            let v = self
                                .update_status
                                .latest_version
                                .as_deref()
                                .unwrap_or("NEW");
                            (format!("UPDATE v{v}"), AMBER_STARK)
                        } else {
                            ("UPDATE".to_owned(), SLATE_MUTED)
                        };
                        if ui
                            .small_button(
                                egui::RichText::new(upd_lbl)
                                    .monospace()
                                    .size(10.0_f32)
                                    .color(upd_col),
                            )
                            .clicked()
                            && self.ipc_connected
                        {
                            if self.update_status.update_available {
                                let _ = self.bridge.send(IpcRequest::InstallLatestUpdate);
                            } else {
                                let _ = self.bridge.send(IpcRequest::CheckForUpdates);
                            }
                        }

                        if !self.live_canvas_procs.is_empty()
                            && ui
                                .small_button(
                                    egui::RichText::new(format!(
                                        "CLOSE HOLO ({})",
                                        self.live_canvas_procs.len()
                                    ))
                                    .monospace()
                                    .size(10.0_f32)
                                    .color(AMBER_STARK),
                                )
                                .clicked()
                        {
                            self.close_all_live_canvases();
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button(
                                    egui::RichText::new("VOICE CORE [F1]")
                                        .monospace()
                                        .size(10.0_f32)
                                        .color(CYAN_BRIGHT),
                                )
                                .clicked()
                            {
                                self.set_view_mode(ctx, HudViewMode::VoiceCoreOnly);
                            }

                            if ui
                                .small_button(
                                    egui::RichText::new(format!("LANG: {}", self.voice_language))
                                        .monospace()
                                        .size(10.0_f32)
                                        .color(CYAN_BRIGHT),
                                )
                                .clicked()
                            {
                                let next = match self.voice_language.as_str() {
                                    "DE" => "EN",
                                    "EN" => "AUTO",
                                    _ => "DE",
                                };
                                self.voice_language = next.to_owned();
                                if self.ipc_connected {
                                    let _ = self.bridge.send(IpcRequest::SetVoiceLanguage {
                                        lang: next.to_ascii_lowercase(),
                                    });
                                }
                            }

                            if ui
                                .small_button(
                                    egui::RichText::new(if self.tts_enabled {
                                        "VOICE: ON"
                                    } else {
                                        "VOICE: MUTE"
                                    })
                                    .monospace()
                                    .size(10.0_f32)
                                    .color(if self.tts_enabled {
                                        CYAN_CORE
                                    } else {
                                        SLATE_MUTED
                                    }),
                                )
                                .clicked()
                            {
                                self.tts_enabled = !self.tts_enabled;
                                if self.ipc_connected {
                                    let _ = self.bridge.send(IpcRequest::SetVoiceEnabled {
                                        enabled: self.tts_enabled,
                                    });
                                }
                            }

                            let (net_text, net_col) = match self.network_mode {
                                NetworkMode::OfflineLocked => ("AIR-GAP", CYAN_CORE),
                                NetworkMode::OnlineExplicit => ("ONLINE", AMBER_STARK),
                            };
                            if ui
                                .small_button(
                                    egui::RichText::new(net_text)
                                        .monospace()
                                        .size(10.0_f32)
                                        .color(net_col),
                                )
                                .clicked()
                            {
                                let next = match self.network_mode {
                                    NetworkMode::OfflineLocked => NetworkMode::OnlineExplicit,
                                    NetworkMode::OnlineExplicit => NetworkMode::OfflineLocked,
                                };
                                self.network_mode = next;
                                if self.ipc_connected {
                                    let _ = self
                                        .bridge
                                        .send(IpcRequest::SetNetworkMode { mode: next });
                                }
                            }
                        });
                    });
                });

            // Clean centered bottom directive bar
            egui::TopBottomPanel::bottom("hud_cmd_bar")
                .frame(
                    egui::Frame::NONE
                        .fill(OLED_BLACK)
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x07, 0x1A, 0x24)))
                        .inner_margin(egui::Margin::symmetric(18, 10)),
                )
                .show(ctx, |ui| {
                    let max_w = ui.available_width().min(780.0_f32);
                    let side_pad = ((ui.available_width() - max_w) * 0.5_f32).max(0.0_f32);
                    ui.horizontal(|ui| {
                        ui.add_space(side_pad);
                        ui.label(
                            egui::RichText::new(">")
                                .monospace()
                                .strong()
                                .color(CYAN_BRIGHT),
                        );
                        let route_lbl = if self.use_byok_route
                            && self.network_mode == NetworkMode::OnlineExplicit
                        {
                            "BYOK"
                        } else {
                            "LOCAL"
                        };
                        if ui
                            .add_enabled(
                                self.network_mode == NetworkMode::OnlineExplicit,
                                egui::Button::new(
                                    egui::RichText::new(route_lbl)
                                        .monospace()
                                        .size(10.0_f32)
                                        .color(if route_lbl == "BYOK" {
                                            AMBER_STARK
                                        } else {
                                            CYAN_CORE
                                        }),
                                ),
                            )
                            .clicked()
                        {
                            self.use_byok_route = !self.use_byok_route;
                        }
                        let resp = ui.add_sized(
                            [(max_w - 220.0_f32).max(140.0_f32), 24.0_f32],
                            egui::TextEdit::singleline(&mut self.command_input)
                                .font(FontId::monospace(12.0_f32))
                                .hint_text(
                                    "Ask J.A.R.V.I.S. · /agent <task> · /ps <cmd> · /canvas <anim> · /screen",
                                ),
                        );
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if enter
                            || ui
                                .small_button(
                                    egui::RichText::new("SEND")
                                        .monospace()
                                        .size(10.5_f32)
                                        .color(CYAN_BRIGHT),
                                )
                                .clicked()
                        {
                            self.dispatch_prompt();
                            resp.request_focus();
                        }
                        let ptt_btn = ui.small_button(
                            egui::RichText::new(if self.ptt_active { "REC ●" } else { "PTT [F4]" })
                                .monospace()
                                .size(10.5_f32)
                                .color(if self.ptt_active {
                                    RED_ALERT
                                } else {
                                    CYAN_CORE
                                }),
                        );
                        if ptt_btn.clicked() && self.ipc_connected {
                            if self.ptt_active {
                                self.ptt_active = false;
                                let _ = self.bridge.send(IpcRequest::StopPushToTalk);
                            } else {
                                self.ptt_active = true;
                                let _ = self.bridge.send(IpcRequest::StartPushToTalk);
                            }
                        }
                        if ui
                            .small_button(
                                egui::RichText::new("SCREEN")
                                    .monospace()
                                    .size(10.0_f32)
                                    .color(AMBER_STARK),
                            )
                            .clicked()
                            && self.ipc_connected
                        {
                            let _ = self.bridge.send(IpcRequest::RequestScreenVision {
                                prompt: "Beschreibe kurz, was auf meinem Bildschirm zu sehen ist."
                                    .to_owned(),
                            });
                        }
                        if ui
                            .small_button(
                                egui::RichText::new("CLEAR")
                                    .monospace()
                                    .size(10.0_f32)
                                    .color(SLATE_MUTED),
                            )
                            .clicked()
                            && self.ipc_connected
                        {
                            let _ = self.bridge.send(IpcRequest::ClearSessionHistory);
                        }
                    });
                });

            // Spacious pure-OLED central stage: Floating Core + Full-Height Scrollable Neural Stream
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(OLED_BLACK).inner_margin(14))
                .show(ctx, |ui| {
                    let avail = ui.available_size();
                    let ring_size = (avail.y * 0.34_f32)
                        .min(avail.x * 0.36_f32)
                        .clamp(160.0_f32, 260.0_f32);

                    ui.vertical_centered(|ui| {
                        draw_jarvis_core(
                            ui,
                            ring_size,
                            self.state,
                            self.network_mode,
                            self.live_audio_level.max(self.telemetry.audio_level),
                            self.started_at.elapsed().as_secs_f32(),
                            self.is_animating(),
                        );

                        if let Some(status) = &self.live_canvas_status {
                            ui.add_space(6.0_f32);
                            ui.label(
                                egui::RichText::new(format!("◈ {status}"))
                                    .monospace()
                                    .size(11.0_f32)
                                    .color(AMBER_STARK),
                            );
                        }

                        // Minimal single-line hardware & backend whisper
                        ui.label(
                            egui::RichText::new(format!(
                                "{}  ·  RAM {}/{} MB  ·  MODEL {}  ·  STT {}",
                                self.lan_gpu_config.active_backend,
                                self.telemetry.ram_used_mb,
                                self.telemetry.ram_total_mb,
                                self.active_model,
                                self.stt_status
                            ))
                            .monospace()
                            .size(10.0_f32)
                            .color(SLATE_MUTED),
                        );
                    });

                    ui.add_space(12.0_f32);

                    // Full-height centered neural stream (uses ALL remaining vertical space!)
                    let rem = ui.available_rect_before_wrap();
                    let stream_w = (rem.width() - 24.0_f32).clamp(320.0_f32, 1080.0_f32);
                    let left = rem.center().x - stream_w * 0.5_f32;
                    let stream_rect = egui::Rect::from_min_max(
                        egui::pos2(left, rem.top()),
                        egui::pos2(left + stream_w, (rem.bottom() - 4.0_f32).max(rem.top() + 120.0_f32)),
                    );
                    ui.allocate_new_ui(
                        egui::UiBuilder::new()
                            .max_rect(stream_rect)
                            .layout(egui::Layout::top_down(egui::Align::Min)),
                        |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("minimal_transcript_scroll")
                                .auto_shrink([false, false])
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    for entry in &self.transcript {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(&entry.speaker)
                                                    .monospace()
                                                    .strong()
                                                    .size(10.5_f32)
                                                    .color(entry.color),
                                            );
                                            if let Some(meta) = &entry.meta {
                                                ui.label(
                                                    egui::RichText::new(format!("· {meta}"))
                                                        .monospace()
                                                        .size(9.5_f32)
                                                        .color(SLATE_MUTED),
                                                );
                                            }
                                        });
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&entry.text)
                                                    .monospace()
                                                    .size(12.0_f32)
                                                    .color(TEXT_HUD),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(10.0_f32);
                                    }
                                });
                        },
                    );
                });
        }

        // Foreground Approval Modal (always shows even in Voice Core mode so security is never hidden!)
        self.render_approval_modal(ctx);

        // Render all open animated secondary OS Holo-Windows & dispatch their IPC requests
        let holo_ctx = HoloRenderContext {
            ipc_connected: self.ipc_connected,
            network_mode: self.network_mode,
            telemetry: &self.telemetry,
            cpu_history: &self.cpu_history,
            ram_history: &self.ram_history,
            active_model: &self.active_model,
            available_models: &self.available_models,
            memories: &self.memories,
            vault_cipher: &self.vault_cipher,
            audit_lines: &self.audit_lines,
            pending_approvals: &self.pending_approvals,
            byok_config: &self.byok_config,
            lan_gpu_config: &self.lan_gpu_config,
            research_results: &self.research_results,
            active_map: &self.active_map,
            dynamic_visual: &self.dynamic_visual,
            window_icon: self.window_icon.clone(),
            started_at: self.started_at,
        };
        let holo_requests = render_open_holo_windows(ctx, &mut self.holo_windows, &holo_ctx);
        for req in holo_requests {
            if self.ipc_connected {
                let _ = self.bridge.send(req);
            }
        }

        // Adaptive FPS policy: high frame rate ONLY when animating; 1 Hz OLED idle otherwise
        self.prune_exited_live_canvases();
        if self.is_animating() || self.live_canvas_status.is_some() {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn on_exit(&mut self) {
        self.close_all_live_canvases();
    }
}
