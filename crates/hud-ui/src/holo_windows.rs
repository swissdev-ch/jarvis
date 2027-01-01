//! Animated secondary native OS Holo-Windows spawned on demand by J.A.R.V.I.S. or the operator.
//!
//! Uses `egui::Context::show_viewport_immediate` so each module opens as a real,
//! movable, OLED-black (`#000000`) holographic window with boot-in scanline & bracket animations.

use std::collections::{HashMap, VecDeque};
use std::f32::consts::TAU;
use std::time::Instant;

use eframe::egui;
use egui::{Color32, FontId, Pos2, Rect, Shape, Stroke, Vec2, ViewportBuilder, ViewportId};
use jarvis_core::{
    ApprovalRequest, ByokConfigView, ByokProviderPreset, DynamicVisualScene, HoloWindowKind,
    IpcRequest, LanGpuConfigView, MapLocationPayload, MemoryItemView, NetworkMode,
    ResearchResultView, SensitivityLabel, TelemetrySnapshot,
};

use crate::reticle::{
    AMBER_STARK, CYAN_BRIGHT, CYAN_CORE, CYAN_ICE, HAIRLINE_CYAN_DIM, OLED_BLACK, RED_ALERT,
    SLATE_MUTED, TEXT_HUD, draw_hud_panel_chrome, draw_segmented_meter, draw_sparkline,
};

#[derive(Debug, Clone)]
pub struct HoloWindowState {
    pub title: String,
    pub subtitle: String,
    pub opened_at: Instant,
}

/// Collection of open dynamic Holo-Windows and transient form state for inspectors.
#[derive(Default)]
pub struct HoloWindowManager {
    pub open: HashMap<HoloWindowKind, HoloWindowState>,
    pub memory_search: String,
    pub new_mem_key: String,
    pub new_mem_tier: String,
    pub new_mem_content: String,
    pub research_url: String,
    pub research_allowlist: String,
    pub research_denylist: String,
    pub byok_preset: ByokProviderPreset,
    pub byok_base_url: String,
    pub byok_model: String,
    pub byok_azure_version: String,
    pub byok_api_key_input: String,
    pub byok_max_tokens: String,
    pub byok_daily_cap: String,
    pub map_query_input: String,
    pub cached_map_path: Option<String>,
    pub cached_map_texture: Option<egui::TextureHandle>,
    pub lan_enabled: bool,
    pub lan_url_input: String,
    pub lan_model_input: String,
    pub fast_no_think: bool,
}

impl HoloWindowManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            open: HashMap::new(),
            memory_search: String::new(),
            new_mem_key: String::new(),
            new_mem_tier: "FACT".to_owned(),
            new_mem_content: String::new(),
            research_url: "https://docs.rs/".to_owned(),
            research_allowlist: String::new(),
            research_denylist: String::new(),
            byok_preset: ByokProviderPreset::OpenAi,
            byok_base_url: ByokProviderPreset::OpenAi.default_base_url().to_owned(),
            byok_model: ByokProviderPreset::OpenAi.default_model().to_owned(),
            byok_azure_version: "2024-10-21".to_owned(),
            byok_api_key_input: String::new(),
            byok_max_tokens: "1024".to_owned(),
            byok_daily_cap: "2.00".to_owned(),
            map_query_input: "London".to_owned(),
            cached_map_path: None,
            cached_map_texture: None,
            lan_enabled: false,
            lan_url_input: "http://192.168.1.100:11434".to_owned(),
            lan_model_input: "qwen3:8b".to_owned(),
            fast_no_think: true,
        }
    }

    pub fn sync_lan_gpu_form(&mut self, cfg: &LanGpuConfigView) {
        self.lan_enabled = cfg.enabled;
        self.lan_url_input.clone_from(&cfg.endpoint_url);
        self.lan_model_input.clone_from(&cfg.preferred_model);
        self.fast_no_think = cfg.fast_mode_no_think;
    }

    pub fn sync_byok_form(&mut self, cfg: &ByokConfigView) {
        self.byok_preset = cfg.preset;
        self.byok_base_url.clone_from(&cfg.base_url);
        self.byok_model.clone_from(&cfg.model);
        self.byok_azure_version.clone_from(&cfg.azure_api_version);
        self.byok_max_tokens = cfg.max_tokens_cap.to_string();
        self.byok_daily_cap = format!("{:.2}", cfg.daily_cost_cap_usd);
    }

    pub fn open_or_focus(&mut self, kind: HoloWindowKind, title: String, subtitle: String) {
        self.open.insert(
            kind,
            HoloWindowState {
                title,
                subtitle,
                opened_at: Instant::now(),
            },
        );
    }

    pub fn toggle(&mut self, kind: HoloWindowKind) -> bool {
        if self.open.remove(&kind).is_some() {
            false
        } else {
            self.open_or_focus(
                kind,
                kind.default_title().to_owned(),
                "HOLOGRAPHIC MODULE ONLINE".to_owned(),
            );
            true
        }
    }

    #[must_use]
    pub fn is_open(&self, kind: HoloWindowKind) -> bool {
        self.open.contains_key(&kind)
    }

    #[must_use]
    pub fn has_active_animations(&self) -> bool {
        if self.open.contains_key(&HoloWindowKind::Schematic)
            || self.open.contains_key(&HoloWindowKind::MapView)
            || self.open.contains_key(&HoloWindowKind::DynamicVisual)
        {
            return true;
        }
        self.open
            .values()
            .any(|w| w.opened_at.elapsed().as_secs_f32() < 0.75_f32)
    }
}

/// Shared read-only context passed into secondary Holo-Windows; returns outbound IPC commands.
pub struct HoloRenderContext<'a> {
    pub ipc_connected: bool,
    pub network_mode: NetworkMode,
    pub telemetry: &'a TelemetrySnapshot,
    pub cpu_history: &'a VecDeque<f32>,
    pub ram_history: &'a VecDeque<f32>,
    pub active_model: &'a str,
    pub available_models: &'a [String],
    pub memories: &'a [MemoryItemView],
    pub vault_cipher: &'a str,
    pub audit_lines: &'a VecDeque<String>,
    pub pending_approvals: &'a [ApprovalRequest],
    pub byok_config: &'a ByokConfigView,
    pub lan_gpu_config: &'a LanGpuConfigView,
    pub research_results: &'a [ResearchResultView],
    pub active_map: &'a MapLocationPayload,
    pub dynamic_visual: &'a DynamicVisualScene,
    pub window_icon: Option<std::sync::Arc<egui::IconData>>,
    pub started_at: Instant,
}

/// Renders all open Holo-Windows as native OS secondary viewports and returns any IPC actions triggered.
pub fn render_open_holo_windows(
    ctx: &egui::Context,
    manager: &mut HoloWindowManager,
    data: &HoloRenderContext<'_>,
) -> Vec<IpcRequest> {
    let mut outbound = Vec::new();
    let kinds: Vec<(HoloWindowKind, HoloWindowState)> = manager
        .open
        .iter()
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    let mut closed_kinds = Vec::new();

    for (kind, win_state) in kinds {
        let vp_id = ViewportId::from_hash_of(("jarvis_holo_viewport", kind));
        let default_size = match kind {
            HoloWindowKind::Telemetry => [560.0_f32, 620.0_f32],
            HoloWindowKind::MemoryVault => [660.0_f32, 520.0_f32],
            HoloWindowKind::SecurityAudit => [620.0_f32, 480.0_f32],
            HoloWindowKind::Schematic => [560.0_f32, 520.0_f32],
            HoloWindowKind::ResearchByok => [700.0_f32, 580.0_f32],
            HoloWindowKind::MapView => [780.0_f32, 660.0_f32],
            HoloWindowKind::DynamicVisual => [720.0_f32, 540.0_f32],
        };

        let mut builder = ViewportBuilder::default()
            .with_title(&win_state.title)
            .with_inner_size(default_size)
            .with_min_inner_size([360.0_f32, 280.0_f32]);
        if let Some(icon) = &data.window_icon {
            builder = builder.with_icon(std::sync::Arc::clone(icon));
        }

        let mut should_close = false;
        ctx.show_viewport_immediate(vp_id, builder, |vp_ctx, _class| {
            if vp_ctx.input(|i| i.viewport().close_requested()) {
                should_close = true;
            }

            let elapsed = win_state.opened_at.elapsed().as_secs_f32();
            let boot_t = (elapsed / 0.50_f32).clamp(0.0_f32, 1.0_f32);
            let eased = 1.0_f32 - (1.0_f32 - boot_t).powi(3);

            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(OLED_BLACK).inner_margin(12))
                .show(vp_ctx, |ui| {
                    let full_rect = ui.max_rect();
                    // Expanding holographic bracket boot animation
                    let anim_rect = Rect::from_center_size(
                        full_rect.center(),
                        Vec2::new(
                            full_rect.width() * (0.35_f32 + 0.65_f32 * eased),
                            full_rect.height() * (0.15_f32 + 0.85_f32 * eased),
                        ),
                    );
                    let accent = match kind {
                        HoloWindowKind::SecurityAudit if !data.pending_approvals.is_empty() => {
                            AMBER_STARK
                        }
                        HoloWindowKind::ResearchByok
                            if data.network_mode == NetworkMode::OnlineExplicit =>
                        {
                            AMBER_STARK
                        }
                        _ => CYAN_BRIGHT,
                    };
                    draw_hud_panel_chrome(ui.painter(), anim_rect, accent);

                    // Sweeping holographic scanline during boot-in
                    if boot_t < 1.0_f32 {
                        let scan_y = full_rect.min.y + full_rect.height() * boot_t;
                        ui.painter().line_segment(
                            [
                                Pos2::new(full_rect.min.x + 2.0_f32, scan_y),
                                Pos2::new(full_rect.max.x - 2.0_f32, scan_y),
                            ],
                            Stroke::new(2.0_f32, CYAN_BRIGHT),
                        );
                        ui.painter().line_segment(
                            [
                                Pos2::new(full_rect.min.x + 2.0_f32, scan_y - 4.0_f32),
                                Pos2::new(full_rect.max.x - 2.0_f32, scan_y - 4.0_f32),
                            ],
                            Stroke::new(
                                6.0_f32,
                                Color32::from_rgba_unmultiplied(0x47, 0xEC, 0xFF, 32),
                            ),
                        );
                        vp_ctx.request_repaint();
                    }

                    if boot_t < 0.25_f32 {
                        return;
                    }

                    let inner = full_rect.shrink(12.0_f32);
                    let mut child = ui.new_child(
                        egui::UiBuilder::new()
                            .max_rect(inner)
                            .layout(egui::Layout::top_down(egui::Align::Min)),
                    );
                    child.set_clip_rect(inner);

                    child.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(&win_state.title)
                                .monospace()
                                .strong()
                                .size(12.0_f32)
                                .color(accent),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(&win_state.subtitle)
                                    .monospace()
                                    .size(9.5_f32)
                                    .color(SLATE_MUTED),
                            );
                        });
                    });
                    child.separator();

                    match kind {
                        HoloWindowKind::Telemetry => {
                            render_telemetry_body(&mut child, manager, data, &mut outbound);
                        }
                        HoloWindowKind::MemoryVault => {
                            render_memory_body(&mut child, manager, data, &mut outbound);
                        }
                        HoloWindowKind::SecurityAudit => {
                            render_security_body(&mut child, data, &mut outbound);
                        }
                        HoloWindowKind::Schematic => {
                            render_schematic_body(&mut child, data);
                            vp_ctx.request_repaint();
                        }
                        HoloWindowKind::ResearchByok => {
                            render_research_byok_body(&mut child, manager, data, &mut outbound);
                        }
                        HoloWindowKind::MapView => {
                            render_map_body(vp_ctx, &mut child, manager, data, &mut outbound);
                            vp_ctx.request_repaint();
                        }
                        HoloWindowKind::DynamicVisual => {
                            render_dynamic_visual_body(&mut child, data, &mut outbound);
                            vp_ctx.request_repaint();
                        }
                    }
                });
        });

        if should_close {
            closed_kinds.push(kind);
        }
    }

    for k in closed_kinds {
        manager.open.remove(&k);
    }

    outbound
}

fn render_telemetry_body(
    ui: &mut egui::Ui,
    manager: &mut HoloWindowManager,
    data: &HoloRenderContext<'_>,
    outbound: &mut Vec<IpcRequest>,
) {
    let ram_frac = if data.telemetry.ram_total_mb > 0 {
        data.telemetry.ram_used_mb as f32 / data.telemetry.ram_total_mb as f32
    } else {
        0.0_f32
    };
    draw_segmented_meter(
        ui,
        "UNIFIED RAM (32 GB SHARED)",
        &format!(
            "{} / {} MB ({:.0}%)",
            data.telemetry.ram_used_mb,
            data.telemetry.ram_total_mb,
            ram_frac * 100.0_f32
        ),
        ram_frac,
        CYAN_BRIGHT,
    );
    ui.add_space(8.0_f32);

    draw_segmented_meter(
        ui,
        "CPU LOAD (CORE ULTRA 7 16T)",
        &format!("{:.1}%", data.telemetry.cpu_usage_pct),
        data.telemetry.cpu_usage_pct / 100.0_f32,
        CYAN_CORE,
    );
    ui.add_space(12.0_f32);

    ui.label(
        egui::RichText::new("CPU TRACE // 60S WINDOW")
            .monospace()
            .size(10.0_f32)
            .color(SLATE_MUTED),
    );
    let cpu_slice: Vec<f32> = data.cpu_history.iter().copied().collect();
    draw_sparkline(ui, &cpu_slice, CYAN_BRIGHT, 76.0_f32);
    ui.add_space(10.0_f32);

    ui.label(
        egui::RichText::new("RAM TRACE // 60S WINDOW")
            .monospace()
            .size(10.0_f32)
            .color(SLATE_MUTED),
    );
    let ram_slice: Vec<f32> = data.ram_history.iter().copied().collect();
    draw_sparkline(ui, &ram_slice, AMBER_STARK, 60.0_f32);
    ui.add_space(12.0_f32);

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("ACTIVE MODEL : {}", data.active_model))
                .monospace()
                .size(11.0_f32)
                .color(CYAN_ICE),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .small_button(
                    egui::RichText::new("REFRESH OLLAMA")
                        .monospace()
                        .size(10.0_f32)
                        .color(CYAN_BRIGHT),
                )
                .clicked()
                && data.ipc_connected
            {
                outbound.push(IpcRequest::RefreshModels);
            }
            if ui
                .small_button(
                    egui::RichText::new("+ VISION (qwen2.5vl:3b)")
                        .monospace()
                        .size(10.0_f32)
                        .color(AMBER_STARK),
                )
                .clicked()
                && data.ipc_connected
            {
                outbound.push(IpcRequest::PullOllamaModel {
                    model: "qwen2.5vl:3b".to_owned(),
                });
            }
        });
    });

    let lat_text = data
        .telemetry
        .last_inference_latency_ms
        .map_or_else(|| "--".to_owned(), |ms| format!("{ms} ms"));
    ui.label(
        egui::RichText::new(format!("LAST LATENCY : {lat_text}"))
            .monospace()
            .size(11.0_f32)
            .color(TEXT_HUD),
    );

    if !data.available_models.is_empty() {
        ui.add_space(6.0_f32);
        ui.horizontal_wrapped(|ui| {
            for m in data.available_models {
                let is_active = m == data.active_model;
                if ui
                    .small_button(
                        egui::RichText::new(m)
                            .monospace()
                            .size(10.0_f32)
                            .color(if is_active { CYAN_BRIGHT } else { TEXT_HUD }),
                    )
                    .clicked()
                    && data.ipc_connected
                {
                    outbound.push(IpcRequest::SelectModel { model: m.clone() });
                }
            }
        });
    }

    ui.add_space(8.0_f32);
    ui.separator();

    // ===== HOME-LAN GAMING-PC GPU OFFLOAD + FAST NO-THINK SPEED MODE =====
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("HOME-LAN GAMING-PC GPU OFFLOAD")
                .monospace()
                .strong()
                .size(10.5_f32)
                .color(CYAN_BRIGHT),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let col = if data.lan_gpu_config.lan_reachable {
                CYAN_BRIGHT
            } else {
                SLATE_MUTED
            };
            ui.label(
                egui::RichText::new(&data.lan_gpu_config.active_backend)
                    .monospace()
                    .size(9.5_f32)
                    .color(col),
            );
        });
    });
    ui.add_space(4.0_f32);

    ui.horizontal(|ui| {
        ui.checkbox(
            &mut manager.lan_enabled,
            egui::RichText::new("Auto-offload on Home LAN (RFC1918 only)")
                .monospace()
                .size(10.0_f32)
                .color(TEXT_HUD),
        );
        ui.checkbox(
            &mut manager.fast_no_think,
            egui::RichText::new("FAST MODE (no-think 4x)")
                .monospace()
                .size(10.0_f32)
                .color(AMBER_STARK),
        );
    });
    ui.add_space(4.0_f32);

    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("LAN URL ").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [225.0_f32, 19.0_f32],
            egui::TextEdit::singleline(&mut manager.lan_url_input)
                .font(FontId::monospace(10.0_f32)),
        );
        ui.label(egui::RichText::new("GPU MDL").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [110.0_f32, 19.0_f32],
            egui::TextEdit::singleline(&mut manager.lan_model_input)
                .font(FontId::monospace(10.0_f32)),
        );
    });
    ui.add_space(5.0_f32);
    ui.horizontal(|ui| {
        if ui
            .small_button(
                egui::RichText::new("SAVE & PROBE LAN GPU")
                    .monospace()
                    .size(10.0_f32)
                    .color(CYAN_BRIGHT),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::SaveLanGpuConfig {
                enabled: manager.lan_enabled,
                endpoint_url: manager.lan_url_input.clone(),
                preferred_model: manager.lan_model_input.clone(),
                fast_mode_no_think: manager.fast_no_think,
            });
        }
        ui.label(
            egui::RichText::new("Gaming PC: setx OLLAMA_HOST 0.0.0.0")
                .monospace()
                .size(9.0_f32)
                .color(SLATE_MUTED),
        );
    });
}

fn render_memory_body(
    ui: &mut egui::Ui,
    manager: &mut HoloWindowManager,
    data: &HoloRenderContext<'_>,
    outbound: &mut Vec<IpcRequest>,
) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("CIPHER: {}", data.vault_cipher))
                .monospace()
                .size(10.0_f32)
                .color(CYAN_CORE),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(format!("{} ENCRYPTED RECORDS", data.memories.len()))
                    .monospace()
                    .size(10.0_f32)
                    .color(SLATE_MUTED),
            );
        });
    });
    ui.add_space(6.0_f32);

    // Search bar
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("SEARCH >")
                .monospace()
                .size(10.5_f32)
                .color(CYAN_BRIGHT),
        );
        let resp = ui.add_sized(
            [(ui.available_width() - 90.0_f32).max(120.0_f32), 20.0_f32],
            egui::TextEdit::singleline(&mut manager.memory_search)
                .font(FontId::monospace(11.0_f32))
                .hint_text("FTS5 + semantic filter..."),
        );
        if (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            || ui
                .small_button(
                    egui::RichText::new("QUERY")
                        .monospace()
                        .size(10.0_f32)
                        .color(CYAN_BRIGHT),
                )
                .clicked()
        {
            outbound.push(IpcRequest::ListMemories {
                query: manager.memory_search.clone(),
            });
        }
    });
    ui.add_space(6.0_f32);

    // Add new encrypted memory form
    ui.horizontal(|ui| {
        ui.add_sized(
            [110.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.new_mem_key)
                .font(FontId::monospace(10.5_f32))
                .hint_text("key"),
        );
        ui.add_sized(
            [(ui.available_width() - 90.0_f32).max(140.0_f32), 20.0_f32],
            egui::TextEdit::singleline(&mut manager.new_mem_content)
                .font(FontId::monospace(10.5_f32))
                .hint_text("fact / preference (secrets auto-blocked)"),
        );
        if ui
            .small_button(
                egui::RichText::new("+STORE")
                    .monospace()
                    .size(10.0_f32)
                    .color(CYAN_BRIGHT),
            )
            .clicked()
            && !manager.new_mem_key.trim().is_empty()
            && !manager.new_mem_content.trim().is_empty()
        {
            outbound.push(IpcRequest::AddMemory {
                tier: manager.new_mem_tier.clone(),
                key: manager.new_mem_key.trim().to_owned(),
                content: manager.new_mem_content.trim().to_owned(),
            });
            manager.new_mem_key.clear();
            manager.new_mem_content.clear();
        }
    });

    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt("holo_memory_scroll")
        .show(ui, |ui| {
            if data.memories.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "VAULT EMPTY — Store facts via form above or '/remember key = value'.",
                    )
                    .monospace()
                    .size(10.5_f32)
                    .color(SLATE_MUTED),
                );
                return;
            }
            for rec in data.memories {
                egui::Frame::NONE
                    .fill(OLED_BLACK)
                    .stroke(Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let pin_col = if rec.pinned { AMBER_STARK } else { SLATE_MUTED };
                            ui.label(
                                egui::RichText::new(format!("[{}] {}", rec.tier, rec.key))
                                    .monospace()
                                    .strong()
                                    .size(11.0_f32)
                                    .color(CYAN_ICE),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button(
                                            egui::RichText::new("FORGET")
                                                .monospace()
                                                .size(9.5_f32)
                                                .color(RED_ALERT),
                                        )
                                        .clicked()
                                    {
                                        outbound.push(IpcRequest::ForgetMemory { id: rec.id });
                                    }
                                    let (sens_lbl, sens_col, next_sens) = match rec.sensitivity {
                                        SensitivityLabel::LocalOnly => (
                                            "LOCAL_ONLY",
                                            CYAN_CORE,
                                            SensitivityLabel::CloudAllowed,
                                        ),
                                        SensitivityLabel::CloudAllowed => (
                                            "CLOUD_OK",
                                            AMBER_STARK,
                                            SensitivityLabel::LocalOnly,
                                        ),
                                    };
                                    if ui
                                        .small_button(
                                            egui::RichText::new(sens_lbl)
                                                .monospace()
                                                .size(9.5_f32)
                                                .color(sens_col),
                                        )
                                        .clicked()
                                    {
                                        outbound.push(IpcRequest::SetMemorySensitivity {
                                            id: rec.id,
                                            sensitivity: next_sens,
                                        });
                                    }
                                    if ui
                                        .small_button(
                                            egui::RichText::new(if rec.pinned {
                                                "PINNED"
                                            } else {
                                                "PIN"
                                            })
                                            .monospace()
                                            .size(9.5_f32)
                                            .color(pin_col),
                                        )
                                        .clicked()
                                    {
                                        outbound.push(IpcRequest::SetMemoryPin {
                                            id: rec.id,
                                            pinned: !rec.pinned,
                                        });
                                    }
                                },
                            );
                        });
                        ui.label(
                            egui::RichText::new(&rec.content)
                                .monospace()
                                .size(11.0_f32)
                                .color(TEXT_HUD),
                        );
                    });
                ui.add_space(4.0_f32);
            }
        });
}

fn render_security_body(
    ui: &mut egui::Ui,
    data: &HoloRenderContext<'_>,
    outbound: &mut Vec<IpcRequest>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new("DRILLS:")
                .monospace()
                .size(10.0_f32)
                .color(SLATE_MUTED),
        );
        if ui
            .small_button(
                egui::RichText::new("+LIVE EXEC")
                    .monospace()
                    .size(10.0_f32)
                    .color(CYAN_BRIGHT),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::SimulatePrivilegedAction {
                command: "cargo --version".to_owned(),
                tainted: false,
            });
        }
        if ui
            .small_button(
                egui::RichText::new("+DIFF MUTATE")
                    .monospace()
                    .size(10.0_f32)
                    .color(CYAN_ICE),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::SimulateDiffMutation);
        }
        if ui
            .small_button(
                egui::RichText::new("+TAINTED EXEC")
                    .monospace()
                    .size(10.0_f32)
                    .color(AMBER_STARK),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::SimulatePrivilegedAction {
                command: "rustc --version".to_owned(),
                tainted: true,
            });
        }
        if ui
            .small_button(
                egui::RichText::new("+SHELL BLOCK")
                    .monospace()
                    .size(10.0_f32)
                    .color(RED_ALERT),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::SimulatePrivilegedAction {
                command: "powershell.exe -c whoami".to_owned(),
                tainted: false,
            });
        }
    });

    ui.separator();
    ui.label(
        egui::RichText::new("HMAC-SHA256 CHAINED AUDIT STREAM (WINCRED KEY)")
            .monospace()
            .size(10.0_f32)
            .color(CYAN_CORE),
    );
    ui.add_space(4.0_f32);

    egui::ScrollArea::vertical()
        .id_salt("holo_audit_scroll")
        .stick_to_bottom(true)
        .show(ui, |ui| {
            for line in data.audit_lines {
                let col = if line.contains("[BLK") || line.contains("[ERR") {
                    RED_ALERT
                } else if line.contains("[APPR") {
                    AMBER_STARK
                } else {
                    TEXT_HUD
                };
                ui.label(
                    egui::RichText::new(line)
                        .monospace()
                        .size(10.5_f32)
                        .color(col),
                );
            }
        });
}

/// Real-time 3D-projected holographic wireframe schematic proving J.A.R.V.I.S. can open
/// dedicated animated visualization windows on pure OLED black.
fn render_schematic_body(ui: &mut egui::Ui, data: &HoloRenderContext<'_>) {
    let t = data.started_at.elapsed().as_secs_f32();
    let avail = ui.available_size();
    let (rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let center = rect.center();
    let scale = rect.width().min(rect.height()) * 0.34_f32;

    // Subtle polar blueprint rings
    let grid_col = Color32::from_rgba_unmultiplied(0x14, 0xB8, 0xE6, 26);
    for mult in [0.45_f32, 0.78_f32, 1.05_f32] {
        painter.circle_stroke(center, scale * mult, Stroke::new(1.0_f32, grid_col));
    }

    // 3D Octahedron + nested Cube wireframe projected in real time
    let ay = t * 0.65_f32;
    let ax = 0.42_f32 + (t * 0.35_f32).sin() * 0.22_f32;

    let project = |p: [f32; 3], r: f32| -> Pos2 {
        // Rotate around Y then X
        let x1 = p[0] * ay.cos() + p[2] * ay.sin();
        let z1 = -p[0] * ay.sin() + p[2] * ay.cos();
        let y2 = p[1] * ax.cos() - z1 * ax.sin();
        let z2 = p[1] * ax.sin() + z1 * ax.cos();
        let persp = 2.6_f32 / (2.6_f32 - z2 * 0.55_f32);
        Pos2::new(center.x + x1 * r * persp, center.y + y2 * r * persp)
    };

    // Outer rotating cube wireframe
    let cube_verts: [[f32; 3]; 8] = [
        [-0.7, -0.7, -0.7],
        [0.7, -0.7, -0.7],
        [0.7, 0.7, -0.7],
        [-0.7, 0.7, -0.7],
        [-0.7, -0.7, 0.7],
        [0.7, -0.7, 0.7],
        [0.7, 0.7, 0.7],
        [-0.7, 0.7, 0.7],
    ];
    let cube_edges = [
        (0, 1), (1, 2), (2, 3), (3, 0),
        (4, 5), (5, 6), (6, 7), (7, 4),
        (0, 4), (1, 5), (2, 6), (3, 7),
    ];
    let cube_proj: Vec<Pos2> = cube_verts.iter().map(|v| project(*v, scale)).collect();
    let glow = Color32::from_rgba_unmultiplied(0x47, 0xEC, 0xFF, 45);
    for (a, b) in cube_edges {
        if let (Some(&pa), Some(&pb)) = (cube_proj.get(a), cube_proj.get(b)) {
            painter.line_segment([pa, pb], Stroke::new(4.0_f32, glow));
            painter.line_segment([pa, pb], Stroke::new(1.3_f32, CYAN_BRIGHT));
        }
    }
    for &p in &cube_proj {
        painter.circle_filled(p, 2.8_f32, CYAN_ICE);
    }

    // Inner counter-rotating octahedron in Amber Stark accent
    let oct_verts: [[f32; 3]; 6] = [
        [0.0, -0.52, 0.0],
        [0.0, 0.52, 0.0],
        [-0.52, 0.0, 0.0],
        [0.52, 0.0, 0.0],
        [0.0, 0.0, -0.52],
        [0.0, 0.0, 0.52],
    ];
    let oct_edges = [
        (0, 2), (0, 3), (0, 4), (0, 5),
        (1, 2), (1, 3), (1, 4), (1, 5),
        (2, 4), (4, 3), (3, 5), (5, 2),
    ];
    let oct_proj: Vec<Pos2> = oct_verts.iter().map(|v| project(*v, scale * 0.92_f32)).collect();
    for (a, b) in oct_edges {
        if let (Some(&pa), Some(&pb)) = (oct_proj.get(a), oct_proj.get(b)) {
            painter.line_segment([pa, pb], Stroke::new(1.4_f32, AMBER_STARK));
        }
    }

    // Orbiting telemetry ring
    let ring_pts: Vec<Pos2> = (0..=48)
        .map(|i| {
            let a = (i as f32 / 48.0_f32) * TAU;
            project([a.cos() * 1.05_f32, 0.0_f32, a.sin() * 1.05_f32], scale)
        })
        .collect();
    painter.add(Shape::line(ring_pts, Stroke::new(1.0_f32, CYAN_CORE)));

    // Minimal Stark callout annotations in corners
    painter.text(
        Pos2::new(rect.min.x + 8.0_f32, rect.max.y - 26.0_f32),
        egui::Align2::LEFT_BOTTOM,
        format!(
            "NODE: CORE-ULTRA-7 // RAM {}/{} MB",
            data.telemetry.ram_used_mb, data.telemetry.ram_total_mb
        ),
        FontId::monospace(10.0_f32),
        CYAN_CORE,
    );
    painter.text(
        Pos2::new(rect.min.x + 8.0_f32, rect.max.y - 10.0_f32),
        egui::Align2::LEFT_BOTTOM,
        format!("VAULT: {} RECORDS // AIR-GAP READY", data.memories.len()),
        FontId::monospace(10.0_f32),
        SLATE_MUTED,
    );
}

fn render_research_byok_body(
    ui: &mut egui::Ui,
    manager: &mut HoloWindowManager,
    data: &HoloRenderContext<'_>,
    outbound: &mut Vec<IpcRequest>,
) {
    let online = data.network_mode == NetworkMode::OnlineExplicit;
    ui.horizontal(|ui| {
        let (banner, col) = if online {
            (
                "ONLINE EXPLICIT ARMED — SSRF GUARD + TAINT TRACKING ACTIVE",
                AMBER_STARK,
            )
        } else {
            (
                "AIR-GAP LOCKED — ALL EXTERNAL RESEARCH & BYOK HARD-BLOCKED",
                CYAN_CORE,
            )
        };
        ui.label(
            egui::RichText::new(banner)
                .monospace()
                .strong()
                .size(10.5_f32)
                .color(col),
        );
    });
    ui.add_space(6.0_f32);

    // ===== SECTION 1: EXPLICIT ONLINE WEB RESEARCH =====
    ui.label(
        egui::RichText::new("A // EXPLICIT WEB RESEARCH (ISOLATED UNTRUSTED DATA)")
            .monospace()
            .strong()
            .size(10.5_f32)
            .color(CYAN_BRIGHT),
    );
    ui.horizontal(|ui| {
        ui.add_sized(
            [(ui.available_width() - 135.0_f32).max(160.0_f32), 20.0_f32],
            egui::TextEdit::singleline(&mut manager.research_url)
                .font(FontId::monospace(11.0_f32))
                .hint_text("https://docs.rs/..."),
        );
        if ui
            .add_enabled(
                online && data.ipc_connected,
                egui::Button::new(
                    egui::RichText::new("FETCH & TAINT")
                        .monospace()
                        .size(10.0_f32)
                        .color(AMBER_STARK),
                ),
            )
            .clicked()
            && !manager.research_url.trim().is_empty()
        {
            outbound.push(IpcRequest::RunWebResearch {
                url: manager.research_url.trim().to_owned(),
            });
        }
    });

    ui.horizontal(|ui| {
        ui.add_sized(
            [220.0_f32, 19.0_f32],
            egui::TextEdit::singleline(&mut manager.research_allowlist)
                .font(FontId::monospace(10.0_f32))
                .hint_text("allowlist CSV (optional)"),
        );
        ui.add_sized(
            [220.0_f32, 19.0_f32],
            egui::TextEdit::singleline(&mut manager.research_denylist)
                .font(FontId::monospace(10.0_f32))
                .hint_text("denylist CSV"),
        );
        if ui
            .small_button(
                egui::RichText::new("APPLY POLICY")
                    .monospace()
                    .size(9.5_f32)
                    .color(CYAN_CORE),
            )
            .clicked()
            && data.ipc_connected
        {
            let allow: Vec<String> = manager
                .research_allowlist
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let deny: Vec<String> = manager
                .research_denylist
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            outbound.push(IpcRequest::UpdateResearchDomains {
                allowlist: allow,
                denylist: deny,
            });
        }
    });

    ui.add_space(6.0_f32);
    egui::ScrollArea::vertical()
        .id_salt("holo_research_results")
        .max_height(145.0_f32)
        .show(ui, |ui| {
            if data.research_results.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "No isolated web payloads fetched. Switch AIR-GAP -> ONLINE to run /research <url>.",
                    )
                    .monospace()
                    .size(10.0_f32)
                    .color(SLATE_MUTED),
                );
            } else {
                for res in data.research_results.iter().rev().take(4) {
                    egui::Frame::NONE
                        .fill(OLED_BLACK)
                        .stroke(Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM))
                        .inner_margin(egui::Margin::same(6))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(&res.title)
                                        .monospace()
                                        .strong()
                                        .size(10.5_f32)
                                        .color(CYAN_ICE),
                                );
                                ui.label(
                                    egui::RichText::new(format!(
                                        "[{}] [{}]",
                                        res.domain,
                                        if res.from_cache { "CACHED" } else { "LIVE" }
                                    ))
                                    .monospace()
                                    .size(9.5_f32)
                                    .color(AMBER_STARK),
                                );
                                if res.tainted {
                                    ui.label(
                                        egui::RichText::new("[TAINTED]")
                                            .monospace()
                                            .size(9.5_f32)
                                            .color(RED_ALERT),
                                    );
                                }
                            });
                            let preview: String = res.excerpt.chars().take(240).collect();
                            ui.label(
                                egui::RichText::new(preview)
                                    .monospace()
                                    .size(10.0_f32)
                                    .color(TEXT_HUD),
                            );
                        });
                    ui.add_space(4.0_f32);
                }
            }
        });

    ui.separator();

    // ===== SECTION 2: CLOUD BYOK VAULT (WINDOWS CREDENTIAL MANAGER) =====
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("B // CLOUD BYOK PROVIDER (WINCRED VAULT + DLP)")
                .monospace()
                .strong()
                .size(10.5_f32)
                .color(CYAN_BRIGHT),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let key_badge = if data.byok_config.key_stored_in_wincred {
                (
                    format!("WINCRED [{}]: STORED", data.byok_config.preset.as_label()),
                    CYAN_BRIGHT,
                )
            } else {
                (
                    format!("WINCRED [{}]: NOT SET", data.byok_config.preset.as_label()),
                    SLATE_MUTED,
                )
            };
            ui.label(
                egui::RichText::new(key_badge.0)
                    .monospace()
                    .size(9.5_f32)
                    .color(key_badge.1),
            );
        });
    });
    ui.add_space(5.0_f32);

    // 1-Click Provider Presets: OpenAI | Google Gemini | Microsoft Azure OpenAI | Custom
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("PRESET  ")
                .monospace()
                .size(10.0_f32)
                .color(SLATE_MUTED),
        );
        for preset in [
            ByokProviderPreset::OpenAi,
            ByokProviderPreset::GoogleGemini,
            ByokProviderPreset::AzureOpenAi,
            ByokProviderPreset::Custom,
        ] {
            let selected = manager.byok_preset == preset;
            let col = if selected { CYAN_BRIGHT } else { SLATE_MUTED };
            if ui
                .small_button(
                    egui::RichText::new(preset.as_label())
                        .monospace()
                        .size(10.0_f32)
                        .color(col),
                )
                .clicked()
            {
                manager.byok_preset = preset;
                manager.byok_base_url = preset.default_base_url().to_owned();
                manager.byok_model = preset.default_model().to_owned();
                if data.ipc_connected {
                    outbound.push(IpcRequest::SelectByokPreset { preset });
                }
            }
        }
    });
    ui.add_space(5.0_f32);

    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("ENDPOINT").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [290.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.byok_base_url)
                .font(FontId::monospace(10.0_f32)),
        );
        ui.label(egui::RichText::new("MODEL").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [160.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.byok_model)
                .font(FontId::monospace(10.0_f32)),
        );
    });
    ui.add_space(4.0_f32);

    if manager.byok_preset == ByokProviderPreset::AzureOpenAi {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("AZURE VER")
                    .monospace()
                    .size(10.0_f32)
                    .color(AMBER_STARK),
            );
            ui.add_sized(
                [120.0_f32, 19.0_f32],
                egui::TextEdit::singleline(&mut manager.byok_azure_version)
                    .font(FontId::monospace(10.0_f32)),
            );
            ui.label(
                egui::RichText::new("Replace YOUR-RESOURCE & YOUR-DEPLOYMENT in endpoint above")
                    .monospace()
                    .size(9.5_f32)
                    .color(SLATE_MUTED),
            );
        });
        ui.add_space(4.0_f32);
    }

    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("API KEY ").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [270.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.byok_api_key_input)
                .password(true)
                .font(FontId::monospace(10.5_f32))
                .hint_text("paste key only -> stored in WinCred"),
        );
        ui.label(egui::RichText::new("MAX TOK").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [64.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.byok_max_tokens)
                .font(FontId::monospace(10.5_f32)),
        );
        ui.label(egui::RichText::new("USD/D").monospace().size(10.0_f32).color(SLATE_MUTED));
        ui.add_sized(
            [56.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.byok_daily_cap)
                .font(FontId::monospace(10.5_f32)),
        );
    });
    ui.add_space(6.0_f32);

    ui.horizontal(|ui| {
        if ui
            .small_button(
                egui::RichText::new("SAVE TO WINCRED")
                    .monospace()
                    .size(10.0_f32)
                    .color(CYAN_BRIGHT),
            )
            .clicked()
            && data.ipc_connected
        {
            let max_tok = manager.byok_max_tokens.trim().parse::<u32>().unwrap_or(1024);
            let cap_usd = manager.byok_daily_cap.trim().parse::<f64>().unwrap_or(2.00_f64);
            let maybe_key = if manager.byok_api_key_input.trim().is_empty() {
                None
            } else {
                Some(std::mem::take(&mut manager.byok_api_key_input))
            };
            outbound.push(IpcRequest::SaveByokConfig {
                preset: manager.byok_preset,
                base_url: manager.byok_base_url.clone(),
                model: manager.byok_model.clone(),
                azure_api_version: manager.byok_azure_version.clone(),
                api_key: maybe_key,
                max_tokens_cap: max_tok,
                daily_cost_cap_usd: cap_usd,
            });
        }
        if ui
            .small_button(
                egui::RichText::new("PURGE KEY")
                    .monospace()
                    .size(10.0_f32)
                    .color(RED_ALERT),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::DeleteByokKey {
                preset: manager.byok_preset,
            });
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(format!(
                    "SPENT TODAY: ${:.4} / ${:.2}  ·  DLP: LOCAL_ONLY BLOCKED",
                    data.byok_config.spent_today_usd, data.byok_config.daily_cost_cap_usd
                ))
                .monospace()
                .size(9.5_f32)
                .color(SLATE_MUTED),
            );
        });
    });
}

/// Real OpenStreetMap Dark-Cyan Tile Map Projection (`HoloWindowKind::MapView`).
/// Renders actual OpenStreetMap 768×768 street tiles styled into OLED Stark Cyan when ONLINE
/// or cached, with real zoom levels (`z=3..17`), tactical target reticle, and 1-click browser launch.
fn render_map_body(
    vp_ctx: &egui::Context,
    ui: &mut egui::Ui,
    manager: &mut HoloWindowManager,
    data: &HoloRenderContext<'_>,
    outbound: &mut Vec<IpcRequest>,
) {
    let map = data.active_map;

    // Load or refresh cached GPU texture whenever a new real OSM tile PNG arrives
    if manager.cached_map_path != map.tile_png_path {
        manager.cached_map_path.clone_from(&map.tile_png_path);
        manager.cached_map_texture = None;
        if let Some(ref path) = map.tile_png_path
            && let Ok(img) = image::open(path)
        {
            let rgba = img.to_rgba8();
            let size = [rgba.width() as usize, rgba.height() as usize];
            let color_image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
            let tex = vp_ctx.load_texture(
                format!("osm_map_{path}"),
                color_image,
                egui::TextureOptions::LINEAR,
            );
            manager.cached_map_texture = Some(tex);
        }
    }

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("LOCATION >")
                .monospace()
                .size(10.0_f32)
                .color(CYAN_BRIGHT),
        );
        let resp = ui.add_sized(
            [185.0_f32, 20.0_f32],
            egui::TextEdit::singleline(&mut manager.map_query_input)
                .font(FontId::monospace(10.5_f32))
                .hint_text("London, Zürich, Tokyo..."),
        );
        let submit_map = (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            || ui
                .small_button(
                    egui::RichText::new("PROJECT")
                        .monospace()
                        .size(10.0_f32)
                        .color(CYAN_BRIGHT),
                )
                .clicked();
        if submit_map && data.ipc_connected && !manager.map_query_input.trim().is_empty() {
            outbound.push(IpcRequest::OpenMapCity {
                query: manager.map_query_input.trim().to_owned(),
                zoom: Some(map.zoom),
            });
        }
        ui.separator();
        if ui
            .small_button(egui::RichText::new(" + ").monospace().color(CYAN_CORE))
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::OpenMapCity {
                query: map.city.clone(),
                zoom: Some(map.zoom.saturating_add(1).min(17)),
            });
        }
        if ui
            .small_button(egui::RichText::new(" - ").monospace().color(CYAN_CORE))
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::OpenMapCity {
                query: map.city.clone(),
                zoom: Some(map.zoom.saturating_sub(1).max(4)),
            });
        }
        if ui
            .small_button(
                egui::RichText::new("OPEN BROWSER")
                    .monospace()
                    .size(9.5_f32)
                    .color(AMBER_STARK),
            )
            .clicked()
            && data.ipc_connected
        {
            outbound.push(IpcRequest::OpenUrlInBrowser {
                url: map.openstreetmap_url.clone(),
            });
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(format!("z={} · {:.4}°N {:.4}°E", map.zoom, map.lat, map.lon))
                    .monospace()
                    .size(9.5_f32)
                    .color(SLATE_MUTED),
            );
        });
    });
    ui.add_space(6.0_f32);

    let avail = ui.available_size();
    let (rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let center = rect.center();
    let t = data.started_at.elapsed().as_secs_f32();

    if let Some(ref tex) = manager.cached_map_texture {
        // Render REAL Stark-styled OpenStreetMap 768x768 tile mosaic preserving aspect ratio!
        let side = rect.width().min(rect.height());
        let img_rect = Rect::from_center_size(center, Vec2::splat(side));
        painter.image(
            tex.id(),
            img_rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0_f32, 1.0_f32)),
            Color32::WHITE,
        );
        painter.rect_stroke(
            img_rect,
            0.0_f32,
            Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM),
            egui::StrokeKind::Inside,
        );

        // Subtle live target lock crosshair over city center
        let pulse = 9.0_f32 + (t * 3.5_f32).sin().abs() * 4.0_f32;
        painter.circle_stroke(center, pulse, Stroke::new(1.5_f32, AMBER_STARK));
        painter.circle_filled(center, 2.5_f32, AMBER_STARK);
        painter.line_segment(
            [Pos2::new(center.x - 18.0_f32, center.y), Pos2::new(center.x - 6.0_f32, center.y)],
            Stroke::new(1.0_f32, AMBER_STARK),
        );
        painter.line_segment(
            [Pos2::new(center.x + 6.0_f32, center.y), Pos2::new(center.x + 18.0_f32, center.y)],
            Stroke::new(1.0_f32, AMBER_STARK),
        );
    } else {
        // Offline Air-Gap fallback: clear notice + coordinate grid + 1-click browser hint
        let grid_col = Color32::from_rgba_unmultiplied(0x14, 0xB8, 0xE6, 22);
        for mult in [0.22_f32, 0.42_f32] {
            painter.circle_stroke(
                center,
                rect.width().min(rect.height()) * mult,
                Stroke::new(1.0_f32, grid_col),
            );
        }
        painter.text(
            Pos2::new(center.x, center.y - 18.0_f32),
            egui::Align2::CENTER_CENTER,
            format!("{} // {:.4}°N, {:.4}°E", map.city.to_ascii_uppercase(), map.lat, map.lon),
            FontId::monospace(14.0_f32),
            CYAN_ICE,
        );
        painter.text(
            Pos2::new(center.x, center.y + 8.0_f32),
            egui::Align2::CENTER_CENTER,
            "AIR-GAP LOCKED — Switch top-right to ONLINE and press PROJECT for real OpenStreetMap street tiles",
            FontId::monospace(10.5_f32),
            AMBER_STARK,
        );
    }

    painter.text(
        Pos2::new(rect.min.x + 10.0_f32, rect.max.y - 10.0_f32),
        egui::Align2::LEFT_BOTTOM,
        format!(
            "{}, {}  ·  {}  ·  © OpenStreetMap",
            map.city.to_ascii_uppercase(),
            map.country.to_ascii_uppercase(),
            map.source
        ),
        FontId::monospace(9.5_f32),
        CYAN_CORE,
    );
}

/// Animated Generative Visual Canvas (`HoloWindowKind::DynamicVisual`) populated dynamically by J.A.R.V.I.S.
fn render_dynamic_visual_body(
    ui: &mut egui::Ui,
    data: &HoloRenderContext<'_>,
    outbound: &mut Vec<IpcRequest>,
) {
    let scene = data.dynamic_visual;
    let t = data.started_at.elapsed().as_secs_f32();

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(&scene.title)
                .monospace()
                .strong()
                .size(13.0_f32)
                .color(CYAN_ICE),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(ref url) = scene.browser_url
                && ui
                    .small_button(
                        egui::RichText::new("OPEN SOURCE IN BROWSER")
                            .monospace()
                            .size(9.5_f32)
                            .color(AMBER_STARK),
                    )
                    .clicked()
                && data.ipc_connected
            {
                outbound.push(IpcRequest::OpenUrlInBrowser { url: url.clone() });
            }
        });
    });
    ui.label(
        egui::RichText::new(&scene.summary)
            .monospace()
            .size(10.5_f32)
            .color(TEXT_HUD),
    );
    ui.add_space(8.0_f32);

    // Split top row: animated orbital visualizer (left) + animated segmented bars (right)
    ui.columns(2, |cols| {
        // Left: animated concentric Stark orbital telemetry graph
        let (rect, _) = cols[0].allocate_exact_size(Vec2::new(260.0_f32, 210.0_f32), egui::Sense::hover());
        let painter = cols[0].painter_at(rect);
        let center = rect.center();
        let max_r = rect.width().min(rect.height()) * 0.44_f32;
        painter.circle_filled(center, 4.0_f32, CYAN_ICE);

        for (idx, orb) in scene.orbits.iter().enumerate() {
            let r = max_r * orb.radius_norm.clamp(0.22_f32, 0.95_f32);
            let col = if orb.amber { AMBER_STARK } else { CYAN_BRIGHT };
            painter.circle_stroke(
                center,
                r,
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0x14, 0xB8, 0xE6, 55)),
            );
            let angle = t * orb.speed + (idx as f32 * 1.4_f32);
            let pos = Pos2::new(center.x + angle.cos() * r, center.y + angle.sin() * r);
            painter.circle_filled(
                pos,
                7.0_f32,
                Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 50),
            );
            painter.circle_filled(pos, 3.2_f32, col);
            painter.text(
                Pos2::new(pos.x + 8.0_f32, pos.y - 6.0_f32),
                egui::Align2::LEFT_CENTER,
                &orb.label,
                FontId::monospace(9.0_f32),
                col,
            );
        }

        // Right: animated horizontal bars
        cols[1].add_space(8.0_f32);
        let ease = ((t * 1.5_f32).sin() * 0.02_f32 + 0.98_f32).clamp(0.9_f32, 1.0_f32);
        for bar in &scene.bars {
            let frac = if bar.max_value > 0.0_f32 {
                (bar.value / bar.max_value) * ease
            } else {
                0.0_f32
            };
            draw_segmented_meter(
                &mut cols[1],
                &bar.label,
                &format!("{:.1} {}", bar.value, bar.unit),
                frac,
                CYAN_BRIGHT,
            );
            cols[1].add_space(8.0_f32);
        }
    });

    ui.separator();
    egui::ScrollArea::vertical()
        .id_salt("dynamic_visual_bullets")
        .show(ui, |ui| {
            for b in &scene.bullets {
                ui.label(
                    egui::RichText::new(format!("▸ {b}"))
                        .monospace()
                        .size(10.5_f32)
                        .color(TEXT_HUD),
                );
                ui.add_space(4.0_f32);
            }
        });
}
