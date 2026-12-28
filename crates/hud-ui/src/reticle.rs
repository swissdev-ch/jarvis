//! Iron-Man J.A.R.V.I.S. multi-layer optical core reticle & Stark HUD drawing primitives.
//!
//! Designed strictly for OLED pure black (`#000000`) panels:
//! - Crisp multi-ring concentric mechanics (outer collar segments, 72-tick vernier ring,
//!   broad translucent segmented cyan wedge band, warm amber inner bracket & 5 status dots,
//!   bright ice-white inner core ring, and centered `J . A . R . V . I . S .` readout).
//! - L-shaped corner brackets for modular HUD panels and segmented hardware bar meters.

use std::f32::consts::{PI, TAU};

use eframe::egui;
use egui::{Color32, FontId, Pos2, Rect, Shape, Stroke, Vec2};
use jarvis_core::{AssistantState, NetworkMode};

pub const OLED_BLACK: Color32 = Color32::BLACK;
pub const HAIRLINE_CYAN_DIM: Color32 = Color32::from_rgb(0x0B, 0x2C, 0x3A);
pub const CYAN_BRIGHT: Color32 = Color32::from_rgb(0x47, 0xEC, 0xFF);
pub const CYAN_CORE: Color32 = Color32::from_rgb(0x14, 0xB8, 0xE6);
pub const CYAN_ICE: Color32 = Color32::from_rgb(0xD8, 0xFB, 0xFF);
pub const AMBER_STARK: Color32 = Color32::from_rgb(0xFF, 0xB0, 0x20);
pub const RED_ALERT: Color32 = Color32::from_rgb(0xFF, 0x3B, 0x3B);
pub const SLATE_MUTED: Color32 = Color32::from_rgb(0x52, 0x6A, 0x7A);
pub const TEXT_HUD: Color32 = Color32::from_rgb(0xD6, 0xF4, 0xFF);

/// Draws a true-black OLED HUD panel with `1px` dim hairline + bright L-shaped corner brackets.
pub fn draw_hud_panel_chrome(painter: &egui::Painter, rect: Rect, accent: Color32) {
    painter.rect_filled(rect, 0.0_f32, OLED_BLACK);
    painter.rect_stroke(
        rect,
        0.0_f32,
        Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM),
        egui::StrokeKind::Inside,
    );

    let leg = 11.0_f32;
    let stroke = Stroke::new(1.5_f32, accent);
    let min = rect.min;
    let max = rect.max;

    // Top-left
    painter.line_segment([min, Pos2::new(min.x + leg, min.y)], stroke);
    painter.line_segment([min, Pos2::new(min.x, min.y + leg)], stroke);
    // Top-right
    painter.line_segment([Pos2::new(max.x, min.y), Pos2::new(max.x - leg, min.y)], stroke);
    painter.line_segment([Pos2::new(max.x, min.y), Pos2::new(max.x, min.y + leg)], stroke);
    // Bottom-left
    painter.line_segment([Pos2::new(min.x, max.y), Pos2::new(min.x + leg, max.y)], stroke);
    painter.line_segment([Pos2::new(min.x, max.y), Pos2::new(min.x, max.y - leg)], stroke);
    // Bottom-right
    painter.line_segment([max, Pos2::new(max.x - leg, max.y)], stroke);
    painter.line_segment([max, Pos2::new(max.x, max.y - leg)], stroke);
}

/// Renders the multi-layered iconic J.A.R.V.I.S. core ring assembly on pure OLED black.
pub fn draw_jarvis_core(
    ui: &mut egui::Ui,
    size: f32,
    state: AssistantState,
    network_mode: NetworkMode,
    audio_level: f32,
    elapsed_sec: f32,
    animating: bool,
) {
    let (rect, _resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let center = rect.center();

    let (primary, glow_rgb, secondary_amber) = match state {
        AssistantState::AwaitingApproval => (AMBER_STARK, (0xFF, 0xB0, 0x20), CYAN_BRIGHT),
        AssistantState::Error => (RED_ALERT, (0xFF, 0x3B, 0x3B), AMBER_STARK),
        AssistantState::Idle | AssistantState::OfflineLocked => {
            (CYAN_CORE, (0x14, 0xB8, 0xE6), AMBER_STARK)
        }
        AssistantState::Listening
        | AssistantState::Transcribing
        | AssistantState::Thinking
        | AssistantState::Speaking => (CYAN_BRIGHT, (0x47, 0xEC, 0xFF), AMBER_STARK),
    };

    let speed = match state {
        AssistantState::Thinking | AssistantState::Transcribing => 0.85_f32,
        AssistantState::Listening | AssistantState::Speaking => 0.55_f32,
        AssistantState::AwaitingApproval => 0.35_f32,
        _ => 0.0_f32,
    };
    let rot = if animating { elapsed_sec * speed } else { 0.0_f32 };
    let pulse = if animating {
        0.5_f32 + 0.5_f32 * (elapsed_sec * 3.2_f32).sin()
    } else {
        0.15_f32
    };

    let r_outer = size * 0.455_f32;
    let r_ticks_outer = size * 0.405_f32;
    let r_band_outer = size * 0.365_f32;
    let r_band_inner = size * 0.295_f32;
    let r_amber = size * 0.278_f32;
    let r_inner_bright = size * 0.242_f32;
    let r_core_subtle = size * 0.145_f32;

    // 0. Ultra-faint optical blueprint crosshairs (barely above pure black)
    let blueprint_col = Color32::from_rgba_unmultiplied(glow_rgb.0, glow_rgb.1, glow_rgb.2, 16);
    painter.line_segment(
        [
            Pos2::new(rect.min.x + 8.0_f32, center.y),
            Pos2::new(rect.max.x - 8.0_f32, center.y),
        ],
        Stroke::new(1.0_f32, blueprint_col),
    );
    painter.line_segment(
        [
            Pos2::new(center.x, rect.min.y + 8.0_f32),
            Pos2::new(center.x, rect.max.y - 8.0_f32),
        ],
        Stroke::new(1.0_f32, blueprint_col),
    );
    painter.circle_stroke(center, r_core_subtle, Stroke::new(1.0_f32, blueprint_col));
    painter.circle_stroke(
        center,
        r_core_subtle * 0.72_f32,
        Stroke::new(1.0_f32, blueprint_col),
    );

    // 1. Outer mechanical cyan collar + soft multi-pass glow + right notched ribs + left dots
    let outer_glow = Color32::from_rgba_unmultiplied(glow_rgb.0, glow_rgb.1, glow_rgb.2, 34);
    painter.circle_stroke(center, r_outer, Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM));

    let collar_arcs = [
        (-2.25_f32, -0.75_f32, 4.5_f32),
        (-0.45_f32, 0.40_f32, 5.5_f32),
        (0.75_f32, 2.35_f32, 4.0_f32),
        (2.60_f32, 3.65_f32, 3.5_f32),
    ];
    for (start, end, width) in collar_arcs {
        draw_arc(
            &painter,
            center,
            r_outer,
            start + rot * 0.25_f32,
            end + rot * 0.25_f32,
            Stroke::new(width + 5.0_f32, outer_glow),
            32,
        );
        draw_arc(
            &painter,
            center,
            r_outer,
            start + rot * 0.25_f32,
            end + rot * 0.25_f32,
            Stroke::new(width, primary),
            32,
        );
    }

    // Mechanical micro-ribs on outer right collar
    for i in 0..14 {
        let a = -0.35_f32 + (i as f32 / 14.0_f32) * 0.65_f32 + rot * 0.25_f32;
        let p1 = polar(center, r_outer - 5.0_f32, a);
        let p2 = polar(center, r_outer + 3.0_f32, a);
        painter.line_segment([p1, p2], Stroke::new(1.2_f32, OLED_BLACK));
    }

    // 4 precision indicator dots along left outer collar
    for i in 0..4 {
        let a = PI - 0.22_f32 + (i as f32 * 0.085_f32) + rot * 0.25_f32;
        painter.circle_filled(polar(center, r_outer, a), 1.6_f32, OLED_BLACK);
    }

    // 2. 72-tick fine precision vernier scale
    let tick_dim = Color32::from_rgba_unmultiplied(glow_rgb.0, glow_rgb.1, glow_rgb.2, 130);
    for idx in 0..72 {
        let angle = (idx as f32 / 72.0_f32) * TAU - rot * 0.15_f32;
        let major = idx % 6 == 0;
        let inner = if major {
            r_ticks_outer - 10.0_f32
        } else {
            r_ticks_outer - 5.0_f32
        };
        let col = if major { primary } else { tick_dim };
        painter.line_segment(
            [polar(center, inner, angle), polar(center, r_ticks_outer, angle)],
            Stroke::new(if major { 1.4_f32 } else { 0.9_f32 }, col),
        );
    }

    // 3. Broad segmented translucent cyan wedge blocks (iconic J.A.R.V.I.S. middle band!)
    // Dynamically expands outward with live microphone / TTS acoustic RMS amplitude!
    let segments = 16usize;
    let gap = 0.055_f32;
    let step = TAU / segments as f32;
    let clamped_audio = audio_level.clamp(0.0_f32, 1.0_f32);
    let audio_boost = (clamped_audio * 95.0_f32) as u8;
    for i in 0..segments {
        // Leave subtle asymmetrical breaks like the movie HUD
        if i == 3 || i == 11 {
            continue;
        }
        let a0 = i as f32 * step + gap + rot * 0.45_f32;
        let a1 = (i + 1) as f32 * step - gap + rot * 0.45_f32;
        let harmonic = ((i as f32 * 1.7_f32 + elapsed_sec * 9.0_f32).sin() * 0.5_f32 + 0.5_f32)
            * clamped_audio
            * (size * 0.026_f32);
        let dyn_outer = r_band_outer + harmonic;
        let alpha = if i % 2 == 0 {
            58u8.saturating_add(audio_boost)
        } else {
            34u8.saturating_add((pulse * 28.0_f32) as u8).saturating_add(audio_boost / 2)
        };
        let fill = Color32::from_rgba_unmultiplied(glow_rgb.0, glow_rgb.1, glow_rgb.2, alpha);
        draw_annular_wedge(&painter, center, r_band_inner, dyn_outer, a0, a1, fill);
        draw_arc(
            &painter,
            center,
            dyn_outer,
            a0,
            a1,
            Stroke::new(1.2_f32 + clamped_audio * 1.1_f32, primary),
            10,
        );
    }

    // 4. Warm Amber/Gold inner technical bracket arc + 5 glowing telemetry dots (signature film accent!)
    let amber_glow = Color32::from_rgba_unmultiplied(0xFF, 0xB0, 0x20, 65);
    let amber_start = PI * 0.72_f32 - rot * 0.6_f32;
    let amber_end = PI * 1.24_f32 - rot * 0.6_f32;
    draw_arc(
        &painter,
        center,
        r_amber,
        amber_start,
        amber_end,
        Stroke::new(5.5_f32, amber_glow),
        24,
    );
    draw_arc(
        &painter,
        center,
        r_amber,
        amber_start,
        amber_end,
        Stroke::new(2.2_f32, secondary_amber),
        24,
    );
    // 5 small amber status nodes along upper inner arc
    for i in 0..5 {
        let a = -PI * 0.68_f32 + (i as f32 * 0.17_f32) - rot * 0.35_f32;
        let pos = polar(center, r_amber, a);
        painter.circle_filled(pos, 3.8_f32, amber_glow);
        painter.circle_filled(pos, 2.0_f32, secondary_amber);
    }

    // 5. Crisp ice-white inner core ring + inner fine scale
    let inner_glow = Color32::from_rgba_unmultiplied(glow_rgb.0, glow_rgb.1, glow_rgb.2, 55);
    painter.circle_stroke(center, r_inner_bright, Stroke::new(6.0_f32, inner_glow));
    painter.circle_stroke(center, r_inner_bright, Stroke::new(2.2_f32, CYAN_ICE));
    for idx in 0..36 {
        let a = (idx as f32 / 36.0_f32) * TAU + rot * 0.7_f32;
        painter.line_segment(
            [
                polar(center, r_inner_bright - 5.0_f32, a),
                polar(center, r_inner_bright - 1.5_f32, a),
            ],
            Stroke::new(0.8_f32, tick_dim),
        );
    }

    // 6. Centered bold wide-spaced J.A.R.V.I.S. typography + live status telemetry
    let title_size = (size * 0.056_f32).clamp(11.5_f32, 18.5_f32);
    painter.text(
        Pos2::new(center.x, center.y - 9.0_f32),
        egui::Align2::CENTER_CENTER,
        "J.A.R.V.I.S.",
        FontId::monospace(title_size),
        CYAN_ICE,
    );
    painter.text(
        Pos2::new(center.x, center.y + 13.0_f32),
        egui::Align2::CENTER_CENTER,
        state.as_label(),
        FontId::monospace((size * 0.036_f32).clamp(9.0_f32, 11.5_f32)),
        primary,
    );
    let net_label = match network_mode {
        NetworkMode::OfflineLocked => "AIR-GAP LOCKED",
        NetworkMode::OnlineExplicit => "ONLINE EXPLICIT",
    };
    painter.text(
        Pos2::new(center.x, center.y + 27.0_f32),
        egui::Align2::CENTER_CENTER,
        net_label,
        FontId::monospace((size * 0.030_f32).clamp(8.5_f32, 10.0_f32)),
        if network_mode == NetworkMode::OfflineLocked {
            SLATE_MUTED
        } else {
            AMBER_STARK
        },
    );
}

/// Draws an Iron-Man segmented horizontal telemetry meter (20 crisp cells on pure black).
pub fn draw_segmented_meter(
    ui: &mut egui::Ui,
    label: &str,
    value_text: &str,
    fraction: f32,
    accent: Color32,
) {
    let clamped = fraction.clamp(0.0_f32, 1.0_f32);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(label)
                .monospace()
                .size(10.5_f32)
                .color(SLATE_MUTED),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(value_text)
                    .monospace()
                    .size(10.5_f32)
                    .color(TEXT_HUD),
            );
        });
    });

    let desired = Vec2::new(ui.available_width(), 9.0_f32);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let cells = 24usize;
    let gap = 2.0_f32;
    let cell_w = ((rect.width() - gap * (cells as f32 - 1.0_f32)) / cells as f32).max(2.0_f32);
    let filled = (clamped * cells as f32).round() as usize;

    for i in 0..cells {
        let x0 = rect.min.x + i as f32 * (cell_w + gap);
        let cell_rect = Rect::from_min_size(Pos2::new(x0, rect.min.y), Vec2::new(cell_w, rect.height()));
        let col = if i < filled {
            if i >= cells - 4 {
                AMBER_STARK
            } else {
                accent
            }
        } else {
            Color32::from_rgb(0x07, 0x18, 0x22)
        };
        painter.rect_filled(cell_rect, 0.0_f32, col);
    }
}

/// Draws a pure-black rolling telemetry sparkline with 1px gridlines.
pub fn draw_sparkline(ui: &mut egui::Ui, samples: &[f32], accent: Color32, height: f32) {
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, 0.0_f32, OLED_BLACK);
    painter.rect_stroke(
        rect,
        0.0_f32,
        Stroke::new(1.0_f32, HAIRLINE_CYAN_DIM),
        egui::StrokeKind::Inside,
    );

    // Subtle 50% dashed-style reference line
    let mid_y = rect.center().y;
    painter.line_segment(
        [Pos2::new(rect.min.x, mid_y), Pos2::new(rect.max.x, mid_y)],
        Stroke::new(1.0_f32, Color32::from_rgb(0x07, 0x1A, 0x24)),
    );

    if samples.len() < 2 {
        return;
    }

    let step_x = rect.width() / (samples.len() - 1) as f32;
    let points: Vec<Pos2> = samples
        .iter()
        .enumerate()
        .map(|(i, val)| {
            let x = rect.min.x + i as f32 * step_x;
            let norm = val.clamp(0.0_f32, 100.0_f32) / 100.0_f32;
            let y = rect.max.y - 2.0_f32 - norm * (rect.height() - 4.0_f32);
            Pos2::new(x, y)
        })
        .collect();
    painter.add(Shape::line(points, Stroke::new(1.4_f32, accent)));
}

fn polar(center: Pos2, radius: f32, angle: f32) -> Pos2 {
    Pos2::new(center.x + angle.cos() * radius, center.y + angle.sin() * radius)
}

fn draw_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    start_rad: f32,
    end_rad: f32,
    stroke: Stroke,
    steps: usize,
) {
    let mut points = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let angle = start_rad + (end_rad - start_rad) * t;
        points.push(polar(center, radius, angle));
    }
    painter.add(Shape::line(points, stroke));
}

fn draw_annular_wedge(
    painter: &egui::Painter,
    center: Pos2,
    r_inner: f32,
    r_outer: f32,
    start_rad: f32,
    end_rad: f32,
    fill: Color32,
) {
    let steps = 8usize;
    let mut pts = Vec::with_capacity((steps + 1) * 2);
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let a = start_rad + (end_rad - start_rad) * t;
        pts.push(polar(center, r_outer, a));
    }
    for i in (0..=steps).rev() {
        let t = i as f32 / steps as f32;
        let a = start_rad + (end_rad - start_rad) * t;
        pts.push(polar(center, r_inner, a));
    }
    painter.add(Shape::convex_polygon(pts, fill, Stroke::NONE));
}
