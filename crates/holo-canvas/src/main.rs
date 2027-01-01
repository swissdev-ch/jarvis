#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Isolated, Zero-Trust OLED Live-Coding Holo-Canvas Window (`tao` + `wry` WebView2).
//!
//! Spawned as a completely separate unprivileged OS process by `jarvis-hud-ui.exe` so:
//! 1. J.A.R.V.I.S. can live-code ANY animated 2D/3D Canvas, SVG, WebGL, simulation,
//!    interactive chart, schematic, or map in pure `#000000` Iron-Man OLED aesthetic.
//! 2. Multiple concurrent Holo-Windows can stay open side by side (workshop multi-display).
//! 3. Zero-Trust process isolation: strict CSP (`default-src 'none'; connect-src 'none'`),
//!    blocked external navigation, blocked popups, zero filesystem or daemon IPC access.
//! 4. Live hot-reload: watches the assigned HTML file for iterative refinements by J.A.R.V.I.S.

mod sandbox;

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sandbox::{SandboxNetworkPolicy, wrap_in_stark_sandbox_shell};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon, Theme, WindowBuilder};
use wry::http::{Response, StatusCode, header};
use wry::{WebContext, WebViewBuilder};

const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/jarvis.png");

#[derive(Debug, Clone)]
enum CanvasEvent {
    ReloadFromDisk,
    ToggleAlwaysOnTop,
}

struct LaunchConfig {
    html_file: PathBuf,
    title: String,
    width: u32,
    height: u32,
    policy: SandboxNetworkPolicy,
}

fn parse_args() -> Option<LaunchConfig> {
    let mut args = std::env::args().skip(1);
    let mut html_file: Option<PathBuf> = None;
    let mut title = "J.A.R.V.I.S. // LIVE PROJECTION".to_owned();
    let mut width: u32 = 1040;
    let mut height: u32 = 720;
    let mut policy = SandboxNetworkPolicy::AirGapPixelOnly;

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--file" => {
                if let Some(val) = args.next() {
                    html_file = Some(PathBuf::from(val));
                }
            }
            "--title" => {
                if let Some(val) = args.next() {
                    title = val;
                }
            }
            "--width" => {
                if let Some(val) = args.next()
                    && let Ok(parsed) = val.parse::<u32>()
                {
                    width = parsed.clamp(420, 3840);
                }
            }
            "--height" => {
                if let Some(val) = args.next()
                    && let Ok(parsed) = val.parse::<u32>()
                {
                    height = parsed.clamp(320, 2160);
                }
            }
            "--allow-osm-tiles" => {
                policy = SandboxNetworkPolicy::OsmTilesOnly;
            }
            _ => {}
        }
    }

    html_file.map(|file| LaunchConfig {
        html_file: file,
        title,
        width,
        height,
        policy,
    })
}

fn load_window_icon() -> Option<Icon> {
    let img = image::load_from_memory(EMBEDDED_LOGO_PNG).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Icon::from_rgba(img.into_raw(), w, h).ok()
}

fn webview_sandbox_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("jarvis").join("webview_sandbox");
        let _ = std::fs::create_dir_all(&dir);
        return dir;
    }
    let dir = std::env::temp_dir().join("jarvis_webview_sandbox");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn tile_cache_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("jarvis").join("tile_cache");
        let _ = std::fs::create_dir_all(&dir);
        return dir;
    }
    let dir = std::env::temp_dir().join("jarvis_tile_cache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Strictly validates `/z/x/y.png` integer coordinates, serves from local disk cache if present,
/// or fetches dark OLED map tiles via Rust (`CartoDB Dark Matter` -> `OpenStreetMap` fallback)
/// with a compliant `User-Agent`, eliminating WebView2 `about:blank` 403 Referer blocks!
fn fetch_or_load_map_tile(
    client: &reqwest::blocking::Client,
    cache_dir: &Path,
    raw_path: &str,
) -> Response<Cow<'static, [u8]>> {
    let trimmed = raw_path.trim_start_matches('/').trim_end_matches(".png");
    let mut parts = trimmed.split('/');
    let (Some(zs), Some(xs), Some(ys), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return empty_status(StatusCode::BAD_REQUEST);
    };
    let (Ok(z), Ok(x), Ok(y)) = (zs.parse::<u8>(), xs.parse::<u32>(), ys.parse::<u32>()) else {
        return empty_status(StatusCode::BAD_REQUEST);
    };
    if z > 18 {
        return empty_status(StatusCode::BAD_REQUEST);
    }

    let cached_file = cache_dir.join(format!("dark_z{z}_x{x}_y{y}.png"));
    if let Ok(bytes) = std::fs::read(&cached_file)
        && !bytes.is_empty()
    {
        return png_response(bytes);
    }

    // Try CartoDB Dark Matter first (native OLED black + crisp cyan-tintable streets, never 403s!),
    // then fall back to OpenStreetMap with compliant User-Agent.
    let urls = [
        format!("https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png"),
        format!("https://b.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png"),
        format!("https://tile.openstreetmap.org/{z}/{x}/{y}.png"),
    ];
    for url in urls {
        if let Ok(resp) = client.get(&url).send()
            && resp.status().is_success()
            && let Ok(bytes) = resp.bytes()
            && !bytes.is_empty()
        {
            let vec_bytes = bytes.to_vec();
            let _ = std::fs::write(&cached_file, &vec_bytes);
            return png_response(vec_bytes);
        }
    }

    empty_status(StatusCode::BAD_GATEWAY)
}

fn png_response(bytes: Vec<u8>) -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .body(Cow::Owned(bytes))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(&[] as &[u8])))
}

fn empty_status(status: StatusCode) -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(status)
        .body(Cow::Borrowed(&[] as &[u8]))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(&[] as &[u8])))
}

fn load_wrapped_html(path: &Path, title: &str, policy: SandboxNetworkPolicy) -> String {
    let raw = std::fs::read_to_string(path).unwrap_or_else(|err| {
        format!(
            "<div style='padding:24px;color:#FFB020'>Unable to read projection payload: {err}</div>"
        )
    });
    wrap_in_stark_sandbox_shell(&raw, title, policy)
}

fn main() {
    let Some(cfg) = parse_args() else {
        eprintln!(
            "Usage: jarvis-holo-canvas --file <path.html> [--title <title>] [--width 1040] [--height 720] [--allow-osm-tiles]"
        );
        return;
    };

    let event_loop = EventLoopBuilder::<CanvasEvent>::with_user_event().build();
    let proxy_ipc = event_loop.create_proxy();
    let proxy_watch = event_loop.create_proxy();

    let mut wb = WindowBuilder::new()
        .with_title(&cfg.title)
        .with_inner_size(LogicalSize::new(f64::from(cfg.width), f64::from(cfg.height)))
        .with_min_inner_size(LogicalSize::new(420.0_f64, 320.0_f64))
        .with_theme(Some(Theme::Dark));

    if let Some(icon) = load_window_icon() {
        wb = wb.with_window_icon(Some(icon));
    }

    let Ok(window) = wb.build(&event_loop) else {
        eprintln!("Failed to construct OLED Holo-Canvas OS window.");
        return;
    };

    let initial_html = load_wrapped_html(&cfg.html_file, &cfg.title, cfg.policy);
    let mut web_context = WebContext::new(Some(webview_sandbox_dir()));

    let mut builder = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_background_color((0, 0, 0, 255))
        .with_devtools(false)
        .with_navigation_handler(|uri| uri == "about:blank" || uri.starts_with("data:"))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_ipc_handler(move |req| match req.body().as_str() {
            "reload" => {
                let _ = proxy_ipc.send_event(CanvasEvent::ReloadFromDisk);
            }
            "toggle_top" => {
                let _ = proxy_ipc.send_event(CanvasEvent::ToggleAlwaysOnTop);
            }
            _ => {}
        });

    // Only register the strictly validated Rust map-tile proxy when `--allow-osm-tiles` was passed!
    if cfg.policy == SandboxNetworkPolicy::OsmTilesOnly
        && let Ok(tile_client) = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("JARVIS-LocalHUD/0.4 (https://github.com/swissdev-ch/jarvis)")
            .build()
    {
        let cache = tile_cache_dir();
        builder = builder.with_asynchronous_custom_protocol(
            "jarvistile".to_owned(),
            move |_webview_id, request, responder| {
                let client = tile_client.clone();
                let cache_dir = cache.clone();
                let path = request.uri().path().to_owned();
                std::thread::spawn(move || {
                    let resp = fetch_or_load_map_tile(&client, &cache_dir, &path);
                    responder.respond(resp);
                });
            },
        );
    }

    let webview_res = builder.with_html(initial_html).build(&window);

    let Ok(webview) = webview_res else {
        eprintln!("Failed to initialize WebView2 Holo-Canvas sandbox.");
        return;
    };

    // Lightweight live-reload file watcher for iterative AI refinements in-place!
    let watch_path = cfg.html_file.clone();
    std::thread::spawn(move || {
        let mut last_mod: Option<SystemTime> = std::fs::metadata(&watch_path)
            .and_then(|m| m.modified())
            .ok();
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let current_mod = std::fs::metadata(&watch_path)
                .and_then(|m| m.modified())
                .ok();
            if current_mod != last_mod && current_mod.is_some() {
                last_mod = current_mod;
                if proxy_watch.send_event(CanvasEvent::ReloadFromDisk).is_err() {
                    break;
                }
            }
        }
    });

    let mut always_on_top = false;
    let html_file = cfg.html_file;
    let title = cfg.title;
    let policy = cfg.policy;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(CanvasEvent::ReloadFromDisk) => {
                let updated = load_wrapped_html(&html_file, &title, policy);
                let _ = webview.load_html(&updated);
            }
            Event::UserEvent(CanvasEvent::ToggleAlwaysOnTop) => {
                always_on_top = !always_on_top;
                window.set_always_on_top(always_on_top);
            }
            _ => {}
        }
    });
}
