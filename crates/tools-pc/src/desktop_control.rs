//! Zero-Trust Desktop Automation, Browser Launch, Mouse/Keyboard Control, and Screen Vision.
//!
//! Security invariants:
//! - Every action is strictly typed (no shell interpolation, no arbitrary binaries).
//! - Browser URLs strictly validate `http://` or `https://` schemes (rejecting `file://`, `javascript:`).
//! - App launches are restricted to an explicit allowlist of common desktop utilities.
//! - Must ONLY be executed by `jarvis-daemon` AFTER operator HUD Approval!

use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use enigo::{Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use image::ImageFormat;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ToolError;

/// Strictly typed laptop control actions requiring explicit HUD Approval before execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DesktopAction {
    OpenBrowser {
        url: String,
    },
    OpenWindowsSettings {
        uri: String,
    },
    LaunchApp {
        app_id: String,
    },
    MouseMove {
        x: i32,
        y: i32,
    },
    MouseMoveRelative {
        dx: i32,
        dy: i32,
    },
    MouseClick {
        x: Option<i32>,
        y: Option<i32>,
        right_button: bool,
        double_click: bool,
    },
    TypeText {
        text: String,
    },
    KeyCombo {
        combo: String,
    },
    CaptureScreen,
}

impl DesktopAction {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::OpenBrowser { url } => format!("OPEN BROWSER: {url}"),
            Self::OpenWindowsSettings { uri } => format!("OPEN WINDOWS SETTINGS: {uri}"),
            Self::LaunchApp { app_id } => format!("LAUNCH ALLOWLISTED APP: {app_id}"),
            Self::MouseMove { x, y } => format!("MOUSE MOVE -> ({x}, {y})"),
            Self::MouseMoveRelative { dx, dy } => format!("MOUSE MOVE RELATIVE -> ({dx:+}, {dy:+})"),
            Self::MouseClick {
                x,
                y,
                right_button,
                double_click,
            } => {
                let btn = if *right_button { "RIGHT" } else { "LEFT" };
                let kind = if *double_click { "DOUBLE-CLICK" } else { "CLICK" };
                match (x, y) {
                    (Some(px), Some(py)) => format!("MOUSE {btn} {kind} at ({px}, {py})"),
                    _ => format!("MOUSE {btn} {kind} at current cursor"),
                }
            }
            Self::TypeText { text } => {
                let preview: String = text.chars().take(60).collect();
                format!("KEYBOARD TYPE: \"{preview}\"")
            }
            Self::KeyCombo { combo } => format!("KEYBOARD SHORTCUT: {combo}"),
            Self::CaptureScreen => {
                "SCREEN VISION CAPTURE (primary monitor -> resized PNG for vision AI)".to_owned()
            }
        }
    }
}

/// Strictly validates a Windows Settings URI (`ms-settings:...`) against a static allowlist.
pub fn validate_windows_settings_uri(raw: &str) -> Result<&'static str, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ms-settings:" | "settings" | "einstellungen" => Ok("ms-settings:"),
        "ms-settings:windowsupdate" | "windowsupdate" | "update" | "updates" => {
            Ok("ms-settings:windowsupdate")
        }
        "ms-settings:network-wifi" | "wifi" | "wlan" | "network" => Ok("ms-settings:network-wifi"),
        "ms-settings:bluetooth" | "bluetooth" => Ok("ms-settings:bluetooth"),
        "ms-settings:display" | "display" | "bildschirm" | "anzeige" => Ok("ms-settings:display"),
        "ms-settings:sound" | "sound" | "audio" => Ok("ms-settings:sound"),
        "ms-settings:appsfeatures" | "apps" => Ok("ms-settings:appsfeatures"),
        "ms-settings:powersleep" | "power" | "akku" | "energie" => Ok("ms-settings:powersleep"),
        "ms-settings:privacy" | "privacy" | "datenschutz" => Ok("ms-settings:privacy"),
        "ms-settings:about" | "about" | "system" => Ok("ms-settings:about"),
        other => Err(ToolError::ArgumentNotAllowed {
            binary: "open_windows_settings".to_owned(),
            arg: other.to_owned(),
        }),
    }
}

/// Returns the primary display dimensions `(width, height)` in pixels (fallback `1920x1080`).
#[must_use]
pub fn primary_screen_size() -> (i32, i32) {
    if let Ok(monitors) = xcap::Monitor::all()
        && let Some(primary) = monitors
            .iter()
            .find(|m| m.is_primary().unwrap_or(false))
            .or_else(|| monitors.first())
        && let (Ok(w), Ok(h)) = (primary.width(), primary.height())
    {
        return (w as i32, h as i32);
    }
    (1920, 1080)
}

/// Validates that a URL is strictly `http://` or `https://` before opening the browser.
pub fn validate_browser_url(raw: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if trimmed.contains('.') && !trimmed.contains(' ') && !trimmed.contains(':') {
        format!("https://{trimmed}")
    } else {
        trimmed.to_owned()
    };

    let parsed = Url::parse(&candidate)
        .map_err(|e| ToolError::ArgumentNotAllowed {
            binary: "open_browser".to_owned(),
            arg: format!("invalid URL ({e})"),
        })?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ToolError::ArgumentNotAllowed {
            binary: "open_browser".to_owned(),
            arg: format!("forbidden URL scheme '{}'", parsed.scheme()),
        });
    }
    Ok(parsed.to_string())
}

/// Resolves an allowlisted desktop application identifier to a safe Windows executable name.
pub fn resolve_allowlisted_app(app_id: &str) -> Result<&'static str, ToolError> {
    match app_id.trim().to_ascii_lowercase().as_str() {
        "notepad" | "editor" => Ok("notepad.exe"),
        "calc" | "calculator" | "rechner" => Ok("calc.exe"),
        "explorer" | "dateien" | "files" => Ok("explorer.exe"),
        "code" | "vscode" => Ok("code"),
        "terminal" | "wt" => Ok("wt.exe"),
        "chrome" => Ok("chrome.exe"),
        "edge" | "msedge" => Ok("msedge.exe"),
        "taskmgr" | "taskmanager" => Ok("taskmgr.exe"),
        "mspaint" | "paint" => Ok("mspaint.exe"),
        other => Err(ToolError::BinaryNotAllowed(other.to_owned())),
    }
}

/// Captures the primary display, resizes cleanly to max 1024 px width, saves preview PNG,
/// and returns `(saved_path_string, base64_png)` for multimodal Vision inference.
pub fn capture_primary_screen(preview_path: &Path) -> Result<(String, String), ToolError> {
    let monitors = xcap::Monitor::all()
        .map_err(|e| ToolError::Io(std::io::Error::other(format!("monitor enum failed: {e}"))))?;
    let primary = monitors
        .into_iter()
        .find(|m| m.is_primary().unwrap_or(false))
        .or_else(|| xcap::Monitor::all().ok().and_then(|v| v.into_iter().next()))
        .ok_or_else(|| ToolError::Io(std::io::Error::other("no display monitor detected")))?;

    let captured = primary
        .capture_image()
        .map_err(|e| ToolError::Io(std::io::Error::other(format!("screen capture failed: {e}"))))?;

    let dyn_img = image::DynamicImage::ImageRgba8(captured);
    let resized = if dyn_img.width() > 1024 {
        dyn_img.resize(1024, 1024, image::imageops::FilterType::Triangle)
    } else {
        dyn_img
    };

    let mut png_bytes = Vec::new();
    resized
        .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .map_err(|e| ToolError::Io(std::io::Error::other(format!("PNG encode failed: {e}"))))?;

    if let Some(parent) = preview_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(preview_path, &png_bytes)?;

    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    Ok((preview_path.display().to_string(), b64))
}

/// Executes an operator-approved `DesktopAction` safely using native Windows APIs (`enigo` / `webbrowser`).
pub fn execute_approved_desktop_action(
    action: &DesktopAction,
    screen_preview_path: &Path,
) -> Result<(String, Option<String>), ToolError> {
    match action {
        DesktopAction::OpenBrowser { url } => {
            let safe_url = validate_browser_url(url)?;
            webbrowser::open(&safe_url)
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("browser launch failed: {e}"))))?;
            Ok((format!("Opened in default browser: {safe_url}"), None))
        }
        DesktopAction::OpenWindowsSettings { uri } => {
            let safe_uri = validate_windows_settings_uri(uri)?;
            Command::new("explorer.exe").arg(safe_uri).spawn()?;
            Ok((format!("Opened Windows Settings: {safe_uri}"), None))
        }
        DesktopAction::LaunchApp { app_id } => {
            let exe = resolve_allowlisted_app(app_id)?;
            Command::new(exe).spawn()?;
            Ok((format!("Launched allowlisted application: {exe}"), None))
        }
        DesktopAction::MouseMove { x, y } => {
            let mut enigo = Enigo::new(&Settings::default())
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("enigo init: {e}"))))?;
            enigo
                .move_mouse(*x, *y, Coordinate::Abs)
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("mouse move: {e}"))))?;
            Ok((format!("Cursor moved to ({x}, {y})"), None))
        }
        DesktopAction::MouseMoveRelative { dx, dy } => {
            let mut enigo = Enigo::new(&Settings::default())
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("enigo init: {e}"))))?;
            enigo
                .move_mouse(*dx, *dy, Coordinate::Rel)
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("mouse move rel: {e}"))))?;
            Ok((format!("Cursor moved relative ({dx:+}, {dy:+})"), None))
        }
        DesktopAction::MouseClick {
            x,
            y,
            right_button,
            double_click,
        } => {
            let mut enigo = Enigo::new(&Settings::default())
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("enigo init: {e}"))))?;
            if let (Some(px), Some(py)) = (x, y) {
                enigo
                    .move_mouse(*px, *py, Coordinate::Abs)
                    .map_err(|e| ToolError::Io(std::io::Error::other(format!("mouse move: {e}"))))?;
            }
            let button = if *right_button {
                Button::Right
            } else {
                Button::Left
            };
            enigo
                .button(button, Direction::Click)
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("mouse click: {e}"))))?;
            if *double_click {
                enigo
                    .button(button, Direction::Click)
                    .map_err(|e| ToolError::Io(std::io::Error::other(format!("double click: {e}"))))?;
            }
            Ok((action.describe(), None))
        }
        DesktopAction::TypeText { text } => {
            let mut enigo = Enigo::new(&Settings::default())
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("enigo init: {e}"))))?;
            enigo
                .text(text)
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("type text: {e}"))))?;
            Ok((format!("Typed {} characters", text.chars().count()), None))
        }
        DesktopAction::KeyCombo { combo } => {
            execute_key_combo(combo)?;
            Ok((format!("Dispatched key combo: {combo}"), None))
        }
        DesktopAction::CaptureScreen => {
            let (saved, b64) = capture_primary_screen(screen_preview_path)?;
            Ok((format!("Captured primary screen -> {saved}"), Some(b64)))
        }
    }
}

fn execute_key_combo(combo: &str) -> Result<(), ToolError> {
    let mut enigo = Enigo::new(&Settings::default())
        .map_err(|e| ToolError::Io(std::io::Error::other(format!("enigo init: {e}"))))?;
    let lower = combo.trim().to_ascii_lowercase();
    let click = |e: &mut Enigo, k: Key| {
        e.key(k, Direction::Click)
            .map_err(|err| ToolError::Io(std::io::Error::other(format!("key error: {err}"))))
    };

    match lower.as_str() {
        "enter" | "return" => click(&mut enigo, Key::Return),
        "escape" | "esc" => click(&mut enigo, Key::Escape),
        "tab" => click(&mut enigo, Key::Tab),
        "win" | "meta" => click(&mut enigo, Key::Meta),
        "media_play" | "play_pause" => click(&mut enigo, Key::MediaPlayPause),
        "media_next" => click(&mut enigo, Key::MediaNextTrack),
        "media_prev" => click(&mut enigo, Key::MediaPrevTrack),
        "vol_up" => click(&mut enigo, Key::VolumeUp),
        "vol_down" => click(&mut enigo, Key::VolumeDown),
        "vol_mute" | "mute" => click(&mut enigo, Key::VolumeMute),
        "alt+tab" => {
            let _ = enigo.key(Key::Alt, Direction::Press);
            let _ = enigo.key(Key::Tab, Direction::Click);
            let _ = enigo.key(Key::Alt, Direction::Release);
            Ok(())
        }
        "ctrl+c" | "ctrl+v" | "ctrl+a" | "ctrl+s" | "ctrl+w" | "ctrl+t" => {
            if let Some(ch) = lower.chars().last() {
                let _ = enigo.key(Key::Control, Direction::Press);
                let _ = enigo.key(Key::Unicode(ch), Direction::Click);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            Ok(())
        }
        _ => Err(ToolError::ArgumentNotAllowed {
            binary: "key_combo".to_owned(),
            arg: combo.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_url_validator_blocks_file_and_javascript_schemes() {
        assert!(validate_browser_url("https://www.openstreetmap.org").is_ok());
        assert!(validate_browser_url("youtube.com").is_ok());
        assert!(validate_browser_url("file:///C:/Windows/System32/cmd.exe").is_err());
        assert!(validate_browser_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn app_allowlist_blocks_unknown_executables() {
        assert_eq!(resolve_allowlisted_app("notepad").ok(), Some("notepad.exe"));
        assert_eq!(resolve_allowlisted_app("rechner").ok(), Some("calc.exe"));
        assert!(resolve_allowlisted_app("powershell.exe").is_err());
    }
}
