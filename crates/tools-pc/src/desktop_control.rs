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
use std::time::Duration;

use base64::Engine as _;
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use image::ImageFormat;
use jarvis_security::SecretRedactor;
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
    /// Operator-authorized Windows PowerShell command (ALWAYS requires HUD Approval;
    /// destructive commands escalate to `RiskClass::Destructive` + Double-Confirm).
    RunPowerShell {
        command: String,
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
    MouseScroll {
        delta: i32,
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
            Self::RunPowerShell { command } => {
                let single_line = command.replace(['\r', '\n'], " ");
                let preview: String = single_line.chars().take(120).collect();
                format!("POWERSHELL: {preview}")
            }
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
            Self::MouseScroll { delta } => format!("MOUSE SCROLL (delta={delta:+})"),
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

/// Detects potentially destructive PowerShell operations so policy ALWAYS enforces
/// `RiskClass::Destructive` + Double-Confirm in the HUD before execution.
#[must_use]
pub fn is_destructive_powershell(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let markers = [
        "remove-item",
        "rm ",
        "del ",
        "erase ",
        "rmdir",
        "format-",
        "clear-disk",
        "diskpart",
        "bcdedit",
        "stop-computer",
        "restart-computer",
        "shutdown",
        "reg delete",
        "remove-itemproperty",
        "stop-process",
        "taskkill",
        "cipher /w",
        "takeown",
        "icacls",
        "net user",
        "set-executionpolicy",
    ];
    markers.iter().any(|m| lower.contains(m))
}

/// Executes an operator-approved PowerShell command with a hard 30 s timeout, `kill_on_drop`,
/// and automatic secret redaction on captured output so J.A.R.V.I.S. can inspect real results.
pub async fn execute_approved_powershell(command: &str) -> Result<String, ToolError> {
    let mut cmd = tokio::process::Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        command,
    ])
    .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .map_err(|_| ToolError::TimedOut(30))??;

    let stdout_raw = String::from_utf8_lossy(&output.stdout);
    let stderr_raw = String::from_utf8_lossy(&output.stderr);
    let stdout = SecretRedactor::redact(&stdout_raw);
    let stderr = SecretRedactor::redact(&stderr_raw);

    let mut combined = String::new();
    combined.push_str(&format!(
        "EXIT CODE: {}\n",
        output
            .status
            .code()
            .map_or_else(|| "terminated".to_owned(), |c| c.to_string())
    ));
    if !stdout.trim().is_empty() {
        combined.push_str("STDOUT:\n");
        combined.push_str(stdout.trim());
        combined.push('\n');
    }
    if !stderr.trim().is_empty() {
        combined.push_str("STDERR:\n");
        combined.push_str(stderr.trim());
        combined.push('\n');
    }
    if stdout.trim().is_empty() && stderr.trim().is_empty() {
        combined.push_str("(no output)\n");
    }

    // Bound output cleanly to 3800 chars so LLM context & HUD stay crisp
    if combined.len() > 3800 {
        let mut cut = 3800;
        while cut > 0 && !combined.is_char_boundary(cut) {
            cut -= 1;
        }
        combined.truncate(cut);
        combined.push_str("\n...[output truncated]");
    }
    Ok(combined)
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
        DesktopAction::RunPowerShell { .. } => Err(ToolError::ArgumentNotAllowed {
            binary: "powershell".to_owned(),
            arg: "RunPowerShell must be executed via async execute_approved_powershell".to_owned(),
        }),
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
        DesktopAction::MouseScroll { delta } => {
            let mut enigo = Enigo::new(&Settings::default())
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("enigo init: {e}"))))?;
            enigo
                .scroll(*delta, Axis::Vertical)
                .map_err(|e| ToolError::Io(std::io::Error::other(format!("mouse scroll: {e}"))))?;
            Ok((format!("Scrolled mouse wheel by {delta:+}"), None))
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
        "backspace" => click(&mut enigo, Key::Backspace),
        "space" => click(&mut enigo, Key::Space),
        "up" => click(&mut enigo, Key::UpArrow),
        "down" => click(&mut enigo, Key::DownArrow),
        "left" => click(&mut enigo, Key::LeftArrow),
        "right" => click(&mut enigo, Key::RightArrow),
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
        "alt+f4" => {
            let _ = enigo.key(Key::Alt, Direction::Press);
            let _ = enigo.key(Key::F4, Direction::Click);
            let _ = enigo.key(Key::Alt, Direction::Release);
            Ok(())
        }
        "win+i" | "win+r" | "win+d" | "win+e" => {
            if let Some(ch) = lower.chars().last() {
                let _ = enigo.key(Key::Meta, Direction::Press);
                let _ = enigo.key(Key::Unicode(ch), Direction::Click);
                let _ = enigo.key(Key::Meta, Direction::Release);
            }
            Ok(())
        }
        "ctrl+c" | "ctrl+v" | "ctrl+a" | "ctrl+s" | "ctrl+w" | "ctrl+t" | "ctrl+l" | "ctrl+f" => {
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

    #[test]
    fn destructive_powershell_classifier_flags_high_risk_commands() {
        assert!(is_destructive_powershell("Remove-Item -Recurse C:\\Temp\\foo"));
        assert!(is_destructive_powershell("Stop-Process -Name notepad -Force"));
        assert!(!is_destructive_powershell("Get-Process | Select-Object -First 5 Name"));
    }
}
