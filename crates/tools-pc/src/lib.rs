//! Strongly sandboxed PC tools:
//! - Strict binary & subcommand allowlist (permanently forbids all interactive shells)
//! - Clean subprocess runner (`env_clear` + minimal safe OS vars + timeout + `kill_on_drop`)
//! - Safe filesystem read (bounded + automatic taint source) & unified diff preview + atomic write
//! - Zero-Trust desktop automation (`desktop_control`: browser, allowlisted apps, mouse/keyboard, screen vision)
//! - Read-only local hardware telemetry collector

pub mod desktop_control;

pub use desktop_control::{
    DesktopAction, execute_approved_desktop_action, execute_approved_powershell,
    is_destructive_powershell, primary_screen_size, resolve_allowlisted_app, validate_browser_url,
    validate_windows_settings_uri,
};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use jarvis_core::{AssistantState, NetworkMode, RiskClass, TaintSource, TelemetrySnapshot};
use jarvis_security::{PathGuard, SecretRedactor, SecurityError};
use serde::{Deserialize, Serialize};
use sysinfo::System;
use thiserror::Error;
use tokio::process::Command;

const MAX_READ_BYTES: usize = 256 * 1024;
const MAX_OUTPUT_CHARS: usize = 4096;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("shell binary '{0}' is permanently forbidden by Zero-Trust policy")]
    ShellForbidden(String),
    #[error("binary '{0}' is not in the configured command allowlist")]
    BinaryNotAllowed(String),
    #[error("argument '{arg}' is not permitted for binary '{binary}'")]
    ArgumentNotAllowed { binary: String, arg: String },
    #[error("network-capable command '{0}' blocked while OfflineLocked")]
    OfflineBlocked(String),
    #[error("security guard rejected path: {0}")]
    Security(#[from] SecurityError),
    #[error("file exceeds read safety limit of {MAX_READ_BYTES} bytes")]
    FileTooLarge,
    #[error("process execution timed out after {0}s")]
    TimedOut(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub risk: RiskClass,
    pub requires_network: bool,
}

#[derive(Debug, Clone)]
pub struct AllowedCommandRule {
    pub binary_name: String,
    pub allowed_first_args: HashSet<String>,
    pub requires_network: bool,
}

/// Validates direct `Command` executions without ever spawning a shell.
#[derive(Debug, Clone)]
pub struct CommandAllowlist {
    rules: HashMap<String, AllowedCommandRule>,
}

impl CommandAllowlist {
    const FORBIDDEN_SHELLS: &'static [&'static str] = &[
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "bash",
        "bash.exe",
        "sh",
        "wsl",
        "wsl.exe",
    ];

    #[must_use]
    pub fn default_dev_readonly() -> Self {
        let mut rules = HashMap::new();
        rules.insert(
            "cargo".to_owned(),
            AllowedCommandRule {
                binary_name: "cargo".to_owned(),
                allowed_first_args: ["check", "test", "clippy", "--version"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                requires_network: false,
            },
        );
        rules.insert(
            "git".to_owned(),
            AllowedCommandRule {
                binary_name: "git".to_owned(),
                allowed_first_args: ["status", "diff", "log", "branch", "--version"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                requires_network: false,
            },
        );
        rules.insert(
            "rustc".to_owned(),
            AllowedCommandRule {
                binary_name: "rustc".to_owned(),
                allowed_first_args: ["--version"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                requires_network: false,
            },
        );
        Self { rules }
    }

    pub fn validate(
        &self,
        binary: &str,
        args: &[String],
        network_mode: NetworkMode,
    ) -> Result<(), ToolError> {
        let lower = binary.to_ascii_lowercase();
        if Self::FORBIDDEN_SHELLS.contains(&lower.as_str()) {
            return Err(ToolError::ShellForbidden(binary.to_owned()));
        }

        let rule = self
            .rules
            .get(&lower)
            .ok_or_else(|| ToolError::BinaryNotAllowed(binary.to_owned()))?;

        if rule.requires_network && network_mode == NetworkMode::OfflineLocked {
            return Err(ToolError::OfflineBlocked(binary.to_owned()));
        }

        if let Some(first_arg) = args.first() {
            if !rule.allowed_first_args.contains(first_arg) {
                return Err(ToolError::ArgumentNotAllowed {
                    binary: binary.to_owned(),
                    arg: first_arg.clone(),
                });
            }
        } else {
            return Err(ToolError::ArgumentNotAllowed {
                binary: binary.to_owned(),
                arg: "<empty>".to_owned(),
            });
        }

        Ok(())
    }
}

/// Specification passed to `SafeProcessRunner`.
#[derive(Debug, Clone)]
pub struct SafeProcessSpec {
    pub binary: String,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub timeout: Duration,
    pub clear_env: bool,
}

#[derive(Debug, Clone)]
pub struct ProcessExecutionResult {
    pub exit_code: Option<i32>,
    pub stdout_redacted: String,
    pub stderr_redacted: String,
}

/// Executes allowlisted direct binaries with cleaned env, verified cwd, hard timeout,
/// `kill_on_drop(true)`, and redacted bounded output.
pub struct SafeProcessRunner;

impl SafeProcessRunner {
    pub async fn run(
        spec: &SafeProcessSpec,
        allowlist: &CommandAllowlist,
        path_guard: &PathGuard,
        network_mode: NetworkMode,
    ) -> Result<ProcessExecutionResult, ToolError> {
        allowlist.validate(&spec.binary, &spec.args, network_mode)?;
        let safe_cwd = path_guard.validate(&spec.working_dir)?;

        let mut cmd = Command::new(&spec.binary);
        cmd.args(&spec.args)
            .current_dir(safe_cwd)
            .kill_on_drop(true);

        if spec.clear_env {
            cmd.env_clear();
            for key in ["PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE"] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
        }

        let output = tokio::time::timeout(spec.timeout, cmd.output())
            .await
            .map_err(|_| ToolError::TimedOut(spec.timeout.as_secs()))??;

        let stdout_raw = String::from_utf8_lossy(&output.stdout);
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        let stdout_clean = truncate_chars(&SecretRedactor::redact(&stdout_raw), MAX_OUTPUT_CHARS);
        let stderr_clean = truncate_chars(&SecretRedactor::redact(&stderr_raw), MAX_OUTPUT_CHARS);

        Ok(ProcessExecutionResult {
            exit_code: output.status.code(),
            stdout_redacted: stdout_clean,
            stderr_redacted: stderr_clean,
        })
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}\n...[TRUNCATED]")
    }
}

/// Safe filesystem helpers with `PathGuard` validation, taint tagging, and unified diff previews.
pub struct SafeFileTools;

impl SafeFileTools {
    /// Reads a bounded file inside the allowlist and returns both content and its taint tag.
    pub fn read_file_checked(
        guard: &PathGuard,
        path: &Path,
    ) -> Result<(String, TaintSource), ToolError> {
        let resolved = guard.validate(path)?;
        let meta = std::fs::metadata(&resolved)?;
        if usize::try_from(meta.len()).unwrap_or(usize::MAX) > MAX_READ_BYTES {
            return Err(ToolError::FileTooLarge);
        }
        let content = std::fs::read_to_string(&resolved)?;
        let taint = TaintSource::FileContent {
            path_label: resolved.display().to_string(),
        };
        Ok((content, taint))
    }

    /// Computes a human-readable unified diff preview without modifying the target file.
    pub fn preview_write_diff(
        guard: &PathGuard,
        path: &Path,
        new_content: &str,
    ) -> Result<String, ToolError> {
        let resolved = guard.validate(path)?;
        let old_content = if resolved.exists() {
            std::fs::read_to_string(&resolved)?
        } else {
            String::new()
        };
        Ok(render_line_diff(
            &resolved.display().to_string(),
            &old_content,
            new_content,
        ))
    }

    /// Writes `new_content` atomically ONLY after explicit operator HUD approval.
    pub fn apply_write_checked(
        guard: &PathGuard,
        path: &Path,
        new_content: &str,
    ) -> Result<PathBuf, ToolError> {
        let resolved = guard.validate(path)?;
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = resolved.with_extension("jarvis.tmp");
        std::fs::write(&tmp, new_content)?;
        if resolved.exists() {
            let _ = std::fs::remove_file(&resolved);
        }
        std::fs::rename(&tmp, &resolved)?;
        Ok(resolved)
    }
}

fn render_line_diff(path_label: &str, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let max_len = old_lines.len().max(new_lines.len());
    let mut out = format!("--- a/{path_label}\n+++ b/{path_label}\n");
    for i in 0..max_len {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(o), Some(n)) if o == n => {
                out.push_str(&format!("  {o}\n"));
            }
            (Some(o), Some(n)) => {
                out.push_str(&format!("- {o}\n+ {n}\n"));
            }
            (Some(o), None) => {
                out.push_str(&format!("- {o}\n"));
            }
            (None, Some(n)) => {
                out.push_str(&format!("+ {n}\n"));
            }
            (None, None) => {}
        }
    }
    out
}

/// Read-only hardware telemetry collector for the Iron-Man HUD & VRAM/RAM budget manager.
pub struct TelemetryCollector {
    sys: System,
}

impl Default for TelemetryCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryCollector {
    #[must_use]
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_memory();
        sys.refresh_cpu_usage();
        Self { sys }
    }

    pub fn sample(
        &mut self,
        active_model: &str,
        last_latency_ms: Option<u64>,
        network_mode: NetworkMode,
        state: AssistantState,
        audio_level: f32,
    ) -> TelemetrySnapshot {
        self.sys.refresh_memory();
        self.sys.refresh_cpu_usage();

        let ram_total_mb = self.sys.total_memory() / (1024 * 1024);
        let ram_used_mb = self.sys.used_memory() / (1024 * 1024);
        let cpu_usage_pct = self.sys.global_cpu_usage();

        TelemetrySnapshot {
            ram_used_mb,
            ram_total_mb,
            cpu_usage_pct,
            active_model: active_model.to_owned(),
            last_inference_latency_ms: last_latency_ms,
            network_mode,
            state,
            audio_level,
            captured_at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_permanently_forbids_shells() {
        let list = CommandAllowlist::default_dev_readonly();
        assert!(matches!(
            list.validate(
                "powershell.exe",
                &["-c".to_owned(), "whoami".to_owned()],
                NetworkMode::OfflineLocked
            ),
            Err(ToolError::ShellForbidden(_))
        ));
        assert!(
            list.validate("cargo", &["check".to_owned()], NetworkMode::OfflineLocked)
                .is_ok()
        );
        assert!(matches!(
            list.validate("git", &["push".to_owned()], NetworkMode::OfflineLocked),
            Err(ToolError::ArgumentNotAllowed { .. })
        ));
    }

    #[test]
    fn diff_preview_and_atomic_write_respect_path_guard()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join("jarvis_tool_test");
        std::fs::create_dir_all(&root)?;
        let guard = PathGuard::new(vec![root.clone()]);
        let file = root.join("notes.txt");
        std::fs::write(&file, "line1\nold_line\n")?;

        let diff = SafeFileTools::preview_write_diff(&guard, &file, "line1\nnew_line\n")?;
        assert!(diff.contains("- old_line"));
        assert!(diff.contains("+ new_line"));

        SafeFileTools::apply_write_checked(&guard, &file, "line1\nnew_line\n")?;
        let (read_back, _taint) = SafeFileTools::read_file_checked(&guard, &file)?;
        assert_eq!(read_back, "line1\nnew_line\n");

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
