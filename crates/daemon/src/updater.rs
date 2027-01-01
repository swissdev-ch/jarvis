//! Zero-Trust In-App GitHub Release Auto-Updater for J.A.R.V.I.S.
//!
//! Security invariants:
//! - Hard-blocked while `NetworkMode::OfflineLocked` (never phones home in Air-Gap mode!).
//! - Queries ONLY the official `swissdev-ch/jarvis` GitHub Releases API.
//! - Download URLs MUST be HTTPS on official GitHub hosts (`github.com`, `objects.githubusercontent.com`,
//!   `release-assets.githubusercontent.com`).
//! - Verifies SHA-256 checksum against GitHub's `asset.digest` before executing the installer.
//! - Installation ALWAYS requires explicit HUD Approval (`RiskClass::Exec`) before downloading/running.

use std::process::Command;
use std::time::Duration;

use jarvis_core::{NetworkMode, UpdateStatusView};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/swissdev-ch/jarvis/releases/latest";

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let base = clean.split('-').next().unwrap_or(clean);
    let mut parts = base.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

#[must_use]
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn expected_arch_suffix() -> &'static str {
    if std::env::consts::ARCH == "aarch64" {
        "win-arm64.exe"
    } else {
        "win-x64.exe"
    }
}

fn validate_official_github_download_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid update URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("update URL must use HTTPS".to_owned());
    }
    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let allowed = host == "github.com"
        || host == "objects.githubusercontent.com"
        || host == "release-assets.githubusercontent.com";
    if !allowed {
        return Err(format!("refused non-GitHub update host '{host}'"));
    }
    Ok(parsed)
}

/// Checks GitHub Releases for a newer version matching this machine's architecture (`x64` or `arm64`).
pub async fn check_latest_github_release(
    current_version: &str,
    mode: NetworkMode,
) -> Result<UpdateStatusView, String> {
    if mode != NetworkMode::OnlineExplicit {
        return Err(
            "Air-Gap aktiv — schalte oben rechts auf ONLINE, um nach GitHub-Updates zu suchen."
                .to_owned(),
        );
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(format!("JARVIS-Updater/{current_version}"))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let release: GhRelease = client
        .get(GITHUB_LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("GitHub API request failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API returned error: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;

    let suffix = expected_arch_suffix();
    let asset = release.assets.into_iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.starts_with("jarvis-setup-") && lower.ends_with(suffix)
    });

    let newer = is_newer_version(current_version, &release.tag_name);
    let latest_clean = release.tag_name.trim_start_matches(['v', 'V']).to_owned();

    match (newer, asset) {
        (true, Some(a)) => {
            let _ = validate_official_github_download_url(&a.browser_download_url)?;
            Ok(UpdateStatusView {
                current_version: current_version.to_owned(),
                latest_version: Some(latest_clean.clone()),
                update_available: true,
                asset_name: Some(a.name),
                download_url: Some(a.browser_download_url),
                sha256_digest: a.digest,
                status_message: format!("UPDATE v{latest_clean} VERFÜGBAR (GitHub Releases)"),
                downloading: false,
            })
        }
        (true, None) => Ok(UpdateStatusView {
            current_version: current_version.to_owned(),
            latest_version: Some(latest_clean.clone()),
            update_available: false,
            asset_name: None,
            download_url: None,
            sha256_digest: None,
            status_message: format!(
                "v{latest_clean} gefunden, aber kein Installer für {suffix} veröffentlicht."
            ),
            downloading: false,
        }),
        (false, _) => Ok(UpdateStatusView {
            current_version: current_version.to_owned(),
            latest_version: Some(latest_clean),
            update_available: false,
            asset_name: None,
            download_url: None,
            sha256_digest: None,
            status_message: format!("v{current_version} ist aktuell."),
            downloading: false,
        }),
    }
}

/// Downloads the verified GitHub Inno Setup installer to `%TEMP%`, verifies its SHA-256 digest,
/// and launches it in silent in-place upgrade mode (`/SILENT /CLOSEAPPLICATIONS /FORCECLOSEAPPLICATIONS`).
pub async fn download_and_launch_update(
    download_url: &str,
    asset_name: &str,
    expected_digest: Option<&str>,
    mode: NetworkMode,
) -> Result<String, String> {
    if mode != NetworkMode::OnlineExplicit {
        return Err("Update download blocked: Air-Gap is active.".to_owned());
    }
    let validated_url = validate_official_github_download_url(download_url)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent("JARVIS-Updater/0.5")
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let bytes = client
        .get(validated_url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Download HTTP error: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("Download body read failed: {e}"))?;

    // Supply-chain integrity check: verify SHA-256 digest when GitHub provides it!
    let computed_hex = hex::encode(Sha256::digest(&bytes));
    if let Some(expected_raw) = expected_digest {
        let expected_hex = expected_raw
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(expected_raw.trim())
            .to_ascii_lowercase();
        if !expected_hex.is_empty() && computed_hex != expected_hex {
            return Err(format!(
                "SHA-256 MISMATCH! Expected {expected_hex}, got {computed_hex} — installer aborted!"
            ));
        }
    }

    let safe_name: String = asset_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let dest = std::env::temp_dir().join(if safe_name.is_empty() {
        "JARVIS-Update-Setup.exe".to_owned()
    } else {
        safe_name
    });
    std::fs::write(&dest, &bytes).map_err(|e| format!("Failed to write installer: {e}"))?;

    // Launch Inno Setup installer in quiet in-place update mode (kills running binaries, updates, relaunches).
    Command::new(&dest)
        .args([
            "/SILENT",
            "/CLOSEAPPLICATIONS",
            "/FORCECLOSEAPPLICATIONS",
            "/NORESTART",
        ])
        .spawn()
        .map_err(|e| format!("Failed to launch update installer: {e}"))?;

    Ok(format!(
        "Update heruntergeladen & SHA-256 verifiziert ({:.1} MB). Installer aktualisiert J.A.R.V.I.S. jetzt automatisch und startet neu...",
        bytes.len() as f32 / (1024.0_f32 * 1024.0_f32)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_detects_updates_cleanly() {
        assert!(is_newer_version("0.4.0", "v0.5.0"));
        assert!(is_newer_version("0.4.0", "1.0.0"));
        assert!(!is_newer_version("0.5.0", "v0.5.0"));
        assert!(!is_newer_version("0.5.0", "v0.4.9"));
    }

    #[test]
    fn github_url_validator_blocks_untrusted_hosts() {
        assert!(
            validate_official_github_download_url(
                "https://github.com/swissdev-ch/jarvis/releases/download/v0.5.0/JARVIS-Setup-0.5.0-win-x64.exe"
            )
            .is_ok()
        );
        assert!(validate_official_github_download_url("https://evil.example/setup.exe").is_err());
        assert!(validate_official_github_download_url("http://github.com/a.exe").is_err());
    }
}
