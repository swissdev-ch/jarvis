//! Zero-Trust security primitives:
//! - Capability & taint-aware approval policy engine
//! - Path guard (strict denylist precedence + allowlist)
//! - Secret redactor for logs, memory writes, and BYOK egress
//! - Tamper-evident hash-chained HMAC audit log
//! - OS Keyring / Credential Store trait

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use jarvis_core::{RiskClass, TaintState};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("access denied to protected path '{path}': {reason}")]
    PathDenied { path: String, reason: String },
    #[error("path '{0}' is outside configured allowlist")]
    PathNotAllowed(String),
    #[error("audit log I/O error: {0}")]
    AuditIo(#[from] std::io::Error),
    #[error("audit log serialization error: {0}")]
    AuditSerde(#[from] serde_json::Error),
    #[error("audit chain verification failed at entry {index}: {reason}")]
    AuditTampered { index: usize, reason: String },
    #[error("secret store error: {0}")]
    SecretStore(String),
    #[error("invalid HMAC key length")]
    InvalidKey,
}

/// Decision returned by the Zero-Trust Policy Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow,
    RequireApproval {
        require_double_confirm: bool,
        reason: String,
    },
    Deny {
        reason: String,
    },
}

/// Evaluates risk classes and prompt-injection taint state deterministically.
#[derive(Debug, Default)]
pub struct PolicyEngine;

impl PolicyEngine {
    #[must_use]
    pub fn evaluate(&self, risk: RiskClass, taint: &TaintState, action: &str) -> PolicyVerdict {
        match risk {
            RiskClass::ReadOnly => PolicyVerdict::Allow,
            RiskClass::Mutate => PolicyVerdict::RequireApproval {
                require_double_confirm: false,
                reason: if taint.is_tainted() {
                    format!("TAINTED TURN: mutation '{action}' requires explicit HUD approval")
                } else {
                    format!("Mutation '{action}' requires HUD approval with preview")
                },
            },
            RiskClass::Exec => PolicyVerdict::RequireApproval {
                require_double_confirm: taint.is_tainted(),
                reason: if taint.is_tainted() {
                    format!("TAINTED TURN: exec '{action}' escalated to double-confirm approval")
                } else {
                    format!("Process execution '{action}' requires explicit HUD approval")
                },
            },
            RiskClass::Destructive => PolicyVerdict::RequireApproval {
                require_double_confirm: true,
                reason: format!("DESTRUCTIVE action '{action}' requires double-confirm approval"),
            },
        }
    }
}

/// Filesystem path guard enforcing explicit denylist precedence over allowlists.
#[derive(Debug, Clone)]
pub struct PathGuard {
    allowed_roots: Vec<PathBuf>,
    denied_segments_lower: Vec<String>,
}

impl PathGuard {
    #[must_use]
    pub fn new(allowed_roots: Vec<PathBuf>) -> Self {
        Self {
            allowed_roots,
            denied_segments_lower: vec![
                ".ssh".to_owned(),
                ".gnupg".to_owned(),
                ".aws".to_owned(),
                ".kube".to_owned(),
                ".env".to_owned(),
                "id_rsa".to_owned(),
                "id_ed25519".to_owned(),
                "chrome\\user data".to_owned(),
                "edge\\user data".to_owned(),
                "firefox\\profiles".to_owned(),
                "1password".to_owned(),
                "bitwarden".to_owned(),
                "keepass".to_owned(),
                "credentials".to_owned(),
            ],
        }
    }

    /// Validates that `candidate` does not traverse outside allowlists or touch denied paths.
    pub fn validate(&self, candidate: &Path) -> Result<PathBuf, SecurityError> {
        // Reject raw parent-dir traversal before canonicalization when target does not yet exist.
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(SecurityError::PathDenied {
                path: candidate.display().to_string(),
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }

        let resolved = if candidate.exists() {
            candidate.canonicalize()?
        } else {
            candidate.to_path_buf()
        };

        let normalized = resolved.to_string_lossy().to_ascii_lowercase();
        for denied in &self.denied_segments_lower {
            if normalized.contains(denied) {
                return Err(SecurityError::PathDenied {
                    path: resolved.display().to_string(),
                    reason: format!("matches protected segment '{denied}'"),
                });
            }
        }

        let is_allowed = self.allowed_roots.iter().any(|root| {
            let root_resolved = root.canonicalize().unwrap_or_else(|_| root.clone());
            resolved.starts_with(&root_resolved)
        });

        if !is_allowed {
            return Err(SecurityError::PathNotAllowed(
                resolved.display().to_string(),
            ));
        }

        Ok(resolved)
    }
}

/// Redacts API keys, bearer tokens, private keys, and inline secret assignments.
#[derive(Debug, Default)]
pub struct SecretRedactor;

impl SecretRedactor {
    fn patterns() -> &'static [Regex] {
        static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
        PATTERNS.get_or_init(|| {
            let raw = [
                r"sk-[A-Za-z0-9_\-]{16,}",
                r"ghp_[A-Za-z0-9]{20,}",
                r"github_pat_[A-Za-z0-9_]{20,}",
                r"AIza[0-9A-Za-z\-_]{25,}",
                r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*",
                r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\x22]?[^\s,'\x22]{6,}['\x22]?",
                r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----",
            ];
            raw.iter().filter_map(|p| Regex::new(p).ok()).collect()
        })
    }

    #[must_use]
    pub fn redact(input: &str) -> String {
        let mut out = input.to_owned();
        for regex in Self::patterns() {
            out = regex.replace_all(&out, "[REDACTED]").into_owned();
        }
        out
    }

    #[must_use]
    pub fn contains_secret(input: &str) -> bool {
        Self::patterns().iter().any(|r| r.is_match(input))
    }
}

/// Single tamper-evident audit entry chained by SHA-256 and authenticated via HMAC-SHA256.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub risk: RiskClass,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub hmac_tag: String,
}

/// Append-only tamper-evident local audit log.
pub struct AuditLog {
    path: PathBuf,
    hmac_key: Zeroizing<Vec<u8>>,
    last_hash: Mutex<String>,
}

impl AuditLog {
    const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    pub fn open(path: PathBuf, hmac_key: Zeroizing<Vec<u8>>) -> Result<Self, SecurityError> {
        if hmac_key.len() < 16 {
            return Err(SecurityError::InvalidKey);
        }

        let mut last_hash = Self::GENESIS_HASH.to_owned();
        if path.exists() {
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: AuditEntry = serde_json::from_str(&line)?;
                last_hash = parsed.entry_hash;
            }
        }

        Ok(Self {
            path,
            hmac_key,
            last_hash: Mutex::new(last_hash),
        })
    }

    pub fn append(
        &self,
        actor: &str,
        action: &str,
        risk: RiskClass,
        outcome: &str,
    ) -> Result<AuditEntry, SecurityError> {
        let mut guard = self
            .last_hash
            .lock()
            .map_err(|_| SecurityError::SecretStore("audit mutex poisoned".to_owned()))?;

        let redacted_action = SecretRedactor::redact(action);
        let redacted_outcome = SecretRedactor::redact(outcome);
        let id = Uuid::new_v4();
        let timestamp = Utc::now();
        let prev_hash = guard.clone();

        let payload = Self::canonical_payload(
            id,
            timestamp,
            actor,
            &redacted_action,
            risk,
            &redacted_outcome,
            &prev_hash,
        );
        let entry_hash = hex::encode(Sha256::digest(payload.as_bytes()));
        let hmac_tag = Self::compute_hmac(&self.hmac_key, &entry_hash)?;

        let entry = AuditEntry {
            id,
            timestamp,
            actor: actor.to_owned(),
            action: redacted_action,
            risk,
            outcome: redacted_outcome,
            prev_hash,
            entry_hash: entry_hash.clone(),
            hmac_tag,
        };

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&entry)?;
        writeln!(file, "{line}")?;
        file.flush()?;

        *guard = entry_hash;
        Ok(entry)
    }

    /// Verifies the complete hash chain and HMAC tags of the audit log.
    pub fn verify_chain(&self) -> Result<usize, SecurityError> {
        if !self.path.exists() {
            return Ok(0);
        }
        let file = File::open(&self.path)?;
        let mut expected_prev = Self::GENESIS_HASH.to_owned();
        let mut count = 0usize;

        for (index, line) in BufReader::new(file).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)?;
            if entry.prev_hash != expected_prev {
                return Err(SecurityError::AuditTampered {
                    index,
                    reason: "prev_hash mismatch".to_owned(),
                });
            }
            let payload = Self::canonical_payload(
                entry.id,
                entry.timestamp,
                &entry.actor,
                &entry.action,
                entry.risk,
                &entry.outcome,
                &entry.prev_hash,
            );
            let recomputed_hash = hex::encode(Sha256::digest(payload.as_bytes()));
            if recomputed_hash != entry.entry_hash {
                return Err(SecurityError::AuditTampered {
                    index,
                    reason: "entry_hash mismatch".to_owned(),
                });
            }
            let recomputed_hmac = Self::compute_hmac(&self.hmac_key, &entry.entry_hash)?;
            if recomputed_hmac != entry.hmac_tag {
                return Err(SecurityError::AuditTampered {
                    index,
                    reason: "HMAC verification failed".to_owned(),
                });
            }
            expected_prev = entry.entry_hash;
            count += 1;
        }

        Ok(count)
    }

    fn canonical_payload(
        id: Uuid,
        timestamp: DateTime<Utc>,
        actor: &str,
        action: &str,
        risk: RiskClass,
        outcome: &str,
        prev_hash: &str,
    ) -> String {
        format!(
            "{id}|{}|{actor}|{action}|{risk:?}|{outcome}|{prev_hash}",
            timestamp.to_rfc3339()
        )
    }

    fn compute_hmac(key: &[u8], data: &str) -> Result<String, SecurityError> {
        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| SecurityError::InvalidKey)?;
        mac.update(data.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}

/// OS-agnostic trait for storing master keys and BYOK API secrets.
pub trait SecretStore: Send + Sync {
    fn get_secret(&self, key_name: &str) -> Result<Option<Zeroizing<String>>, SecurityError>;
    fn set_secret(&self, key_name: &str, value: &str) -> Result<(), SecurityError>;
    fn delete_secret(&self, key_name: &str) -> Result<(), SecurityError>;
}

/// Native Windows Credential Manager implementation backed by `keyring` (`windows-native`).
#[derive(Debug, Clone)]
pub struct WinCredSecretStore {
    service_name: String,
}

impl Default for WinCredSecretStore {
    fn default() -> Self {
        Self::new("jarvis-local-assistant")
    }
}

impl WinCredSecretStore {
    #[must_use]
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
        }
    }

    fn entry(&self, key_name: &str) -> Result<keyring::Entry, SecurityError> {
        keyring::Entry::new(&self.service_name, key_name)
            .map_err(|e| SecurityError::SecretStore(format!("keyring init failed: {e}")))
    }
}

impl SecretStore for WinCredSecretStore {
    fn get_secret(&self, key_name: &str) -> Result<Option<Zeroizing<String>>, SecurityError> {
        let entry = self.entry(key_name)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(SecurityError::SecretStore(format!(
                "failed to read secret '{key_name}': {err}"
            ))),
        }
    }

    fn set_secret(&self, key_name: &str, value: &str) -> Result<(), SecurityError> {
        let entry = self.entry(key_name)?;
        entry.set_password(value).map_err(|err| {
            SecurityError::SecretStore(format!("failed to write secret '{key_name}': {err}"))
        })
    }

    fn delete_secret(&self, key_name: &str) -> Result<(), SecurityError> {
        let entry = self.entry(key_name)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(SecurityError::SecretStore(format!(
                "failed to delete secret '{key_name}': {err}"
            ))),
        }
    }
}

/// Ephemeral in-memory secret store for tests and isolated sandboxes.
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl SecretStore for InMemorySecretStore {
    fn get_secret(&self, key_name: &str) -> Result<Option<Zeroizing<String>>, SecurityError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecurityError::SecretStore("mutex poisoned".to_owned()))?;
        Ok(guard.get(key_name).cloned())
    }

    fn set_secret(&self, key_name: &str, value: &str) -> Result<(), SecurityError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecurityError::SecretStore("mutex poisoned".to_owned()))?;
        guard.insert(key_name.to_owned(), Zeroizing::new(value.to_owned()));
        Ok(())
    }

    fn delete_secret(&self, key_name: &str) -> Result<(), SecurityError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecurityError::SecretStore("mutex poisoned".to_owned()))?;
        guard.remove(key_name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jarvis_core::TaintSource;

    #[test]
    fn path_guard_denies_ssh_even_inside_allowed_root() {
        let root = std::env::temp_dir();
        let guard = PathGuard::new(vec![root.clone()]);
        let ssh_key = root.join(".ssh").join("id_ed25519");
        let result = guard.validate(&ssh_key);
        assert!(matches!(result, Err(SecurityError::PathDenied { .. })));
    }

    #[test]
    fn policy_escalates_exec_when_turn_is_tainted() {
        let engine = PolicyEngine;
        let mut taint = TaintState::clean();
        taint.mark_tainted(TaintSource::WebPage {
            domain: "example.com".to_owned(),
        });
        let verdict = engine.evaluate(RiskClass::Exec, &taint, "cargo check");
        assert!(matches!(
            verdict,
            PolicyVerdict::RequireApproval {
                require_double_confirm: true,
                ..
            }
        ));
    }

    #[test]
    fn secret_redactor_strips_tokens() {
        let raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc and sk-1234567890abcdefghij";
        let clean = SecretRedactor::redact(raw);
        assert!(!clean.contains("sk-1234567890"));
        assert!(!clean.contains("eyJhbGciOi"));
        assert!(SecretRedactor::contains_secret(raw));
    }

    #[test]
    fn audit_log_detects_tampering() -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("jarvis_audit_{}.jsonl", Uuid::new_v4()));
        let key = Zeroizing::new(b"0123456789abcdef0123456789abcdef".to_vec());
        let log = AuditLog::open(path.clone(), key)?;

        log.append("daemon", "read_telemetry", RiskClass::ReadOnly, "ok")?;
        log.append("hud", "exec cargo check", RiskClass::Exec, "approved")?;
        assert_eq!(log.verify_chain()?, 2);

        // Tamper with file content
        let content = std::fs::read_to_string(&path)?;
        let tampered = content.replace("approved", "bypassed");
        std::fs::write(&path, tampered)?;
        assert!(matches!(
            log.verify_chain(),
            Err(SecurityError::AuditTampered { .. })
        ));

        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
