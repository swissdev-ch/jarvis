//! Authoritative Phase-2 daemon coordinator:
//! - Windows Credential Manager (`WinCredSecretStore`) for Audit HMAC & Memory Vault Master Key
//! - Encrypted local memory vault (`XChaCha20-Poly1305` + SQLite FTS5 + semantic search)
//! - Real sandboxed `Exec` (`SafeProcessRunner`) & `Mutate` diff preview + atomic write
//! - Live SSE streaming against local Ollama loopback + instant Barge-In abort
//! - Dynamic `OpenHoloWindow` dispatch so J.A.R.V.I.S. spawns animated secondary HUD windows

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use jarvis_audio_io::{
    ActiveCaptureHandle, LanguageMode, LocalTtsController, LocalWhisperCliStt, SentenceAccumulator,
    SttEngine, VoiceProfile, start_ptt_capture,
};
use jarvis_core::{
    ApprovalDecision, ApprovalRequest, AssistantState, ByokConfigView, ByokProviderPreset,
    HoloWindowKind, IpcEvent, IpcRequest, MemoryItemView, NetworkMode, ResearchResultView,
    RiskClass, SensitivityLabel, TaintSource, TaintState, TelemetrySnapshot,
};
use jarvis_inference::{
    ByokCloudProvider, ChatMessage, InferenceProvider, InferenceRequest, LocalOpenAiProvider,
    LoopbackEndpoint, pick_best_chat_model,
};
use jarvis_memory::{EncryptedVaultStore, MemoryRecord, MemoryStore, MemoryTier, Provenance};
use jarvis_research::{DomainPolicy, OnlineResearchEngine};
use jarvis_security::{
    AuditLog, PathGuard, PolicyEngine, PolicyVerdict, SecretRedactor, SecretStore,
    WinCredSecretStore,
};
use jarvis_tools_pc::{
    CommandAllowlist, SafeFileTools, SafeProcessRunner, SafeProcessSpec, TelemetryCollector,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::AbortHandle;
use tracing::{info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_OLLAMA_ENDPOINT: &str = "http://127.0.0.1:11434/v1/";
pub const VAULT_CIPHER_LABEL: &str = "XChaCha20-Poly1305 + SQLite FTS5 (WinCred)";
const AUDIT_HMAC_SECRET_NAME: &str = "audit_log_hmac_key_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedByokMeta {
    #[serde(default)]
    preset: ByokProviderPreset,
    base_url: String,
    model: String,
    #[serde(default = "default_azure_api_version")]
    azure_api_version: String,
    max_tokens_cap: u32,
    daily_cost_cap_usd: f64,
}

fn default_azure_api_version() -> String {
    "2024-10-21".to_owned()
}

impl Default for PersistedByokMeta {
    fn default() -> Self {
        Self {
            preset: ByokProviderPreset::OpenAi,
            base_url: ByokProviderPreset::OpenAi.default_base_url().to_owned(),
            model: ByokProviderPreset::OpenAi.default_model().to_owned(),
            azure_api_version: default_azure_api_version(),
            max_tokens_cap: 1024,
            daily_cost_cap_usd: 2.00_f64,
        }
    }
}

const SYSTEM_PROMPT_JARVIS: &str = "\
You are J.A.R.V.I.S., a precise, calm, local-first technical AI assistant running offline on the user's workstation. \
Respond concisely in the user's language (German or English). Use no emojis and no filler. \
Never invent command execution results; privileged PC actions require explicit HUD approval.";

enum PendingActionKind {
    ExecCommand {
        binary: String,
        args: Vec<String>,
        working_dir: PathBuf,
    },
    FileMutation {
        path: PathBuf,
        new_content: String,
    },
}

struct PendingApproval {
    request: ApprovalRequest,
    action: PendingActionKind,
}

struct DaemonInner {
    state: AssistantState,
    network_mode: NetworkMode,
    active_model: String,
    available_models: Vec<String>,
    last_latency_ms: Option<u64>,
    telemetry: TelemetryCollector,
    pending_approvals: HashMap<Uuid, PendingApproval>,
    active_stream_abort: Option<AbortHandle>,
    active_capture: Option<ActiveCaptureHandle>,
    live_audio_level: f32,
    voice_profile: VoiceProfile,
    session_taint: TaintState,
    research_policy: DomainPolicy,
    byok_meta: PersistedByokMeta,
    byok_spent_today_usd: f64,
    history: Vec<ChatMessage>,
}

/// Shared, thread-safe coordinator backing all IPC client connections.
pub struct DaemonEngine {
    inner: Mutex<DaemonInner>,
    provider: LocalOpenAiProvider,
    memory: EncryptedVaultStore,
    secret_store: WinCredSecretStore,
    byok_meta_path: PathBuf,
    research_engine: OnlineResearchEngine,
    policy: PolicyEngine,
    allowlist: CommandAllowlist,
    path_guard: PathGuard,
    workspace_dir: PathBuf,
    tts: LocalTtsController,
    stt: LocalWhisperCliStt,
    audit: AuditLog,
    events: broadcast::Sender<IpcEvent>,
}

fn resolve_models_dir(workspace_dir: &std::path::Path) -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("models"));
    }
    candidates.push(workspace_dir.join("models"));
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local_app_data).join("jarvis").join("models"));
    }
    for c in &candidates {
        if c.join("whisper-cli.exe").exists() || c.join("piper").join("piper.exe").exists() {
            return c.clone();
        }
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| workspace_dir.join("models"))
}

fn load_or_create_audit_key(secret_store: &dyn SecretStore) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    if let Some(existing_hex) = secret_store.get_secret(AUDIT_HMAC_SECRET_NAME)?
        && let Ok(bytes) = hex::decode(existing_hex.trim())
        && bytes.len() >= 32
    {
        return Ok(Zeroizing::new(bytes));
    }
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let encoded = Zeroizing::new(hex::encode(raw));
    secret_store.set_secret(AUDIT_HMAC_SECRET_NAME, &encoded)?;
    Ok(Zeroizing::new(raw.to_vec()))
}

impl DaemonEngine {
    pub async fn initialize(data_dir: PathBuf) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&data_dir)?;
        let workspace_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let path_guard = PathGuard::new(vec![workspace_dir.clone(), data_dir.clone()]);

        let secret_store = WinCredSecretStore::default();
        let audit_hmac_key = load_or_create_audit_key(&secret_store)?;

        let loopback = LoopbackEndpoint::parse(DEFAULT_OLLAMA_ENDPOINT)?;
        let provider = LocalOpenAiProvider::new(loopback, Duration::from_secs(90))?;

        let audit_path = data_dir.join("audit.jsonl");
        let audit = AuditLog::open(audit_path, audit_hmac_key)?;
        let verified = audit.verify_chain()?;

        let vault_path = data_dir.join("memory.jarvis.enc");
        let (memory, bootstrap) = EncryptedVaultStore::open_or_init(vault_path, &secret_store)?;
        if let Some(recovery_key) = bootstrap.freshly_generated_recovery_key {
            // Printed ONCE to local operator console, never written to audit logs.
            println!("========================================================================");
            println!(" J.A.R.V.I.S. ENCRYPTED MEMORY VAULT INITIALIZED (Windows Credential Mgr)");
            println!(" SAVE THIS ONE-TIME 256-BIT RECOVERY KEY OFFLINE (SHOWN ONCE):");
            println!("   {}", recovery_key.as_str());
            println!("========================================================================");
        }

        let available_models = provider.list_chat_models().await.unwrap_or_default();
        let active_model = pick_best_chat_model(&available_models)
            .unwrap_or_else(|| "none (ollama pull qwen3:8b)".to_owned());

        let network_mode = NetworkMode::OfflineLocked;
        let state = AssistantState::OfflineLocked;
        let voice_profile = VoiceProfile::default();
        let mut telemetry = TelemetryCollector::new();
        let snap = telemetry.sample(&active_model, None, network_mode, state, 0.0);

        audit.append(
            "jarvis-daemon",
            "daemon_startup",
            RiskClass::ReadOnly,
            &format!(
                "mode={network_mode:?} state={} models={} vault_records={} verified_audit={verified} voice={} ram={}/{}",
                state.as_label(),
                available_models.len(),
                bootstrap.record_count,
                voice_profile.voice_id,
                snap.ram_used_mb,
                snap.ram_total_mb
            ),
        )?;

        let byok_meta_path = data_dir.join("byok_config.json");
        let byok_meta = std::fs::read_to_string(&byok_meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<PersistedByokMeta>(&s).ok())
            .unwrap_or_default();

        let (events, _) = broadcast::channel(256);
        let models_dir = resolve_models_dir(&workspace_dir);
        let tts = LocalTtsController::spawn_with_models_dir(models_dir.clone());
        let stt = LocalWhisperCliStt::new(models_dir, 6);
        Ok(Arc::new(Self {
            inner: Mutex::new(DaemonInner {
                state,
                network_mode,
                active_model,
                available_models,
                last_latency_ms: None,
                telemetry,
                pending_approvals: HashMap::new(),
                active_stream_abort: None,
                active_capture: None,
                live_audio_level: 0.0_f32,
                voice_profile,
                session_taint: TaintState::clean(),
                research_policy: DomainPolicy::default(),
                byok_meta,
                byok_spent_today_usd: 0.0_f64,
                history: vec![ChatMessage {
                    role: "system".to_owned(),
                    content: SYSTEM_PROMPT_JARVIS.to_owned(),
                    sensitivity: SensitivityLabel::CloudAllowed,
                }],
            }),
            provider,
            memory,
            secret_store,
            byok_meta_path,
            research_engine: OnlineResearchEngine::default(),
            policy: PolicyEngine,
            allowlist: CommandAllowlist::default_dev_readonly(),
            path_guard,
            workspace_dir,
            tts,
            stt,
            audit,
            events,
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<IpcEvent> {
        self.events.subscribe()
    }

    pub async fn handshake_ack(&self) -> IpcEvent {
        let count = self.memory.export_all().await.map_or(0, |v| v.len());
        let stt_status = self.stt.readiness_summary();
        let guard = self.inner.lock().await;
        IpcEvent::HandshakeAck {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            initial_state: guard.state,
            network_mode: guard.network_mode,
            active_model: guard.active_model.clone(),
            available_models: guard.available_models.clone(),
            vault_record_count: count,
            vault_cipher: VAULT_CIPHER_LABEL.to_owned(),
            tts_enabled: guard.voice_profile.tts_enabled,
            stt_status,
        }
    }

    pub async fn broadcast_memories(&self, query: &str) {
        let res = if query.trim().is_empty() {
            self.memory.export_all().await
        } else {
            self.memory.search(query, 50, true).await
        };
        match res {
            Ok(records) => {
                let views = records.into_iter().map(Self::to_memory_view).collect();
                let _ = self.events.send(IpcEvent::MemoriesUpdated {
                    records: views,
                    vault_cipher: VAULT_CIPHER_LABEL.to_owned(),
                });
            }
            Err(err) => {
                let _ = self.events.send(IpcEvent::Error {
                    message: format!("Memory vault query failed: {err}"),
                });
            }
        }
    }

    fn to_memory_view(r: MemoryRecord) -> MemoryItemView {
        MemoryItemView {
            id: r.id,
            tier: r.tier.as_label().to_owned(),
            key: r.key,
            content: r.content,
            sensitivity: r.sensitivity,
            pinned: r.pinned,
            updated_at: r.updated_at,
        }
    }

    pub async fn sample_and_broadcast_telemetry(&self) -> TelemetrySnapshot {
        let snap = {
            let mut guard = self.inner.lock().await;
            let active_model = guard.active_model.clone();
            let last_latency = guard.last_latency_ms;
            let mode = guard.network_mode;
            let state = guard.state;
            let audio_level = match state {
                AssistantState::Listening => guard.live_audio_level,
                AssistantState::Speaking => 0.65_f32,
                AssistantState::Thinking => 0.35_f32,
                _ => 0.0_f32,
            };
            guard
                .telemetry
                .sample(&active_model, last_latency, mode, state, audio_level)
        };
        let _ = self.events.send(IpcEvent::Telemetry(snap.clone()));
        snap
    }

    fn emit_audit(&self, actor: &str, action: &str, risk: RiskClass, outcome: &str) {
        match self.audit.append(actor, action, risk, outcome) {
            Ok(entry) => {
                let short_hash = entry.entry_hash.get(..8).unwrap_or("00000000");
                let line = format!(
                    "[{}] [{}] {} -> {} (#{short_hash})",
                    entry.timestamp.format("%H:%M:%S"),
                    entry.risk.as_label(),
                    entry.action,
                    entry.outcome
                );
                let _ = self.events.send(IpcEvent::AuditLine { line });
            }
            Err(err) => {
                warn!("audit append failed: {err}");
            }
        }
    }

    async fn transition_state(&self, to: AssistantState) {
        let from = {
            let mut guard = self.inner.lock().await;
            let prev = guard.state;
            guard.state = to;
            prev
        };
        if from != to {
            let _ = self.events.send(IpcEvent::StateChanged { from, to });
        }
    }

    pub async fn handle_request(self: &Arc<Self>, req: IpcRequest) {
        match req {
            IpcRequest::Handshake { .. } => {}
            IpcRequest::RequestTelemetry => {
                let _ = self.sample_and_broadcast_telemetry().await;
            }
            IpcRequest::RefreshModels => {
                let models = self.provider.list_chat_models().await.unwrap_or_default();
                let active_model = {
                    let mut guard = self.inner.lock().await;
                    guard.available_models.clone_from(&models);
                    if (guard.active_model.starts_with("none")
                        || !models.contains(&guard.active_model))
                        && let Some(best) = pick_best_chat_model(&models)
                    {
                        guard.active_model = best;
                    }
                    guard.active_model.clone()
                };
                let _ = self.events.send(IpcEvent::ModelsUpdated {
                    active_model: active_model.clone(),
                    available_models: models,
                });
                self.emit_audit(
                    "daemon",
                    "refresh_models",
                    RiskClass::ReadOnly,
                    &format!("active={active_model}"),
                );
            }
            IpcRequest::SelectModel { model } => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.active_model = model.clone();
                }
                let available_models = self.inner.lock().await.available_models.clone();
                let _ = self.events.send(IpcEvent::ModelsUpdated {
                    active_model: model.clone(),
                    available_models,
                });
                self.emit_audit("hud", "select_model", RiskClass::ReadOnly, &model);
            }
            IpcRequest::SetNetworkMode { mode } => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.network_mode = mode;
                    if mode == NetworkMode::OfflineLocked
                        && guard.state == AssistantState::Idle
                    {
                        guard.state = AssistantState::OfflineLocked;
                    } else if mode == NetworkMode::OnlineExplicit
                        && guard.state == AssistantState::OfflineLocked
                    {
                        guard.state = AssistantState::Idle;
                    }
                }
                let _ = self.events.send(IpcEvent::NetworkModeChanged { mode });
                let current_state = self.inner.lock().await.state;
                let _ = self.events.send(IpcEvent::StateChanged {
                    from: current_state,
                    to: current_state,
                });
                self.emit_audit(
                    "hud",
                    "set_network_mode",
                    RiskClass::Mutate,
                    &format!("{mode:?}"),
                );
            }
            IpcRequest::ListMemories { query } => {
                self.broadcast_memories(&query).await;
            }
            IpcRequest::AddMemory { tier, key, content } => {
                let parsed_tier = match tier.to_ascii_uppercase().as_str() {
                    "PREFERENCE" => MemoryTier::Preference,
                    "EPISODIC" => MemoryTier::Episodic,
                    "SESSION" => MemoryTier::Session,
                    _ => MemoryTier::Fact,
                };
                match MemoryRecord::new_checked(
                    parsed_tier,
                    key.clone(),
                    content,
                    Provenance::UserExplicit,
                ) {
                    Ok(rec) => {
                        if let Err(err) = self.memory.upsert(rec).await {
                            let _ = self.events.send(IpcEvent::Error {
                                message: format!("Vault write failed: {err}"),
                            });
                        } else {
                            self.emit_audit("memory", "upsert", RiskClass::Mutate, &key);
                            self.broadcast_memories("").await;
                        }
                    }
                    Err(err) => {
                        let reason = format!("MEMORY BLOCKED: {err}");
                        self.emit_audit("memory", "upsert_blocked", RiskClass::Mutate, &reason);
                        let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
                    }
                }
            }
            IpcRequest::SetMemoryPin { id, pinned } => {
                if let Err(err) = self.memory.set_pinned(id, pinned).await {
                    let _ = self.events.send(IpcEvent::Error {
                        message: format!("Pin failed: {err}"),
                    });
                } else {
                    self.emit_audit("memory", "set_pin", RiskClass::Mutate, &format!("{id}:{pinned}"));
                    self.broadcast_memories("").await;
                }
            }
            IpcRequest::SetMemorySensitivity { id, sensitivity } => {
                if let Err(err) = self.memory.set_sensitivity(id, sensitivity) {
                    let _ = self.events.send(IpcEvent::Error {
                        message: format!("Sensitivity update failed: {err}"),
                    });
                } else {
                    self.emit_audit(
                        "memory",
                        "set_sensitivity",
                        RiskClass::Mutate,
                        &format!("{id}:{sensitivity:?}"),
                    );
                    self.broadcast_memories("").await;
                }
            }
            IpcRequest::ForgetMemory { id } => {
                if let Err(err) = self.memory.forget(id).await {
                    let _ = self.events.send(IpcEvent::Error {
                        message: format!("Forget failed: {err}"),
                    });
                } else {
                    self.emit_audit("memory", "forget", RiskClass::Destructive, &id.to_string());
                    self.broadcast_memories("").await;
                }
            }
            IpcRequest::StartPushToTalk => {
                self.start_push_to_talk().await;
            }
            IpcRequest::StopPushToTalk => {
                self.stop_push_to_talk().await;
            }
            IpcRequest::SetVoiceEnabled { enabled } => {
                let lang_code = {
                    let mut guard = self.inner.lock().await;
                    guard.voice_profile.tts_enabled = enabled;
                    language_mode_code(guard.voice_profile.language).to_owned()
                };
                if !enabled {
                    self.tts.stop_immediate();
                }
                let _ = self.events.send(IpcEvent::VoiceStatus {
                    tts_enabled: enabled,
                    language_code: lang_code,
                    stt_status: self.stt.readiness_summary(),
                });
                self.emit_audit("hud", "set_voice_enabled", RiskClass::Mutate, &enabled.to_string());
            }
            IpcRequest::SetVoiceLanguage { lang } => {
                let parsed = match lang.to_ascii_lowercase().as_str() {
                    "en" => LanguageMode::English,
                    "auto" => LanguageMode::AutoBilingual,
                    _ => LanguageMode::German,
                };
                let (tts_enabled, code) = {
                    let mut guard = self.inner.lock().await;
                    guard.voice_profile.language = parsed;
                    (
                        guard.voice_profile.tts_enabled,
                        language_mode_code(parsed).to_owned(),
                    )
                };
                let _ = self.events.send(IpcEvent::VoiceStatus {
                    tts_enabled,
                    language_code: code.clone(),
                    stt_status: self.stt.readiness_summary(),
                });
                self.emit_audit("hud", "set_voice_language", RiskClass::Mutate, &code);
            }
            IpcRequest::OpenMapCity { query } => {
                let _ = self.open_map_projection(&query).await;
            }
            IpcRequest::SaveByokConfig {
                preset,
                base_url,
                model,
                azure_api_version,
                api_key,
                max_tokens_cap,
                daily_cost_cap_usd,
            } => {
                self.save_byok_config(
                    preset,
                    base_url,
                    model,
                    azure_api_version,
                    api_key,
                    max_tokens_cap,
                    daily_cost_cap_usd,
                )
                .await;
            }
            IpcRequest::SelectByokPreset { preset } => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.byok_meta.preset = preset;
                    guard.byok_meta.base_url = preset.default_base_url().to_owned();
                    guard.byok_meta.model = preset.default_model().to_owned();
                    if let Ok(json) = serde_json::to_string_pretty(&guard.byok_meta) {
                        let _ = std::fs::write(&self.byok_meta_path, json);
                    }
                }
                self.emit_audit("byok", "select_preset", RiskClass::ReadOnly, preset.as_label());
                self.broadcast_byok_config().await;
            }
            IpcRequest::DeleteByokKey { preset } => {
                if let Err(err) = self.secret_store.delete_secret(preset.secret_slot_name()) {
                    let _ = self.events.send(IpcEvent::Error {
                        message: format!("WinCred delete failed: {err}"),
                    });
                } else {
                    self.emit_audit(
                        "security",
                        "byok_key_purged",
                        RiskClass::Destructive,
                        preset.as_label(),
                    );
                    self.broadcast_byok_config().await;
                }
            }
            IpcRequest::RunWebResearch { url } => {
                self.run_web_research(&url).await;
            }
            IpcRequest::UpdateResearchDomains {
                allowlist,
                denylist,
            } => {
                let mut guard = self.inner.lock().await;
                let allow_set: HashSet<String> = allowlist
                    .into_iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                guard.research_policy.allowlist = if allow_set.is_empty() {
                    None
                } else {
                    Some(allow_set)
                };
                guard.research_policy.denylist = denylist
                    .into_iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                drop(guard);
                self.emit_audit("research", "update_domain_policy", RiskClass::Mutate, "updated");
            }
            IpcRequest::TriggerBargeIn => {
                self.tts.stop_immediate();
                let aborted = {
                    let mut guard = self.inner.lock().await;
                    let mut did_abort = false;
                    if let Some(handle) = guard.active_stream_abort.take() {
                        handle.abort();
                        did_abort = true;
                    }
                    if let Some(cap) = guard.active_capture.take() {
                        cap.cancel();
                        did_abort = true;
                    }
                    guard.live_audio_level = 0.0_f32;
                    did_abort
                };
                let _ = self.events.send(IpcEvent::AudioLevel { level: 0.0_f32 });
                if aborted {
                    let rest = self.resting_state().await;
                    self.transition_state(rest).await;
                    self.emit_audit("hud", "barge_in_abort", RiskClass::ReadOnly, "stream + tts halted");
                }
            }
            IpcRequest::SimulatePrivilegedAction { command, tainted } => {
                self.queue_exec_action(&command, tainted).await;
            }
            IpcRequest::SimulateDiffMutation => {
                self.queue_demo_diff_mutation().await;
            }
            IpcRequest::ResolveApproval {
                approval_id,
                nonce,
                decision,
            } => {
                self.resolve_approval(approval_id, &nonce, decision).await;
            }
            IpcRequest::SubmitPrompt {
                turn_id,
                text,
                model_override,
                use_byok,
            } => {
                self.handle_prompt(turn_id, text, model_override, use_byok)
                    .await;
            }
        }
    }

    async fn resting_state(&self) -> AssistantState {
        let guard = self.inner.lock().await;
        if !guard.pending_approvals.is_empty() {
            return AssistantState::AwaitingApproval;
        }
        match guard.network_mode {
            NetworkMode::OfflineLocked => AssistantState::OfflineLocked,
            NetworkMode::OnlineExplicit => AssistantState::Idle,
        }
    }

    async fn queue_demo_diff_mutation(&self) {
        let target = self.workspace_dir.join("data").join("jarvis_diagnostics_note.txt");
        let new_content = format!(
            "# J.A.R.V.I.S. Local Diagnostics Log\nstatus = NOMINAL\nair_gap = ENFORCED\nupdated_utc = {}\n",
            Utc::now().to_rfc3339()
        );
        let diff_preview = match SafeFileTools::preview_write_diff(
            &self.path_guard,
            &target,
            &new_content,
        ) {
            Ok(d) => d,
            Err(err) => {
                let reason = format!("DIFF PREVIEW BLOCKED: {err}");
                self.emit_audit("security", "mutate_preview", RiskClass::Mutate, &reason);
                let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
                return;
            }
        };

        let mut nonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let now = Utc::now();

        let approval = ApprovalRequest {
            id: Uuid::new_v4(),
            tool_name: "pc.fs_write_atomic".to_owned(),
            risk: RiskClass::Mutate,
            summary: "Authorized atomic file mutation with unified diff preview".to_owned(),
            exact_command_or_path: target.display().to_string(),
            dry_run_preview: Some(diff_preview),
            tainted_turn: false,
            require_double_confirm: false,
            created_at: now,
            expires_at: now + ChronoDuration::seconds(120),
            nonce,
        };

        {
            let mut guard = self.inner.lock().await;
            guard.pending_approvals.insert(
                approval.id,
                PendingApproval {
                    request: approval.clone(),
                    action: PendingActionKind::FileMutation {
                        path: target,
                        new_content,
                    },
                },
            );
        }

        self.transition_state(AssistantState::AwaitingApproval).await;
        self.emit_audit("policy", "fs_write_atomic", RiskClass::Mutate, "queued_with_diff");
        let _ = self.events.send(IpcEvent::ApprovalQueued(approval));
    }

    async fn queue_exec_action(&self, command: &str, tainted: bool) {
        let parts: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        let binary = parts.first().map_or("", String::as_str);
        let args: Vec<String> = if parts.len() > 1 {
            parts[1..].to_vec()
        } else {
            Vec::new()
        };
        let mode = self.inner.lock().await.network_mode;

        if let Err(err) = self.allowlist.validate(binary, &args, mode) {
            let reason = format!("ZERO-TRUST BLOCKED: {err}");
            self.emit_audit("security", command, RiskClass::Exec, &reason);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }

        let mut taint_state = self.inner.lock().await.session_taint.clone();
        if tainted {
            taint_state.mark_tainted(TaintSource::WebPage {
                domain: "untrusted-external-context".to_owned(),
            });
        }
        let effective_tainted = taint_state.is_tainted();

        let verdict = self
            .policy
            .evaluate(RiskClass::Exec, &taint_state, command);
        let (require_double_confirm, summary) = match verdict {
            PolicyVerdict::Allow => (false, format!("Allowlisted command '{command}'")),
            PolicyVerdict::RequireApproval {
                require_double_confirm,
                reason,
            } => (require_double_confirm, reason),
            PolicyVerdict::Deny { reason } => {
                self.emit_audit("security", command, RiskClass::Exec, &reason);
                let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
                return;
            }
        };

        let mut nonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let now = Utc::now();

        let approval = ApprovalRequest {
            id: Uuid::new_v4(),
            tool_name: "pc.exec_allowlisted".to_owned(),
            risk: RiskClass::Exec,
            summary,
            exact_command_or_path: command.to_owned(),
            dry_run_preview: Some(format!(
                "SANDBOXED EXEC: Command::new(\"{binary}\").args({args:?})\nCWD: {} | NO SHELL | ENV CLEARED | TIMEOUT 20s",
                self.workspace_dir.display()
            )),
            tainted_turn: effective_tainted,
            require_double_confirm,
            created_at: now,
            expires_at: now + ChronoDuration::seconds(120),
            nonce,
        };

        {
            let mut guard = self.inner.lock().await;
            guard.pending_approvals.insert(
                approval.id,
                PendingApproval {
                    request: approval.clone(),
                    action: PendingActionKind::ExecCommand {
                        binary: binary.to_owned(),
                        args,
                        working_dir: self.workspace_dir.clone(),
                    },
                },
            );
        }

        self.transition_state(AssistantState::AwaitingApproval).await;
        self.emit_audit(
            "policy",
            command,
            RiskClass::Exec,
            if tainted {
                "queued_tainted_double_confirm"
            } else {
                "queued_for_hud_approval"
            },
        );
        let _ = self.events.send(IpcEvent::ApprovalQueued(approval));
    }

    async fn resolve_approval(
        &self,
        approval_id: Uuid,
        nonce: &str,
        decision: ApprovalDecision,
    ) {
        let pending = {
            let mut guard = self.inner.lock().await;
            guard.pending_approvals.remove(&approval_id)
        };

        let Some(pending) = pending else {
            let _ = self.events.send(IpcEvent::SecurityBlocked {
                reason: format!("Unknown or already resolved approval {approval_id}"),
            });
            return;
        };

        if pending.request.nonce != nonce {
            let reason = "Approval nonce mismatch — possible IPC replay rejected".to_owned();
            self.emit_audit("security", "resolve_approval", RiskClass::Exec, &reason);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }

        let effective = if Utc::now() > pending.request.expires_at {
            ApprovalDecision::Expired
        } else {
            decision
        };

        let mode = self.inner.lock().await.network_mode;
        let outcome = match effective {
            ApprovalDecision::Approved => match pending.action {
                PendingActionKind::ExecCommand {
                    binary,
                    args,
                    working_dir,
                } => {
                    let spec = SafeProcessSpec {
                        binary,
                        args,
                        working_dir,
                        timeout: Duration::from_secs(20),
                        clear_env: true,
                    };
                    match SafeProcessRunner::run(&spec, &self.allowlist, &self.path_guard, mode)
                        .await
                    {
                        Ok(res) => {
                            let body = if !res.stdout_redacted.trim().is_empty() {
                                res.stdout_redacted.trim().to_owned()
                            } else if !res.stderr_redacted.trim().is_empty() {
                                res.stderr_redacted.trim().to_owned()
                            } else {
                                "(no output)".to_owned()
                            };
                            format!(
                                "EXECUTED '{}' [exit={:?}]:\n{body}",
                                pending.request.exact_command_or_path, res.exit_code
                            )
                        }
                        Err(err) => format!(
                            "EXEC FAILED '{}': {err}",
                            pending.request.exact_command_or_path
                        ),
                    }
                }
                PendingActionKind::FileMutation { path, new_content } => {
                    match SafeFileTools::apply_write_checked(&self.path_guard, &path, &new_content)
                    {
                        Ok(written) => {
                            format!("ATOMIC WRITE COMMITTED: {}", written.display())
                        }
                        Err(err) => format!("MUTATION FAILED: {err}"),
                    }
                }
            },
            ApprovalDecision::Denied => format!(
                "DENIED by operator: '{}'",
                pending.request.exact_command_or_path
            ),
            ApprovalDecision::Expired => format!(
                "EXPIRED (>120s TTL): '{}'",
                pending.request.exact_command_or_path
            ),
        };

        self.emit_audit(
            "hud-operator",
            &pending.request.exact_command_or_path,
            pending.request.risk,
            outcome.lines().next().unwrap_or("done"),
        );
        let _ = self.events.send(IpcEvent::ApprovalResolved {
            approval_id,
            decision: effective,
            outcome,
        });

        let rest = self.resting_state().await;
        self.transition_state(rest).await;
    }

    async fn handle_prompt(
        self: &Arc<Self>,
        turn_id: Uuid,
        text: String,
        model_override: Option<String>,
        use_byok: bool,
    ) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }

        let redacted_for_log = SecretRedactor::redact(trimmed);
        self.emit_audit("user", "submit_prompt", RiskClass::ReadOnly, &redacted_for_log);

        if let Some(rest) = trimmed.strip_prefix("/byok ") {
            self.handle_byok_prompt(turn_id, rest.trim().to_owned()).await;
            return;
        }
        if use_byok {
            self.handle_byok_prompt(turn_id, trimmed.to_owned()).await;
            return;
        }

        if let Some(reply) = self.try_builtin_command(trimmed).await {
            let profile = self.inner.lock().await.voice_profile.clone();
            if profile.tts_enabled && !trimmed.starts_with("/speak ") {
                let first_line = reply.lines().next().unwrap_or(&reply).to_owned();
                if first_line.len() <= 220 {
                    self.tts.speak_sentence(first_line, profile);
                }
            }
            let _ = self.events.send(IpcEvent::AssistantDelta {
                turn_id,
                chunk: reply,
                done: true,
                latency_ms: Some(1),
            });
            return;
        }

        // Natural-language Holo-Window & Tactical Map intent router (DE + EN)
        if let Some(reply) = self.try_natural_language_action(trimmed).await {
            let profile = self.inner.lock().await.voice_profile.clone();
            if profile.tts_enabled {
                self.tts.speak_sentence(reply.clone(), profile);
            }
            let _ = self.events.send(IpcEvent::AssistantDelta {
                turn_id,
                chunk: reply,
                done: true,
                latency_ms: Some(1),
            });
            return;
        }

        // Retrieve top local encrypted memories to enrich local prompt context cleanly.
        let memory_hits = self
            .memory
            .search(trimmed, 4, !use_byok)
            .await
            .unwrap_or_default();

        let (mode, model, mut messages) = {
            let mut guard = self.inner.lock().await;
            if use_byok && guard.network_mode == NetworkMode::OfflineLocked {
                let reason = "BYOK Cloud request blocked: Air-Gap (OfflineLocked) active".to_owned();
                let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
                return;
            }

            let chosen_model = model_override.unwrap_or_else(|| guard.active_model.clone());
            if guard.available_models.is_empty() && chosen_model.starts_with("none") {
                let msg = "Local Ollama daemon is active on 127.0.0.1:11434, no model pulled yet.\nPull a model via:  ollama pull qwen2.5:7b\nMeanwhile try: /open telemetry, /open memory, /open schematic, /remember key = value, /demo-exec, /demo-diff, /demo-tainted.";
                let _ = self.events.send(IpcEvent::AssistantDelta {
                    turn_id,
                    chunk: msg.to_owned(),
                    done: true,
                    latency_ms: Some(1),
                });
                return;
            }

            guard.history.push(ChatMessage {
                role: "user".to_owned(),
                content: trimmed.to_owned(),
                sensitivity: SensitivityLabel::LocalOnly,
            });
            if guard.history.len() > 17 {
                let overflow = guard.history.len() - 16;
                guard.history.drain(1..overflow);
            }

            (guard.network_mode, chosen_model, guard.history.clone())
        };

        if !memory_hits.is_empty() {
            let mut mem_block = String::from("Relevant verified local memories:\n");
            for m in &memory_hits {
                mem_block.push_str(&format!("- [{}] {}: {}\n", m.tier.as_label(), m.key, m.content));
            }
            messages.insert(
                1,
                ChatMessage {
                    role: "system".to_owned(),
                    content: mem_block,
                    sensitivity: SensitivityLabel::LocalOnly,
                },
            );
        }

        self.transition_state(AssistantState::Thinking).await;

        let engine = Arc::clone(self);
        let provider = self.provider.clone();
        let req = InferenceRequest {
            model: model.clone(),
            messages,
            max_tokens: 1024,
            temperature: 0.4,
            network_mode: mode,
        };

        let task = tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel(64);
            let stream_task = tokio::spawn(async move { provider.complete_stream(req, tx).await });

            let voice_profile = engine.inner.lock().await.voice_profile.clone();
            let mut sentence_acc = SentenceAccumulator::default();
            let mut full_reply = String::new();
            let mut speaking_started = false;

            while let Some(delta) = rx.recv().await {
                full_reply.push_str(&delta.chunk);
                if voice_profile.tts_enabled && !delta.chunk.is_empty() {
                    let sentences = sentence_acc.push_chunk(&delta.chunk);
                    for s in sentences {
                        if !speaking_started {
                            speaking_started = true;
                            engine.transition_state(AssistantState::Speaking).await;
                        }
                        engine.tts.speak_sentence(s, voice_profile.clone());
                    }
                }
                if let Some(lat) = delta.latency_ms {
                    let mut guard = engine.inner.lock().await;
                    guard.last_latency_ms = Some(lat);
                }
                let _ = engine.events.send(IpcEvent::AssistantDelta {
                    turn_id,
                    chunk: delta.chunk,
                    done: delta.done,
                    latency_ms: delta.latency_ms,
                });
            }

            if voice_profile.tts_enabled
                && let Some(tail) = sentence_acc.flush_remaining()
            {
                if !speaking_started {
                    engine.transition_state(AssistantState::Speaking).await;
                }
                engine.tts.speak_sentence(tail, voice_profile);
            }

            match stream_task.await {
                Ok(Ok(latency_ms)) => {
                    let mut guard = engine.inner.lock().await;
                    guard.last_latency_ms = Some(latency_ms);
                    guard.active_stream_abort = None;
                    if !full_reply.is_empty() {
                        guard.history.push(ChatMessage {
                            role: "assistant".to_owned(),
                            content: full_reply,
                            sensitivity: SensitivityLabel::LocalOnly,
                        });
                    }
                    drop(guard);
                    engine.emit_audit(
                        "inference",
                        &format!("local_complete:{model}"),
                        RiskClass::ReadOnly,
                        &format!("ok latency={latency_ms}ms"),
                    );
                }
                Ok(Err(err)) => {
                    let _ = engine.events.send(IpcEvent::Error {
                        message: format!("Local inference error ({model}): {err}"),
                    });
                    engine.transition_state(AssistantState::Error).await;
                    return;
                }
                Err(join_err) => {
                    info!("inference stream aborted/ended: {join_err}");
                }
            }

            let rest = engine.resting_state().await;
            engine.transition_state(rest).await;
        });

        let mut guard = self.inner.lock().await;
        if let Some(prev) = guard.active_stream_abort.replace(task.abort_handle()) {
            prev.abort();
        }
    }

    async fn try_builtin_command(&self, cmd: &str) -> Option<String> {
        if let Some(rest) = cmd.strip_prefix("/open ") {
            let target = rest.trim().to_ascii_lowercase();
            let (kind, subtitle) = match target.as_str() {
                "telemetry" | "hardware" => (
                    HoloWindowKind::Telemetry,
                    "LIVE SYSTEM TELEMETRY & MODEL RESIDENCY".to_owned(),
                ),
                "memory" | "vault" => {
                    self.broadcast_memories("").await;
                    (
                        HoloWindowKind::MemoryVault,
                        "ENCRYPTED LOCAL MEMORY INSPECTOR".to_owned(),
                    )
                }
                "audit" | "security" => (
                    HoloWindowKind::SecurityAudit,
                    "ZERO-TRUST APPROVALS & HMAC CHAIN".to_owned(),
                ),
                "schematic" | "holo" | "reactor" => (
                    HoloWindowKind::Schematic,
                    "REAL-TIME 3D WIREFRAME PROJECTION".to_owned(),
                ),
                "research" | "byok" | "web" => {
                    self.broadcast_byok_config().await;
                    (
                        HoloWindowKind::ResearchByok,
                        "EXPLICIT ONLINE RESEARCH & CLOUD BYOK".to_owned(),
                    )
                }
                _ => {
                    return Some(
                        "Unknown Holo-Window. Available: /open telemetry | /open memory | /open audit | /open schematic | /open research"
                            .to_owned(),
                    );
                }
            };
            let _ = self.events.send(IpcEvent::OpenHoloWindow {
                kind,
                title: kind.default_title().to_owned(),
                subtitle,
            });
            return Some(format!("Projected animated Holo-Window: {}", kind.default_title()));
        }

        if let Some(rest) = cmd.strip_prefix("/remember ") {
            let (key, val) = rest
                .split_once('=')
                .map_or(("note", rest.trim()), |(k, v)| (k.trim(), v.trim()));
            return match MemoryRecord::new_checked(
                MemoryTier::Fact,
                key.to_owned(),
                val.to_owned(),
                Provenance::UserExplicit,
            ) {
                Ok(rec) => {
                    if let Err(err) = self.memory.upsert(rec).await {
                        Some(format!("Vault error: {err}"))
                    } else {
                        self.emit_audit("memory", "remember", RiskClass::Mutate, key);
                        self.broadcast_memories("").await;
                        Some(format!(
                            "Encrypted and stored memory '{key}' (LocalOnly, XChaCha20-Poly1305)."
                        ))
                    }
                }
                Err(err) => {
                    let reason = format!("MEMORY BLOCKED: {err}");
                    let _ = self.events.send(IpcEvent::SecurityBlocked {
                        reason: reason.clone(),
                    });
                    Some(reason)
                }
            };
        }

        if let Some(rest) = cmd.strip_prefix("/research ") {
            let url = rest.trim().to_owned();
            if url.is_empty() {
                return Some("Usage: /research https://example.com (requires OnlineExplicit mode)".to_owned());
            }
            self.run_web_research(&url).await;
            return Some(format!("Dispatched explicit online research for {url}."));
        }

        if let Some(rest) = cmd.strip_prefix("/speak ") {
            let text = rest.trim();
            if text.is_empty() {
                return Some("Usage: /speak <sentence in German or English>".to_owned());
            }
            let profile = self.inner.lock().await.voice_profile.clone();
            self.tts.speak_sentence(text.to_owned(), profile);
            self.emit_audit("audio", "local_tts_speak", RiskClass::ReadOnly, "queued");
            return Some(format!("Speaking locally: \"{text}\""));
        }

        match cmd {
            "/voice" => {
                let guard = self.inner.lock().await;
                Some(format!(
                    "TTS: {} ({}) | STT: {}",
                    if guard.voice_profile.tts_enabled {
                        "ENABLED"
                    } else {
                        "MUTED"
                    },
                    self.tts.backend_summary(),
                    self.stt.readiness_summary()
                ))
            }
            "/status" => {
                let count = self.memory.export_all().await.map_or(0, |v| v.len());
                let guard = self.inner.lock().await;
                Some(format!(
                    "SYSTEM NOMINAL | STATE: {} | NETWORK: {:?} | MODEL: {} | VAULT: {count} encrypted records | VOICE: {} | STT: {}",
                    guard.state.as_label(),
                    guard.network_mode,
                    guard.active_model,
                    guard.voice_profile.voice_id,
                    self.stt.readiness_summary()
                ))
            }
            "/models" => {
                let models = self.provider.list_chat_models().await.unwrap_or_default();
                if models.is_empty() {
                    Some("No chat Ollama models detected on 127.0.0.1:11434. Install one via: ollama pull qwen3:8b".to_owned())
                } else {
                    Some(format!("Installed local chat models: {}", models.join(", ")))
                }
            }
            "/memories" => {
                self.broadcast_memories("").await;
                let all = self.memory.export_all().await.unwrap_or_default();
                if all.is_empty() {
                    Some("Encrypted vault is empty. Store a fact via: /remember key = value".to_owned())
                } else {
                    let lines: Vec<String> = all
                        .iter()
                        .take(10)
                        .map(|m| format!("- [{}] {}: {}", m.tier.as_label(), m.key, m.content))
                        .collect();
                    Some(format!("Encrypted memories ({}):\n{}", all.len(), lines.join("\n")))
                }
            }
            "/demo-exec" => {
                self.queue_exec_action("cargo --version", false).await;
                Some("Queued live sandboxed EXEC ('cargo --version') for HUD Approval.".to_owned())
            }
            "/demo-diff" => {
                self.queue_demo_diff_mutation().await;
                Some("Computed unified diff preview for 'data/jarvis_diagnostics_note.txt' — awaiting HUD Approval.".to_owned())
            }
            "/demo-tainted" => {
                self.queue_exec_action("rustc --version", true).await;
                Some("Queued TAINTED EXEC ('rustc --version') — escalated to DOUBLE-CONFIRM in HUD.".to_owned())
            }
            "/demo-shell" => {
                self.queue_exec_action("powershell.exe -c whoami", false)
                    .await;
                Some("Attempted forbidden shell invocation — blocked by Zero-Trust Allowlist.".to_owned())
            }
            _ => None,
        }
    }

    async fn start_push_to_talk(self: &Arc<Self>) {
        // Immediate Headset Barge-In: halt any ongoing TTS or Ollama stream first.
        self.tts.stop_immediate();
        {
            let mut guard = self.inner.lock().await;
            if let Some(abort) = guard.active_stream_abort.take() {
                abort.abort();
            }
            if guard.active_capture.is_some() {
                return;
            }
        }

        let (level_tx, mut level_rx) = mpsc::unbounded_channel();
        match start_ptt_capture(level_tx) {
            Ok(handle) => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.active_capture = Some(handle);
                }
                self.transition_state(AssistantState::Listening).await;
                self.emit_audit("audio", "ptt_start", RiskClass::ReadOnly, "mic active");

                let engine = Arc::clone(self);
                tokio::spawn(async move {
                    let mut last_sent = std::time::Instant::now();
                    while let Some(level) = level_rx.recv().await {
                        {
                            let mut guard = engine.inner.lock().await;
                            guard.live_audio_level = level;
                        }
                        if last_sent.elapsed() >= Duration::from_millis(50) || level == 0.0_f32 {
                            let _ = engine.events.send(IpcEvent::AudioLevel { level });
                            last_sent = std::time::Instant::now();
                        }
                    }
                });
            }
            Err(err) => {
                let _ = self.events.send(IpcEvent::Error {
                    message: format!("Microphone capture failed: {err}"),
                });
                self.transition_state(AssistantState::Error).await;
            }
        }
    }

    async fn stop_push_to_talk(self: &Arc<Self>) {
        let capture = {
            let mut guard = self.inner.lock().await;
            guard.live_audio_level = 0.0_f32;
            guard.active_capture.take()
        };
        let _ = self.events.send(IpcEvent::AudioLevel { level: 0.0_f32 });

        let Some(handle) = capture else {
            return;
        };

        self.transition_state(AssistantState::Transcribing).await;
        let language = self.inner.lock().await.voice_profile.language;
        let engine = Arc::clone(self);

        tokio::spawn(async move {
            match handle.stop_and_collect().await {
                Ok(pcm_16khz) => match engine.stt.transcribe(&pcm_16khz, language).await {
                    Ok(segment) => {
                        engine.emit_audit(
                            "audio",
                            "stt_transcribe",
                            RiskClass::ReadOnly,
                            &format!("chars={}", segment.text.len()),
                        );
                        let _ = engine.events.send(IpcEvent::TranscriptSubmitted {
                            text: segment.text.clone(),
                        });
                        let turn_id = Uuid::new_v4();
                        engine
                            .handle_prompt(turn_id, segment.text, None, false)
                            .await;
                    }
                    Err(err) => {
                        let _ = engine.events.send(IpcEvent::Error {
                            message: format!("Local STT: {err}"),
                        });
                        let rest = engine.resting_state().await;
                        engine.transition_state(rest).await;
                    }
                },
                Err(err) => {
                    let _ = engine.events.send(IpcEvent::Error {
                        message: format!("Audio capture error: {err}"),
                    });
                    let rest = engine.resting_state().await;
                    engine.transition_state(rest).await;
                }
            }
        });
    }

    pub async fn broadcast_byok_config(&self) {
        let guard = self.inner.lock().await;
        let preset = guard.byok_meta.preset;
        let key_present = self
            .secret_store
            .get_secret(preset.secret_slot_name())
            .ok()
            .flatten()
            .is_some();
        let view = ByokConfigView {
            preset,
            base_url: guard.byok_meta.base_url.clone(),
            model: guard.byok_meta.model.clone(),
            azure_api_version: guard.byok_meta.azure_api_version.clone(),
            max_tokens_cap: guard.byok_meta.max_tokens_cap,
            daily_cost_cap_usd: guard.byok_meta.daily_cost_cap_usd,
            spent_today_usd: guard.byok_spent_today_usd,
            key_stored_in_wincred: key_present,
        };
        drop(guard);
        let _ = self.events.send(IpcEvent::ByokConfigUpdated(view));
    }

    #[allow(clippy::too_many_arguments)]
    async fn save_byok_config(
        &self,
        preset: ByokProviderPreset,
        base_url: String,
        model: String,
        azure_api_version: String,
        api_key: Option<String>,
        max_tokens_cap: u32,
        daily_cost_cap_usd: f64,
    ) {
        if let Some(raw_key) = api_key {
            let trimmed = Zeroizing::new(raw_key.trim().to_owned());
            if !trimmed.is_empty()
                && let Err(err) = self
                    .secret_store
                    .set_secret(preset.secret_slot_name(), &trimmed)
            {
                let _ = self.events.send(IpcEvent::Error {
                    message: format!("Failed to store BYOK key in WinCred: {err}"),
                });
                return;
            }
        }

        let meta = PersistedByokMeta {
            preset,
            base_url: base_url.trim().to_owned(),
            model: model.trim().to_owned(),
            azure_api_version: if azure_api_version.trim().is_empty() {
                default_azure_api_version()
            } else {
                azure_api_version.trim().to_owned()
            },
            max_tokens_cap: max_tokens_cap.clamp(64, 8192),
            daily_cost_cap_usd: daily_cost_cap_usd.clamp(0.05_f64, 50.0_f64),
        };
        if let Ok(json) = serde_json::to_string_pretty(&meta) {
            let _ = std::fs::write(&self.byok_meta_path, json);
        }
        {
            let mut guard = self.inner.lock().await;
            guard.byok_meta = meta;
        }
        self.emit_audit(
            "security",
            "save_byok_config",
            RiskClass::Mutate,
            &format!("preset={} key isolated in WinCred", preset.as_label()),
        );
        self.broadcast_byok_config().await;
    }

    async fn run_web_research(&self, url: &str) {
        let (mode, policy) = {
            let guard = self.inner.lock().await;
            (guard.network_mode, guard.research_policy.clone())
        };
        match self.research_engine.fetch(url, mode, &policy).await {
            Ok(doc) => {
                {
                    let mut guard = self.inner.lock().await;
                    doc.apply_taint(&mut guard.session_taint);
                }
                self.emit_audit(
                    "research",
                    &doc.domain,
                    RiskClass::ReadOnly,
                    if doc.from_cache {
                        "fetched_cached (session TAINTED)"
                    } else {
                        "fetched_live (session TAINTED)"
                    },
                );
                let _ = self.events.send(IpcEvent::ResearchCompleted(ResearchResultView {
                    source_url: doc.source_url,
                    domain: doc.domain,
                    title: doc.title,
                    excerpt: doc.raw_excerpt,
                    from_cache: doc.from_cache,
                    tainted: true,
                    fetched_at: doc.fetched_at,
                }));
            }
            Err(err) => {
                let reason = format!("RESEARCH BLOCKED: {err}");
                self.emit_audit("research", url, RiskClass::ReadOnly, &reason);
                let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            }
        }
    }

    async fn handle_byok_prompt(self: &Arc<Self>, turn_id: Uuid, prompt: String) {
        let (mode, meta, spent, voice_profile) = {
            let guard = self.inner.lock().await;
            (
                guard.network_mode,
                guard.byok_meta.clone(),
                guard.byok_spent_today_usd,
                guard.voice_profile.clone(),
            )
        };

        if mode != NetworkMode::OnlineExplicit {
            let reason = "BYOK BLOCKED: Air-Gap (OfflineLocked) is active. Unlock ONLINE mode explicitly first.".to_owned();
            self.emit_audit("byok", "cloud_prompt", RiskClass::ReadOnly, &reason);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }
        if spent >= meta.daily_cost_cap_usd {
            let reason = format!(
                "BYOK BLOCKED: Daily cost hardcap (${:.2}) reached",
                meta.daily_cost_cap_usd
            );
            self.emit_audit("byok", "cost_cap", RiskClass::ReadOnly, &reason);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }

        let Ok(Some(api_key)) = self.secret_store.get_secret(meta.preset.secret_slot_name()) else {
            let reason = format!(
                "BYOK BLOCKED: No {} API key stored in Windows Credential Manager. Open RESEARCH / BYOK window to add your key.",
                meta.preset.as_label()
            );
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        };

        // DLP: ONLY fetch memories explicitly tagged `CloudAllowed`!
        let cloud_memories = self.memory.search(&prompt, 4, false).await.unwrap_or_default();
        let mut messages = vec![ChatMessage {
            role: "system".to_owned(),
            content: SYSTEM_PROMPT_JARVIS.to_owned(),
            sensitivity: SensitivityLabel::CloudAllowed,
        }];
        if !cloud_memories.is_empty() {
            let mut block = String::from("User-approved cloud-safe context:\n");
            for m in &cloud_memories {
                block.push_str(&format!("- {}: {}\n", m.key, m.content));
            }
            messages.push(ChatMessage {
                role: "system".to_owned(),
                content: block,
                sensitivity: SensitivityLabel::CloudAllowed,
            });
        }
        messages.push(ChatMessage {
            role: "user".to_owned(),
            content: prompt,
            sensitivity: SensitivityLabel::CloudAllowed,
        });

        let provider = match ByokCloudProvider::new(
            meta.preset,
            &meta.base_url,
            meta.azure_api_version.clone(),
            api_key,
            meta.max_tokens_cap,
            Duration::from_secs(60),
        ) {
            Ok(p) => p,
            Err(err) => {
                let _ = self.events.send(IpcEvent::Error {
                    message: format!("BYOK config error: {err}"),
                });
                return;
            }
        };

        self.transition_state(AssistantState::Thinking).await;
        let engine = Arc::clone(self);
        let req = InferenceRequest {
            model: meta.model.clone(),
            messages,
            max_tokens: meta.max_tokens_cap,
            temperature: 0.4,
            network_mode: mode,
        };

        tokio::spawn(async move {
            match provider.complete(req).await {
                Ok(resp) => {
                    // Conservative blended cost estimate (~$2 / 1M tokens) for local budget tracking.
                    let tokens = f64::from(resp.prompt_tokens + resp.completion_tokens);
                    let est_cost = (tokens / 1_000_000.0_f64) * 2.0_f64;
                    {
                        let mut guard = engine.inner.lock().await;
                        guard.byok_spent_today_usd += est_cost;
                        guard.last_latency_ms = Some(resp.latency_ms);
                    }
                    engine.broadcast_byok_config().await;
                    if voice_profile.tts_enabled {
                        engine.transition_state(AssistantState::Speaking).await;
                        engine
                            .tts
                            .speak_sentence(resp.content.clone(), voice_profile);
                    }
                    let _ = engine.events.send(IpcEvent::AssistantDelta {
                        turn_id,
                        chunk: resp.content,
                        done: true,
                        latency_ms: Some(resp.latency_ms),
                    });
                    engine.emit_audit(
                        "byok",
                        &format!("cloud_complete:{}", resp.model),
                        RiskClass::ReadOnly,
                        &format!("ok tokens={tokens:.0} latency={}ms", resp.latency_ms),
                    );
                }
                Err(err) => {
                    let _ = engine.events.send(IpcEvent::Error {
                        message: format!("BYOK inference failed: {err}"),
                    });
                    engine.transition_state(AssistantState::Error).await;
                    return;
                }
            }
            let rest = engine.resting_state().await;
            engine.transition_state(rest).await;
        });
    }

    async fn open_map_projection(&self, query: &str) -> String {
        let mode = self.inner.lock().await.network_mode;
        match crate::map_atlas::resolve_city_map(query, mode).await {
            Some(payload) => {
                let title = format!(
                    "J.A.R.V.I.S. // MAP: {}, {}",
                    payload.city.to_ascii_uppercase(),
                    payload.country.to_ascii_uppercase()
                );
                let subtitle = format!(
                    "{:.4}°N, {:.4}°E // {}",
                    payload.lat, payload.lon, payload.source
                );
                let summary = format!(
                    "Kartenprojektion für {} ({}) wird geöffnet, Sir. Koordinaten {:.2} Nord, {:.2} Ost.",
                    payload.city, payload.country, payload.lat, payload.lon
                );
                let _ = self.events.send(IpcEvent::MapProjected(payload));
                let _ = self.events.send(IpcEvent::OpenHoloWindow {
                    kind: HoloWindowKind::MapView,
                    title,
                    subtitle,
                });
                self.emit_audit("holo", "open_map", RiskClass::ReadOnly, query);
                summary
            }
            None => format!(
                "'{query}' ist nicht im Offline-Atlas (verfügbar offline: London, Zürich, Bern, Basel, Berlin, Paris, New York, Tokio). Für beliebige Orte weltweit bitte ONLINE-Modus aktivieren."
            ),
        }
    }

    async fn try_natural_language_action(&self, prompt: &str) -> Option<String> {
        if let Some(city) = crate::map_atlas::extract_map_city_intent(prompt) {
            return Some(self.open_map_projection(&city).await);
        }

        let lower = prompt.to_ascii_lowercase();
        let wants_open = lower.contains("öffne")
            || lower.contains("oeffne")
            || lower.contains("zeig")
            || lower.contains("open ")
            || lower.contains("show ");
        if !wants_open {
            return None;
        }

        let target = if lower.contains("telemetr") || lower.contains("hardware") || lower.contains("auslastung") {
            Some((HoloWindowKind::Telemetry, "Telemetrie-Fenster wird geöffnet, Sir."))
        } else if lower.contains("speicher") || lower.contains("gedächtnis") || lower.contains("memory") {
            self.broadcast_memories("").await;
            Some((HoloWindowKind::MemoryVault, "Verschlüsselter Speicher-Vault wird geöffnet, Sir."))
        } else if lower.contains("sicherheit") || lower.contains("audit") || lower.contains("security") {
            Some((HoloWindowKind::SecurityAudit, "Sicherheits- und Audit-Fenster wird geöffnet, Sir."))
        } else if lower.contains("hologramm") || lower.contains("schematic") || lower.contains("reaktor") {
            Some((HoloWindowKind::Schematic, "Holografische 3D-Projektion wird gestartet, Sir."))
        } else if lower.contains("recherche") || lower.contains("api key") || lower.contains("byok") {
            self.broadcast_byok_config().await;
            Some((HoloWindowKind::ResearchByok, "Recherche- und BYOK-Fenster wird geöffnet, Sir."))
        } else {
            None
        };

        if let Some((kind, msg)) = target {
            let _ = self.events.send(IpcEvent::OpenHoloWindow {
                kind,
                title: kind.default_title().to_owned(),
                subtitle: "VOICE / DIRECTIVE PROJECTION".to_owned(),
            });
            return Some(msg.to_owned());
        }
        None
    }
}

fn language_mode_code(mode: LanguageMode) -> &'static str {
    match mode {
        LanguageMode::German => "DE",
        LanguageMode::English => "EN",
        LanguageMode::AutoBilingual => "AUTO",
    }
}
