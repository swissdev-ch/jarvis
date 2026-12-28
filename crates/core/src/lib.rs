//! Core domain types, state machine, IPC protocol, Holo-Window descriptors,
//! memory views, taint tracking, and hardware telemetry.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Named Pipe address on Windows for unprivileged HUD <-> privileged daemon IPC.
pub const DEFAULT_IPC_PIPE: &str = r"\\.\pipe\jarvis-daemon-v1";

/// Deterministic operational state machine shared between daemon and HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AssistantState {
    #[default]
    Idle,
    Listening,
    Transcribing,
    Thinking,
    Speaking,
    AwaitingApproval,
    OfflineLocked,
    Error,
}

impl AssistantState {
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Listening => "LISTENING",
            Self::Transcribing => "TRANSCRIBING",
            Self::Thinking => "THINKING",
            Self::Speaking => "SPEAKING",
            Self::AwaitingApproval => "AWAITING_APPROVAL",
            Self::OfflineLocked => "OFFLINE_LOCKED",
            Self::Error => "ERROR",
        }
    }
}

/// Hard network egress mode. Defaults to `OfflineLocked` (Air-Gap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NetworkMode {
    /// No external HTTP client may be constructed or invoked. Loopback only.
    #[default]
    OfflineLocked,
    /// User explicitly unlocked online mode for BYOK / web research.
    OnlineExplicit,
}

/// Capability risk tiers enforced by `jarvis-security`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskClass {
    ReadOnly,
    Mutate,
    Exec,
    Destructive,
}

impl RiskClass {
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ_ONLY",
            Self::Mutate => "MUTATE",
            Self::Exec => "EXEC",
            Self::Destructive => "DESTRUCTIVE",
        }
    }
}

/// Sensitivity classification for memory records and context slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SensitivityLabel {
    /// Never permitted to leave the local machine (default for all memory).
    #[default]
    LocalOnly,
    /// Explicitly marked safe by the user for BYOK cloud egress (after redaction).
    CloudAllowed,
}

/// Origin of untrusted data that entered the current turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaintSource {
    FileContent { path_label: String },
    WebPage { domain: String },
    Clipboard,
    ExternalToolOutput { tool_name: String },
}

/// Tracks whether untrusted content influenced the current assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TaintState {
    sources: Vec<TaintSource>,
}

impl TaintState {
    #[must_use]
    pub const fn clean() -> Self {
        Self {
            sources: Vec::new(),
        }
    }

    pub fn mark_tainted(&mut self, source: TaintSource) {
        self.sources.push(source);
    }

    #[must_use]
    pub fn is_tainted(&self) -> bool {
        !self.sources.is_empty()
    }

    #[must_use]
    pub fn sources(&self) -> &[TaintSource] {
        &self.sources
    }
}

/// Pending approval item presented in the Iron-Man HUD before any privileged action runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: Uuid,
    pub tool_name: String,
    pub risk: RiskClass,
    pub summary: String,
    pub exact_command_or_path: String,
    pub dry_run_preview: Option<String>,
    pub tainted_turn: bool,
    pub require_double_confirm: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub nonce: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    Approved,
    Denied,
    Expired,
}

/// Lightweight DTO of an encrypted memory entry for the HUD Memory Vault Inspector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryItemView {
    pub id: Uuid,
    pub tier: String,
    pub key: String,
    pub content: String,
    pub sensitivity: SensitivityLabel,
    pub pinned: bool,
    pub updated_at: DateTime<Utc>,
}

/// Kinds of dynamic animated secondary OS windows that J.A.R.V.I.S. can spawn on demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HoloWindowKind {
    Telemetry,
    MemoryVault,
    SecurityAudit,
    Schematic,
    ResearchByok,
    MapView,
}

impl HoloWindowKind {
    #[must_use]
    pub const fn default_title(self) -> &'static str {
        match self {
            Self::Telemetry => "J.A.R.V.I.S. // HARDWARE TELEMETRY",
            Self::MemoryVault => "J.A.R.V.I.S. // ENCRYPTED MEMORY VAULT",
            Self::SecurityAudit => "J.A.R.V.I.S. // ZERO-TRUST SECURITY & AUDIT",
            Self::Schematic => "J.A.R.V.I.S. // HOLOGRAPHIC SCHEMATIC",
            Self::ResearchByok => "J.A.R.V.I.S. // ONLINE RESEARCH & BYOK",
            Self::MapView => "J.A.R.V.I.S. // TACTICAL MAP PROJECTION",
        }
    }
}

/// Landmark marker placed on the OLED Tactical Map Holo-Window (normalized offset from city center).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapLandmark {
    pub label: String,
    pub dx: f32,
    pub dy: f32,
}

/// Geographic projection payload rendered inside `HoloWindowKind::MapView`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapLocationPayload {
    pub city: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
    pub source: String,
    pub landmarks: Vec<MapLandmark>,
    /// Stylized waterway / coastline vector path in normalized `-1.0..=1.0` coordinates.
    pub waterway_path: Vec<[f32; 2]>,
}

impl Default for MapLocationPayload {
    fn default() -> Self {
        Self {
            city: "London".to_owned(),
            country: "United Kingdom".to_owned(),
            lat: 51.5074_f64,
            lon: -0.1278_f64,
            source: "OFFLINE VECTOR ATLAS".to_owned(),
            landmarks: vec![
                MapLandmark { label: "BIG BEN".to_owned(), dx: -0.08, dy: 0.05 },
                MapLandmark { label: "TOWER BRIDGE".to_owned(), dx: 0.24, dy: 0.03 },
                MapLandmark { label: "HYDE PARK".to_owned(), dx: -0.34, dy: -0.04 },
                MapLandmark { label: "CANARY WHARF".to_owned(), dx: 0.52, dy: 0.08 },
                MapLandmark { label: "BUCKINGHAM PALACE".to_owned(), dx: -0.19, dy: 0.09 },
            ],
            waterway_path: vec![
                [-0.95, 0.32], [-0.62, 0.24], [-0.36, 0.28], [-0.14, 0.12],
                [0.04, -0.02], [0.22, 0.02], [0.40, 0.16], [0.56, 0.06],
                [0.74, -0.06], [0.96, 0.04],
            ],
        }
    }
}

/// Built-in Cloud BYOK provider presets (pre-fills endpoint, auth style, and default model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ByokProviderPreset {
    #[default]
    OpenAi,
    GoogleGemini,
    AzureOpenAi,
    Custom,
}

impl ByokProviderPreset {
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::OpenAi => "OPENAI",
            Self::GoogleGemini => "GOOGLE GEMINI",
            Self::AzureOpenAi => "AZURE OPENAI",
            Self::Custom => "CUSTOM",
        }
    }

    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::OpenAi => "https://api.openai.com/v1/",
            Self::GoogleGemini => "https://generativelanguage.googleapis.com/v1beta/openai/",
            Self::AzureOpenAi => {
                "https://YOUR-RESOURCE.openai.azure.com/openai/deployments/YOUR-DEPLOYMENT/"
            }
            Self::Custom => "https://api.openai.com/v1/",
        }
    }

    #[must_use]
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::OpenAi => "gpt-4o-mini",
            Self::GoogleGemini => "gemini-2.5-flash",
            Self::AzureOpenAi => "gpt-4o-mini",
            Self::Custom => "gpt-4o-mini",
        }
    }

    #[must_use]
    pub const fn secret_slot_name(self) -> &'static str {
        match self {
            Self::OpenAi => "byok_key_openai_v1",
            Self::GoogleGemini => "byok_key_google_gemini_v1",
            Self::AzureOpenAi => "byok_key_azure_openai_v1",
            Self::Custom => "byok_key_custom_v1",
        }
    }
}

/// Sanitized BYOK cloud provider metadata shared with the HUD (NEVER contains raw API keys).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByokConfigView {
    pub preset: ByokProviderPreset,
    pub base_url: String,
    pub model: String,
    pub azure_api_version: String,
    pub max_tokens_cap: u32,
    pub daily_cost_cap_usd: f64,
    pub spent_today_usd: f64,
    pub key_stored_in_wincred: bool,
}

impl Default for ByokConfigView {
    fn default() -> Self {
        Self {
            preset: ByokProviderPreset::OpenAi,
            base_url: ByokProviderPreset::OpenAi.default_base_url().to_owned(),
            model: ByokProviderPreset::OpenAi.default_model().to_owned(),
            azure_api_version: "2024-10-21".to_owned(),
            max_tokens_cap: 1024,
            daily_cost_cap_usd: 2.00_f64,
            spent_today_usd: 0.0_f64,
            key_stored_in_wincred: false,
        }
    }
}

/// Isolated, untrusted web research excerpt sent to the HUD with mandatory provenance & taint flag.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchResultView {
    pub source_url: String,
    pub domain: String,
    pub title: String,
    pub excerpt: String,
    pub from_cache: bool,
    pub tainted: bool,
    pub fetched_at: DateTime<Utc>,
}

/// Local hardware and model-budget telemetry displayed in HUD instruments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub cpu_usage_pct: f32,
    pub active_model: String,
    pub last_inference_latency_ms: Option<u64>,
    pub network_mode: NetworkMode,
    pub state: AssistantState,
    pub audio_level: f32,
    pub captured_at: DateTime<Utc>,
}

/// Strictly typed IPC messages sent from unprivileged HUD to local daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum IpcRequest {
    Handshake {
        client_version: String,
        session_token: String,
    },
    SubmitPrompt {
        turn_id: Uuid,
        text: String,
        model_override: Option<String>,
        use_byok: bool,
    },
    ResolveApproval {
        approval_id: Uuid,
        nonce: String,
        decision: ApprovalDecision,
    },
    SetNetworkMode {
        mode: NetworkMode,
    },
    SelectModel {
        model: String,
    },
    SimulatePrivilegedAction {
        command: String,
        tainted: bool,
    },
    SimulateDiffMutation,
    ListMemories {
        query: String,
    },
    AddMemory {
        tier: String,
        key: String,
        content: String,
    },
    SetMemoryPin {
        id: Uuid,
        pinned: bool,
    },
    SetMemorySensitivity {
        id: Uuid,
        sensitivity: SensitivityLabel,
    },
    ForgetMemory {
        id: Uuid,
    },
    StartPushToTalk,
    StopPushToTalk,
    SetVoiceEnabled {
        enabled: bool,
    },
    SetVoiceLanguage {
        lang: String,
    },
    OpenMapCity {
        query: String,
    },
    SaveByokConfig {
        preset: ByokProviderPreset,
        base_url: String,
        model: String,
        azure_api_version: String,
        api_key: Option<String>,
        max_tokens_cap: u32,
        daily_cost_cap_usd: f64,
    },
    SelectByokPreset {
        preset: ByokProviderPreset,
    },
    DeleteByokKey {
        preset: ByokProviderPreset,
    },
    RunWebResearch {
        url: String,
    },
    UpdateResearchDomains {
        allowlist: Vec<String>,
        denylist: Vec<String>,
    },
    TriggerBargeIn,
    RequestTelemetry,
    RefreshModels,
}

/// Strictly typed IPC events pushed from local daemon to HUD.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum IpcEvent {
    HandshakeAck {
        daemon_version: String,
        initial_state: AssistantState,
        network_mode: NetworkMode,
        active_model: String,
        available_models: Vec<String>,
        vault_record_count: usize,
        vault_cipher: String,
        tts_enabled: bool,
        stt_status: String,
    },
    AudioLevel {
        level: f32,
    },
    VoiceStatus {
        tts_enabled: bool,
        language_code: String,
        stt_status: String,
    },
    MapProjected(MapLocationPayload),
    TranscriptSubmitted {
        text: String,
    },
    ByokConfigUpdated(ByokConfigView),
    ResearchCompleted(ResearchResultView),
    StateChanged {
        from: AssistantState,
        to: AssistantState,
    },
    NetworkModeChanged {
        mode: NetworkMode,
    },
    ModelsUpdated {
        active_model: String,
        available_models: Vec<String>,
    },
    OpenHoloWindow {
        kind: HoloWindowKind,
        title: String,
        subtitle: String,
    },
    MemoriesUpdated {
        records: Vec<MemoryItemView>,
        vault_cipher: String,
    },
    ApprovalQueued(ApprovalRequest),
    ApprovalResolved {
        approval_id: Uuid,
        decision: ApprovalDecision,
        outcome: String,
    },
    AssistantDelta {
        turn_id: Uuid,
        chunk: String,
        done: bool,
        latency_ms: Option<u64>,
    },
    AuditLine {
        line: String,
    },
    Telemetry(TelemetrySnapshot),
    SecurityBlocked {
        reason: String,
    },
    Error {
        message: String,
    },
}

/// Encodes any IPC message into a single newline-delimited JSON frame.
pub fn encode_ipc_line<T: Serialize>(msg: &T) -> Result<String, CoreError> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    Ok(line)
}

/// Decodes a single newline-delimited JSON IPC frame.
pub fn decode_ipc_line<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, CoreError> {
    Ok(serde_json::from_str(line.trim())?)
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidStateTransition {
        from: AssistantState,
        to: AssistantState,
    },
    #[error("offline air-gap lock active: {0}")]
    OfflineLocked(String),
    #[error("serialization failure: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_roundtrip_preserves_request_and_event() -> Result<(), Box<dyn std::error::Error>> {
        let req = IpcRequest::SetNetworkMode {
            mode: NetworkMode::OfflineLocked,
        };
        let wire = encode_ipc_line(&req)?;
        assert!(wire.ends_with('\n'));
        let decoded: IpcRequest = decode_ipc_line(&wire)?;
        assert!(matches!(
            decoded,
            IpcRequest::SetNetworkMode {
                mode: NetworkMode::OfflineLocked
            }
        ));
        Ok(())
    }
}
