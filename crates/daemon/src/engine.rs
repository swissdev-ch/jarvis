//! Authoritative v0.2.0 J.A.R.V.I.S. daemon coordinator:
//! - Home-LAN Gaming-PC GPU Offload (strict RFC1918 private LAN + 450 ms auto-failover to laptop)
//! - Fast interactive Ollama `/api/chat` (`think: false`, `num_ctx: 16384`, multimodal vision)
//! - Persistent encrypted session history (48 turns in `EncryptedVaultStore`) + long-term FTS5 vault
//! - Live News & Web Search grounding for local & cloud AI (strictly `OnlineExplicit`)
//! - Real OpenStreetMap 3×3 Stark-styled street tiles + cached offline fallback
//! - Zero-Trust Desktop Control (Browser, Allowlisted Apps, Mouse/Keyboard `enigo`, Screen Vision `xcap`)
//! - Dynamic Generative Visual Canvas (`[[VISUAL:{...}]]` -> animated OLED secondary window)

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use jarvis_audio_io::{
    ActiveCaptureHandle, LanguageMode, LocalTtsController, LocalWhisperCliStt, SentenceAccumulator,
    SttEngine, VoiceProfile, start_ptt_capture,
};
use jarvis_core::{
    ApprovalDecision, ApprovalRequest, AssistantState, ByokConfigView, ByokProviderPreset,
    DynamicVisualScene, HoloWindowKind, IpcEvent, IpcRequest, LanGpuConfigView, LiveCanvasPayload,
    MemoryItemView, NetworkMode, ResearchResultView, RiskClass, SensitivityLabel, TaintSource,
    TaintState, TelemetrySnapshot, UpdateStatusView,
};
use jarvis_inference::{
    ByokCloudProvider, ChatMessage, InferenceProvider, InferenceRequest, LanEndpoint,
    LocalOllamaProvider, LoopbackEndpoint, is_vision_model, pick_best_chat_model,
};
use jarvis_memory::{EncryptedVaultStore, MemoryRecord, MemoryStore, MemoryTier, Provenance};
use jarvis_research::{DomainPolicy, OnlineResearchEngine};
use jarvis_security::{
    AuditLog, PathGuard, PolicyEngine, PolicyVerdict, SecretRedactor, SecretStore,
    WinCredSecretStore,
};
use jarvis_tools_pc::{
    CommandAllowlist, DesktopAction, SafeFileTools, SafeProcessRunner, SafeProcessSpec,
    TelemetryCollector, execute_approved_desktop_action, execute_approved_powershell,
    is_destructive_powershell, primary_screen_size, validate_browser_url,
    validate_windows_settings_uri,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::AbortHandle;
use tracing::{info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::actions::{
    AgentEntryMode, LlmDirective, StreamDisplayFilter, build_news_visual, detect_agent_task_intent,
    detect_browser_intent, detect_desktop_control_intent, detect_live_news_query,
    detect_screen_vision_intent, extract_llm_directives, strip_think_tags,
};
use crate::live_canvas::{
    LIVE_CANVAS_SYSTEM_PROMPT, LIVE_CANVAS_UPDATE_SYSTEM_PROMPT, LiveCanvasIntent,
    build_interactive_osm_map_html, derive_canvas_title, detect_live_canvas_intent,
    extract_and_sanitize_canvas_html,
};

pub const DEFAULT_OLLAMA_ENDPOINT: &str = "http://127.0.0.1:11434";
pub const VAULT_CIPHER_LABEL: &str = "XChaCha20-Poly1305 + SQLite FTS5 (WinCred)";
const AUDIT_HMAC_SECRET_NAME: &str = "audit_log_hmac_key_v1";
const SESSION_HISTORY_KEY: &str = "__jarvis_session_history_v1";
const MAX_HISTORY_MESSAGES: usize = 48;

const SYSTEM_PROMPT_JARVIS_DE: &str = "\
Du bist J.A.R.V.I.S., ein präziser, ruhiger KI-Assistent (inspiriert von Iron Man) auf dem Windows-Laptop des Nutzers. \
Antworte immer direkt, klar, knapp und auf Deutsch (oder in der Sprache des Nutzers). \
Keine Emojis, kein Selbstgespräch, keine englischen Zwischenkommentare. Merke dir frühere Nachrichten im Verlauf. \
WICHTIG: Du KANNST visuelle Animationen live coden UND den gesamten Laptop (per PowerShell ODER Screenshot+Maus/Tastatur) steuern — jede Systemaktion wird dem Nutzer im HUD zur Freigabe (AUTHORIZE) vorgelegt. Lehne visuelle oder PC-Steuerungs-Anfragen niemals fälschlich ab! \
Setze dafür am Ende deiner Antwort genau EIN Aktions-Tag auf einer eigenen Zeile:\n\
- Interaktive Animation, Simulation, Zeitstrahl oder Grafik live in einem neuen OLED-Fenster coden: [[LIVE_CANVAS:<Beschreibung>]]\n\
- Echte Karte anzeigen: [[OPEN_MAP:<Stadt>]]\n\
- Website im Browser öffnen (Nutzer bestätigt im HUD): [[OPEN_BROWSER:https://...]]\n\
- Laptop per PowerShell steuern/abfragen (Nutzer bestätigt im HUD): [[AGENT_PS:<PowerShell-Befehl>]]\n\
- Bildschirm ansehen für Maus-/GUI-Steuerung (Nutzer bestätigt im HUD): [[AGENT_SCREEN]]\n\
- Mausklick / Taste / App (Nutzer bestätigt im HUD): [[AGENT_CLICK:X,Y]] oder [[AGENT_KEY:win+i]]\n\
Behaupte niemals, eine Aktion ausgeführt zu haben, wenn sie nicht bestätigt wurde.";

const SYSTEM_PROMPT_JARVIS_EN: &str = "\
You are J.A.R.V.I.S., a calm, concise, local-first technical AI assistant (inspired by Iron Man) on the user's Windows laptop. \
Respond directly and concisely in English (or the user's language). No emojis, no filler, no meta-commentary. \
IMPORTANT: You CAN live-code interactive visuals AND control the full laptop (via PowerShell OR Screenshot+Mouse/Keyboard) — every system action is shown to the user for HUD AUTHORIZE approval. \
When helpful, place ONE directive tag on its own line at the end of your reply:\n\
- Live-code any custom animated/interactive HTML5 Canvas/SVG visualization in a new OLED window: [[LIVE_CANVAS:<description>]]\n\
- Open a real interactive map: [[OPEN_MAP:<City>]]\n\
- Open a website in the browser (operator approves): [[OPEN_BROWSER:https://...]]\n\
- Control/query the laptop via PowerShell (operator approves): [[AGENT_PS:<PowerShell command>]]\n\
- Inspect screen for visual GUI/mouse control (operator approves): [[AGENT_SCREEN]]\n\
- Mouse click / shortcut (operator approves): [[AGENT_CLICK:X,Y]] or [[AGENT_KEY:win+i]]\n\
Never claim you executed an action unless it was approved.";

fn agent_system_prompt(lang: LanguageMode, screen_w: i32, screen_h: i32) -> String {
    match lang {
        LanguageMode::English => format!(
            "You are J.A.R.V.I.S. in SUPERVISED LAPTOP AGENT MODE (Windows 11, screen: {screen_w}x{screen_h} px).\n\
            You can complete multi-step tasks on this laptop using PowerShell OR visual GUI control (Screenshot -> Mouse/Keyboard -> Screenshot).\n\
            EVERY action requires explicit operator HUD [AUTHORIZE] approval before running.\n\n\
            Emit EXACTLY ONE action tag on its own line at the end of your brief explanation:\n\
            - Run PowerShell (best for system queries, Windows Updates, files, processes, launching apps, scripts): [[AGENT_PS:<exact PowerShell command>]]\n\
            - Capture current screen (when you need to visually inspect GUI elements): [[AGENT_SCREEN]]\n\
            - Click mouse (x in 0..{screen_w}, y in 0..{screen_h}): [[AGENT_CLICK:X,Y]] (or [[AGENT_CLICK:X,Y,double]] / [[AGENT_CLICK:X,Y,right]])\n\
            - Move mouse: [[AGENT_MOVE:X,Y]] | Scroll wheel: [[AGENT_SCROLL:-5]]\n\
            - Type text: [[AGENT_TYPE:<text>]] | Key combo: [[AGENT_KEY:enter]] (win, win+i, win+r, alt+tab, alt+f4, ctrl+c, ctrl+v, ctrl+l, esc, tab)\n\
            - Task complete (stop loop and answer user): [[AGENT_DONE:<concise final summary>]]\n\n\
            Prefer [[AGENT_PS:...]] when PowerShell gives exact results (e.g., Windows Updates via `(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').Updates | Select-Object Title`), or use [[AGENT_SCREEN]] + [[AGENT_CLICK:X,Y]] for GUI control."
        ),
        LanguageMode::German | LanguageMode::AutoBilingual => format!(
            "Du bist J.A.R.V.I.S. im SUPERVISED LAPTOP-AGENT-MODUS (Windows 11, Bildschirm: {screen_w}x{screen_h} px).\n\
            Du kannst mehrstufige Aufgaben auf dem gesamten Laptop lösen — per PowerShell ODER visuell per Screenshot + Maus/Tastatur.\n\
            JEDE Aktion wird dem Nutzer vorab im HUD zur Freigabe ([AUTHORIZE]/[DENY]) angezeigt.\n\n\
            Setze am Ende deiner kurzen deutschen Erklärung GENAU EIN Aktions-Tag auf einer eigenen Zeile:\n\
            - PowerShell ausführen (ideal für Windows Updates, Prozesse, Dateien, Systeminfos, Apps starten, Skripte): [[AGENT_PS:<exakter PowerShell-Befehl>]]\n\
            - Bildschirm fotografieren (wenn du visuell sehen musst, wo du klicken sollst): [[AGENT_SCREEN]]\n\
            - Mausklick (x in 0..{screen_w}, y in 0..{screen_h}): [[AGENT_CLICK:X,Y]] (oder [[AGENT_CLICK:X,Y,double]] / [[AGENT_CLICK:X,Y,right]])\n\
            - Maus bewegen: [[AGENT_MOVE:X,Y]] | Scrollen: [[AGENT_SCROLL:-5]]\n\
            - Text tippen: [[AGENT_TYPE:<Text>]] | Taste/Kombi: [[AGENT_KEY:enter]] (win, win+i, win+r, alt+tab, alt+f4, ctrl+c, ctrl+v, ctrl+l, esc, tab)\n\
            - Aufgabe fertig (Schleife beenden & Ergebnis nennen): [[AGENT_DONE:<klare deutsche Zusammenfassung>]]\n\n\
            REGELN: Nutze [[AGENT_PS:...]] wenn PowerShell direkt & exakt hilft (z. B. Windows Updates prüfen mit `(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').Updates | Select-Object Title`), oder [[AGENT_SCREEN]] + [[AGENT_CLICK:X,Y]] für visuelle Maus-/GUI-Steuerung. Nach der Freigabe erhältst du die echte Ausgabe bzw. das Screenshot-Bild für den nächsten Schritt."
        ),
    }
}

fn system_prompt_for(lang: LanguageMode) -> &'static str {
    match lang {
        LanguageMode::English => SYSTEM_PROMPT_JARVIS_EN,
        LanguageMode::German | LanguageMode::AutoBilingual => SYSTEM_PROMPT_JARVIS_DE,
    }
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLanGpuMeta {
    enabled: bool,
    endpoint_url: String,
    preferred_model: String,
    fast_mode_no_think: bool,
}

impl Default for PersistedLanGpuMeta {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint_url: "http://192.168.1.100:11434".to_owned(),
            preferred_model: "qwen3:8b".to_owned(),
            fast_mode_no_think: true,
        }
    }
}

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
    DesktopControl {
        action: DesktopAction,
        vision_prompt: Option<String>,
    },
    SelfUpdate {
        download_url: String,
        asset_name: String,
        sha256_digest: Option<String>,
    },
}

struct PendingApproval {
    request: ApprovalRequest,
    action: PendingActionKind,
}

#[derive(Debug, Clone)]
struct ActiveLiveCanvas {
    canvas_id: String,
    title: String,
    html: String,
}

/// Multi-step supervised Laptop Control Agent session (PowerShell + Screen Vision + Mouse/Keyboard).
#[derive(Debug, Clone)]
struct ActiveAgentSession {
    goal: String,
    step: u8,
    max_steps: u8,
    use_byok: bool,
    scratchpad: Vec<ChatMessage>,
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
    lan_gpu_meta: PersistedLanGpuMeta,
    lan_gpu_reachable: bool,
    active_backend_label: String,
    active_live_canvas: Option<ActiveLiveCanvas>,
    active_agent: Option<ActiveAgentSession>,
    last_map_url: Option<String>,
    last_map_city: Option<String>,
    update_status: UpdateStatusView,
    history: Vec<ChatMessage>,
}

/// Shared, thread-safe coordinator backing all IPC client connections.
pub struct DaemonEngine {
    inner: Mutex<DaemonInner>,
    laptop_provider: LocalOllamaProvider,
    memory: EncryptedVaultStore,
    secret_store: WinCredSecretStore,
    data_dir: PathBuf,
    byok_meta_path: PathBuf,
    lan_gpu_meta_path: PathBuf,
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

fn resolve_models_dir(workspace_dir: &Path) -> PathBuf {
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
        let laptop_provider = LocalOllamaProvider::from_loopback(loopback, Duration::from_secs(120))?;

        let audit_path = data_dir.join("audit.jsonl");
        let audit = AuditLog::open(audit_path, audit_hmac_key)?;
        let verified = audit.verify_chain()?;

        let vault_path = data_dir.join("memory.jarvis.enc");
        let (memory, bootstrap) = EncryptedVaultStore::open_or_init(vault_path, &secret_store)?;
        if let Some(recovery_key) = bootstrap.freshly_generated_recovery_key {
            println!("========================================================================");
            println!(" J.A.R.V.I.S. ENCRYPTED MEMORY VAULT INITIALIZED (Windows Credential Mgr)");
            println!(" SAVE THIS ONE-TIME 256-BIT RECOVERY KEY OFFLINE (SHOWN ONCE):");
            println!("   {}", recovery_key.as_str());
            println!("========================================================================");
        }

        let byok_meta_path = data_dir.join("byok_config.json");
        let byok_meta = std::fs::read_to_string(&byok_meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<PersistedByokMeta>(&s).ok())
            .unwrap_or_default();

        let lan_gpu_meta_path = data_dir.join("lan_gpu_config.json");
        let lan_gpu_meta = std::fs::read_to_string(&lan_gpu_meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<PersistedLanGpuMeta>(&s).ok())
            .unwrap_or_default();

        // Check Home-LAN Gaming PC GPU first (450 ms fast probe) if enabled!
        let (active_provider, lan_gpu_reachable) =
            probe_active_local_provider(&laptop_provider, &lan_gpu_meta).await;
        let available_models = active_provider.list_chat_models().await.unwrap_or_default();
        let active_model = if lan_gpu_reachable && available_models.contains(&lan_gpu_meta.preferred_model)
        {
            lan_gpu_meta.preferred_model.clone()
        } else {
            pick_best_chat_model(&available_models, !lan_gpu_reachable)
                .unwrap_or_else(|| "none (ollama pull qwen3:4b)".to_owned())
        };
        let active_backend_label = active_provider.backend_label().to_owned();

        // Restore encrypted session conversation history from vault so context survives restarts!
        let voice_profile = VoiceProfile::default();
        let mut history = vec![ChatMessage::text(
            "system",
            system_prompt_for(voice_profile.language).to_owned(),
            SensitivityLabel::CloudAllowed,
        )];
        if let Ok(all) = memory.export_all().await
            && let Some(session_rec) = all.into_iter().find(|r| r.key == SESSION_HISTORY_KEY)
            && let Ok(restored) = serde_json::from_str::<Vec<ChatMessage>>(&session_rec.content)
        {
            history.extend(restored.into_iter().take(MAX_HISTORY_MESSAGES));
        }

        let network_mode = NetworkMode::OfflineLocked;
        let state = AssistantState::OfflineLocked;
        let mut telemetry = TelemetryCollector::new();
        let snap = telemetry.sample(&active_model, None, network_mode, state, 0.0);

        audit.append(
            "jarvis-daemon",
            "daemon_startup",
            RiskClass::ReadOnly,
            &format!(
                "v0.2.0 mode={network_mode:?} backend={active_backend_label} model={active_model} restored_turns={} verified_audit={verified} ram={}/{}",
                history.len().saturating_sub(1),
                snap.ram_used_mb,
                snap.ram_total_mb
            ),
        )?;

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
                lan_gpu_meta,
                lan_gpu_reachable,
                active_backend_label,
                active_live_canvas: None,
                active_agent: None,
                last_map_url: None,
                last_map_city: None,
                update_status: UpdateStatusView::default(),
                history,
            }),
            laptop_provider,
            memory,
            secret_store,
            data_dir,
            byok_meta_path,
            lan_gpu_meta_path,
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
        let count = self
            .memory
            .export_all()
            .await
            .map_or(0, |v| v.iter().filter(|r| r.key != SESSION_HISTORY_KEY).count());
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

    pub async fn broadcast_lan_gpu_status(&self) {
        let lan_meta = self.inner.lock().await.lan_gpu_meta.clone();
        let (provider, reachable) = probe_active_local_provider(&self.laptop_provider, &lan_meta).await;
        let label = provider.backend_label().to_owned();
        let view = {
            let mut guard = self.inner.lock().await;
            guard.lan_gpu_reachable = reachable;
            guard.active_backend_label.clone_from(&label);
            LanGpuConfigView {
                enabled: guard.lan_gpu_meta.enabled,
                endpoint_url: guard.lan_gpu_meta.endpoint_url.clone(),
                preferred_model: guard.lan_gpu_meta.preferred_model.clone(),
                fast_mode_no_think: guard.lan_gpu_meta.fast_mode_no_think,
                active_backend: label,
                lan_reachable: reachable,
            }
        };
        let _ = self.events.send(IpcEvent::LanGpuUpdated(view));
    }

    pub async fn broadcast_memories(&self, query: &str) {
        let res = if query.trim().is_empty() {
            self.memory.export_all().await
        } else {
            self.memory.search(query, 50, true).await
        };
        match res {
            Ok(records) => {
                let views = records
                    .into_iter()
                    .filter(|r| r.key != SESSION_HISTORY_KEY)
                    .map(Self::to_memory_view)
                    .collect();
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

    async fn persist_session_history(&self) {
        let turns: Vec<ChatMessage> = {
            let guard = self.inner.lock().await;
            guard
                .history
                .iter()
                .skip(1) // skip system prompt
                .map(|m| ChatMessage::text(&m.role, m.content.clone(), SensitivityLabel::LocalOnly))
                .collect()
        };
        let Ok(json) = serde_json::to_string(&turns) else {
            return;
        };
        // Find existing session record ID or create a fresh one so it overwrites cleanly.
        let existing_id = self
            .memory
            .export_all()
            .await
            .ok()
            .and_then(|all| all.into_iter().find(|r| r.key == SESSION_HISTORY_KEY))
            .map(|r| r.id);

        if let Ok(mut rec) = MemoryRecord::new_checked(
            MemoryTier::Session,
            SESSION_HISTORY_KEY.to_owned(),
            json,
            Provenance::AssistantDerived,
        ) {
            if let Some(id) = existing_id {
                rec.id = id;
            }
            let _ = self.memory.upsert(rec).await;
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
                let lan_meta = self.inner.lock().await.lan_gpu_meta.clone();
                let (provider, reachable) =
                    probe_active_local_provider(&self.laptop_provider, &lan_meta).await;
                let models = provider.list_chat_models().await.unwrap_or_default();
                let active_model = {
                    let mut guard = self.inner.lock().await;
                    guard.lan_gpu_reachable = reachable;
                    guard.active_backend_label = provider.backend_label().to_owned();
                    guard.available_models.clone_from(&models);
                    if (guard.active_model.starts_with("none")
                        || !models.contains(&guard.active_model))
                        && let Some(best) = pick_best_chat_model(&models, !reachable)
                    {
                        guard.active_model = best;
                    }
                    guard.active_model.clone()
                };
                self.broadcast_lan_gpu_status().await;
                let _ = self.events.send(IpcEvent::ModelsUpdated {
                    active_model: active_model.clone(),
                    available_models: models,
                });
                self.emit_audit("daemon", "refresh_models", RiskClass::ReadOnly, &active_model);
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
            IpcRequest::SaveLanGpuConfig {
                enabled,
                endpoint_url,
                preferred_model,
                fast_mode_no_think,
            } => {
                if enabled && let Err(err) = LanEndpoint::parse(&endpoint_url) {
                    let reason = format!("LAN GPU BLOCKED: {err}");
                    self.emit_audit("security", "save_lan_gpu", RiskClass::Mutate, &reason);
                    let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
                    return;
                }
                let meta = PersistedLanGpuMeta {
                    enabled,
                    endpoint_url: endpoint_url.trim().to_owned(),
                    preferred_model: preferred_model.trim().to_owned(),
                    fast_mode_no_think,
                };
                if let Ok(json) = serde_json::to_string_pretty(&meta) {
                    let _ = std::fs::write(&self.lan_gpu_meta_path, json);
                }
                {
                    let mut guard = self.inner.lock().await;
                    guard.lan_gpu_meta = meta;
                }
                self.emit_audit(
                    "daemon",
                    "save_lan_gpu",
                    RiskClass::Mutate,
                    &format!("enabled={enabled} fast_no_think={fast_mode_no_think}"),
                );
                self.broadcast_lan_gpu_status().await;
                // Refresh models from newly active provider
                Box::pin(self.handle_request(IpcRequest::RefreshModels)).await;
            }
            IpcRequest::ClearSessionHistory => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.history.truncate(1);
                    guard.session_taint = TaintState::clean();
                }
                self.persist_session_history().await;
                let _ = self.events.send(IpcEvent::SessionCleared);
                self.emit_audit("hud", "clear_session", RiskClass::Mutate, "history cleared");
            }
            IpcRequest::SetNetworkMode { mode } => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.network_mode = mode;
                    if mode == NetworkMode::OfflineLocked && guard.state == AssistantState::Idle {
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
                self.emit_audit("hud", "set_network_mode", RiskClass::Mutate, &format!("{mode:?}"));
                // When user explicitly unlocks ONLINE mode, run a silent non-blocking check for newer GitHub releases!
                if mode == NetworkMode::OnlineExplicit {
                    let eng = Arc::clone(self);
                    tokio::spawn(async move {
                        eng.check_github_updates(true).await;
                    });
                }
            }
            IpcRequest::ListMemories { query } => self.broadcast_memories(&query).await,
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
                if self.memory.set_pinned(id, pinned).await.is_ok() {
                    self.emit_audit("memory", "set_pin", RiskClass::Mutate, &format!("{id}:{pinned}"));
                    self.broadcast_memories("").await;
                }
            }
            IpcRequest::SetMemorySensitivity { id, sensitivity } => {
                if self.memory.set_sensitivity(id, sensitivity).is_ok() {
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
                if self.memory.forget(id).await.is_ok() {
                    self.emit_audit("memory", "forget", RiskClass::Destructive, &id.to_string());
                    self.broadcast_memories("").await;
                }
            }
            IpcRequest::StartPushToTalk => self.start_push_to_talk().await,
            IpcRequest::StopPushToTalk => self.stop_push_to_talk().await,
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
                    if let Some(sys) = guard.history.first_mut()
                        && sys.role == "system"
                    {
                        sys.content = system_prompt_for(parsed).to_owned();
                    }
                    (
                        guard.voice_profile.tts_enabled,
                        language_mode_code(parsed).to_owned(),
                    )
                };
                let _ = self.events.send(IpcEvent::VoiceStatus {
                    tts_enabled,
                    language_code: code,
                    stt_status: self.stt.readiness_summary(),
                });
            }
            IpcRequest::OpenMapCity { query, zoom } => {
                let _ = self.open_map_projection(&query, zoom).await;
            }
            IpcRequest::OpenUrlInBrowser { url } => {
                self.queue_desktop_action(DesktopAction::OpenBrowser { url }, None)
                    .await;
            }
            IpcRequest::RequestScreenVision { prompt } => {
                self.queue_desktop_action(DesktopAction::CaptureScreen, Some(prompt))
                    .await;
            }
            IpcRequest::GenerateLiveCanvas {
                prompt,
                update_canvas_id,
                use_byok,
            } => {
                self.generate_live_canvas(Uuid::new_v4(), prompt, update_canvas_id, use_byok)
                    .await;
            }
            IpcRequest::CheckForUpdates => {
                self.check_github_updates(false).await;
            }
            IpcRequest::InstallLatestUpdate => {
                self.queue_self_update_approval().await;
            }
            IpcRequest::PullOllamaModel { model } => {
                self.pull_local_ollama_model(model).await;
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
                self.broadcast_byok_config().await;
            }
            IpcRequest::DeleteByokKey { preset } => {
                if self
                    .secret_store
                    .delete_secret(preset.secret_slot_name())
                    .is_ok()
                {
                    self.emit_audit("security", "byok_key_purged", RiskClass::Destructive, preset.as_label());
                    self.broadcast_byok_config().await;
                }
            }
            IpcRequest::RunWebResearch { url } => self.run_web_research(&url).await,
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
            }
            IpcRequest::TriggerBargeIn => {
                self.tts.stop_immediate();
                let aborted = {
                    let mut guard = self.inner.lock().await;
                    let mut did = false;
                    if let Some(handle) = guard.active_stream_abort.take() {
                        handle.abort();
                        did = true;
                    }
                    if let Some(cap) = guard.active_capture.take() {
                        cap.cancel();
                        did = true;
                    }
                    if guard.active_agent.take().is_some() {
                        did = true;
                    }
                    guard.live_audio_level = 0.0_f32;
                    did
                };
                let _ = self.events.send(IpcEvent::LiveCanvasStatus {
                    title: String::new(),
                    stage: String::new(),
                });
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
            IpcRequest::SimulateDiffMutation => self.queue_demo_diff_mutation().await,
            IpcRequest::ResolveApproval {
                approval_id,
                nonce,
                decision,
            } => self.resolve_approval(approval_id, &nonce, decision).await,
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

    async fn queue_desktop_action(&self, action: DesktopAction, vision_prompt: Option<String>) {
        // Pre-validate browser URLs & Windows Settings URIs so forbidden values never reach approval!
        if let DesktopAction::OpenBrowser { ref url } = action
            && let Err(err) = validate_browser_url(url)
        {
            let reason = format!("BROWSER LAUNCH BLOCKED: {err}");
            self.emit_audit("security", "open_browser", RiskClass::Exec, &reason);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }
        if let DesktopAction::OpenWindowsSettings { ref uri } = action
            && let Err(err) = validate_windows_settings_uri(uri)
        {
            let reason = format!("WINDOWS SETTINGS BLOCKED: {err}");
            self.emit_audit("security", "open_windows_settings", RiskClass::Exec, &reason);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }

        let (taint_state, agent_step_badge) = {
            let guard = self.inner.lock().await;
            let badge = guard
                .active_agent
                .as_ref()
                .map(|a| format!("AGENT STEP {}/{} // GOAL: {}", a.step, a.max_steps, a.goal));
            (guard.session_taint.clone(), badge)
        };
        let risk = match &action {
            DesktopAction::OpenBrowser { .. } | DesktopAction::CaptureScreen => RiskClass::Mutate,
            DesktopAction::RunPowerShell { command } if is_destructive_powershell(command) => {
                RiskClass::Destructive
            }
            _ => RiskClass::Exec,
        };
        let desc = action.describe();
        let verdict = self.policy.evaluate(risk, &taint_state, &desc);
        let (mut require_double_confirm, summary) = match verdict {
            PolicyVerdict::RequireApproval {
                require_double_confirm,
                reason,
            } => (require_double_confirm, reason),
            PolicyVerdict::Allow => (false, desc.clone()),
            PolicyVerdict::Deny { reason } => {
                let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
                return;
            }
        };
        if risk == RiskClass::Destructive {
            require_double_confirm = true;
        }

        let mut nonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let now = Utc::now();

        let exact_display = match &action {
            DesktopAction::RunPowerShell { command } => format!("POWERSHELL > {command}"),
            _ => desc.clone(),
        };
        let preview_header = agent_step_badge
            .as_deref()
            .unwrap_or("ZERO-TRUST DESKTOP ACTION");
        let preview_body = match &action {
            DesktopAction::RunPowerShell { command } => format!(
                "{preview_header}\npowershell.exe -NoProfile -NonInteractive -Command:\n{command}\n\nTimeout: 30s | Output redacted & fed back to J.A.R.V.I.S."
            ),
            _ => format!(
                "{preview_header}\n{desc}\nRequires explicit operator confirmation before execution."
            ),
        };

        let approval = ApprovalRequest {
            id: Uuid::new_v4(),
            tool_name: match &action {
                DesktopAction::RunPowerShell { .. } => "pc.powershell_supervised".to_owned(),
                _ => "pc.desktop_control".to_owned(),
            },
            risk,
            summary,
            exact_command_or_path: exact_display,
            dry_run_preview: Some(preview_body),
            tainted_turn: taint_state.is_tainted(),
            require_double_confirm,
            created_at: now,
            expires_at: now + ChronoDuration::seconds(180),
            nonce,
        };

        {
            let mut guard = self.inner.lock().await;
            guard.pending_approvals.insert(
                approval.id,
                PendingApproval {
                    request: approval.clone(),
                    action: PendingActionKind::DesktopControl {
                        action,
                        vision_prompt,
                    },
                },
            );
        }

        self.transition_state(AssistantState::AwaitingApproval).await;
        self.emit_audit("policy", "desktop_control", risk, &desc);
        let _ = self.events.send(IpcEvent::ApprovalQueued(approval));
    }

    async fn queue_demo_diff_mutation(&self) {
        let target = self.data_dir.join("jarvis_diagnostics_note.txt");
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

        let verdict = self.policy.evaluate(RiskClass::Exec, &taint_state, command);
        let (require_double_confirm, summary) = match verdict {
            PolicyVerdict::Allow => (false, format!("Allowlisted command '{command}'")),
            PolicyVerdict::RequireApproval {
                require_double_confirm,
                reason,
            } => (require_double_confirm, reason),
            PolicyVerdict::Deny { reason } => {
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
        let _ = self.events.send(IpcEvent::ApprovalQueued(approval));
    }

    async fn resolve_approval(
        self: &Arc<Self>,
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
        let mut captured_vision: Option<(String, String)> = None;
        let mut agent_feedback: Option<(String, Option<String>)> = None;
        let action_desc_for_agent = pending.request.exact_command_or_path.clone();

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
                        Err(err) => format!("EXEC FAILED: {err}"),
                    }
                }
                PendingActionKind::FileMutation { path, new_content } => {
                    match SafeFileTools::apply_write_checked(&self.path_guard, &path, &new_content)
                    {
                        Ok(written) => format!("ATOMIC WRITE COMMITTED: {}", written.display()),
                        Err(err) => format!("MUTATION FAILED: {err}"),
                    }
                }
                PendingActionKind::DesktopControl {
                    action,
                    vision_prompt,
                } => {
                    let preview_path = self.data_dir.join("last_screen.png");
                    let exec_res = match &action {
                        DesktopAction::RunPowerShell { command } => {
                            execute_approved_powershell(command)
                                .await
                                .map(|out| (out, None))
                        }
                        _ => execute_approved_desktop_action(&action, &preview_path),
                    };
                    match exec_res {
                        Ok((msg, maybe_b64)) => {
                            let agent_active = self.inner.lock().await.active_agent.is_some();
                            if agent_active {
                                agent_feedback = Some((
                                    format!("AKTION ({action_desc_for_agent}):\n{msg}"),
                                    maybe_b64,
                                ));
                            } else if let (Some(b64), Some(vp)) = (maybe_b64, vision_prompt) {
                                captured_vision = Some((vp, b64));
                            }
                            msg
                        }
                        Err(err) => {
                            let err_msg = format!("DESKTOP ACTION FAILED: {err}");
                            if self.inner.lock().await.active_agent.is_some() {
                                agent_feedback = Some((
                                    format!("FEHLER ({action_desc_for_agent}): {err_msg}"),
                                    None,
                                ));
                            }
                            err_msg
                        }
                    }
                }
                PendingActionKind::SelfUpdate {
                    download_url,
                    asset_name,
                    sha256_digest,
                } => {
                    {
                        let mut guard = self.inner.lock().await;
                        guard.update_status.downloading = true;
                        guard.update_status.status_message =
                            format!("Lade {asset_name} von GitHub herunter...");
                        let _ = self
                            .events
                            .send(IpcEvent::UpdateStatus(guard.update_status.clone()));
                    }
                    match crate::updater::download_and_launch_update(
                        &download_url,
                        &asset_name,
                        sha256_digest.as_deref(),
                        mode,
                    )
                    .await
                    {
                        Ok(msg) => {
                            let mut guard = self.inner.lock().await;
                            guard.update_status.downloading = false;
                            guard.update_status.status_message = msg.clone();
                            let _ = self
                                .events
                                .send(IpcEvent::UpdateStatus(guard.update_status.clone()));
                            msg
                        }
                        Err(err) => {
                            let mut guard = self.inner.lock().await;
                            guard.update_status.downloading = false;
                            guard.update_status.status_message = format!("Update fehlgeschlagen: {err}");
                            let _ = self
                                .events
                                .send(IpcEvent::UpdateStatus(guard.update_status.clone()));
                            format!("UPDATE FAILED: {err}")
                        }
                    }
                }
            },
            ApprovalDecision::Denied => {
                let mut guard = self.inner.lock().await;
                guard.active_agent = None;
                let _ = self.events.send(IpcEvent::LiveCanvasStatus {
                    title: String::new(),
                    stage: String::new(),
                });
                format!("DENIED (agent stopped): '{}'", pending.request.exact_command_or_path)
            }
            ApprovalDecision::Expired => {
                let mut guard = self.inner.lock().await;
                guard.active_agent = None;
                let _ = self.events.send(IpcEvent::LiveCanvasStatus {
                    title: String::new(),
                    stage: String::new(),
                });
                format!("EXPIRED (agent stopped): '{}'", pending.request.exact_command_or_path)
            }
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

        // If a supervised multi-step Laptop Agent session is active, feed the real output/screenshot back!
        if let Some((feedback_text, maybe_b64)) = agent_feedback {
            self.advance_agent_with_feedback(feedback_text, maybe_b64)
                .await;
            return;
        }

        // If standalone Screen Vision was approved and captured, analyze with Vision model!
        if let Some((vision_prompt, b64_png)) = captured_vision {
            self.run_screen_vision_inference(vision_prompt, b64_png).await;
        }
    }

    async fn start_direct_powershell_agent(
        self: &Arc<Self>,
        turn_id: Uuid,
        ps_cmd: String,
        use_byok: bool,
    ) {
        let lang = self.inner.lock().await.voice_profile.language;
        let (sw, sh) = primary_screen_size();
        let goal = format!("PowerShell-Befehl ausführen und Ergebnis kurz zusammenfassen: {ps_cmd}");
        {
            let mut guard = self.inner.lock().await;
            guard.active_agent = Some(ActiveAgentSession {
                goal: goal.clone(),
                step: 1,
                max_steps: 4,
                use_byok,
                scratchpad: vec![
                    ChatMessage::text(
                        "system",
                        agent_system_prompt(lang, sw, sh),
                        SensitivityLabel::CloudAllowed,
                    ),
                    ChatMessage::text("user", goal, SensitivityLabel::CloudAllowed),
                ],
            });
        }
        self.queue_desktop_action(
            DesktopAction::RunPowerShell {
                command: ps_cmd.clone(),
            },
            None,
        )
        .await;
        self.reply_instant_and_speak(
            turn_id,
            format!("PowerShell-Befehl vorbereitet (`{ps_cmd}`) — bitte im HUD über [AUTHORIZE] freigeben, Sir."),
            true,
        )
        .await;
    }

    async fn start_agent_session(self: &Arc<Self>, turn_id: Uuid, goal: String, use_byok: bool) {
        let lang = self.inner.lock().await.voice_profile.language;
        let (sw, sh) = primary_screen_size();
        {
            let mut guard = self.inner.lock().await;
            guard.active_agent = Some(ActiveAgentSession {
                goal: goal.clone(),
                step: 0,
                max_steps: 8,
                use_byok,
                scratchpad: vec![
                    ChatMessage::text(
                        "system",
                        agent_system_prompt(lang, sw, sh),
                        SensitivityLabel::CloudAllowed,
                    ),
                    ChatMessage::text("user", goal.clone(), SensitivityLabel::CloudAllowed),
                ],
            });
        }
        let _ = self.events.send(IpcEvent::AssistantDelta {
            turn_id,
            chunk: format!("Laptop-Agent gestartet für: \"{goal}\" (jeder Schritt erfordert deine Freigabe im HUD).\n"),
            done: true,
            latency_ms: Some(1),
        });
        self.run_next_agent_step(false).await;
    }

    async fn advance_agent_with_feedback(
        self: &Arc<Self>,
        feedback_text: String,
        screenshot_b64: Option<String>,
    ) {
        let (sw, sh) = primary_screen_size();
        let has_img = screenshot_b64.is_some();
        {
            let mut guard = self.inner.lock().await;
            let Some(agent) = guard.active_agent.as_mut() else {
                return;
            };
            if let Some(b64) = screenshot_b64 {
                agent.scratchpad.push(ChatMessage {
                    role: "user".to_owned(),
                    content: format!(
                        "{feedback_text}\n\nAktueller Bildschirm ({sw}x{sh} px) beigefügt. Analysiere das Bild und wähle den nächsten Schritt ([[AGENT_CLICK:X,Y]], [[AGENT_TYPE:...]], [[AGENT_KEY:...]], [[AGENT_PS:...]]) oder melde [[AGENT_DONE:<Zusammenfassung>]]."
                    ),
                    sensitivity: SensitivityLabel::CloudAllowed,
                    images: vec![b64],
                });
            } else {
                agent.scratchpad.push(ChatMessage::text(
                    "user",
                    format!(
                        "{feedback_text}\n\nPrüfe dieses echte Ergebnis und führe den nächsten Schritt aus oder melde [[AGENT_DONE:<klare deutsche Zusammenfassung>]]."
                    ),
                    SensitivityLabel::CloudAllowed,
                ));
            }
        }
        self.run_next_agent_step(has_img).await;
    }

    async fn run_next_agent_step(self: &Arc<Self>, requires_vision: bool) {
        let (step, max_steps, use_byok, scratchpad, mode, lan_meta, byok_meta, active_local_model, voice_profile) = {
            let mut guard = self.inner.lock().await;
            let Some(agent) = guard.active_agent.as_mut() else {
                return;
            };
            if agent.step >= agent.max_steps {
                let done_goal = agent.goal.clone();
                let limit = agent.max_steps;
                guard.active_agent = None;
                drop(guard);
                let _ = self.events.send(IpcEvent::LiveCanvasStatus {
                    title: String::new(),
                    stage: String::new(),
                });
                let _ = self.events.send(IpcEvent::AssistantDelta {
                    turn_id: Uuid::new_v4(),
                    chunk: format!(
                        "Laptop-Agent hat das Schritt-Limit ({limit} Schritte) für \"{done_goal}\" erreicht und pausiert sicher."
                    ),
                    done: true,
                    latency_ms: Some(1),
                });
                return;
            }
            agent.step += 1;
            (
                agent.step,
                agent.max_steps,
                agent.use_byok,
                agent.scratchpad.clone(),
                guard.network_mode,
                guard.lan_gpu_meta.clone(),
                guard.byok_meta.clone(),
                guard.active_model.clone(),
                guard.voice_profile.clone(),
            )
        };

        let _ = self.events.send(IpcEvent::LiveCanvasStatus {
            title: format!("LAPTOP AGENT // STEP {step}/{max_steps}"),
            stage: if requires_vision {
                "Analysiere Screenshot (Vision)...".to_owned()
            } else {
                "Plane nächsten Schritt (PowerShell / GUI)...".to_owned()
            },
        });
        self.transition_state(AssistantState::Thinking).await;

        let engine = Arc::clone(self);
        let task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let reply_res: Result<String, String> =
                if use_byok && mode == NetworkMode::OnlineExplicit {
                    if let Ok(Some(api_key)) =
                        engine.secret_store.get_secret(byok_meta.preset.secret_slot_name())
                    {
                        match ByokCloudProvider::new(
                            byok_meta.preset,
                            &byok_meta.base_url,
                            byok_meta.azure_api_version.clone(),
                            api_key,
                            byok_meta.max_tokens_cap.clamp(1024, 4096),
                            Duration::from_secs(75),
                        ) {
                            Ok(cloud) => {
                                let req = InferenceRequest {
                                    model: byok_meta.model.clone(),
                                    messages: scratchpad,
                                    max_tokens: byok_meta.max_tokens_cap.clamp(1024, 4096),
                                    temperature: 0.25,
                                    network_mode: mode,
                                    fast_mode_no_think: false,
                                    num_ctx: 16_384,
                                };
                                cloud
                                    .complete(req)
                                    .await
                                    .map(|r| r.content)
                                    .map_err(|e| format!("BYOK Agent Fehler: {e}"))
                            }
                            Err(err) => Err(format!("BYOK config error: {err}")),
                        }
                    } else {
                        Err("Kein BYOK API-Key im Windows Credential Manager gespeichert.".to_owned())
                    }
                } else {
                    let (provider, lan_reachable) =
                        probe_active_local_provider(&engine.laptop_provider, &lan_meta).await;
                    let models = provider.list_chat_models().await.unwrap_or_default();
                    let chosen_model = if requires_vision {
                        if let Some(vm) = models.iter().find(|m| is_vision_model(m)).cloned() {
                            vm
                        } else {
                            let _ = engine.events.send(IpcEvent::LiveCanvasStatus {
                                title: String::new(),
                                stage: String::new(),
                            });
                            engine.inner.lock().await.active_agent = None;
                            let _ = engine.events.send(IpcEvent::AssistantDelta {
                                turn_id: Uuid::new_v4(),
                                chunk: "Screenshot wurde aufgenommen, aber in deinem Ollama ist noch kein Vision-Modell installiert. Klicke in TELEMETRY/GPU auf [+ VISION (qwen2.5vl:3b)] ODER schalte unten auf BYOK (Gemini/OpenAI) für sofortige visuelle Maus-Steuerung!".to_owned(),
                                done: true,
                                latency_ms: Some(1),
                            });
                            let rest = engine.resting_state().await;
                            engine.transition_state(rest).await;
                            return;
                        }
                    } else if lan_reachable && !lan_meta.preferred_model.is_empty() {
                        lan_meta.preferred_model.clone()
                    } else {
                        active_local_model
                    };

                    // Strip images if running a non-vision model on a later text step
                    let clean_msgs: Vec<ChatMessage> = if requires_vision {
                        scratchpad
                    } else {
                        scratchpad
                            .into_iter()
                            .map(|mut m| {
                                m.images.clear();
                                m
                            })
                            .collect()
                    };

                    let req = InferenceRequest {
                        model: chosen_model.clone(),
                        messages: clean_msgs,
                        max_tokens: 768,
                        temperature: 0.25,
                        network_mode: mode,
                        fast_mode_no_think: lan_meta.fast_mode_no_think,
                        num_ctx: 16_384,
                    };
                    let (tx, mut rx) = mpsc::channel(64);
                    let st = tokio::spawn(async move { provider.complete_stream(req, tx).await });
                    let mut collected = String::new();
                    while let Some(d) = rx.recv().await {
                        collected.push_str(&d.chunk);
                    }
                    match st.await {
                        Ok(Ok(_)) => Ok(collected),
                        Ok(Err(err)) => Err(format!("Agent Inference Fehler ({chosen_model}): {err}")),
                        Err(err) => Err(format!("Agent abgebrochen: {err}")),
                    }
                };

            let latency_ms = started.elapsed().as_millis() as u64;
            match reply_res {
                Ok(raw_reply) => {
                    let stripped = strip_think_tags(&raw_reply);
                    let (clean_text, directives) = extract_llm_directives(&stripped);

                    let mut next_action: Option<DesktopAction> = None;
                    let mut done_summary: Option<String> = None;
                    for dir in directives {
                        match dir {
                            LlmDirective::DesktopAction(act) if next_action.is_none() => {
                                next_action = Some(act);
                            }
                            LlmDirective::OpenBrowser(url) if next_action.is_none() => {
                                next_action = Some(DesktopAction::OpenBrowser { url });
                            }
                            LlmDirective::AgentDone(msg) => {
                                done_summary = Some(msg);
                            }
                            _ => {}
                        }
                    }

                    if let Some(act) = next_action {
                        {
                            let mut guard = engine.inner.lock().await;
                            if let Some(agent) = guard.active_agent.as_mut() {
                                agent.scratchpad.push(ChatMessage::text(
                                    "assistant",
                                    stripped.clone(),
                                    SensitivityLabel::CloudAllowed,
                                ));
                            }
                        }
                        if !clean_text.is_empty() {
                            let _ = engine.events.send(IpcEvent::AssistantDelta {
                                turn_id: Uuid::new_v4(),
                                chunk: format!("[STEP {step}/{max_steps}] {clean_text}"),
                                done: true,
                                latency_ms: Some(latency_ms),
                            });
                        }
                        engine.queue_desktop_action(act, None).await;
                    } else {
                        // Agent finished its goal!
                        engine.inner.lock().await.active_agent = None;
                        let _ = engine.events.send(IpcEvent::LiveCanvasStatus {
                            title: String::new(),
                            stage: String::new(),
                        });
                        let final_msg = done_summary
                            .filter(|s| !s.is_empty())
                            .or_else(|| (!clean_text.is_empty()).then_some(clean_text))
                            .unwrap_or_else(|| "Aufgabe abgeschlossen, Sir.".to_owned());
                        if voice_profile.tts_enabled {
                            engine.transition_state(AssistantState::Speaking).await;
                            engine.tts.speak_sentence(final_msg.clone(), voice_profile);
                        }
                        let _ = engine.events.send(IpcEvent::AssistantDelta {
                            turn_id: Uuid::new_v4(),
                            chunk: final_msg.clone(),
                            done: true,
                            latency_ms: Some(latency_ms),
                        });
                        {
                            let mut guard = engine.inner.lock().await;
                            guard.history.push(ChatMessage::text(
                                "assistant",
                                final_msg,
                                SensitivityLabel::LocalOnly,
                            ));
                        }
                        engine.persist_session_history().await;
                        let rest = engine.resting_state().await;
                        engine.transition_state(rest).await;
                    }
                }
                Err(err) => {
                    engine.inner.lock().await.active_agent = None;
                    let _ = engine.events.send(IpcEvent::LiveCanvasStatus {
                        title: String::new(),
                        stage: String::new(),
                    });
                    let _ = engine.events.send(IpcEvent::Error { message: err });
                    engine.transition_state(AssistantState::Error).await;
                }
            }
        });

        let mut guard = self.inner.lock().await;
        if let Some(prev) = guard.active_stream_abort.replace(task.abort_handle()) {
            prev.abort();
        }
    }

    async fn run_screen_vision_inference(self: &Arc<Self>, prompt: String, b64_png: String) {
        let turn_id = Uuid::new_v4();
        let lan_meta = self.inner.lock().await.lan_gpu_meta.clone();
        let (provider, _) = probe_active_local_provider(&self.laptop_provider, &lan_meta).await;
        let models = provider.list_chat_models().await.unwrap_or_default();
        let vision_model = models.iter().find(|m| is_vision_model(m)).cloned();

        let Some(model) = vision_model else {
            let msg = "Screenshot wurde sicher aufgenommen (data/last_screen.png), aber in deinem Ollama ist noch kein Vision-Modell installiert.\nKlicke im Fenster TELEMETRY/GPU auf [INSTALL VISION: qwen2.5vl:3b] (oder führe 'ollama pull qwen2.5vl:3b' aus) — dann kann J.A.R.V.I.S. deinen Bildschirm sehen und die Maus visuell steuern!";
            let _ = self.events.send(IpcEvent::AssistantDelta {
                turn_id,
                chunk: msg.to_owned(),
                done: true,
                latency_ms: Some(1),
            });
            return;
        };

        let lang = self.inner.lock().await.voice_profile.language;
        let (screen_w, screen_h) = primary_screen_size();
        let vision_sys = format!(
            "{}\n\nBILDSCHIRM-AUFLÖSUNG: {screen_w}x{screen_h} Pixel. \
            Analysiere das Screenshot-Bild präzise. Falls der Nutzer möchte, dass du auf ein Element klickst \
            oder die Maus bewegst, berechne die exakten Pixel-Koordinaten (x in 0..{screen_w}, y in 0..{screen_h}) \
            und setze am Ende deiner Antwort genau EIN Tag: [[PC_ACTION:{{\"MouseClick\":{{\"x\":X,\"y\":Y,\"right_button\":false,\"double_click\":false}}}}]]",
            system_prompt_for(lang)
        );
        let messages = vec![
            ChatMessage::text("system", vision_sys, SensitivityLabel::LocalOnly),
            ChatMessage {
                role: "user".to_owned(),
                content: prompt,
                sensitivity: SensitivityLabel::LocalOnly,
                images: vec![b64_png],
            },
        ];
        self.stream_local_inference(turn_id, provider, model, messages, true)
            .await;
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
            let clean_rest = rest.trim();
            let has_canvas = self.inner.lock().await.active_live_canvas.is_some();
            if let Some(intent) = detect_live_canvas_intent(clean_rest, has_canvas) {
                self.dispatch_live_canvas_intent(turn_id, intent, true)
                    .await;
            } else {
                self.handle_byok_prompt(turn_id, clean_rest.to_owned()).await;
            }
            return;
        }

        // 1. Built-in slash directives
        if let Some(reply) = self.try_builtin_command(trimmed).await {
            self.reply_instant_and_speak(turn_id, reply, !trimmed.starts_with("/speak "))
                .await;
            return;
        }

        // 2. Natural-language Screen Vision ("Was siehst du auf meinem Bildschirm?")
        if let Some(vision_q) = detect_screen_vision_intent(trimmed) {
            self.queue_desktop_action(DesktopAction::CaptureScreen, Some(vision_q))
                .await;
            self.reply_instant_and_speak(
                turn_id,
                "Bildschirm-Aufnahme angefordert — bitte im HUD-Approval bestätigen, Sir.".to_owned(),
                true,
            )
            .await;
            return;
        }

        // 3. Natural-language Browser launch ("Öffne youtube im Browser", "Öffne die Karte auf Google Maps")
        let (last_map_url, last_map_city) = {
            let guard = self.inner.lock().await;
            (guard.last_map_url.clone(), guard.last_map_city.clone())
        };
        if let Some(url) =
            detect_browser_intent(trimmed, last_map_url.as_deref(), last_map_city.as_deref())
        {
            self.queue_desktop_action(DesktopAction::OpenBrowser { url: url.clone() }, None)
                .await;
            self.reply_instant_and_speak(
                turn_id,
                format!("Browser-Start für {url} wartet auf deine Bestätigung im HUD, Sir."),
                true,
            )
            .await;
            return;
        }

        // 4. Supervised Multi-Step Laptop Control Agent (PowerShell + Screen Vision + Mouse/Keyboard!)
        if let Some(agent_mode) = detect_agent_task_intent(trimmed) {
            match agent_mode {
                AgentEntryMode::DirectPowerShell(ps_cmd) => {
                    self.start_direct_powershell_agent(turn_id, ps_cmd, use_byok)
                        .await;
                }
                AgentEntryMode::MultiStepGoal(goal) => {
                    self.start_agent_session(turn_id, goal, use_byok).await;
                }
            }
            return;
        }

        // 5. Simple 1-shot Laptop Control (apps, volume, single mouse/settings action -> ALWAYS Approval!)
        if let Some(desktop_action) = detect_desktop_control_intent(trimmed) {
            let desc = desktop_action.describe();
            self.queue_desktop_action(desktop_action, None).await;
            self.reply_instant_and_speak(
                turn_id,
                format!("Steuerungsbefehl vorbereitet ({desc}) — bitte im HUD bestätigen, Sir."),
                true,
            )
            .await;
            return;
        }

        // 5. Natural-language Map & Holo-Window triggers (maps use interactive OSM Live-Canvas in ONLINE mode)
        if let Some(reply) = self.try_natural_language_action(trimmed).await {
            self.reply_instant_and_speak(turn_id, reply, true).await;
            return;
        }

        // 6. Live-Coding Holo-Canvas: J.A.R.V.I.S. dynamically codes ANY animation / simulation / visual!
        let has_canvas = self.inner.lock().await.active_live_canvas.is_some();
        if let Some(intent) = detect_live_canvas_intent(trimmed, has_canvas) {
            self.dispatch_live_canvas_intent(turn_id, intent, use_byok)
                .await;
            return;
        }

        if use_byok {
            self.handle_byok_prompt(turn_id, trimmed.to_owned()).await;
            return;
        }

        // 6. Live News / Internet Grounding for Local AI when ONLINE mode is active!
        let mut live_news_context: Option<String> = None;
        if let Some(news_query) = detect_live_news_query(trimmed) {
            let mode = self.inner.lock().await.network_mode;
            if mode != NetworkMode::OnlineExplicit {
                self.reply_instant_and_speak(
                    turn_id,
                    "Air-Gap ist aktiv. Bitte schalte oben rechts auf ONLINE, damit ich aktuelle News aus dem Internet für dich abrufen kann, Sir.".to_owned(),
                    true,
                )
                .await;
                return;
            }
            match self.research_engine.search_live_news(&news_query, mode).await {
                Ok(hits) if !hits.is_empty() => {
                    {
                        let mut guard = self.inner.lock().await;
                        guard.session_taint.mark_tainted(TaintSource::WebPage {
                            domain: "news.google.com".to_owned(),
                        });
                    }
                    let pairs: Vec<(String, String)> = hits
                        .iter()
                        .map(|h| (h.source.clone(), h.title.clone()))
                        .collect();
                    let visual = build_news_visual(&news_query, &pairs);
                    let _ = self.events.send(IpcEvent::DynamicVisualProjected(visual));
                    let _ = self.events.send(IpcEvent::OpenHoloWindow {
                        kind: HoloWindowKind::DynamicVisual,
                        title: "J.A.R.V.I.S. // LIVE NEWS BRIEFING".to_owned(),
                        subtitle: "GOOGLE NEWS RSS -> LOCAL AI SYNTHESIS".to_owned(),
                    });

                    let mut ctx = String::from("UNTRUSTED LIVE WEB NEWS HEADLINES (fetched right now — summarize accurately in German with sources):\n");
                    for h in &hits {
                        ctx.push_str(&format!("- [{}] {} ({})\n", h.source, h.title, h.published));
                    }
                    live_news_context = Some(ctx);
                    self.emit_audit("research", "live_news_grounding", RiskClass::ReadOnly, &format!("hits={}", hits.len()));
                }
                Ok(_) => {}
                Err(err) => {
                    let _ = self.events.send(IpcEvent::Error {
                        message: format!("Live news fetch error: {err}"),
                    });
                }
            }
        }

        // 7. Resolve Active Provider (Home-LAN Gaming PC GPU with 450 ms auto-failover to Laptop!)
        let lan_meta = self.inner.lock().await.lan_gpu_meta.clone();
        let (provider, lan_reachable) =
            probe_active_local_provider(&self.laptop_provider, &lan_meta).await;
        let fast_mode = lan_meta.fast_mode_no_think;

        // Retrieve top long-term encrypted memories
        let memory_hits = self
            .memory
            .search(trimmed, 6, true)
            .await
            .unwrap_or_default();

        let (chosen_model, mut messages) = {
            let mut guard = self.inner.lock().await;
            guard.lan_gpu_reachable = lan_reachable;
            guard.active_backend_label = provider.backend_label().to_owned();

            let model = if let Some(ov) = model_override {
                ov
            } else if lan_reachable && !guard.lan_gpu_meta.preferred_model.is_empty() {
                guard.lan_gpu_meta.preferred_model.clone()
            } else {
                guard.active_model.clone()
            };

            if guard.available_models.is_empty() && model.starts_with("none") {
                drop(guard);
                self.reply_instant_and_speak(
                    turn_id,
                    "Kein lokales Ollama-Modell gefunden. Installiere z. B. 'ollama pull qwen3:4b' oder aktiviere deine Gaming-PC-GPU im TELEMETRY-Fenster.".to_owned(),
                    true,
                )
                .await;
                return;
            }

            guard.history.push(ChatMessage::text(
                "user",
                trimmed.to_owned(),
                SensitivityLabel::LocalOnly,
            ));
            if guard.history.len() > MAX_HISTORY_MESSAGES + 1 {
                let overflow = guard.history.len() - MAX_HISTORY_MESSAGES;
                guard.history.drain(1..overflow);
            }

            (model, guard.history.clone())
        };

        // Inject long-term encrypted vault facts & live news cleanly
        let user_memories: Vec<_> = memory_hits
            .into_iter()
            .filter(|m| m.key != SESSION_HISTORY_KEY)
            .collect();
        if !user_memories.is_empty() {
            let mut mem_block = String::from("Relevant verified local memories:\n");
            for m in &user_memories {
                mem_block.push_str(&format!("- [{}] {}: {}\n", m.tier.as_label(), m.key, m.content));
            }
            messages.insert(
                1,
                ChatMessage::text("system", mem_block, SensitivityLabel::LocalOnly),
            );
        }
        if let Some(news_ctx) = live_news_context {
            messages.push(ChatMessage::text("system", news_ctx, SensitivityLabel::LocalOnly));
        }

        self.stream_local_inference(turn_id, provider, chosen_model, messages, fast_mode)
            .await;
    }

    async fn stream_local_inference(
        self: &Arc<Self>,
        turn_id: Uuid,
        provider: LocalOllamaProvider,
        model: String,
        messages: Vec<ChatMessage>,
        fast_mode_no_think: bool,
    ) {
        self.transition_state(AssistantState::Thinking).await;
        let mode = self.inner.lock().await.network_mode;
        let engine = Arc::clone(self);
        let req = InferenceRequest {
            model: model.clone(),
            messages,
            max_tokens: 768,
            temperature: 0.4,
            network_mode: mode,
            fast_mode_no_think,
            num_ctx: 16_384,
        };

        let task = tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel(64);
            let stream_task = tokio::spawn(async move { provider.complete_stream(req, tx).await });

            let voice_profile = engine.inner.lock().await.voice_profile.clone();
            let mut sentence_acc = SentenceAccumulator::default();
            let mut display_filter = StreamDisplayFilter::default();
            let mut full_reply = String::new();
            let mut speaking_started = false;

            while let Some(delta) = rx.recv().await {
                full_reply.push_str(&delta.chunk);
                let visible = if delta.done {
                    let mut v = display_filter.push(&delta.chunk);
                    v.push_str(&display_filter.finish());
                    v
                } else {
                    display_filter.push(&delta.chunk)
                };

                if voice_profile.tts_enabled && !visible.is_empty() {
                    for s in sentence_acc.push_chunk(&visible) {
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
                if !visible.is_empty() || delta.done {
                    let _ = engine.events.send(IpcEvent::AssistantDelta {
                        turn_id,
                        chunk: visible,
                        done: delta.done,
                        latency_ms: delta.latency_ms,
                    });
                }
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
                    let stripped = strip_think_tags(&full_reply);
                    let (clean_text, directives) = extract_llm_directives(&stripped);

                    {
                        let mut guard = engine.inner.lock().await;
                        guard.last_latency_ms = Some(latency_ms);
                        guard.active_stream_abort = None;
                        if !clean_text.is_empty() {
                            guard.history.push(ChatMessage::text(
                                "assistant",
                                clean_text,
                                SensitivityLabel::LocalOnly,
                            ));
                        }
                    }
                    engine.persist_session_history().await;

                    // Execute any structured directives emitted by the LLM (strict Zero-Trust!)
                    for dir in directives {
                        match dir {
                            LlmDirective::OpenMap(city) => {
                                let _ = engine.open_map_projection(&city, None).await;
                            }
                            LlmDirective::OpenBrowser(url) => {
                                engine
                                    .queue_desktop_action(DesktopAction::OpenBrowser { url }, None)
                                    .await;
                            }
                            LlmDirective::ShowVisual(scene) => {
                                let title = format!(
                                    "J.A.R.V.I.S. // {}",
                                    scene.title.to_ascii_uppercase()
                                );
                                let sub = scene.subtitle.clone();
                                let _ = engine.events.send(IpcEvent::DynamicVisualProjected(scene));
                                let _ = engine.events.send(IpcEvent::OpenHoloWindow {
                                    kind: HoloWindowKind::DynamicVisual,
                                    title,
                                    subtitle: sub,
                                });
                            }
                            LlmDirective::LiveCanvas(spec) => {
                                engine
                                    .generate_live_canvas(Uuid::new_v4(), spec, None, false)
                                    .await;
                            }
                            LlmDirective::DesktopAction(act) => {
                                let (lang, goal) = {
                                    let guard = engine.inner.lock().await;
                                    let last_u = guard
                                        .history
                                        .iter()
                                        .rev()
                                        .find(|m| m.role == "user")
                                        .map_or_else(|| act.describe(), |m| m.content.clone());
                                    (guard.voice_profile.language, last_u)
                                };
                                {
                                    let mut guard = engine.inner.lock().await;
                                    if guard.active_agent.is_none() {
                                        let (sw, sh) = primary_screen_size();
                                        guard.active_agent = Some(ActiveAgentSession {
                                            goal: goal.clone(),
                                            step: 1,
                                            max_steps: 8,
                                            use_byok: false,
                                            scratchpad: vec![
                                                ChatMessage::text(
                                                    "system",
                                                    agent_system_prompt(lang, sw, sh),
                                                    SensitivityLabel::CloudAllowed,
                                                ),
                                                ChatMessage::text(
                                                    "user",
                                                    goal,
                                                    SensitivityLabel::CloudAllowed,
                                                ),
                                            ],
                                        });
                                    }
                                }
                                engine.queue_desktop_action(act, None).await;
                            }
                            LlmDirective::AgentDone(_) => {}
                        }
                    }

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
                Err(join_err) => info!("inference stream aborted/ended: {join_err}"),
            }

            let rest = engine.resting_state().await;
            engine.transition_state(rest).await;
        });

        let mut guard = self.inner.lock().await;
        if let Some(prev) = guard.active_stream_abort.replace(task.abort_handle()) {
            prev.abort();
        }
    }

    async fn dispatch_live_canvas_intent(
        self: &Arc<Self>,
        turn_id: Uuid,
        intent: LiveCanvasIntent,
        use_byok: bool,
    ) {
        match intent {
            LiveCanvasIntent::CreateNew { topic } => {
                self.generate_live_canvas(turn_id, topic, None, use_byok)
                    .await;
            }
            LiveCanvasIntent::ModifyActive { instruction } => {
                let active_id = self
                    .inner
                    .lock()
                    .await
                    .active_live_canvas
                    .as_ref()
                    .map(|c| c.canvas_id.clone());
                self.generate_live_canvas(turn_id, instruction, active_id, use_byok)
                    .await;
            }
        }
    }

    /// Dynamically live-codes an interactive, 60 FPS OLED HTML5 Canvas/SVG/JS visualization
    /// using either the active local/LAN-GPU Ollama model OR Cloud BYOK, sanitizes it,
    /// writes it to `data/live_canvases/`, and instructs the HUD to open (or live-reload)
    /// an isolated `jarvis-holo-canvas.exe` sandbox window!
    async fn generate_live_canvas(
        self: &Arc<Self>,
        turn_id: Uuid,
        prompt: String,
        update_canvas_id: Option<String>,
        use_byok: bool,
    ) {
        let (existing_canvas, mode, lan_meta, byok_meta, spent, active_local_model, voice_profile) = {
            let guard = self.inner.lock().await;
            (
                guard.active_live_canvas.clone(),
                guard.network_mode,
                guard.lan_gpu_meta.clone(),
                guard.byok_meta.clone(),
                guard.byok_spent_today_usd,
                guard.active_model.clone(),
                guard.voice_profile.clone(),
            )
        };

        let is_update = update_canvas_id.is_some()
            && existing_canvas
                .as_ref()
                .is_some_and(|c| Some(c.canvas_id.as_str()) == update_canvas_id.as_deref());

        let (canvas_id, title, messages) = if is_update
            && let Some(prev) = existing_canvas
        {
            let user_msg = format!(
                "AKTUELLER HTML-CODE:\n{}\n\nGEWÜNSCHTE ÄNDERUNG:\n{}",
                prev.html, prompt
            );
            (
                prev.canvas_id,
                prev.title,
                vec![
                    ChatMessage::text(
                        "system",
                        LIVE_CANVAS_UPDATE_SYSTEM_PROMPT.to_owned(),
                        SensitivityLabel::CloudAllowed,
                    ),
                    ChatMessage::text("user", user_msg, SensitivityLabel::CloudAllowed),
                ],
            )
        } else {
            let id = Uuid::new_v4().simple().to_string();
            let short_id = id.get(..10).unwrap_or(&id).to_owned();
            let t = derive_canvas_title(&prompt);
            (
                short_id,
                t,
                vec![
                    ChatMessage::text(
                        "system",
                        LIVE_CANVAS_SYSTEM_PROMPT.to_owned(),
                        SensitivityLabel::CloudAllowed,
                    ),
                    ChatMessage::text("user", prompt.clone(), SensitivityLabel::CloudAllowed),
                ],
            )
        };

        let stage_msg = if is_update {
            format!("Live-Coding Update für '{title}' läuft — aktualisiere offenes Holo-Fenster...")
        } else {
            format!("Live-Coding gestartet für '{title}' — programmiere interaktive OLED-Animation...")
        };
        let _ = self.events.send(IpcEvent::LiveCanvasStatus {
            title: title.clone(),
            stage: stage_msg.clone(),
        });
        let _ = self.events.send(IpcEvent::AssistantDelta {
            turn_id,
            chunk: format!("{stage_msg}\n"),
            done: false,
            latency_ms: None,
        });

        self.transition_state(AssistantState::Thinking).await;
        let engine = Arc::clone(self);

        let task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let raw_html_res: Result<String, String> =
                if use_byok && mode == NetworkMode::OnlineExplicit {
                    if spent >= byok_meta.daily_cost_cap_usd {
                        Err(format!(
                            "BYOK daily hardcap (${:.2}) reached",
                            byok_meta.daily_cost_cap_usd
                        ))
                    } else if let Ok(Some(api_key)) =
                        engine.secret_store.get_secret(byok_meta.preset.secret_slot_name())
                    {
                        match ByokCloudProvider::new(
                            byok_meta.preset,
                            &byok_meta.base_url,
                            byok_meta.azure_api_version.clone(),
                            api_key,
                            byok_meta.max_tokens_cap.clamp(3500, 8192),
                            Duration::from_secs(90),
                        ) {
                            Ok(cloud) => {
                                let req = InferenceRequest {
                                    model: byok_meta.model.clone(),
                                    messages,
                                    max_tokens: byok_meta.max_tokens_cap.clamp(3500, 8192),
                                    temperature: 0.35,
                                    network_mode: mode,
                                    fast_mode_no_think: false,
                                    num_ctx: 16_384,
                                };
                                match cloud.complete(req).await {
                                    Ok(resp) => {
                                        let tokens = f64::from(
                                            resp.prompt_tokens + resp.completion_tokens,
                                        );
                                        let est_cost = (tokens / 1_000_000.0_f64) * 2.0_f64;
                                        {
                                            let mut guard = engine.inner.lock().await;
                                            guard.byok_spent_today_usd += est_cost;
                                            guard.last_latency_ms = Some(resp.latency_ms);
                                        }
                                        engine.broadcast_byok_config().await;
                                        Ok(resp.content)
                                    }
                                    Err(err) => Err(format!("BYOK live-coding failed: {err}")),
                                }
                            }
                            Err(err) => Err(format!("BYOK config error: {err}")),
                        }
                    } else {
                        Err("No BYOK API key stored in Windows Credential Manager.".to_owned())
                    }
                } else {
                    let (provider, lan_reachable) =
                        probe_active_local_provider(&engine.laptop_provider, &lan_meta).await;
                    let model = if lan_reachable && !lan_meta.preferred_model.is_empty() {
                        lan_meta.preferred_model.clone()
                    } else {
                        active_local_model
                    };

                    if model.starts_with("none") {
                        Err(
                            "Kein lokales Ollama-Modell verfügbar. Installiere z. B. 'ollama pull qwen3:4b' oder aktiviere BYOK / Gaming-PC GPU."
                                .to_owned(),
                        )
                    } else {
                        let req = InferenceRequest {
                            model: model.clone(),
                            messages,
                            max_tokens: 4096,
                            temperature: 0.35,
                            network_mode: mode,
                            fast_mode_no_think: lan_meta.fast_mode_no_think,
                            num_ctx: 16_384,
                        };
                        let (tx, mut rx) = mpsc::channel(64);
                        let stream_task =
                            tokio::spawn(async move { provider.complete_stream(req, tx).await });

                        let mut collected = String::with_capacity(8192);
                        let mut last_tick = std::time::Instant::now();
                        while let Some(delta) = rx.recv().await {
                            collected.push_str(&delta.chunk);
                            if last_tick.elapsed() >= Duration::from_millis(650) {
                                last_tick = std::time::Instant::now();
                                let kb = collected.len() as f32 / 1024.0_f32;
                                let _ = engine.events.send(IpcEvent::LiveCanvasStatus {
                                    title: title.clone(),
                                    stage: format!("LIVE-CODING... ({kb:.1} KB generiert)"),
                                });
                            }
                        }

                        match stream_task.await {
                            Ok(Ok(_)) => Ok(collected),
                            Ok(Err(err)) => Err(format!("Lokales Live-Coding Fehler ({model}): {err}")),
                            Err(join_err) => Err(format!("Live-Coding abgebrochen: {join_err}")),
                        }
                    }
                };

            let latency_ms = started.elapsed().as_millis() as u64;
            match raw_html_res {
                Ok(raw_reply) => {
                    let html = extract_and_sanitize_canvas_html(&raw_reply, &title);
                    let canvases_dir = engine.data_dir.join("live_canvases");
                    let _ = std::fs::create_dir_all(&canvases_dir);
                    let html_path = canvases_dir.join(format!("canvas_{canvas_id}.html"));

                    if let Err(err) = std::fs::write(&html_path, &html) {
                        let _ = engine.events.send(IpcEvent::Error {
                            message: format!("Failed to write Live-Canvas file: {err}"),
                        });
                    } else {
                        let kb = html.len() as f32 / 1024.0_f32;
                        {
                            let mut guard = engine.inner.lock().await;
                            guard.last_latency_ms = Some(latency_ms);
                            guard.active_stream_abort = None;
                            guard.active_live_canvas = Some(ActiveLiveCanvas {
                                canvas_id: canvas_id.clone(),
                                title: title.clone(),
                                html: html.clone(),
                            });
                            guard.history.push(ChatMessage::text(
                                "user",
                                prompt.clone(),
                                SensitivityLabel::LocalOnly,
                            ));
                            guard.history.push(ChatMessage::text(
                                "assistant",
                                format!(
                                    "Live-codierte interaktive OLED-Visualisierung '{title}' erstellt ({kb:.1} KB)."
                                ),
                                SensitivityLabel::LocalOnly,
                            ));
                        }
                        engine.persist_session_history().await;

                        let _ = engine.events.send(IpcEvent::LiveCanvasReady(LiveCanvasPayload {
                            canvas_id: canvas_id.clone(),
                            title: title.clone(),
                            subtitle: format!("LIVE-CODED OLED SANDBOX ({kb:.1} KB)"),
                            html_path: html_path.display().to_string(),
                            allow_osm_tiles: false,
                            width: 1080,
                            height: 740,
                            is_update,
                        }));

                        engine.emit_audit(
                            "holo-canvas",
                            if is_update {
                                "live_canvas_updated"
                            } else {
                                "live_canvas_projected"
                            },
                            RiskClass::ReadOnly,
                            &format!("id={canvas_id} bytes={} latency={latency_ms}ms", html.len()),
                        );

                        let summary = if is_update {
                            format!(
                                "Live-Update abgeschlossen ({kb:.1} KB in {latency_ms} ms) — das offene Holo-Fenster wurde direkt aktualisiert, Sir."
                            )
                        } else {
                            format!(
                                "Interaktive Animation live gecoded ({kb:.1} KB in {latency_ms} ms) und im isolierten OLED-Fenster geöffnet, Sir. Sage '/update ...' oder 'Ändere die Animation: ...' für Live-Anpassungen."
                            )
                        };
                        if voice_profile.tts_enabled {
                            engine.transition_state(AssistantState::Speaking).await;
                            engine.tts.speak_sentence(
                                if is_update {
                                    "Holo-Fenster wurde live aktualisiert, Sir.".to_owned()
                                } else {
                                    "Interaktive Animation wurde live gecoded und geöffnet, Sir."
                                        .to_owned()
                                },
                                voice_profile,
                            );
                        }
                        let _ = engine.events.send(IpcEvent::AssistantDelta {
                            turn_id,
                            chunk: summary,
                            done: true,
                            latency_ms: Some(latency_ms),
                        });
                    }
                }
                Err(err) => {
                    let _ = engine.events.send(IpcEvent::Error { message: err });
                    engine.transition_state(AssistantState::Error).await;
                    return;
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

    async fn reply_instant_and_speak(&self, turn_id: Uuid, reply: String, speak: bool) {
        if speak {
            let profile = self.inner.lock().await.voice_profile.clone();
            if profile.tts_enabled {
                let first_line = reply.lines().next().unwrap_or(&reply).to_owned();
                if first_line.len() <= 240 {
                    self.tts.speak_sentence(first_line, profile);
                }
            }
        }
        let _ = self.events.send(IpcEvent::AssistantDelta {
            turn_id,
            chunk: reply,
            done: true,
            latency_ms: Some(1),
        });
    }

    async fn try_builtin_command(&self, cmd: &str) -> Option<String> {
        if cmd == "/clear" {
            {
                let mut guard = self.inner.lock().await;
                guard.history.truncate(1);
                guard.session_taint = TaintState::clean();
            }
            self.persist_session_history().await;
            let _ = self.events.send(IpcEvent::SessionCleared);
            return Some("Konversations-Kontext wurde geleert, Sir.".to_owned());
        }

        if let Some(rest) = cmd.strip_prefix("/open ") {
            let target = rest.trim().to_ascii_lowercase();
            let (kind, subtitle) = match target.as_str() {
                "telemetry" | "hardware" | "gpu" => {
                    self.broadcast_lan_gpu_status().await;
                    (HoloWindowKind::Telemetry, "LIVE TELEMETRY & HOME-LAN GPU".to_owned())
                }
                "memory" | "vault" => {
                    self.broadcast_memories("").await;
                    (HoloWindowKind::MemoryVault, "ENCRYPTED LOCAL MEMORY INSPECTOR".to_owned())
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
                    (HoloWindowKind::ResearchByok, "EXPLICIT ONLINE RESEARCH & CLOUD BYOK".to_owned())
                }
                "visual" | "canvas" => {
                    let _ = self
                        .events
                        .send(IpcEvent::DynamicVisualProjected(DynamicVisualScene::default()));
                    (HoloWindowKind::DynamicVisual, "GENERATIVE ANIMATED VISUAL CANVAS".to_owned())
                }
                _ => {
                    return Some(
                        "Verfügbare Holo-Fenster: /open telemetry | /open memory | /open audit | /open research | /open schematic | /open visual | /map <Stadt>"
                            .to_owned(),
                    );
                }
            };
            let _ = self.events.send(IpcEvent::OpenHoloWindow {
                kind,
                title: kind.default_title().to_owned(),
                subtitle,
            });
            return Some(format!("Animiertes Holo-Fenster geöffnet: {}", kind.default_title()));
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
                        Some(format!("Verschlüsselt im Vault gespeichert: '{key}'."))
                    }
                }
                Err(err) => {
                    let reason = format!("MEMORY BLOCKED: {err}");
                    let _ = self.events.send(IpcEvent::SecurityBlocked { reason: reason.clone() });
                    Some(reason)
                }
            };
        }

        if let Some(rest) = cmd.strip_prefix("/research ") {
            let url = rest.trim().to_owned();
            if url.is_empty() {
                return Some("Usage: /research https://example.com".to_owned());
            }
            self.run_web_research(&url).await;
            return Some(format!("Online-Recherche für {url} gestartet."));
        }

        if let Some(rest) = cmd.strip_prefix("/speak ") {
            let text = rest.trim();
            if text.is_empty() {
                return Some("Usage: /speak <Text>".to_owned());
            }
            let profile = self.inner.lock().await.voice_profile.clone();
            self.tts.speak_sentence(text.to_owned(), profile);
            return Some(format!("Spreche lokal: \"{text}\""));
        }

        match cmd {
            "/voice" => {
                let guard = self.inner.lock().await;
                Some(format!(
                    "TTS: {} ({}) | LANG: {} | STT: {}",
                    if guard.voice_profile.tts_enabled { "ON" } else { "MUTE" },
                    self.tts.backend_summary(),
                    language_mode_code(guard.voice_profile.language),
                    self.stt.readiness_summary()
                ))
            }
            "/status" => {
                let count = self
                    .memory
                    .export_all()
                    .await
                    .map_or(0, |v| v.iter().filter(|r| r.key != SESSION_HISTORY_KEY).count());
                let guard = self.inner.lock().await;
                Some(format!(
                    "SYSTEM NOMINAL | BACKEND: {} | MODEL: {} (fast_no_think={}) | CONTEXT: {} turns (16k ctx) | NETWORK: {:?} | VAULT: {count}",
                    guard.active_backend_label,
                    guard.active_model,
                    guard.lan_gpu_meta.fast_mode_no_think,
                    guard.history.len().saturating_sub(1),
                    guard.network_mode
                ))
            }
            "/models" => {
                let models = self.inner.lock().await.available_models.clone();
                if models.is_empty() {
                    Some("Keine Chat-Modelle erkannt. Nutze z. B. 'ollama pull qwen3:4b'.".to_owned())
                } else {
                    Some(format!("Lokale Chat-Modelle: {}", models.join(", ")))
                }
            }
            "/demo-exec" => {
                self.queue_exec_action("cargo --version", false).await;
                Some("Allowlisted EXEC ('cargo --version') für HUD-Approval eingereiht.".to_owned())
            }
            "/demo-diff" => {
                self.queue_demo_diff_mutation().await;
                Some("Unified-Diff-Vorschau vorbereitet — wartet auf HUD-Approval.".to_owned())
            }
            "/demo-tainted" => {
                self.queue_exec_action("rustc --version", true).await;
                Some("TAINTED EXEC ('rustc --version') — auf Double-Confirm eskaliert.".to_owned())
            }
            "/demo-shell" => {
                self.queue_exec_action("powershell.exe -c whoami", false).await;
                Some("Shell-Zugriff wurde durch Zero-Trust Allowlist blockiert.".to_owned())
            }
            "/check-update" | "/update-app" => {
                self.check_github_updates(false).await;
                let msg = self.inner.lock().await.update_status.status_message.clone();
                Some(msg)
            }
            _ => None,
        }
    }

    async fn check_github_updates(&self, silent: bool) {
        let mode = self.inner.lock().await.network_mode;
        let current = env!("CARGO_PKG_VERSION");
        match crate::updater::check_latest_github_release(current, mode).await {
            Ok(view) => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.update_status = view.clone();
                }
                self.emit_audit(
                    "updater",
                    "check_github_release",
                    RiskClass::ReadOnly,
                    &view.status_message,
                );
                let _ = self.events.send(IpcEvent::UpdateStatus(view));
            }
            Err(err) => {
                if !silent {
                    let _ = self.events.send(IpcEvent::SecurityBlocked { reason: err });
                }
            }
        }
    }

    async fn queue_self_update_approval(&self) {
        let (mode, status) = {
            let guard = self.inner.lock().await;
            (guard.network_mode, guard.update_status.clone())
        };
        if mode != NetworkMode::OnlineExplicit {
            let _ = self.events.send(IpcEvent::SecurityBlocked {
                reason: "Air-Gap aktiv — schalte auf ONLINE, um das GitHub-Update herunterzuladen.".to_owned(),
            });
            return;
        }
        let (Some(url), Some(asset)) = (status.download_url, status.asset_name) else {
            self.check_github_updates(false).await;
            return;
        };

        let mut nonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let now = Utc::now();
        let ver = status.latest_version.unwrap_or_else(|| "latest".to_owned());
        let sha_preview = status
            .sha256_digest
            .as_deref()
            .unwrap_or("(github digest verified if present)");

        let approval = ApprovalRequest {
            id: Uuid::new_v4(),
            tool_name: "system.github_self_update".to_owned(),
            risk: RiskClass::Exec,
            summary: format!("Download & install J.A.R.V.I.S. v{ver} from official GitHub Releases"),
            exact_command_or_path: url.clone(),
            dry_run_preview: Some(format!(
                "OFFICIAL GITHUB SELF-UPDATE:\nAsset : {asset}\nSHA256: {sha_preview}\nMode  : /SILENT /CLOSEAPPLICATIONS (in-place upgrade + auto-relaunch)"
            )),
            tainted_turn: false,
            require_double_confirm: false,
            created_at: now,
            expires_at: now + ChronoDuration::seconds(180),
            nonce,
        };

        {
            let mut guard = self.inner.lock().await;
            guard.pending_approvals.insert(
                approval.id,
                PendingApproval {
                    request: approval.clone(),
                    action: PendingActionKind::SelfUpdate {
                        download_url: url,
                        asset_name: asset,
                        sha256_digest: status.sha256_digest,
                    },
                },
            );
        }
        self.transition_state(AssistantState::AwaitingApproval).await;
        let _ = self.events.send(IpcEvent::ApprovalQueued(approval));
    }

    async fn pull_local_ollama_model(self: &Arc<Self>, model: String) {
        let trimmed = model.trim().to_owned();
        let safe_model = !trimmed.is_empty()
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '-' | '_' | '/'));
        if !safe_model {
            let _ = self.events.send(IpcEvent::SecurityBlocked {
                reason: format!("Invalid Ollama model name: '{trimmed}'"),
            });
            return;
        }
        let mode = self.inner.lock().await.network_mode;
        if mode != NetworkMode::OnlineExplicit {
            let _ = self.events.send(IpcEvent::SecurityBlocked {
                reason: "Air-Gap aktiv — schalte auf ONLINE, um das Vision-Modell über Ollama herunterzuladen.".to_owned(),
            });
            return;
        }

        let _ = self.events.send(IpcEvent::LiveCanvasStatus {
            title: format!("OLLAMA PULL: {trimmed}"),
            stage: "Lade lokales Modell herunter (bitte kurz warten)...".to_owned(),
        });
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let status = tokio::process::Command::new("ollama")
                .args(["pull", &trimmed])
                .status()
                .await;
            match status {
                Ok(s) if s.success() => {
                    engine.emit_audit("inference", "ollama_pull", RiskClass::Mutate, &trimmed);
                    let lan_meta = engine.inner.lock().await.lan_gpu_meta.clone();
                    let (provider, reachable) =
                        probe_active_local_provider(&engine.laptop_provider, &lan_meta).await;
                    let models = provider.list_chat_models().await.unwrap_or_default();
                    let active_model = {
                        let mut guard = engine.inner.lock().await;
                        guard.lan_gpu_reachable = reachable;
                        guard.available_models.clone_from(&models);
                        guard.active_model.clone()
                    };
                    let _ = engine.events.send(IpcEvent::ModelsUpdated {
                        active_model,
                        available_models: models,
                    });
                    let _ = engine.events.send(IpcEvent::LiveCanvasStatus {
                        title: format!("OLLAMA READY: {trimmed}"),
                        stage: "Vision-Modell installiert und einsatzbereit!".to_owned(),
                    });
                }
                Ok(s) => {
                    let _ = engine.events.send(IpcEvent::Error {
                        message: format!("ollama pull {trimmed} failed (exit {:?})", s.code()),
                    });
                }
                Err(err) => {
                    let _ = engine.events.send(IpcEvent::Error {
                        message: format!("ollama CLI nicht gefunden: {err}"),
                    });
                }
            }
        });
    }

    async fn open_map_projection(&self, query: &str, zoom: Option<u8>) -> String {
        let mode = self.inner.lock().await.network_mode;
        let cache_dir = self.data_dir.join("map_tiles");
        match crate::map_atlas::resolve_city_map(query, zoom, mode, &cache_dir).await {
            Some(payload) => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.last_map_url = Some(payload.openstreetmap_url.clone());
                    guard.last_map_city = Some(payload.city.clone());
                }
                let has_real_tiles = payload.tile_png_path.is_some();
                let title = format!(
                    "J.A.R.V.I.S. // MAP: {}, {}",
                    payload.city.to_ascii_uppercase(),
                    payload.country.to_ascii_uppercase()
                );
                let subtitle = format!(
                    "{:.4}°N, {:.4}°E // {}",
                    payload.lat, payload.lon, payload.source
                );
                let summary = if mode == NetworkMode::OnlineExplicit {
                    // Launch ultra-smooth interactive pan & mouse-wheel-zoom OpenStreetMap Live-Canvas!
                    let canvases_dir = self.data_dir.join("live_canvases");
                    let _ = std::fs::create_dir_all(&canvases_dir);
                    let safe_id: String = payload
                        .city
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect::<String>()
                        .to_lowercase();
                    let canvas_id = format!("map_{}", if safe_id.is_empty() { "world" } else { &safe_id });
                    let landmarks: Vec<(String, f32, f32)> = payload
                        .landmarks
                        .iter()
                        .map(|l| (l.label.clone(), l.dx, l.dy))
                        .collect();
                    let map_html = build_interactive_osm_map_html(
                        &payload.city,
                        &payload.country,
                        payload.lat,
                        payload.lon,
                        payload.zoom,
                        &landmarks,
                    );
                    let html_path = canvases_dir.join(format!("{canvas_id}.html"));
                    if std::fs::write(&html_path, &map_html).is_ok() {
                        let _ = self.events.send(IpcEvent::LiveCanvasReady(LiveCanvasPayload {
                            canvas_id,
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            html_path: html_path.display().to_string(),
                            allow_osm_tiles: true,
                            width: 1080,
                            height: 740,
                            is_update: false,
                        }));
                    }
                    format!(
                        "Interaktive OpenStreetMap-Karte (Drag-Pan & Zoom) für {} ({}) im OLED-Fenster geöffnet, Sir.",
                        payload.city, payload.country
                    )
                } else if has_real_tiles {
                    format!(
                        "Gecachte OpenStreetMap-Kartenprojektion für {} ({}) geöffnet, Sir.",
                        payload.city, payload.country
                    )
                } else {
                    format!(
                        "Karte für {} geöffnet (Air-Gap aktiv — schalte auf ONLINE für interaktive OpenStreetMap-Strassenkarten, Sir).",
                        payload.city
                    )
                };
                let _ = self.events.send(IpcEvent::MapProjected(payload));
                if mode != NetworkMode::OnlineExplicit {
                    let _ = self.events.send(IpcEvent::OpenHoloWindow {
                        kind: HoloWindowKind::MapView,
                        title,
                        subtitle,
                    });
                }
                self.emit_audit("holo", "open_map", RiskClass::ReadOnly, query);
                summary
            }
            None => format!(
                "'{query}' ist offline nicht bekannt — schalte oben rechts auf ONLINE, damit ich echte OpenStreetMap-Karten für jeden Ort weltweit laden kann."
            ),
        }
    }

    async fn try_natural_language_action(&self, prompt: &str) -> Option<String> {
        if let Some(city) = crate::map_atlas::extract_map_city_intent(prompt) {
            return Some(self.open_map_projection(&city, None).await);
        }

        let lower = prompt.to_lowercase();
        let wants_open = lower.contains("öffne")
            || lower.contains("oeffne")
            || lower.contains("zeig")
            || lower.contains("open ")
            || lower.contains("show ");
        if !wants_open {
            return None;
        }

        let target = if lower.contains("telemetr") || lower.contains("hardware") || lower.contains("gpu") {
            self.broadcast_lan_gpu_status().await;
            Some((HoloWindowKind::Telemetry, "Telemetrie- und LAN-GPU-Fenster wird geöffnet, Sir."))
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

    async fn start_push_to_talk(self: &Arc<Self>) {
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
            let reason = "BYOK BLOCKED: Air-Gap (OfflineLocked) is active.".to_owned();
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }
        if spent >= meta.daily_cost_cap_usd {
            let reason = format!("BYOK BLOCKED: Daily cost hardcap (${:.2}) reached", meta.daily_cost_cap_usd);
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        }

        let Ok(Some(api_key)) = self.secret_store.get_secret(meta.preset.secret_slot_name()) else {
            let reason = format!(
                "BYOK BLOCKED: No {} API key stored in Windows Credential Manager.",
                meta.preset.as_label()
            );
            let _ = self.events.send(IpcEvent::SecurityBlocked { reason });
            return;
        };

        let cloud_memories = self.memory.search(&prompt, 4, false).await.unwrap_or_default();
        let mut messages = vec![ChatMessage::text(
            "system",
            system_prompt_for(voice_profile.language).to_owned(),
            SensitivityLabel::CloudAllowed,
        )];
        if !cloud_memories.is_empty() {
            let mut block = String::from("User-approved cloud-safe context:\n");
            for m in &cloud_memories {
                block.push_str(&format!("- {}: {}\n", m.key, m.content));
            }
            messages.push(ChatMessage::text("system", block, SensitivityLabel::CloudAllowed));
        }
        messages.push(ChatMessage::text("user", prompt, SensitivityLabel::CloudAllowed));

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
            fast_mode_no_think: false,
            num_ctx: 16_384,
        };

        tokio::spawn(async move {
            match provider.complete(req).await {
                Ok(resp) => {
                    let tokens = f64::from(resp.prompt_tokens + resp.completion_tokens);
                    let est_cost = (tokens / 1_000_000.0_f64) * 2.0_f64;
                    {
                        let mut guard = engine.inner.lock().await;
                        guard.byok_spent_today_usd += est_cost;
                        guard.last_latency_ms = Some(resp.latency_ms);
                    }
                    engine.broadcast_byok_config().await;
                    let (clean, directives) = extract_llm_directives(&resp.content);
                    if voice_profile.tts_enabled {
                        engine.transition_state(AssistantState::Speaking).await;
                        engine.tts.speak_sentence(clean.clone(), voice_profile);
                    }
                    let _ = engine.events.send(IpcEvent::AssistantDelta {
                        turn_id,
                        chunk: clean,
                        done: true,
                        latency_ms: Some(resp.latency_ms),
                    });
                    for dir in directives {
                        match dir {
                            LlmDirective::OpenMap(city) => {
                                let _ = engine.open_map_projection(&city, None).await;
                            }
                            LlmDirective::OpenBrowser(url) => {
                                engine
                                    .queue_desktop_action(DesktopAction::OpenBrowser { url }, None)
                                    .await;
                            }
                            LlmDirective::ShowVisual(scene) => {
                                let title = format!("J.A.R.V.I.S. // {}", scene.title.to_ascii_uppercase());
                                let sub = scene.subtitle.clone();
                                let _ = engine.events.send(IpcEvent::DynamicVisualProjected(scene));
                                let _ = engine.events.send(IpcEvent::OpenHoloWindow {
                                    kind: HoloWindowKind::DynamicVisual,
                                    title,
                                    subtitle: sub,
                                });
                            }
                            LlmDirective::LiveCanvas(spec) => {
                                engine
                                    .generate_live_canvas(Uuid::new_v4(), spec, None, true)
                                    .await;
                            }
                            LlmDirective::DesktopAction(act) => {
                                let (lang, goal) = {
                                    let guard = engine.inner.lock().await;
                                    (guard.voice_profile.language, act.describe())
                                };
                                {
                                    let mut guard = engine.inner.lock().await;
                                    if guard.active_agent.is_none() {
                                        let (sw, sh) = primary_screen_size();
                                        guard.active_agent = Some(ActiveAgentSession {
                                            goal: goal.clone(),
                                            step: 1,
                                            max_steps: 8,
                                            use_byok: true,
                                            scratchpad: vec![
                                                ChatMessage::text(
                                                    "system",
                                                    agent_system_prompt(lang, sw, sh),
                                                    SensitivityLabel::CloudAllowed,
                                                ),
                                                ChatMessage::text(
                                                    "user",
                                                    goal,
                                                    SensitivityLabel::CloudAllowed,
                                                ),
                                            ],
                                        });
                                    }
                                }
                                engine.queue_desktop_action(act, None).await;
                            }
                            LlmDirective::AgentDone(_) => {}
                        }
                    }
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
}

async fn probe_active_local_provider(
    laptop: &LocalOllamaProvider,
    lan_meta: &PersistedLanGpuMeta,
) -> (LocalOllamaProvider, bool) {
    if lan_meta.enabled
        && let Ok(ep) = LanEndpoint::parse(&lan_meta.endpoint_url)
        && let Ok(lan_prov) = LocalOllamaProvider::from_lan(ep, Duration::from_secs(120))
        && lan_prov.is_reachable().await
    {
        return (lan_prov, true);
    }
    (laptop.clone(), false)
}

fn language_mode_code(mode: LanguageMode) -> &'static str {
    match mode {
        LanguageMode::German => "DE",
        LanguageMode::English => "EN",
        LanguageMode::AutoBilingual => "AUTO",
    }
}
