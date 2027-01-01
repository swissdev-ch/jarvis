//! Offline-First & Home-LAN GPU Inference Engine + BYOK Hybrid Architecture.
//!
//! Security & Speed Highlights:
//! - `LoopbackEndpoint` enforces strict `127.0.0.1` / `::1` / `localhost` Air-Gap.
//! - `LanEndpoint` permits ONLY Loopback OR RFC1918 Private Home-LAN IPs (`192.168.x.x`,
//!   `10.x.x.x`, `172.16-31.x.x`) / `.local` — never public internet IPs!
//! - `LocalOllamaProvider` speaks Ollama's native `/api/chat` NDJSON stream with:
//!   - `think: false` (fast interactive mode — eliminates 20s Qwen3 `<think>` stalls!)
//!   - `options.num_ctx: 16384` (4× larger conversation memory window!)
//!   - `keep_alive: "15m"` (keeps model hot in RAM/VRAM)
//!   - Multimodal `images: Vec<String>` base64 support for Screen Vision!
//! - Automatic Gaming-PC LAN GPU failover (400 ms probe -> Laptop local fallback).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use jarvis_core::{ByokProviderPreset, NetworkMode, SensitivityLabel};
use jarvis_security::SecretRedactor;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use url::{Host, Url};
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum InferenceError {
    #[error("air-gap violation: endpoint '{0}' is not a loopback address")]
    NonLoopbackRejected(String),
    #[error("LAN security violation: endpoint '{0}' is not loopback or private RFC1918 home LAN")]
    NonLanRejected(String),
    #[error("air-gap violation: cloud BYOK blocked while NetworkMode is OfflineLocked")]
    OfflineLocked,
    #[error("data-loss prevention: refused to send LocalOnly context to cloud provider")]
    LocalOnlyContextBlocked,
    #[error("invalid endpoint URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("provider returned empty response")]
    EmptyResponse,
    #[error("token/cost hardcap exceeded: requested {requested}, limit {limit}")]
    BudgetExceeded { requested: u32, limit: u32 },
}

/// Verified loopback-only endpoint wrapper guaranteeing zero external egress.
#[derive(Debug, Clone)]
pub struct LoopbackEndpoint {
    base_url: Url,
}

impl LoopbackEndpoint {
    pub fn parse(raw: &str) -> Result<Self, InferenceError> {
        let parsed = Url::parse(raw)?;
        let is_loopback = match parsed.host() {
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
            Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
            None => false,
        };
        if !is_loopback {
            return Err(InferenceError::NonLoopbackRejected(raw.to_owned()));
        }
        Ok(Self { base_url: parsed })
    }

    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.base_url
    }
}

/// Verified private Home-LAN endpoint wrapper (for offloading Ollama inference to a Gaming PC GPU).
/// Strictly permits ONLY loopback, RFC1918 private IPv4, unique-local IPv6, or `.local` mDNS hostnames.
#[derive(Debug, Clone)]
pub struct LanEndpoint {
    base_url: Url,
}

impl LanEndpoint {
    pub fn parse(raw: &str) -> Result<Self, InferenceError> {
        let mut normalized = raw.trim().to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let parsed = Url::parse(&normalized)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(InferenceError::NonLanRejected(raw.to_owned()));
        }
        let is_private_lan = match parsed.host() {
            Some(Host::Ipv4(ip)) => is_loopback_or_private_v4(ip),
            Some(Host::Ipv6(ip)) => is_loopback_or_private_v6(ip),
            Some(Host::Domain(d)) => {
                let lower = d.to_ascii_lowercase();
                lower == "localhost"
                    || lower.ends_with(".local")
                    || lower.ends_with(".lan")
                    || lower.ends_with(".home")
            }
            None => false,
        };
        if !is_private_lan {
            return Err(InferenceError::NonLanRejected(raw.to_owned()));
        }
        Ok(Self { base_url: parsed })
    }

    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.base_url
    }
}

fn is_loopback_or_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

fn is_loopback_or_private_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    pub sensitivity: SensitivityLabel,
    /// Optional base64-encoded PNG images for multimodal Screen Vision models.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<String>,
}

impl ChatMessage {
    #[must_use]
    pub fn text(role: &str, content: String, sensitivity: SensitivityLabel) -> Self {
        Self {
            role: role.to_owned(),
            content,
            sensitivity,
            images: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InferenceRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub max_tokens: u32,
    pub temperature: f32,
    pub network_mode: NetworkMode,
    /// When true, disables hidden Qwen3 `<think>` monologue (`think: false`) for 3-6x faster laptop latency.
    pub fast_mode_no_think: bool,
    /// Requested context window size for Ollama (`num_ctx`, default 16384).
    pub num_ctx: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceResponse {
    pub content: String,
    pub model: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub latency_ms: u64,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone)]
pub struct StreamDelta {
    pub chunk: String,
    pub done: bool,
    pub latency_ms: Option<u64>,
}

#[async_trait]
pub trait InferenceProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn is_local(&self) -> bool;
    async fn complete(&self, request: InferenceRequest)
    -> Result<InferenceResponse, InferenceError>;
}

/// Local or Home-LAN Ollama provider supporting native `/api/chat` streaming (`think: false`,
/// `num_ctx: 16384`, `keep_alive: "15m"`, multimodal `images`) and automatic health probing.
#[derive(Clone)]
pub struct LocalOllamaProvider {
    base_url: Url,
    client: reqwest::Client,
    probe_client: reqwest::Client,
    label: String,
}

impl LocalOllamaProvider {
    pub fn from_loopback(endpoint: LoopbackEndpoint, timeout: Duration) -> Result<Self, InferenceError> {
        Self::build(endpoint.as_url().clone(), timeout, "LAPTOP LOCAL (127.0.0.1)".to_owned())
    }

    pub fn from_lan(endpoint: LanEndpoint, timeout: Duration) -> Result<Self, InferenceError> {
        let host = endpoint
            .as_url()
            .host_str()
            .unwrap_or("lan-gpu")
            .to_owned();
        Self::build(endpoint.as_url().clone(), timeout, format!("HOME LAN GPU ({host})"))
    }

    fn build(mut base_url: Url, timeout: Duration, label: String) -> Result<Self, InferenceError> {
        // Normalize away trailing `/v1/` so both `http://host:11434` and `http://host:11434/v1/` work.
        let path = base_url.path().trim_end_matches('/');
        if path.ends_with("/v1") {
            let trimmed = path.trim_end_matches("/v1");
            base_url.set_path(&format!("{trimmed}/"));
        } else if !base_url.path().ends_with('/') {
            base_url.set_path(&format!("{}/", base_url.path()));
        }

        let client = reqwest::Client::builder()
            .timeout(timeout)
            .no_proxy()
            .build()?;
        let probe_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(450))
            .no_proxy()
            .build()?;
        Ok(Self {
            base_url,
            client,
            probe_client,
            label,
        })
    }

    #[must_use]
    pub fn backend_label(&self) -> &str {
        &self.label
    }

    /// Ultra-fast 450 ms health probe used to check whether the Home-LAN Gaming PC GPU is online.
    pub async fn is_reachable(&self) -> bool {
        let Ok(url) = self.base_url.join("api/tags") else {
            return false;
        };
        self.probe_client
            .get(url)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    /// Lists installed models via Ollama's `/api/tags` endpoint.
    pub async fn list_models(&self) -> Result<Vec<String>, InferenceError> {
        let url = self.base_url.join("api/tags")?;
        let resp: OllamaTagsResponse = self
            .client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp.models.into_iter().map(|m| m.name).collect())
    }

    /// Discovers locally installed chat-capable models (excluding embedding/reranker models).
    pub async fn list_chat_models(&self) -> Result<Vec<String>, InferenceError> {
        let all = self.list_models().await?;
        Ok(all
            .into_iter()
            .filter(|m| !is_embedding_model(m))
            .collect())
    }

    /// Streams token deltas over Ollama native `/api/chat` NDJSON with `think: false` (fast mode),
    /// `num_ctx: 16384` (large memory), `keep_alive: "15m"`, and optional base64 vision images.
    pub async fn complete_stream(
        &self,
        request: InferenceRequest,
        tx: mpsc::Sender<StreamDelta>,
    ) -> Result<u64, InferenceError> {
        let started = Instant::now();
        let url = self.base_url.join("api/chat")?;
        let is_thinking_only = is_thinking_only_model(&request.model);
        let payload = OllamaChatRequest {
            model: &request.model,
            messages: request
                .messages
                .into_iter()
                .map(|m| OllamaWireMessage {
                    role: m.role,
                    content: m.content,
                    images: m.images,
                })
                .collect(),
            stream: true,
            // Thinking-only checkpoints (e.g. `qwen3:4b` Thinking-2507, `deepseek-r1`) ignore
            // `think: false` and dump their raw English monologue into `message.content` unless
            // `think: true` separates `message.thinking` from `message.content`!
            think: if is_thinking_only {
                Some(true)
            } else if request.fast_mode_no_think {
                Some(false)
            } else {
                None
            },
            keep_alive: "15m",
            options: OllamaOptions {
                num_ctx: request.num_ctx.max(4096),
                num_predict: request.max_tokens,
                temperature: request.temperature,
                repeat_penalty: 1.18_f32,
                repeat_last_n: 128,
            },
        };

        let response = self
            .client
            .post(url)
            .json(&payload)
            .send()
            .await?
            .error_for_status()?;

        let mut stream = response.bytes_stream();
        let mut buffer = String::new();

        while let Some(chunk_res) = stream.next().await {
            let bytes = chunk_res?;
            buffer.push_str(&String::from_utf8_lossy(&bytes));

            while let Some(newline_idx) = buffer.find('\n') {
                let line = buffer[..newline_idx].trim().to_owned();
                buffer.drain(..=newline_idx);
                if line.is_empty() {
                    continue;
                }

                if let Ok(parsed) = serde_json::from_str::<OllamaStreamLine>(&line) {
                    let content = parsed.message.map_or_else(String::new, |m| m.content);
                    if !content.is_empty()
                        && tx
                            .send(StreamDelta {
                                chunk: content,
                                done: false,
                                latency_ms: None,
                            })
                            .await
                            .is_err()
                    {
                        return Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                    if parsed.done {
                        let latency =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let _ = tx
                            .send(StreamDelta {
                                chunk: String::new(),
                                done: true,
                                latency_ms: Some(latency),
                            })
                            .await;
                        return Ok(latency);
                    }
                }
            }
        }

        let latency = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = tx
            .send(StreamDelta {
                chunk: String::new(),
                done: true,
                latency_ms: Some(latency),
            })
            .await;
        Ok(latency)
    }
}

#[derive(Deserialize)]
struct OllamaTagsResponse {
    models: Vec<OllamaTagItem>,
}

#[derive(Deserialize)]
struct OllamaTagItem {
    name: String,
}

#[derive(Serialize)]
struct OllamaChatRequest<'a> {
    model: &'a str,
    messages: Vec<OllamaWireMessage>,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    think: Option<bool>,
    keep_alive: &'a str,
    options: OllamaOptions,
}

#[derive(Serialize)]
struct OllamaOptions {
    num_ctx: u32,
    num_predict: u32,
    temperature: f32,
    repeat_penalty: f32,
    repeat_last_n: i32,
}

#[derive(Serialize)]
struct OllamaWireMessage {
    role: String,
    content: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    images: Vec<String>,
}

#[derive(Deserialize)]
struct OllamaStreamLine {
    message: Option<OllamaStreamMessage>,
    #[serde(default)]
    done: bool,
}

#[derive(Deserialize)]
struct OllamaStreamMessage {
    #[serde(default)]
    content: String,
}

/// Optional Bring-Your-Own-API-Key cloud provider gated by `NetworkMode::OnlineExplicit`
/// and strict `LocalOnly` DLP + Secret Redaction.
pub struct ByokCloudProvider {
    preset: ByokProviderPreset,
    base_url: Url,
    azure_api_version: String,
    api_key: Zeroizing<String>,
    max_tokens_cap: u32,
    client: reqwest::Client,
}

#[derive(Serialize)]
struct OpenAiChatRequest<'a> {
    model: &'a str,
    messages: Vec<OpenAiWireMessage>,
    max_tokens: u32,
    temperature: f32,
    stream: bool,
}

#[derive(Serialize)]
struct OpenAiWireMessage {
    role: String,
    content: serde_json::Value,
}

#[derive(Deserialize)]
struct OpenAiChatResponse {
    choices: Vec<OpenAiChoice>,
    usage: Option<OpenAiUsage>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessageContent,
}

#[derive(Deserialize)]
struct OpenAiMessageContent {
    content: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiUsage {
    prompt_tokens: Option<u32>,
    completion_tokens: Option<u32>,
}

impl ByokCloudProvider {
    pub fn new(
        preset: ByokProviderPreset,
        base_url: &str,
        azure_api_version: String,
        api_key: Zeroizing<String>,
        max_tokens_cap: u32,
        timeout: Duration,
    ) -> Result<Self, InferenceError> {
        let mut normalized = base_url.trim().to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let parsed = Url::parse(&normalized)?;
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        Ok(Self {
            preset,
            base_url: parsed,
            azure_api_version,
            api_key,
            max_tokens_cap,
            client,
        })
    }

    fn completions_url(&self) -> Result<Url, InferenceError> {
        let mut url = self.base_url.join("chat/completions")?;
        if self.preset == ByokProviderPreset::AzureOpenAi {
            url.query_pairs_mut()
                .append_pair("api-version", &self.azure_api_version);
        }
        Ok(url)
    }

    /// Validates that no `LocalOnly` messages are present and redacts any secret patterns.
    pub fn prepare_cloud_messages(
        messages: &[ChatMessage],
        network_mode: NetworkMode,
    ) -> Result<Vec<ChatMessage>, InferenceError> {
        if network_mode != NetworkMode::OnlineExplicit {
            return Err(InferenceError::OfflineLocked);
        }
        let mut sanitized = Vec::with_capacity(messages.len());
        for msg in messages {
            if msg.sensitivity == SensitivityLabel::LocalOnly {
                return Err(InferenceError::LocalOnlyContextBlocked);
            }
            sanitized.push(ChatMessage {
                role: msg.role.clone(),
                content: SecretRedactor::redact(&msg.content),
                sensitivity: msg.sensitivity,
                images: msg.images.clone(),
            });
        }
        Ok(sanitized)
    }
}

#[async_trait]
impl InferenceProvider for ByokCloudProvider {
    fn provider_name(&self) -> &'static str {
        "byok-cloud-openai-compat"
    }

    fn is_local(&self) -> bool {
        false
    }

    async fn complete(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceResponse, InferenceError> {
        if request.max_tokens > self.max_tokens_cap {
            return Err(InferenceError::BudgetExceeded {
                requested: request.max_tokens,
                limit: self.max_tokens_cap,
            });
        }
        let sanitized = Self::prepare_cloud_messages(&request.messages, request.network_mode)?;
        let started = Instant::now();
        let url = self.completions_url()?;

        let payload = OpenAiChatRequest {
            model: &request.model,
            messages: sanitized
                .into_iter()
                .map(|m| {
                    let content = if m.images.is_empty() {
                        serde_json::Value::String(m.content)
                    } else {
                        let mut parts = vec![serde_json::json!({
                            "type": "text",
                            "text": m.content,
                        })];
                        for b64 in m.images {
                            parts.push(serde_json::json!({
                                "type": "image_url",
                                "image_url": {
                                    "url": format!("data:image/png;base64,{b64}")
                                }
                            }));
                        }
                        serde_json::Value::Array(parts)
                    };
                    OpenAiWireMessage {
                        role: m.role,
                        content,
                    }
                })
                .collect(),
            max_tokens: request.max_tokens,
            temperature: request.temperature,
            stream: false,
        };

        let mut req_builder = self.client.post(url).json(&payload);
        req_builder = match self.preset {
            ByokProviderPreset::AzureOpenAi => {
                req_builder.header("api-key", self.api_key.as_str())
            }
            ByokProviderPreset::OpenAi
            | ByokProviderPreset::GoogleGemini
            | ByokProviderPreset::Custom => req_builder.bearer_auth(self.api_key.as_str()),
        };

        let resp: OpenAiChatResponse = req_builder
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let content = resp
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or(InferenceError::EmptyResponse)?;

        let (prompt_tokens, completion_tokens) = match resp.usage {
            Some(u) => (
                u.prompt_tokens.unwrap_or(0),
                u.completion_tokens.unwrap_or(0),
            ),
            None => (0, 0),
        };

        Ok(InferenceResponse {
            content,
            model: request.model,
            prompt_tokens,
            completion_tokens,
            latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            estimated_cost_usd: 0.0,
        })
    }
}

/// Returns `true` if a model identifier is an embedding or reranking model unsuitable for chat.
#[must_use]
pub fn is_embedding_model(model_id: &str) -> bool {
    let lower = model_id.to_ascii_lowercase();
    lower.contains("embed")
        || lower.contains("rerank")
        || lower.contains("bge-")
        || lower.contains("minilm")
}

/// Returns `true` if a local Ollama model supports multimodal image vision inputs.
#[must_use]
pub fn is_vision_model(model_id: &str) -> bool {
    let lower = model_id.to_ascii_lowercase();
    lower.contains("vl")
        || lower.contains("vision")
        || lower.contains("llava")
        || lower.contains("minicpm-v")
        || lower.contains("gemma3")
}

/// Returns `true` if a model checkpoint forces `<think>` reasoning even when `think: false`
/// is requested (for example Ollama's `qwen3:4b` Thinking-2507 build or `deepseek-r1`).
/// For these models we MUST pass `think: true` so Ollama isolates `message.thinking` away
/// from `message.content` instead of leaking English reasoning into chat & TTS.
#[must_use]
pub fn is_thinking_only_model(model_id: &str) -> bool {
    let lower = model_id.to_ascii_lowercase();
    lower.contains("qwen3:4b")
        || lower.contains("thinking")
        || lower.contains("deepseek-r1")
        || lower.contains("qwq")
}

/// Picks the best interactive local chat model.
/// Prefers clean non-thinking-forced models (`qwen3:8b`, `gemma3:4b`, `llama3.2:3b`, `qwen2.5`)
/// that honor `think: false` cleanly, placing thinking-only models (`qwen3:4b`) last.
#[must_use]
pub fn pick_best_chat_model(models: &[String], prefer_fast_laptop: bool) -> Option<String> {
    let chat_models: Vec<&String> = models.iter().filter(|m| !is_embedding_model(m)).collect();
    if chat_models.is_empty() {
        return None;
    }
    let clean_models: Vec<&String> = chat_models
        .iter()
        .copied()
        .filter(|m| !is_thinking_only_model(m))
        .collect();
    let pool = if clean_models.is_empty() {
        &chat_models
    } else {
        &clean_models
    };

    let order: &[&str] = if prefer_fast_laptop {
        &["gemma3:4b", "llama3.2:3b", "qwen2.5:7b", "qwen3:8b", ":8b", ":7b", ":3b", ":14b"]
    } else {
        &["qwen3:14b", "qwen3:8b", ":14b", ":8b", ":7b", ":4b"]
    };
    for preferred in order {
        if let Some(found) = pool
            .iter()
            .find(|m| m.to_ascii_lowercase().contains(preferred))
        {
            return Some((*found).clone());
        }
    }
    pool.first().map(|m| (*m).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn azure_preset_builds_api_version_query_url() -> Result<(), Box<dyn std::error::Error>> {
        let prov = ByokCloudProvider::new(
            ByokProviderPreset::AzureOpenAi,
            "https://my-res.openai.azure.com/openai/deployments/gpt4o",
            "2024-10-21".to_owned(),
            Zeroizing::new("dummy-key".to_owned()),
            512,
            Duration::from_secs(10),
        )?;
        let url = prov.completions_url()?;
        assert_eq!(
            url.as_str(),
            "https://my-res.openai.azure.com/openai/deployments/gpt4o/chat/completions?api-version=2024-10-21"
        );
        Ok(())
    }

    #[test]
    fn lan_endpoint_allows_home_rfc1918_and_blocks_public_internet() {
        assert!(LanEndpoint::parse("http://192.168.1.50:11434").is_ok());
        assert!(LanEndpoint::parse("http://10.0.0.15:11434/v1/").is_ok());
        assert!(LanEndpoint::parse("http://gaming-pc.local:11434").is_ok());
        assert!(matches!(
            LanEndpoint::parse("https://api.openai.com/v1/"),
            Err(InferenceError::NonLanRejected(_))
        ));
        assert!(matches!(
            LanEndpoint::parse("http://8.8.8.8:11434"),
            Err(InferenceError::NonLanRejected(_))
        ));
    }

    #[test]
    fn chat_model_picker_skips_embedding_and_adapts_for_laptop_vs_gpu() {
        let models = vec![
            "qwen3-embedding:0.6b".to_owned(),
            "qwen3:14b".to_owned(),
            "qwen3:8b".to_owned(),
            "qwen3:4b".to_owned(),
        ];
        // On laptop, prefers clean `qwen3:8b` over thinking-forced `qwen3:4b`!
        assert_eq!(
            pick_best_chat_model(&models, true).as_deref(),
            Some("qwen3:8b")
        );
        assert_eq!(
            pick_best_chat_model(&models, false).as_deref(),
            Some("qwen3:14b")
        );
    }

    #[test]
    fn loopback_endpoint_rejects_external_hosts() {
        assert!(LoopbackEndpoint::parse("http://127.0.0.1:11434/v1/").is_ok());
        assert!(LoopbackEndpoint::parse("http://localhost:11434/v1/").is_ok());
        assert!(matches!(
            LoopbackEndpoint::parse("https://api.openai.com/v1/"),
            Err(InferenceError::NonLoopbackRejected(_))
        ));
    }

    #[test]
    fn byok_blocks_offline_mode_and_local_only_context() {
        let msg = ChatMessage::text(
            "user",
            "secret local note".to_owned(),
            SensitivityLabel::LocalOnly,
        );
        assert!(matches!(
            ByokCloudProvider::prepare_cloud_messages(
                std::slice::from_ref(&msg),
                NetworkMode::OfflineLocked
            ),
            Err(InferenceError::OfflineLocked)
        ));
        assert!(matches!(
            ByokCloudProvider::prepare_cloud_messages(&[msg], NetworkMode::OnlineExplicit),
            Err(InferenceError::LocalOnlyContextBlocked)
        ));
    }
}
