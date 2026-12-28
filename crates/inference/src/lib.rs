//! Offline-First Inference Engine & BYOK Hybrid Architecture.
//!
//! Enforces a hard Air-Gap at the HTTP-client boundary:
//! - Local adapters only accept verified loopback URLs (`127.0.0.1`, `::1`, `localhost`).
//! - Supports both synchronous completion and low-latency SSE token streaming with barge-in cancellation.
//! - Cloud BYOK providers cannot execute unless `NetworkMode::OnlineExplicit` is active,
//!   refuse any `SensitivityLabel::LocalOnly` context, and redact all outbound prompts.

use std::net::IpAddr;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    pub sensitivity: SensitivityLabel,
}

#[derive(Debug, Clone)]
pub struct InferenceRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub max_tokens: u32,
    pub temperature: f32,
    pub network_mode: NetworkMode,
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

/// Local OpenAI-compatible provider (Ollama `http://127.0.0.1:11434/v1/` or `llama-server`).
#[derive(Clone)]
pub struct LocalOpenAiProvider {
    endpoint: LoopbackEndpoint,
    client: reqwest::Client,
}

impl LocalOpenAiProvider {
    pub fn new(endpoint: LoopbackEndpoint, timeout: Duration) -> Result<Self, InferenceError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .no_proxy()
            .build()?;
        Ok(Self { endpoint, client })
    }

    /// Discovers locally installed models via `/v1/models` on the verified loopback endpoint.
    pub async fn list_models(&self) -> Result<Vec<String>, InferenceError> {
        let url = self.endpoint.as_url().join("models")?;
        let resp: OpenAiModelsResponse = self
            .client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp.data.into_iter().map(|m| m.id).collect())
    }

    /// Discovers locally installed chat-capable models (excluding embedding/reranker models).
    pub async fn list_chat_models(&self) -> Result<Vec<String>, InferenceError> {
        let all = self.list_models().await?;
        Ok(all
            .into_iter()
            .filter(|m| !is_embedding_model(m))
            .collect())
    }

    /// Streams token deltas over SSE from local Ollama / `llama-server`.
    /// Stops immediately if the receiver drops (e.g. on Barge-In).
    pub async fn complete_stream(
        &self,
        request: InferenceRequest,
        tx: mpsc::Sender<StreamDelta>,
    ) -> Result<u64, InferenceError> {
        let started = Instant::now();
        let url = self.endpoint.as_url().join("chat/completions")?;
        let payload = OpenAiChatRequest {
            model: &request.model,
            messages: request
                .messages
                .into_iter()
                .map(|m| OpenAiWireMessage {
                    role: m.role,
                    content: m.content,
                })
                .collect(),
            max_tokens: request.max_tokens,
            temperature: request.temperature,
            stream: true,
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

                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data.is_empty() {
                    continue;
                }
                if data == "[DONE]" {
                    let latency = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let _ = tx
                        .send(StreamDelta {
                            chunk: String::new(),
                            done: true,
                            latency_ms: Some(latency),
                        })
                        .await;
                    return Ok(latency);
                }

                if let Ok(parsed) = serde_json::from_str::<OpenAiStreamChunk>(data)
                    && let Some(content) = parsed
                        .choices
                        .into_iter()
                        .next()
                        .and_then(|c| c.delta.content)
                    && !content.is_empty()
                    && tx
                        .send(StreamDelta {
                            chunk: content,
                            done: false,
                            latency_ms: None,
                        })
                        .await
                        .is_err()
                {
                    // Receiver cancelled (Barge-In / disconnect).
                    return Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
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
struct OpenAiModelsResponse {
    data: Vec<OpenAiModelInfo>,
}

#[derive(Deserialize)]
struct OpenAiModelInfo {
    id: String,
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
    content: String,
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

#[derive(Deserialize)]
struct OpenAiStreamChunk {
    choices: Vec<OpenAiStreamChoice>,
}

#[derive(Deserialize)]
struct OpenAiStreamChoice {
    delta: OpenAiStreamDelta,
}

#[derive(Deserialize)]
struct OpenAiStreamDelta {
    content: Option<String>,
}

#[async_trait]
impl InferenceProvider for LocalOpenAiProvider {
    fn provider_name(&self) -> &'static str {
        "local-openai-loopback"
    }

    fn is_local(&self) -> bool {
        true
    }

    async fn complete(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceResponse, InferenceError> {
        let started = Instant::now();
        let url = self.endpoint.as_url().join("chat/completions")?;
        let payload = OpenAiChatRequest {
            model: &request.model,
            messages: request
                .messages
                .into_iter()
                .map(|m| OpenAiWireMessage {
                    role: m.role,
                    content: m.content,
                })
                .collect(),
            max_tokens: request.max_tokens,
            temperature: request.temperature,
            stream: false,
        };

        let resp: OpenAiChatResponse = self
            .client
            .post(url)
            .json(&payload)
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

/// Optional Bring-Your-Own-API-Key cloud provider gated by `NetworkMode::OnlineExplicit`
/// and strict `LocalOnly` DLP + Secret Redaction.
/// Supports OpenAI, Google Gemini (OpenAI-compat endpoint), Microsoft Azure OpenAI (`api-key`
/// header + `api-version` query), and custom OpenAI-compatible endpoints.
pub struct ByokCloudProvider {
    preset: ByokProviderPreset,
    base_url: Url,
    azure_api_version: String,
    api_key: Zeroizing<String>,
    max_tokens_cap: u32,
    client: reqwest::Client,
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
                .map(|m| OpenAiWireMessage {
                    role: m.role,
                    content: m.content,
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

/// Picks the best interactive local chat model, skipping embedding models and preferring
/// responsive 4B–8B quantized models for fast local latency on shared RAM.
#[must_use]
pub fn pick_best_chat_model(models: &[String]) -> Option<String> {
    let chat_models: Vec<&String> = models.iter().filter(|m| !is_embedding_model(m)).collect();
    if chat_models.is_empty() {
        return None;
    }
    for preferred in [":8b", ":7b", ":4b", ":3b"] {
        if let Some(found) = chat_models
            .iter()
            .find(|m| m.to_ascii_lowercase().contains(preferred))
        {
            return Some((*found).clone());
        }
    }
    chat_models.first().map(|m| (*m).clone())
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
    fn chat_model_picker_skips_embedding_models_and_prefers_8b() {
        let models = vec![
            "qwen3-embedding:0.6b".to_owned(),
            "qwen3:14b".to_owned(),
            "qwen3:8b".to_owned(),
            "qwen3:4b".to_owned(),
        ];
        assert!(is_embedding_model("qwen3-embedding:0.6b"));
        assert!(!is_embedding_model("qwen3:8b"));
        assert_eq!(pick_best_chat_model(&models).as_deref(), Some("qwen3:8b"));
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
        let msg = ChatMessage {
            role: "user".to_owned(),
            content: "secret local note".to_owned(),
            sensitivity: SensitivityLabel::LocalOnly,
        };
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
