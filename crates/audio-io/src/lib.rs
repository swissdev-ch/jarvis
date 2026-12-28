//! Local Offline Audio Pipeline (Phase 3a):
//! - Native Windows WASAPI microphone capture (`cpal`) with live RMS amplitude telemetry
//! - Pure-Rust CPU VAD (Energy + ZCR), 16 kHz mono resampler, and RIFF WAV encoder
//! - Bilingual DE/EN offline low-latency TTS (`tts` crate) with sentence streaming & Barge-In
//! - Zero-CMake local Whisper CLI STT adapter (`models/whisper-cli.exe` + `ggml-*.bin`)

pub mod capture;
pub mod playback;
pub mod stt_engine;
pub mod tts_engine;
pub mod vad;

use std::collections::VecDeque;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use capture::{ActiveCaptureHandle, start_ptt_capture};
pub use stt_engine::LocalWhisperCliStt;
pub use tts_engine::{LocalTtsController, SentenceAccumulator, resolve_sentence_language};
pub use vad::{EnergyZcrVad, encode_wav_pcm16_16khz, resample_to_16khz_mono};

#[derive(Debug, Error)]
pub enum AudioError {
    #[error("audio device unavailable: {0}")]
    DeviceUnavailable(String),
    #[error("STT transcription error: {0}")]
    Stt(String),
    #[error("TTS synthesis error: {0}")]
    Tts(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LanguageMode {
    German,
    English,
    #[default]
    AutoBilingual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TriggerMode {
    #[default]
    PushToTalk,
    WakeWord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceProfile {
    pub voice_id: String,
    pub language: LanguageMode,
    pub speaking_rate: f32,
    pub pitch_shift: f32,
    pub headset_mode: bool,
    pub tts_enabled: bool,
}

impl Default for VoiceProfile {
    fn default() -> Self {
        Self {
            voice_id: "jarvis-bilingual-local".to_owned(),
            language: LanguageMode::German,
            speaking_rate: 1.04_f32,
            pitch_shift: -0.04_f32,
            headset_mode: true,
            tts_enabled: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AudioFrame {
    pub sample_rate_hz: u32,
    pub pcm_mono: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptSegment {
    pub text: String,
    pub detected_language: Option<String>,
    pub confidence: f32,
}

pub trait VadEngine: Send + Sync {
    fn is_speech(&mut self, frame: &AudioFrame) -> bool;
}

#[async_trait]
pub trait SttEngine: Send + Sync {
    async fn transcribe(
        &self,
        pcm_16khz: &[f32],
        language: LanguageMode,
    ) -> Result<TranscriptSegment, AudioError>;
}

#[async_trait]
pub trait TtsEngine: Send + Sync {
    async fn synthesize(
        &self,
        sentence: &str,
        profile: &VoiceProfile,
    ) -> Result<AudioFrame, AudioError>;
}

/// Low-latency sentence queue supporting instant barge-in cancellation.
#[derive(Debug, Default)]
pub struct TtsSentenceQueue {
    pending: VecDeque<String>,
}

impl TtsSentenceQueue {
    pub fn push_sentence(&mut self, sentence: String) {
        let trimmed = sentence.trim();
        if !trimmed.is_empty() {
            self.pending.push_back(trimmed.to_owned());
        }
    }

    pub fn pop_next(&mut self) -> Option<String> {
        self.pending.pop_front()
    }

    /// Immediately flushes all queued speech when the user interrupts (Barge-In).
    pub fn barge_in_clear(&mut self) -> usize {
        let cleared = self.pending.len();
        self.pending.clear();
        cleared
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barge_in_clears_queued_sentences_immediately() {
        let mut queue = TtsSentenceQueue::default();
        queue.push_sentence("Diagnostic scan complete.".to_owned());
        queue.push_sentence("All local systems nominal.".to_owned());
        assert_eq!(queue.barge_in_clear(), 2);
        assert!(queue.is_empty());
    }
}
