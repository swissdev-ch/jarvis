//! Offline local Whisper STT adapter (zero-CMake `whisper-cli.exe` runner with pure-Rust WAV export).
//!
//! Looks for a prebuilt `whisper-cli.exe` and GGML model (`ggml-small.bin`, `ggml-base.bin`, or
//! `ggml-tiny.bin`) in `models/` (or PATH), enforces no-shell direct invocation + 30s timeout,
//! and deletes the temporary WAV buffer immediately after transcription.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use uuid::Uuid;

use crate::vad::encode_wav_pcm16_16khz;
use crate::{AudioError, LanguageMode, SttEngine, TranscriptSegment};

#[derive(Debug, Clone)]
pub struct LocalWhisperCliStt {
    models_dir: PathBuf,
    cpu_threads: u32,
}

impl Default for LocalWhisperCliStt {
    fn default() -> Self {
        Self::new(PathBuf::from("models"), 6)
    }
}

impl LocalWhisperCliStt {
    #[must_use]
    pub fn new(models_dir: PathBuf, cpu_threads: u32) -> Self {
        Self {
            models_dir,
            cpu_threads: cpu_threads.clamp(1, 12),
        }
    }

    fn locate_binary(&self) -> Option<PathBuf> {
        let local_candidates = ["whisper-cli.exe", "main.exe"];
        for name in local_candidates {
            let p = self.models_dir.join(name);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    fn locate_model(&self) -> Option<PathBuf> {
        let candidates = [
            "ggml-large-v3-turbo-q5_0.bin",
            "ggml-small.bin",
            "ggml-base.bin",
            "ggml-tiny.bin",
        ];
        for name in candidates {
            let p = self.models_dir.join(name);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    #[must_use]
    pub fn readiness_summary(&self) -> String {
        match (self.locate_binary(), self.locate_model()) {
            (Some(bin), Some(model)) => format!(
                "READY ({} + {})",
                file_name_str(&bin),
                file_name_str(&model)
            ),
            (None, _) => format!(
                "SETUP NEEDED: place whisper-cli.exe + ggml-base.bin in {}/",
                self.models_dir.display()
            ),
            (Some(_), None) => format!(
                "MODEL NEEDED: place ggml-small.bin or ggml-base.bin in {}/",
                self.models_dir.display()
            ),
        }
    }
}

fn file_name_str(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| "unknown".to_owned(), |s| s.to_string_lossy().into_owned())
}

#[async_trait]
impl SttEngine for LocalWhisperCliStt {
    async fn transcribe(
        &self,
        pcm_16khz: &[f32],
        language: LanguageMode,
    ) -> Result<TranscriptSegment, AudioError> {
        if pcm_16khz.len() < 3200 {
            return Err(AudioError::Stt(
                "audio clip too short (< 200ms) — hold Push-to-Talk while speaking".to_owned(),
            ));
        }

        let Some(binary) = self.locate_binary() else {
            return Err(AudioError::Stt(format!(
                "Offline Whisper binary not found. Place prebuilt whisper-cli.exe and ggml-base.bin (or ggml-small.bin) into '{}/' (zero CMake required).",
                self.models_dir.display()
            )));
        };
        let Some(model) = self.locate_model() else {
            return Err(AudioError::Stt(format!(
                "Whisper GGML model missing in '{}/'. Add ggml-base.bin or ggml-small.bin.",
                self.models_dir.display()
            )));
        };

        let wav_bytes = encode_wav_pcm16_16khz(pcm_16khz);
        let temp_wav = std::env::temp_dir().join(format!("jarvis_ptt_{}.wav", Uuid::new_v4()));
        std::fs::write(&temp_wav, &wav_bytes)
            .map_err(|e| AudioError::Stt(format!("failed to stage temp WAV: {e}")))?;

        let lang_arg = match language {
            LanguageMode::German => "de",
            LanguageMode::English => "en",
            LanguageMode::AutoBilingual => "auto",
        };
        let initial_prompt = match language {
            LanguageMode::German => {
                "J.A.R.V.I.S., zeig mir eine Karte von London, Zürich, Bern, Berlin, öffne Telemetrie, Speicher, Sicherheit, Hologramm, Recherche."
            }
            LanguageMode::English => {
                "J.A.R.V.I.S., show me a map of London, Zurich, New York, open telemetry, memory vault, security, schematic."
            }
            LanguageMode::AutoBilingual => {
                "J.A.R.V.I.S., Karte von London, Zürich, map of London, Telemetrie, Memory, Schematic."
            }
        };

        let mut cmd = Command::new(&binary);
        cmd.arg("-m")
            .arg(&model)
            .arg("-f")
            .arg(&temp_wav)
            .arg("-l")
            .arg(lang_arg)
            .arg("--prompt")
            .arg(initial_prompt)
            .arg("-t")
            .arg(self.cpu_threads.to_string())
            .arg("--no-timestamps")
            .arg("-np")
            .kill_on_drop(true);

        let output_res = tokio::time::timeout(Duration::from_secs(30), cmd.output()).await;
        let _ = std::fs::remove_file(&temp_wav);

        let output = output_res
            .map_err(|_| AudioError::Stt("whisper-cli timed out after 30s".to_owned()))?
            .map_err(|e| AudioError::Stt(format!("failed to invoke whisper-cli: {e}")))?;

        if !output.status.success() {
            let err_text = String::from_utf8_lossy(&output.stderr);
            return Err(AudioError::Stt(format!(
                "whisper-cli exited with {:?}: {}",
                output.status.code(),
                err_text.trim()
            )));
        }

        let transcript = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if transcript.is_empty() {
            return Err(AudioError::Stt("no speech detected in recording".to_owned()));
        }

        Ok(TranscriptSegment {
            text: transcript,
            detected_language: Some(lang_arg.to_owned()),
            confidence: 0.9_f32,
        })
    }
}
