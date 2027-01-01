//! Offline low-latency TTS worker with automatic Neural Piper ONNX upgrade:
//! 1. **Primary (Natural Neural Voices):** Uses local `models/piper/piper.exe` + neural ONNX models
//!    (`de_DE-thorsten-high.onnx` for German, `en_GB-alan-medium.onnx` for British J.A.R.V.I.S.)
//!    played natively via `cpal` with < 20 ms instant Barge-In.
//! 2. **Fallback (Zero-Download):** Native Windows WinRT/SAPI (`tts` crate) if Piper isn't
//!    installed yet.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use uuid::Uuid;

use crate::playback::play_wav_interruptible;
use crate::{LanguageMode, VoiceProfile};

enum TtsCommand {
    Speak {
        text: String,
        profile: VoiceProfile,
    },
    StopImmediate,
}

/// Thread-safe handle to the offline local TTS synthesizer worker thread.
#[derive(Clone)]
pub struct LocalTtsController {
    tx: std_mpsc::Sender<TtsCommand>,
    stop_flag: Arc<AtomicBool>,
    models_dir: PathBuf,
}

impl Default for LocalTtsController {
    fn default() -> Self {
        Self::spawn_with_models_dir(PathBuf::from("models"))
    }
}

impl LocalTtsController {
    /// Spawns the dedicated offline TTS worker thread looking for Neural Piper in `models_dir`.
    #[must_use]
    pub fn spawn_with_models_dir(models_dir: PathBuf) -> Self {
        let (tx, rx) = std_mpsc::channel();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop_flag);
        let dir_worker = models_dir.clone();
        std::thread::spawn(move || run_tts_worker(rx, stop_worker, dir_worker));
        Self {
            tx,
            stop_flag,
            models_dir,
        }
    }

    /// Enqueues a single sentence for immediate low-latency offline playback.
    pub fn speak_sentence(&self, text: String, profile: VoiceProfile) {
        let cleaned = sanitize_for_tts(&text);
        if !cleaned.is_empty() {
            self.stop_flag.store(false, Ordering::Release);
            let _ = self.tx.send(TtsCommand::Speak {
                text: cleaned,
                profile,
            });
        }
    }

    /// Immediately stops current speech and flushes any queued sentences (Barge-In).
    pub fn stop_immediate(&self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.tx.send(TtsCommand::StopImmediate);
    }

    /// Reports whether Neural Piper ONNX voices or Windows SAPI fallback is currently active.
    #[must_use]
    pub fn backend_summary(&self) -> String {
        let piper = locate_piper_exe(&self.models_dir);
        let de = locate_piper_voice(&self.models_dir, "de");
        let en = locate_piper_voice(&self.models_dir, "en");
        match (piper, de, en) {
            (Some(_), Some(de_v), Some(en_v)) => format!(
                "NEURAL PIPER ({} + {})",
                short_name(&de_v),
                short_name(&en_v)
            ),
            (Some(_), Some(de_v), None) => format!("NEURAL PIPER (DE: {})", short_name(&de_v)),
            (Some(_), None, Some(en_v)) => format!("NEURAL PIPER (EN: {})", short_name(&en_v)),
            _ => "WINDOWS SAPI FALLBACK (run scripts\\setup-local-voice.ps1 for neural Piper voices)".to_owned(),
        }
    }
}

fn short_name(p: &Path) -> String {
    p.file_stem()
        .map_or_else(|| "voice".to_owned(), |s| s.to_string_lossy().into_owned())
}

fn locate_piper_exe(models_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        models_dir.join("piper").join("piper.exe"),
        models_dir.join("piper.exe"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

fn locate_piper_voice(models_dir: &Path, lang_prefix: &str) -> Option<PathBuf> {
    let dirs = [models_dir.join("piper"), models_dir.to_path_buf()];
    let prefix_lower = lang_prefix.to_ascii_lowercase();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("onnx")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && stem.to_ascii_lowercase().starts_with(&prefix_lower)
            {
                return Some(path);
            }
        }
    }
    None
}

fn synthesize_with_piper(
    piper_exe: &Path,
    model_onnx: &Path,
    text: &str,
) -> Result<Vec<u8>, String> {
    let temp_wav = std::env::temp_dir().join(format!("jarvis_tts_{}.wav", Uuid::new_v4()));
    let mut cmd = Command::new(piper_exe);
    cmd.arg("--model")
        .arg(model_onnx)
        .arg("--output_file")
        .arg(&temp_wav)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Keep Piper working directory on its own folder so espeak-ng-data & DLLs resolve cleanly.
    if let Some(parent) = piper_exe.parent() {
        cmd.current_dir(parent);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch piper.exe: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes());
        let _ = stdin.write_all(b"\n");
    }

    let status = child
        .wait()
        .map_err(|e| format!("piper.exe wait error: {e}"))?;
    if !status.success() {
        let _ = std::fs::remove_file(&temp_wav);
        return Err(format!("piper.exe exited with {:?}", status.code()));
    }

    let wav_bytes = std::fs::read(&temp_wav)
        .map_err(|e| format!("failed to read piper output WAV: {e}"))?;
    let _ = std::fs::remove_file(&temp_wav);
    Ok(wav_bytes)
}

fn run_tts_worker(
    rx: std_mpsc::Receiver<TtsCommand>,
    stop_flag: Arc<AtomicBool>,
    models_dir: PathBuf,
) {
    let mut sapi_engine = tts::Tts::default().ok();
    let sapi_voices = sapi_engine
        .as_ref()
        .and_then(|e| e.voices().ok())
        .unwrap_or_default();
    let mut current_lang_tag = String::new();

    while let Ok(cmd) = rx.recv() {
        match cmd {
            TtsCommand::StopImmediate => {
                stop_flag.store(true, Ordering::Release);
                if let Some(ref mut sapi) = sapi_engine {
                    let _ = sapi.stop();
                }
                while rx.try_recv().is_ok() {}
            }
            TtsCommand::Speak { text, profile } => {
                if stop_flag.load(Ordering::Acquire) {
                    continue;
                }
                let target_lang = resolve_sentence_language(&text, profile.language);

                // Priority 1: Natural Neural Piper ONNX TTS (if installed in `models/piper/`)
                if let Some(piper_exe) = locate_piper_exe(&models_dir) {
                    let lang_key = if target_lang == "de" { "de" } else { "en" };
                    if let Some(voice_onnx) = locate_piper_voice(&models_dir, lang_key) {
                        match synthesize_with_piper(&piper_exe, &voice_onnx, &text) {
                            Ok(wav_bytes) => {
                                if !stop_flag.load(Ordering::Acquire)
                                    && let Err(err) = play_wav_interruptible(&wav_bytes, &stop_flag)
                                {
                                    tracing::warn!("cpal playback error: {err}");
                                }
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!("Piper TTS failed, falling back to SAPI: {err}");
                            }
                        }
                    }
                }

                // Priority 2: Built-in Offline Windows SAPI Fallback
                let Some(ref mut engine) = sapi_engine else {
                    continue;
                };
                if target_lang != current_lang_tag {
                    if let Some(voice) = pick_best_voice(&sapi_voices, target_lang) {
                        let _ = engine.set_voice(voice);
                    }
                    current_lang_tag = target_lang.to_owned();
                }

                let normal_rate = engine.normal_rate();
                let desired_rate = (normal_rate * profile.speaking_rate)
                    .clamp(engine.min_rate(), engine.max_rate());
                let _ = engine.set_rate(desired_rate);

                let normal_pitch = engine.normal_pitch();
                let desired_pitch = (normal_pitch + profile.pitch_shift)
                    .clamp(engine.min_pitch(), engine.max_pitch());
                let _ = engine.set_pitch(desired_pitch);

                if let Err(err) = engine.speak(text, false) {
                    tracing::warn!("SAPI TTS speak error: {err}");
                    continue;
                }

                while engine.is_speaking().unwrap_or(false) {
                    if stop_flag.load(Ordering::Acquire) {
                        let _ = engine.stop();
                        while rx.try_recv().is_ok() {}
                        break;
                    }
                    match rx.recv_timeout(Duration::from_millis(25)) {
                        Ok(TtsCommand::StopImmediate) => {
                            stop_flag.store(true, Ordering::Release);
                            let _ = engine.stop();
                            while rx.try_recv().is_ok() {}
                            break;
                        }
                        Ok(TtsCommand::Speak {
                            text: next_text,
                            profile: _,
                        }) => {
                            let _ = engine.speak(next_text, false);
                        }
                        Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std_mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            }
        }
    }
}

/// Strips markdown formatting, URLs, `<think>` blocks, and `[[DIRECTIVE:...]]` tags
/// before passing text to local Piper/SAPI TTS so speech stays clean and natural.
#[must_use]
pub fn sanitize_for_tts(raw: &str) -> String {
    let mut s = raw.to_owned();
    // Remove any remaining <think>...</think>
    while let Some(start) = s.find("<think>") {
        if let Some(end_rel) = s[start..].find("</think>") {
            s.drain(start..start + end_rel + "</think>".len());
        } else {
            s.truncate(start);
            break;
        }
    }
    // Remove structured [[...]] action directives
    while let Some(start) = s.find("[[") {
        if let Some(end_rel) = s[start..].find("]]") {
            s.drain(start..start + end_rel + 2);
        } else {
            s.truncate(start);
            break;
        }
    }
    // Strip URLs so TTS does not spell out "https Doppelpunkt Schrägstrich..."
    let words: Vec<&str> = s
        .split_whitespace()
        .filter(|w| !w.starts_with("http://") && !w.starts_with("https://"))
        .collect();
    let joined = words.join(" ");
    let cleaned: String = joined
        .chars()
        .filter(|&c| !matches!(c, '*' | '`' | '#' | '_' | '~' | '[' | ']'))
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Lightweight offline DE/EN detector for `LanguageMode::AutoBilingual`.
#[must_use]
pub fn resolve_sentence_language(text: &str, mode: LanguageMode) -> &'static str {
    match mode {
        LanguageMode::German => "de",
        LanguageMode::English => "en-gb",
        LanguageMode::AutoBilingual => {
            let lower = text.to_ascii_lowercase();
            let german_markers = [
                " ich ", " und ", " der ", " die ", " das ", " ist ", " nicht ", " mit ",
                " für ", " auf ", " ein ", " eine ", " bitte ", " lokal ", " systeme ",
                " hallo ", " guten ", " wie ", " kann ", " dir ", " helfen ",
                "ä", "ö", "ü", "ß",
            ];
            let padded = format!(" {lower} ");
            let hits = german_markers
                .iter()
                .filter(|m| padded.contains(**m))
                .count();
            if hits >= 2
                || lower.contains('ä')
                || lower.contains('ö')
                || lower.contains('ü')
                || lower.contains('ß')
            {
                "de"
            } else {
                "en-gb"
            }
        }
    }
}

fn pick_best_voice<'a>(voices: &'a [tts::Voice], lang_pref: &str) -> Option<&'a tts::Voice> {
    if lang_pref == "de" {
        voices
            .iter()
            .find(|v| v.language().to_string().to_ascii_lowercase().starts_with("de"))
    } else {
        voices
            .iter()
            .find(|v| v.language().to_string().to_ascii_lowercase().contains("en-gb"))
            .or_else(|| {
                voices
                    .iter()
                    .find(|v| v.language().to_string().to_ascii_lowercase().starts_with("en"))
            })
    }
}

/// Accumulates streaming LLM tokens and flushes complete speakable sentences
/// for low-latency Time-to-First-Audio without fragmenting abbreviations like `J.A.R.V.I.S.`
/// and while suppressing `<think>...</think>` reasoning blocks (e.g. Qwen3 / DeepSeek-R1).
#[derive(Debug, Default)]
pub struct SentenceAccumulator {
    buffer: String,
    in_think_block: bool,
}

impl SentenceAccumulator {
    /// Pushes a streaming token chunk and returns any newly completed sentences.
    pub fn push_chunk(&mut self, chunk: &str) -> Vec<String> {
        self.buffer.push_str(chunk);
        self.strip_think_blocks();

        if self.in_think_block {
            return Vec::new();
        }

        let mut ready = Vec::new();
        loop {
            let split_at = self.find_sentence_boundary();
            let Some(idx) = split_at else {
                break;
            };
            let sentence = self.buffer[..=idx].trim().to_owned();
            self.buffer.drain(..=idx);
            if !sentence.is_empty() {
                ready.push(sentence);
            }
        }
        ready
    }

    fn strip_think_blocks(&mut self) {
        loop {
            if self.in_think_block {
                if let Some(end_idx) = self.buffer.find("</think>") {
                    self.buffer.drain(..end_idx + "</think>".len());
                    self.in_think_block = false;
                } else {
                    let mut safe_cut = self.buffer.len().saturating_sub(8);
                    while safe_cut > 0 && !self.buffer.is_char_boundary(safe_cut) {
                        safe_cut -= 1;
                    }
                    if safe_cut > 0 {
                        self.buffer.drain(..safe_cut);
                    }
                    break;
                }
            } else if let Some(start_idx) = self.buffer.find("<think>") {
                if let Some(end_rel) = self.buffer[start_idx..].find("</think>") {
                    let end_idx = start_idx + end_rel + "</think>".len();
                    self.buffer.drain(start_idx..end_idx);
                } else {
                    self.buffer.truncate(start_idx);
                    self.in_think_block = true;
                    break;
                }
            } else {
                break;
            }
        }
    }

    /// Flushes any trailing fragment when the LLM stream completes.
    pub fn flush_remaining(&mut self) -> Option<String> {
        self.strip_think_blocks();
        if self.in_think_block {
            self.buffer.clear();
            return None;
        }
        let trimmed = self.buffer.trim().to_owned();
        self.buffer.clear();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    fn find_sentence_boundary(&self) -> Option<usize> {
        let bytes = self.buffer.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' && i >= 12 {
                return Some(i);
            }
            if matches!(b, b'.' | b'!' | b'?') && i >= 18 {
                let next_is_space = bytes
                    .get(i + 1)
                    .is_some_and(|nb| nb.is_ascii_whitespace());
                if next_is_space {
                    let prev_two = self.buffer.get(i.saturating_sub(2)..i).unwrap_or("");
                    if !prev_two.contains('.') {
                        return Some(i);
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentence_accumulator_streams_sentences_without_breaking_acronyms() {
        let mut acc = SentenceAccumulator::default();
        let first = acc.push_chunk("<think>internal reasoning</think>J.A.R.V.I.S. diagnostics are nominal. ");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0], "J.A.R.V.I.S. diagnostics are nominal.");

        let second = acc.push_chunk("All local systems ready");
        assert!(second.is_empty());
        assert_eq!(acc.flush_remaining().as_deref(), Some("All local systems ready"));
    }

    #[test]
    fn bilingual_detector_routes_german_and_english_cleanly() {
        assert_eq!(
            resolve_sentence_language(
                "Alle lokalen Systeme sind bereit und online.",
                LanguageMode::AutoBilingual
            ),
            "de"
        );
        assert_eq!(
            resolve_sentence_language(
                "All local diagnostics nominal, sir.",
                LanguageMode::AutoBilingual
            ),
            "en-gb"
        );
    }
}
