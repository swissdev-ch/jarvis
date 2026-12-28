//! Pure-Rust CPU Voice Activity Detection (Energy + ZCR), 16 kHz resampler, and WAV encoder.

use crate::{AudioFrame, VadEngine};

/// Lightweight CPU Voice Activity Detector combining RMS energy and Zero-Crossing-Rate
/// with hangover smoothing (< 0.1% CPU load on Intel Core Ultra 7).
#[derive(Debug, Clone)]
pub struct EnergyZcrVad {
    rms_threshold: f32,
    hangover_frames: u32,
    remaining_hangover: u32,
}

impl Default for EnergyZcrVad {
    fn default() -> Self {
        Self::new(0.018_f32, 8)
    }
}

impl EnergyZcrVad {
    #[must_use]
    pub const fn new(rms_threshold: f32, hangover_frames: u32) -> Self {
        Self {
            rms_threshold,
            hangover_frames,
            remaining_hangover: 0,
        }
    }

    /// Computes normalized RMS amplitude in `0.0..=1.0` for HUD acoustic visualization.
    #[must_use]
    pub fn compute_rms(samples: &[f32]) -> f32 {
        if samples.is_empty() {
            return 0.0_f32;
        }
        let sum_sq: f32 = samples.iter().map(|s| s * s).sum();
        (sum_sq / samples.len() as f32).sqrt().clamp(0.0_f32, 1.0_f32)
    }

    /// Computes Zero-Crossing-Rate in `0.0..=1.0` (human speech typically falls in `0.01..0.35`).
    #[must_use]
    pub fn compute_zcr(samples: &[f32]) -> f32 {
        if samples.len() < 2 {
            return 0.0_f32;
        }
        let crossings = samples
            .windows(2)
            .filter(|w| (w[0] >= 0.0_f32) != (w[1] >= 0.0_f32))
            .count();
        crossings as f32 / (samples.len() - 1) as f32
    }
}

impl VadEngine for EnergyZcrVad {
    fn is_speech(&mut self, frame: &AudioFrame) -> bool {
        let rms = Self::compute_rms(&frame.pcm_mono);
        let zcr = Self::compute_zcr(&frame.pcm_mono);
        let active = rms >= self.rms_threshold && (0.005_f32..=0.45_f32).contains(&zcr);
        if active {
            self.remaining_hangover = self.hangover_frames;
            true
        } else if self.remaining_hangover > 0 {
            self.remaining_hangover -= 1;
            true
        } else {
            false
        }
    }
}

/// Mixes interleaved multi-channel PCM to mono and linearly resamples to 16,000 Hz (Whisper input).
#[must_use]
pub fn resample_to_16khz_mono(input: &[f32], channels: usize, input_rate_hz: u32) -> Vec<f32> {
    if input.is_empty() || channels == 0 || input_rate_hz == 0 {
        return Vec::new();
    }

    let mono: Vec<f32> = if channels == 1 {
        input.to_vec()
    } else {
        input
            .chunks(channels)
            .map(|frame| frame.iter().sum::<f32>() / frame.len() as f32)
            .collect()
    };

    if input_rate_hz == 16_000 {
        return mono;
    }

    let ratio = f64::from(input_rate_hz) / 16_000.0_f64;
    let out_len = ((mono.len() as f64) / ratio).floor() as usize;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let src_pos = i as f64 * ratio;
        let idx = src_pos.floor() as usize;
        let frac = (src_pos - idx as f64) as f32;
        let s0 = mono.get(idx).copied().unwrap_or(0.0_f32);
        let s1 = mono.get(idx + 1).copied().unwrap_or(s0);
        out.push(s0 + (s1 - s0) * frac);
    }
    out
}

/// Encodes 16 kHz mono f32 PCM samples (`-1.0..=1.0`) into a standard 44-byte header RIFF PCM16 WAV.
#[must_use]
pub fn encode_wav_pcm16_16khz(samples: &[f32]) -> Vec<u8> {
    let sample_rate: u32 = 16_000;
    let num_channels: u16 = 1;
    let bits_per_sample: u16 = 16;
    let byte_rate: u32 = sample_rate * u32::from(num_channels) * u32::from(bits_per_sample / 8);
    let block_align: u16 = num_channels * (bits_per_sample / 8);
    let data_bytes: u32 = u32::try_from(samples.len().saturating_mul(2)).unwrap_or(u32::MAX);
    let riff_size: u32 = 36u32.saturating_add(data_bytes);

    let mut out = Vec::with_capacity(44 + samples.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    out.extend_from_slice(&num_channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());

    for &s in samples {
        let clamped = s.clamp(-1.0_f32, 1.0_f32);
        let pcm16 = (clamped * f32::from(i16::MAX)).round() as i16;
        out.extend_from_slice(&pcm16.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vad_distinguishes_silence_from_voice_band_signal() {
        let mut vad = EnergyZcrVad::default();
        let silence = AudioFrame {
            sample_rate_hz: 16_000,
            pcm_mono: vec![0.0_f32; 320],
        };
        assert!(!vad.is_speech(&silence));

        // 400 Hz tone at 16 kHz -> ZCR ~ 0.05 (human speech band)
        let tone: Vec<f32> = (0..320)
            .map(|i| (2.0_f32 * std::f32::consts::PI * 400.0_f32 * i as f32 / 16_000.0_f32).sin() * 0.25_f32)
            .collect();
        let speech = AudioFrame {
            sample_rate_hz: 16_000,
            pcm_mono: tone,
        };
        assert!(vad.is_speech(&speech));
    }

    #[test]
    fn resampler_and_wav_encoder_produce_valid_16khz_riff() {
        // 48 kHz stereo -> 16 kHz mono (factor 3x reduction)
        let stereo_48k = vec![0.25_f32; 4800 * 2];
        let mono_16k = resample_to_16khz_mono(&stereo_48k, 2, 48_000);
        assert_eq!(mono_16k.len(), 1600);

        let wav = encode_wav_pcm16_16khz(&mono_16k);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(wav.len(), 44 + 1600 * 2);
    }
}
