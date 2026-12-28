//! Pure-Rust interruptible WAV PCM16 playback via `cpal` (WASAPI on Windows).
//! Supports instant (< 20 ms) Barge-In interruption via an `AtomicBool` stop flag.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cpal::SampleFormat;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

use crate::AudioError;

/// Parsed mono f32 PCM samples + sample rate extracted from a standard RIFF PCM16 WAV buffer.
pub struct ParsedWav {
    pub sample_rate_hz: u32,
    pub mono_samples: Vec<f32>,
}

/// Parses a standard uncompressed PCM16 RIFF/WAVE file into mono `f32` samples (`-1.0..=1.0`).
pub fn parse_wav_pcm16(bytes: &[u8]) -> Result<ParsedWav, AudioError> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(AudioError::Tts("invalid RIFF/WAVE header".to_owned()));
    }

    let mut pos = 12usize;
    let mut channels: u16 = 1;
    let mut sample_rate_hz: u32 = 22_050;
    let mut bits_per_sample: u16 = 16;
    let mut data_slice: Option<&[u8]> = None;

    while pos + 8 <= bytes.len() {
        let chunk_id = &bytes[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        if pos + chunk_size > bytes.len() {
            break;
        }
        let chunk_data = &bytes[pos..pos + chunk_size];

        if chunk_id == b"fmt " && chunk_data.len() >= 16 {
            channels = u16::from_le_bytes([chunk_data[2], chunk_data[3]]);
            sample_rate_hz = u32::from_le_bytes([
                chunk_data[4],
                chunk_data[5],
                chunk_data[6],
                chunk_data[7],
            ]);
            bits_per_sample = u16::from_le_bytes([chunk_data[14], chunk_data[15]]);
        } else if chunk_id == b"data" {
            data_slice = Some(chunk_data);
            break;
        }

        // RIFF chunks are word-aligned (even byte boundary).
        pos += chunk_size + (chunk_size % 2);
    }

    if bits_per_sample != 16 || channels == 0 {
        return Err(AudioError::Tts(format!(
            "unsupported WAV format: {bits_per_sample}-bit, {channels}ch"
        )));
    }
    let data = data_slice.ok_or_else(|| AudioError::Tts("missing WAV data chunk".to_owned()))?;
    let ch = usize::from(channels);
    let sample_count = data.len() / (2 * ch);
    let mut mono = Vec::with_capacity(sample_count);

    for frame in data.chunks_exact(2 * ch) {
        let mut acc = 0.0_f32;
        for c in 0..ch {
            let s = i16::from_le_bytes([frame[c * 2], frame[c * 2 + 1]]);
            acc += f32::from(s) / f32::from(i16::MAX);
        }
        mono.push(acc / ch as f32);
    }

    Ok(ParsedWav {
        sample_rate_hz,
        mono_samples: mono,
    })
}

fn resample_mono(input: &[f32], src_rate: u32, dst_rate: u32) -> Vec<f32> {
    if input.is_empty() || src_rate == 0 || dst_rate == 0 || src_rate == dst_rate {
        return input.to_vec();
    }
    let ratio = f64::from(src_rate) / f64::from(dst_rate);
    let out_len = ((input.len() as f64) / ratio).floor() as usize;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos = i as f64 * ratio;
        let idx = pos.floor() as usize;
        let frac = (pos - idx as f64) as f32;
        let s0 = input.get(idx).copied().unwrap_or(0.0_f32);
        let s1 = input.get(idx + 1).copied().unwrap_or(s0);
        out.push(s0 + (s1 - s0) * frac);
    }
    out
}

/// Plays a WAV PCM16 buffer on the default audio output device, halting immediately if `stop_flag` is set.
pub fn play_wav_interruptible(wav_bytes: &[u8], stop_flag: &Arc<AtomicBool>) -> Result<(), AudioError> {
    let parsed = parse_wav_pcm16(wav_bytes)?;
    if parsed.mono_samples.is_empty() || stop_flag.load(Ordering::Acquire) {
        return Ok(());
    }

    let host = cpal::default_host();
    let device = host
        .default_output_device()
        .ok_or_else(|| AudioError::DeviceUnavailable("no default audio output device".to_owned()))?;
    let config = device
        .default_output_config()
        .map_err(|e| AudioError::DeviceUnavailable(format!("output config error: {e}")))?;

    let out_rate = config.sample_rate().0;
    let out_channels = usize::from(config.channels());
    let samples = Arc::new(resample_mono(&parsed.mono_samples, parsed.sample_rate_hz, out_rate));
    let cursor = Arc::new(AtomicUsize::new(0));
    let done_flag = Arc::new(AtomicBool::new(false));

    let samples_cb = Arc::clone(&samples);
    let cursor_cb = Arc::clone(&cursor);
    let stop_cb = Arc::clone(stop_flag);
    let done_cb = Arc::clone(&done_flag);
    let err_fn = |err| tracing::warn!("audio output stream error: {err}");

    let stream = match config.sample_format() {
        SampleFormat::F32 => device.build_output_stream(
            &config.into(),
            move |out: &mut [f32], _: &cpal::OutputCallbackInfo| {
                if stop_cb.load(Ordering::Acquire) {
                    out.fill(0.0_f32);
                    done_cb.store(true, Ordering::Release);
                    return;
                }
                let mut pos = cursor_cb.load(Ordering::Relaxed);
                for frame in out.chunks_mut(out_channels) {
                    let s = samples_cb.get(pos).copied().unwrap_or(0.0_f32);
                    for ch in frame.iter_mut() {
                        *ch = s;
                    }
                    if pos < samples_cb.len() {
                        pos += 1;
                    }
                }
                cursor_cb.store(pos, Ordering::Relaxed);
                if pos >= samples_cb.len() {
                    done_cb.store(true, Ordering::Release);
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_output_stream(
            &config.into(),
            move |out: &mut [i16], _: &cpal::OutputCallbackInfo| {
                if stop_cb.load(Ordering::Acquire) {
                    out.fill(0);
                    done_cb.store(true, Ordering::Release);
                    return;
                }
                let mut pos = cursor_cb.load(Ordering::Relaxed);
                for frame in out.chunks_mut(out_channels) {
                    let s = samples_cb.get(pos).copied().unwrap_or(0.0_f32);
                    let pcm = (s.clamp(-1.0_f32, 1.0_f32) * f32::from(i16::MAX)).round() as i16;
                    for ch in frame.iter_mut() {
                        *ch = pcm;
                    }
                    if pos < samples_cb.len() {
                        pos += 1;
                    }
                }
                cursor_cb.store(pos, Ordering::Relaxed);
                if pos >= samples_cb.len() {
                    done_cb.store(true, Ordering::Release);
                }
            },
            err_fn,
            None,
        ),
        other => {
            return Err(AudioError::DeviceUnavailable(format!(
                "unsupported output format: {other:?}"
            )));
        }
    }
    .map_err(|e| AudioError::DeviceUnavailable(format!("output stream error: {e}")))?;

    stream
        .play()
        .map_err(|e| AudioError::DeviceUnavailable(format!("failed to play audio: {e}")))?;

    while !done_flag.load(Ordering::Acquire) && !stop_flag.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(20));
    }

    // Small drain tail if finished naturally without barge-in
    if !stop_flag.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(60));
    }
    drop(stream);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vad::encode_wav_pcm16_16khz;

    #[test]
    fn wav_parser_roundtrips_encoded_pcm16() -> Result<(), Box<dyn std::error::Error>> {
        let orig = vec![0.0_f32, 0.5_f32, -0.5_f32, 0.25_f32];
        let bytes = encode_wav_pcm16_16khz(&orig);
        let parsed = parse_wav_pcm16(&bytes)?;
        assert_eq!(parsed.sample_rate_hz, 16_000);
        assert_eq!(parsed.mono_samples.len(), orig.len());
        assert!((parsed.mono_samples[1] - 0.5_f32).abs() < 0.001_f32);
        Ok(())
    }
}
