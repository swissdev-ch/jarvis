//! Native Windows WASAPI microphone capture via `cpal` (pure Rust, zero CMake).
//!
//! Runs on a dedicated OS thread because `cpal::Stream` is `!Send` on Windows COM.
//! Streams live smoothed RMS audio levels (`0.0..=1.0`) for HUD Core reactivity and
//! returns 16 kHz mono PCM buffers when Push-to-Talk recording finishes.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cpal::SampleFormat;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use tokio::sync::{mpsc, oneshot};

use crate::AudioError;
use crate::vad::{EnergyZcrVad, resample_to_16khz_mono};

/// Handle to an active Push-to-Talk microphone capture session.
pub struct ActiveCaptureHandle {
    stop_flag: Arc<AtomicBool>,
    result_rx: oneshot::Receiver<Result<Vec<f32>, AudioError>>,
}

impl ActiveCaptureHandle {
    /// Signals the microphone capture thread to stop and returns the captured 16 kHz mono PCM.
    pub async fn stop_and_collect(self) -> Result<Vec<f32>, AudioError> {
        self.stop_flag.store(true, Ordering::Release);
        self.result_rx
            .await
            .map_err(|_| AudioError::DeviceUnavailable("capture thread exited unexpectedly".to_owned()))?
    }

    /// Cancels an active capture without waiting (used for Barge-In / abort).
    pub fn cancel(&self) {
        self.stop_flag.store(true, Ordering::Release);
    }
}

/// Starts a live Push-to-Talk microphone capture on the default Windows audio input device.
/// Publishes live RMS levels (`0.0..=1.0`) to `level_tx` while recording.
pub fn start_ptt_capture(
    level_tx: mpsc::UnboundedSender<f32>,
) -> Result<ActiveCaptureHandle, AudioError> {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop_flag);
    let (result_tx, result_rx) = oneshot::channel();

    std::thread::spawn(move || {
        let res = run_capture_blocking(stop_worker, level_tx);
        let _ = result_tx.send(res);
    });

    Ok(ActiveCaptureHandle {
        stop_flag,
        result_rx,
    })
}

fn run_capture_blocking(
    stop_flag: Arc<AtomicBool>,
    level_tx: mpsc::UnboundedSender<f32>,
) -> Result<Vec<f32>, AudioError> {
    let host = cpal::default_host();
    let device = host
        .default_input_device()
        .ok_or_else(|| AudioError::DeviceUnavailable("no default microphone found".to_owned()))?;
    let config = device
        .default_input_config()
        .map_err(|e| AudioError::DeviceUnavailable(format!("input config error: {e}")))?;

    let sample_rate = config.sample_rate().0;
    let channels = usize::from(config.channels());
    let samples = Arc::new(Mutex::new(Vec::<f32>::with_capacity(
        sample_rate as usize * 8,
    )));
    let max_samples = sample_rate as usize * channels * 60; // Hard 60s safety cap

    let err_fn = |err| {
        tracing::warn!("microphone stream error: {err}");
    };

    let samples_cb = Arc::clone(&samples);
    let level_cb = level_tx.clone();
    let stream = match config.sample_format() {
        SampleFormat::F32 => device.build_input_stream(
            &config.into(),
            move |data: &[f32], _: &cpal::InputCallbackInfo| {
                let rms = (EnergyZcrVad::compute_rms(data) * 4.5_f32).clamp(0.0_f32, 1.0_f32);
                let _ = level_cb.send(rms);
                if let Ok(mut buf) = samples_cb.lock()
                    && buf.len() < max_samples
                {
                    buf.extend_from_slice(data);
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream(
            &config.into(),
            move |data: &[i16], _: &cpal::InputCallbackInfo| {
                let converted: Vec<f32> = data
                    .iter()
                    .map(|&s| f32::from(s) / f32::from(i16::MAX))
                    .collect();
                let rms =
                    (EnergyZcrVad::compute_rms(&converted) * 4.5_f32).clamp(0.0_f32, 1.0_f32);
                let _ = level_cb.send(rms);
                if let Ok(mut buf) = samples_cb.lock()
                    && buf.len() < max_samples
                {
                    buf.extend_from_slice(&converted);
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream(
            &config.into(),
            move |data: &[u16], _: &cpal::InputCallbackInfo| {
                let converted: Vec<f32> = data
                    .iter()
                    .map(|&s| (f32::from(s) - 32768.0_f32) / 32768.0_f32)
                    .collect();
                let rms =
                    (EnergyZcrVad::compute_rms(&converted) * 4.5_f32).clamp(0.0_f32, 1.0_f32);
                let _ = level_cb.send(rms);
                if let Ok(mut buf) = samples_cb.lock()
                    && buf.len() < max_samples
                {
                    buf.extend_from_slice(&converted);
                }
            },
            err_fn,
            None,
        ),
        other => {
            return Err(AudioError::DeviceUnavailable(format!(
                "unsupported microphone sample format: {other:?}"
            )));
        }
    }
    .map_err(|e| AudioError::DeviceUnavailable(format!("failed to build input stream: {e}")))?;

    stream
        .play()
        .map_err(|e| AudioError::DeviceUnavailable(format!("failed to start mic stream: {e}")))?;

    while !stop_flag.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(25));
    }

    drop(stream);
    let _ = level_tx.send(0.0_f32);

    let raw = samples
        .lock()
        .map_err(|_| AudioError::DeviceUnavailable("capture buffer mutex poisoned".to_owned()))?
        .clone();
    Ok(resample_to_16khz_mono(&raw, channels, sample_rate))
}
