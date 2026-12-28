# Third-Party Notices

`jarvis` is licensed under a Source-Available Personal Non-Commercial Use Only
license (see `LICENSE`). All third-party dependencies are strictly restricted to
copyleft-free permissive licenses via `deny.toml` (`cargo-deny`).

## Core Rust Ecosystem Dependencies
- `tokio`, `serde`, `serde_json`, `thiserror`, `anyhow`, `tracing`, `tracing-subscriber`,
  `reqwest`, `regex`, `url`, `uuid`, `chrono`, `sha2`, `hmac`, `hex`, `rand`,
  `zeroize`, `async-trait`, `sysinfo` — Dual-licensed under MIT / Apache-2.0.
- `egui` & `eframe` / `wgpu` — Dual-licensed under MIT / Apache-2.0.

## Planned Native / Bindings Components (Phases 2–3)
- **SQLCipher Community Edition** (Phase 2): BSD-3-Clause (Copyright Zetetic LLC).
  Attribution notices will be preserved in full when linked.
- **whisper.cpp / whisper-rs** (Phase 3): MIT License.
- **ONNX Runtime (`ort`) / Piper / Kokoro TTS models** (Phase 3): MIT / Apache-2.0
  (model-specific non-copyleft licenses verified per artifact before bundling).

Run `cargo deny check licenses` before every release to verify zero GPL/AGPL
contamination across the full dependency graph.
