# Third-Party Notices

`jarvis` is licensed under a Source-Available Personal Non-Commercial Use Only
license (see `LICENSE`). All third-party dependencies are strictly restricted to
copyleft-free permissive licenses via `deny.toml` (`cargo-deny`).

## Core Rust Ecosystem Dependencies
- `tokio`, `serde`, `serde_json`, `thiserror`, `anyhow`, `tracing`, `tracing-subscriber`,
  `reqwest`, `regex`, `url`, `uuid`, `chrono`, `sha2`, `hmac`, `hex`, `rand`,
  `zeroize`, `async-trait`, `sysinfo`, `base64`, `image`, `webbrowser` — Dual-licensed under MIT / Apache-2.0.
- `egui` & `eframe` / `wgpu` — Dual-licensed under MIT / Apache-2.0.
- `enigo` (MIT) & `xcap` (Apache-2.0) — Local desktop input automation and screen capture.
- `wry` (MIT / Apache-2.0) & `tao` (Apache-2.0) — Isolated WebView2 OLED Live-Coding Holo-Canvas sandbox (`jarvis-holo-canvas`).
- `chacha20poly1305` (MIT / Apache-2.0) & `rusqlite` bundled SQLite (MIT / Public Domain).

## Local Voice & Inference Binaries (Downloaded Optionally by User)
- **whisper.cpp** (`whisper-cli.exe` + GGML models): MIT License.
- **Piper TTS** (`piper.exe` + ONNX voices): MIT License.
- **Ollama** (optional external local LLM runtime): MIT License.

Run `cargo deny check licenses` before every release to verify zero GPL/AGPL
contamination across the full dependency graph.
