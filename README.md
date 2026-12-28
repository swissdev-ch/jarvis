<p align="center">
  <img src="assets/jarvis.png" alt="J.A.R.V.I.S. Logo" width="140" />
</p>

<h1 align="center">J.A.R.V.I.S.</h1>

Modular, **offline-first**, Zero-Trust personal AI assistant built in 100 % Rust (`Cargo` workspace) with optional BYOK cloud providers (**OpenAI**, **Google Gemini**, **Microsoft Azure OpenAI**), local `XChaCha20-Poly1305` encrypted memory, sandboxed PC access, offline German/English voice control (**Whisper Large-v3-Turbo** + **Neural Piper TTS**), and an *Iron Man*-inspired pure OLED (`#000000`) multi-window HUD.

> **Disclaimer:** Fan-inspired technical interface concept by **SwissDev**; unaffiliated with, endorsed by, or associated with Marvel Entertainment or Disney.
>
> **Built with [Google Antigravity](https://antigravity.google).**

## What J.A.R.V.I.S. Can Do Today
- **Offline-First Local AI (`Ollama` / `llama-server`):** Hard Air-Gap default (`OfflineLocked`) enforced at HTTP-client level; automatic local chat model selection (`qwen3:8b`, `qwen3:4b`, `qwen3:14b`, skipping embedding models) with live SSE streaming.
- **Optional Cloud BYOK (1-Click Presets):** Built-in presets for **OpenAI**, **Google Gemini**, **Microsoft Azure OpenAI** (`api-key` + `api-version`), and custom OpenAI-compatible endpoints. Keys are stored exclusively in **Windows Credential Manager**, protected by daily USD/token caps and `LocalOnly` DLP filtering.
- **Offline Bilingual Voice (DE/EN):** Native Windows WASAPI microphone capture (`cpal`), real-time audio-reactive optical core, `whisper-cli` (`ggml-large-v3-turbo-q5_0`) STT with DE/EN/AUTO toggle, Neural **Piper TTS** (`de_DE-thorsten-high` + `en_GB-alan-medium`) with sentence streaming and instant Barge-In (`ESC` / `SPACE`).
- **Dynamic Animated Multi-Window OLED HUD:**
  - `F1` **Pure Voice Core** (only the floating J.A.R.V.I.S. core on `#000000` OLED black)
  - `F2` **Minimal Cockpit** · `F3` **Always-on-Top Overlay**
  - Animated secondary OS Holo-Windows summoned by voice or command: **Tactical Map** (*"Zeig mir eine Karte von London"* / `/map Zürich`), **Hardware Telemetry**, **Encrypted Memory Vault**, **Zero-Trust Security & Audit**, **Online Research & BYOK**, and **3D Wireframe Schematic**.
- **Zero-Trust PC Access & Encrypted Memory:** No-shell binary allowlist, canonical path guard, taint-escalated double-confirm HUD Approvals with unified diff previews, HMAC-SHA256 chained audit log, and zero-plaintext `XChaCha20-Poly1305` + SQLite FTS5 memory vault with a 256-bit Recovery Key.

## Windows Installers (AMD/Intel x64 & ARM64)
- Automated GitHub Actions builds both **`JARVIS-Setup-x.y.z-win-x64.exe`** (AMD/Intel) and **`JARVIS-Setup-x.y.z-win-arm64.exe`** (ARM64) on every `v*` tag.
- During installation, the interactive setup wizard lets you choose whether to install **local AI models (Ollama + `qwen3:8b`)** and **offline neural voice models (Whisper + Piper DE/EN)**.

## Development Quickstart
```powershell
# 1. Run workspace unit tests & strict clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 2. Download offline Whisper Large-v3-Turbo + Neural Piper DE/EN voices
powershell -ExecutionPolicy Bypass -File scripts\setup-local-voice.ps1

# 3. Build optimized Windows Release .exe (auto-launches daemon invisibly)
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Arch x64 -IncludeModelsInPortable
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for full architecture, threat model, and crate dependency graph.

## License
**Source-Available Personal Use & No-Redistribution License** — you may inspect, compile, use, and privately modify the code for personal non-commercial use, but **republishing modified/unmodified copies or commercial use is strictly prohibited**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Maintained by **SwissDev**. Built with **Google Antigravity**.
