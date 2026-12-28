<p align="center">
  <img src="assets/jarvis.png" alt="J.A.R.V.I.S. Logo" width="140" />
</p>

<h1 align="center">J.A.R.V.I.S.</h1>

<p align="center">
  <a href="https://github.com/swissdev-ch/jarvis/releases/latest"><strong>Download Latest Windows Installer (x64 AMD/Intel &amp; ARM64)</strong></a>
</p>

Modular, **offline-first**, Zero-Trust personal AI assistant built in 100 % Rust (`Cargo` workspace) with **Home-LAN Gaming-PC GPU offload**, optional BYOK cloud providers (**OpenAI**, **Google Gemini**, **Microsoft Azure OpenAI**), local `XChaCha20-Poly1305` encrypted memory & persistent 16k conversation context, sandboxed PC & desktop control, offline German/English voice (**Whisper Large-v3-Turbo** + **Neural Piper TTS**), and an *Iron Man*-inspired pure OLED (`#000000`) multi-window HUD.

> **Disclaimer:** Fan-inspired technical interface concept by **SwissDev**; unaffiliated with, endorsed by, or associated with Marvel Entertainment or Disney.
>
> **Built with [Google Antigravity](https://antigravity.google).**

---

## Windows Defender / SmartScreen Hinweis
> [!WARNING]
> **Windows Defender SmartScreen kann den Installer oder die `.exe` zunächst blockieren** (*„Der Computer wurde durch Windows geschützt“*).
>
> **Warum?** Dieses Projekt besitzt aktuell kein kostenpflichtiges Code-Signing-Zertifikat (EV-Zertifikat). Alle Release-Binaries und Installer werden transparent und unverändert direkt über [GitHub Actions](.github/workflows/release.yml) aus diesem öffentlichen Rust-Quellcode kompiliert.
>
> **So führst du den Installer aus:** Klicke im SmartScreen-Fenster auf **„Weitere Informationen“** → **„Trotzdem ausführen“** (oder kompiliere das Projekt selbst lokal via `cargo build --release`).

---

## Download & In-Place Updates (AMD/Intel x64 & ARM64)
- **Windows x64 (AMD / Intel):** `JARVIS-Setup-x.y.z-win-x64.exe` unter [Releases](https://github.com/swissdev-ch/jarvis/releases)
- **Windows ARM64:** `JARVIS-Setup-x.y.z-win-arm64.exe` unter [Releases](https://github.com/swissdev-ch/jarvis/releases)
- **Saubere Updates:** Neue Installer-Versionen beenden laufende J.A.R.V.I.S.-Prozesse automatisch und **aktualisieren deine bestehende Installation direkt am selben Ort** – es entstehen niemals doppelte Installationen.
- Während des Setups kannst du interaktiv auswählen, ob **lokale KI-Modelle (`Ollama` + `qwen3:4b`)** und **Offline-Stimmen (`Whisper Large-v3-Turbo` + `Piper DE/EN`)** automatisch eingerichtet werden sollen.

---

## What J.A.R.V.I.S. Can Do
- **Fast Offline-First AI + Home-LAN Gaming-PC GPU Offload:**
  - Hard Air-Gap default (`OfflineLocked`), 16k context window with **persistent encrypted conversation history** across restarts, and **Fast Mode (`think: false`)** making `qwen3` 3–6× faster on laptops.
  - **Home-LAN GPU Auto-Failover:** Configure your Gaming PC's private LAN IP (`192.168.x.x:11434`, strictly RFC1918-verified — zero public internet exposure!) in `TELEMETRY/GPU`. At home, inference runs blazingly fast on your Gaming-PC GPU; on the go, it falls back seamlessly within 450 ms to your laptop's local Ollama.
- **Optional Cloud BYOK (1-Click Presets):** Built-in presets for **OpenAI**, **Google Gemini**, **Microsoft Azure OpenAI** (`api-key` + `api-version`), and custom endpoints — keys isolated exclusively in **Windows Credential Manager** with daily USD/token hardcaps and `LocalOnly` DLP protection.
- **Live Internet News Grounding (even for Local AI!):** When `ONLINE` mode is explicitly unlocked, ask *"Was sind die aktuellen News?"* or `/news <topic>` — J.A.R.V.I.S. fetches live headlines (Google News RSS, zero API key), opens an animated briefing window, and lets your **local** LLM summarize them with sources.
- **Dynamic Multi-Window Pure OLED (`#000000`) HUD:**
  - `F1` **Pure Voice Core** (floating J.A.R.V.I.S. core + full word-wrapped scrollable subtitle) · `F2` **Minimal Cockpit** · `F3` **Always-on-Top Overlay**
  - **Real OpenStreetMap Street Map (`MAP`):** Say *"Zeig mir eine Karte von London"* to load real OpenStreetMap street tiles transformed into pure-black OLED Stark Cyan (cached offline after first view) with real zoom & `[OPEN BROWSER]`.
  - **Dynamic Generative Visual Canvas (`VISUAL`):** J.A.R.V.I.S. can autonomously project animated bar charts, orbital diagrams, and live briefings on demand.
  - Plus dedicated animated Holo-Windows for **Telemetry & LAN GPU**, **Encrypted Memory Vault**, **Zero-Trust Security & Audit**, and **Online Research & BYOK**.
- **Zero-Trust Laptop Control, Browser & Screen Vision (Mandatory HUD Approval):**
  - Open validated websites in your default browser (*"Öffne youtube im Browser"*), launch allowlisted apps (*"Öffne Rechner"*, *"Öffne Notepad"*), control volume/media/mouse/keyboard (`enigo`), or analyze your screen (*"Was siehst du auf meinem Bildschirm?"* via `xcap` + Ollama vision models like `qwen2.5vl:7b`).
  - **Every single action requires explicit operator approval** in the HUD modal and is recorded in the HMAC-SHA256 chained audit log.

---

## Development Quickstart
```powershell
# 1. Run workspace unit tests & strict clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 2. Download offline Whisper Large-v3-Turbo + Neural Piper DE/EN voices
powershell -ExecutionPolicy Bypass -File scripts\setup-local-voice.ps1

# 3. Build optimized Windows Release .exe (x64 or arm64)
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Arch x64 -IncludeModelsInPortable
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for architecture, threat model, and crate layout.

## License
**Source-Available Personal Use & No-Redistribution License** — you may inspect, compile, use, and privately modify the code for personal non-commercial use, but **republishing modified/unmodified copies or commercial use is strictly prohibited**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Maintained by **SwissDev**. Built with **Google Antigravity**.
