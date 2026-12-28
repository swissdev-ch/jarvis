# J.A.R.V.I.S. — Target Architecture

> Offline-First, Zero-Trust Personal AI Assistant in Rust (Windows-First with OS-Traits).

## 1. Confirmed Architectural Decisions
| Domain | Decision |
|---|---|
| **Platform** | Windows-first (Windows 11 Home verified), clean OS-traits for future Linux support |
| **Target Hardware** | Intel Core Ultra 7 356H (16C/16T), 31.6 GB Unified RAM, Intel Graphics (no CUDA) |
| **UI Stack** | `eframe` / `egui` + `wgpu`, adaptive FPS (60/120 FPS active, 1 Hz idle), Dual-Mode (Compact Always-on-Top Overlay + Expandable Command Center) |
| **Inference & Audio ML** | 100 % Rust orchestration; local OpenAI loopback adapter (`Ollama` / `llama-server`); native FFI/ONNX audio crates (`whisper-rs`, `ort`, Piper/Kokoro), zero Python runtime |
| **IPC & Sandbox** | Windows Named Pipe (`\\.\pipe\jarvis-daemon-v1`) with User-SID DACL + session token; strict Binary+Arg Allowlist (no shell); Windows Job Objects for timeouts & kill-tree |
| **Prompt-Injection & BYOK** | Deterministic Taint-Tracking (`> ReadOnly` forced into HUD approval; `Exec` escalated to double-confirm when tainted); Memory defaults to `SensitivityLabel::LocalOnly` |
| **Encrypted Memory** | SQLCipher (BSD-3-Clause) full-DB encryption (incl. FTS5 & vectors), Master Key in Windows Credential Manager + one-time 256-bit offline Recovery Key |
| **Voice Pipeline** | Bilingual (DE/EN configurable); Phase 3a starts with Push-to-Talk + Headset Barge-In; Phase 3b adds Wake-Word + Acoustic Echo Cancellation (AEC) |
| **Licensing & Compliance** | Source-Available Personal Non-Commercial Use Only (`LICENSE`), strict GPL/AGPL ban via `deny.toml` (`cargo-deny`) |

---

## 2. Cargo Workspace & Crate Dependency Graph

```mermaid
flowchart TD
    hud["jarvis-hud-ui (unprivileged GUI binary)"] --> core["jarvis-core"]
    hud --> tools["jarvis-tools-pc (read-only telemetry)"]

    daemon["jarvis-daemon (privileged local daemon)"] --> core
    daemon --> sec["jarvis-security"]
    daemon --> inf["jarvis-inference"]
    daemon --> mem["jarvis-memory"]
    daemon --> tools
    daemon --> res["jarvis-research"]
    daemon --> aud["jarvis-audio-io"]

    sec --> core
    inf --> core
    inf --> sec
    mem --> core
    mem --> sec
    tools --> core
    tools --> sec
    res --> core
```

### Strict Isolation Rules
- `jarvis-hud-ui` **never** touches secrets, SQLCipher DB files, `Exec` tools, or external network sockets. It communicates strictly via typed `IpcRequest`/`IpcEvent` over the DACL-protected Named Pipe.
- Workspace lints deny `unsafe_code`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, and `clippy::unimplemented` across all production code.

---

## 3. Core Data & Security Flows

```mermaid
sequenceDiagram
    participant User as User / HUD (Unprivileged)
    participant Pipe as Named Pipe (User-SID DACL)
    participant Daemon as jarvis-daemon
    participant Sec as jarvis-security (Policy + Taint + Audit)
    participant Inf as jarvis-inference (Loopback / BYOK)

    User->>Pipe: SubmitPrompt (text, session_token)
    Pipe->>Daemon: Verified IpcRequest
    Daemon->>Inf: Local Loopback Call (127.0.0.1:11434)
    Inf-->>Daemon: Model proposes tool call
    Daemon->>Sec: PolicyEngine.evaluate(RiskClass, TaintState)
    alt ReadOnly & PathGuard OK
        Sec-->>Daemon: Allow
        Daemon->>Sec: AuditLog.append(HMAC-chained)
    else Mutate / Exec / Destructive (or Tainted)
        Sec-->>Daemon: RequireApproval (nonce + preview)
        Daemon-->>User: IpcEvent::ApprovalQueued
        User->>Pipe: ResolveApproval (nonce, Approved/Denied)
        Pipe->>Daemon: Verified Decision
        Daemon->>Sec: AuditLog.append(HMAC-chained)
    end
```

---

## 4. Hardware & Residency Budget (Intel Core Ultra 7 356H / 32 GB RAM)
- **Local LLM (Ollama / `llama-server`):** 3B–8B quantized (`Q4_K_M`, ~3–6.5 GB RAM) — fast interactive latency without starving Windows/IDE.
- **STT (`whisper-rs`):** `base` / `small` or quantized `large-v3-turbo` on CPU/Vulkan (~0.5–1.5 GB RAM) with explicit thread cap.
- **VAD + TTS (ONNX / Piper / Kokoro):** CPU-bound (< 300 MB RAM, < 150 ms per sentence on 16C).
- **HUD (`egui` + `wgpu`):** Shares Intel iGPU → **Adaptive FPS** drops to 1 Hz in `Idle` / `OfflineLocked` and ramps to 60/120 FPS only when active.

---

## 5. Threat Model Summary (Top 5)
1. **Indirect Prompt Injection** → Taint-Tracking forces HUD approval for all `> ReadOnly` actions and escalates `Exec` to double-confirm.
2. **Tool / Path Escalation** → No shell (`cmd`/`powershell` permanently forbidden), strict Binary+Arg Allowlist, canonical path checks with Denylist precedence (`.ssh`, browsers, vaults), Windows Job Objects.
3. **Local IPC Hijacking** → Named Pipe with User-SID DACL + cryptographic Session Token + short-lived Approval Nonce (no open localhost IPC port).
4. **BYOK Data Exfiltration** → Hard `OfflineLocked` default; `ByokCloudProvider` rejects `LocalOnly` records and runs `SecretRedactor` before egress.
5. **Memory Poisoning & At-Rest Theft** → SQLCipher full-DB encryption, Windows Credential Manager master key + offline Recovery Key, Provenance tracking blocking untrusted auto-writes to Fact/Preference tiers.

---

## 6. Phased Milestones
- **Phase 1 (Complete):** Cargo Workspace (9 crates), governance (`LICENSE`, `deny.toml`, `THIRD_PARTY_NOTICES.md`), `core` state machine & IPC types, `security` policy/path/redactor/HMAC audit log, `inference` loopback/BYOK gatekeeper, `tools-pc` allowlist + live telemetry.
- **Phase 1b (Complete):** Windows Named Pipe (`\\.\pipe\jarvis-daemon-v1`, `reject_remote_clients`, 256-bit session token) + live Ollama SSE token streaming + interactive HUD Approval Modal.
- **Phase 2 (Complete):** Windows Credential Manager (`WinCredSecretStore`), zero-plaintext `XChaCha20-Poly1305` + in-memory SQLite FTS5/semantic Memory Vault + 256-bit Recovery Key, live sandboxed `Exec` & `Mutate` unified diff preview + atomic write, Pure OLED (`#000000`) Voice Core mode (`F1`) + animated multi-viewport Holo-Windows.
- **Phase 3a (Complete):** Native Windows WASAPI microphone capture (`cpal`), real-time audio-reactive Core pulse, pure-Rust CPU Energy/ZCR VAD + 16 kHz resampler + WAV encoder, bilingual DE/EN offline Windows TTS (`tts`) with sentence streaming & instant Barge-In, zero-CMake local Whisper CLI STT adapter.
- **Phase 4 (Complete):** Explicit-online `jarvis-research` engine (hard Air-Gap gate, SSRF guard, domain allow/denylist, TTL cache, HTML sanitizer + automatic session tainting), WinCred-backed Cloud BYOK vault with daily USD & token caps + `LocalOnly` DLP enforcement, animated `RESEARCH/BYOK` Holo-Window.
- **Phase 3b (Optional Next):** Hands-free local Wake-Word engine + Acoustic Echo Cancellation (AEC) for speaker barge-in + neural Piper/Kokoro ONNX TTS drop-in.
