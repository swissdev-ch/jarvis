#Requires -Version 5.1
<#
.SYNOPSIS
    Optional local LLM setup invoked by the J.A.R.V.I.S. Windows Installer when the user
    chooses to run local offline AI models. Installs Ollama via winget (if missing) and
    pulls `qwen3:8b` (fast non-thinking default with clean German support).
#>

param(
    [string]$Model = "qwen3:8b"
)

$ErrorActionPreference = "Stop"

Write-Host "=== J.A.R.V.I.S. Local AI Setup (Ollama + $Model) ===" -ForegroundColor Cyan

if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    Write-Host "[INFO] Ollama not found — installing Ollama via winget..." -ForegroundColor Yellow
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget install --id Ollama.Ollama --accept-package-agreements --accept-source-agreements --silent
        # Refresh PATH for current session
        $env:PATH = "$env:LOCALAPPDATA\Programs\Ollama;" + $env:PATH
    } else {
        Write-Warning "winget is unavailable. Please install Ollama manually from https://ollama.com/download"
        exit 0
    }
}

if (Get-Command ollama -ErrorAction SilentlyContinue) {
    Write-Host "[PULL] Downloading local model '$Model' (offline use)..." -ForegroundColor Cyan
    ollama pull $Model
    Write-Host "[OK] Local model '$Model' ready for offline J.A.R.V.I.S. operation!" -ForegroundColor Green
}
