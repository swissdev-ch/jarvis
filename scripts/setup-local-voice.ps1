#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads 100% offline, MIT-licensed local Voice AI assets for J.A.R.V.I.S.
    Supports both AMD/Intel (x64) and Windows ARM64 automatically:
    1. Whisper.cpp binary (`whisper-cli.exe`) + `ggml-large-v3-turbo-q5_0.bin` (high-accuracy DE/EN)
    2. Piper Neural TTS (`piper.exe`) + natural neural voices:
       - German male:  de_DE-thorsten-high.onnx
       - British male: en_GB-alan-medium.onnx
#>

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ModelsDir   = Join-Path $ProjectRoot "models"
$PiperDir    = Join-Path $ModelsDir "piper"
$TmpDir      = Join-Path $env:TEMP "jarvis_voice_setup"

$IsArm64 = ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") -or ($env:PROCESSOR_ARCHITEW6432 -eq "ARM64")
New-Item -ItemType Directory -Force -Path $ModelsDir, $PiperDir, $TmpDir | Out-Null

function Download-File($Url, $Dest) {
    if (Test-Path $Dest) {
        Write-Host "[SKIP] Already exists: $Dest" -ForegroundColor DarkCyan
        return
    }
    Write-Host "[GET ] $Url" -ForegroundColor Cyan
    Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing
}

Write-Host "=== 1/3: Offline Whisper STT (ggml-large-v3-turbo-q5_0 for accurate German & English) ===" -ForegroundColor Cyan
$WhisperAssetName = if ($IsArm64) { "whisper-bin-win-cpu-arm64.zip" } else { "whisper-bin-x64.zip" }
$WhisperZip = Join-Path $TmpDir $WhisperAssetName
if (-not (Test-Path (Join-Path $ModelsDir "whisper-cli.exe"))) {
    $Releases = Invoke-RestMethod -Uri "https://api.github.com/repos/ggml-org/whisper.cpp/releases?per_page=10" -UseBasicParsing
    $Asset = $null
    foreach ($Rel in $Releases) {
        $Match = $Rel.assets | Where-Object { $_.name -eq $WhisperAssetName } | Select-Object -First 1
        if ($Match) {
            $Asset = $Match
            break
        }
    }
    if (-not $Asset) {
        throw "Could not locate $WhisperAssetName in recent ggml-org/whisper.cpp releases."
    }
    Download-File $Asset.browser_download_url $WhisperZip
    $ExtractWhisper = Join-Path $TmpDir "whisper_ext"
    Expand-Archive -Path $WhisperZip -DestinationPath $ExtractWhisper -Force
    Get-ChildItem -Path $ExtractWhisper -Recurse -Include "whisper-cli.exe","*.dll" | ForEach-Object {
        Copy-Item $_.FullName -Destination $ModelsDir -Force
    }
}

Download-File `
    "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-large-v3-turbo-q5_0.bin" `
    (Join-Path $ModelsDir "ggml-large-v3-turbo-q5_0.bin")

Write-Host "=== 2/3: Neural Offline Piper TTS (piper.exe) ===" -ForegroundColor Cyan
$PiperZip = Join-Path $TmpDir "piper_windows_amd64.zip"
if (-not (Test-Path (Join-Path $PiperDir "piper.exe"))) {
    Download-File `
        "https://github.com/rhasspy/piper/releases/download/2023.11.14-2/piper_windows_amd64.zip" `
        $PiperZip
    $ExtractPiper = Join-Path $TmpDir "piper_ext"
    Expand-Archive -Path $PiperZip -DestinationPath $ExtractPiper -Force
    $InnerPiper = Join-Path $ExtractPiper "piper"
    if (Test-Path $InnerPiper) {
        Copy-Item -Path "$InnerPiper\*" -Destination $PiperDir -Recurse -Force
    } else {
        Copy-Item -Path "$ExtractPiper\*" -Destination $PiperDir -Recurse -Force
    }
}

Write-Host "=== 3/3: Neural Voices (German: Thorsten-High + British English: Alan-Medium) ===" -ForegroundColor Cyan
$HfBase = "https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0"

Download-File "$HfBase/de/de_DE/thorsten/high/de_DE-thorsten-high.onnx"      (Join-Path $PiperDir "de_DE-thorsten-high.onnx")
Download-File "$HfBase/de/de_DE/thorsten/high/de_DE-thorsten-high.onnx.json" (Join-Path $PiperDir "de_DE-thorsten-high.onnx.json")
Download-File "$HfBase/en/en_GB/alan/medium/en_GB-alan-medium.onnx"          (Join-Path $PiperDir "en_GB-alan-medium.onnx")
Download-File "$HfBase/en/en_GB/alan/medium/en_GB-alan-medium.onnx.json"     (Join-Path $PiperDir "en_GB-alan-medium.onnx.json")

Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "SUCCESS! Offline Voice & Whisper Large-v3-Turbo installed in: $ModelsDir" -ForegroundColor Green
