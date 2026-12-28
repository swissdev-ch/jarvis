#Requires -Version 5.1
<#
.SYNOPSIS
    Builds optimized Windows Release executables (`jarvis-hud-ui.exe` + `jarvis-daemon.exe`
    + `jarvis-holo-canvas.exe`) for AMD/Intel (`x64`) or ARM64 (`arm64`), creates a portable
    ZIP, and compiles the interactive Inno Setup installer (`JARVIS-Setup-0.3.0-win-<arch>.exe`)
    when ISCC is available.
#>

param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [switch]$IncludeModelsInPortable
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$DistDir     = Join-Path $ProjectRoot "dist"
$StageDir    = Join-Path $DistDir "stage-$Arch"
$TargetTriple = if ($Arch -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }

Set-Location $ProjectRoot

Write-Host "=== 1/3: Building Release Binaries ($TargetTriple) ===" -ForegroundColor Cyan
cargo build --release --target $TargetTriple -p jarvis-daemon -p jarvis-hud-ui -p jarvis-holo-canvas
if ($LASTEXITCODE -ne 0) { throw "Release build failed for $TargetTriple." }

$BinDir = Join-Path $ProjectRoot "target\$TargetTriple\release"

Write-Host "=== 2/3: Staging Release Bundle in $StageDir ===" -ForegroundColor Cyan
Remove-Item -Path $StageDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $StageDir, (Join-Path $StageDir "scripts"), (Join-Path $StageDir "assets") | Out-Null

Copy-Item (Join-Path $BinDir "jarvis-hud-ui.exe") $StageDir -Force
Copy-Item (Join-Path $BinDir "jarvis-daemon.exe") $StageDir -Force
Copy-Item (Join-Path $BinDir "jarvis-holo-canvas.exe") $StageDir -Force
Copy-Item (Join-Path $ProjectRoot "assets\jarvis.ico") (Join-Path $StageDir "assets") -Force
Copy-Item (Join-Path $ProjectRoot "LICENSE") $StageDir -Force
Copy-Item (Join-Path $ProjectRoot "THIRD_PARTY_NOTICES.md") $StageDir -Force
Copy-Item (Join-Path $ProjectRoot "README.md") $StageDir -Force
Copy-Item (Join-Path $ProjectRoot "scripts\setup-local-voice.ps1") (Join-Path $StageDir "scripts") -Force
Copy-Item (Join-Path $ProjectRoot "scripts\setup-local-llm.ps1") (Join-Path $StageDir "scripts") -Force

if ($IncludeModelsInPortable -and (Test-Path (Join-Path $ProjectRoot "models"))) {
    Write-Host "[COPY] Bundling local Whisper + Piper voice models into stage..." -ForegroundColor Cyan
    Copy-Item -Path (Join-Path $ProjectRoot "models") -Destination (Join-Path $StageDir "models") -Recurse -Force
}

$ZipPath = Join-Path $DistDir "JARVIS-0.3.0-win-$Arch-portable.zip"
Remove-Item -Path $ZipPath -Force -ErrorAction SilentlyContinue
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -Force
Write-Host "[OK] Portable bundle created: $ZipPath" -ForegroundColor Green

Write-Host "=== 3/3: Compiling Windows .exe Installer (Inno Setup 6) ===" -ForegroundColor Cyan
$IsccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$Iscc = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($Iscc) {
    & $Iscc "/DArch=$Arch" (Join-Path $ProjectRoot "installer\jarvis.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed for $Arch." }
    Write-Host "[OK] Windows Installer built: $DistDir\JARVIS-Setup-0.3.0-win-$Arch.exe" -ForegroundColor Green
} else {
    Write-Host "[INFO] Inno Setup 6 (ISCC.exe) not found locally. GitHub Actions builds x64 + ARM64 installers automatically on tag push (v*)." -ForegroundColor Yellow
}
