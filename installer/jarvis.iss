; Inno Setup 6 Interactive In-Place Updating Installer for J.A.R.V.I.S.
; Supports both AMD/Intel 64-bit (`/DArch=x64`) and Windows ARM64 (`/DArch=arm64`).
;
; Upgrade Guarantee:
; - Keeps the exact AppId across all versions (`0.1.0` -> `0.2.0` -> ...) and reuses
;   the previous install directory & Start Menu group so upgrading NEVER creates
;   duplicate installations.
; - Automatically closes running `jarvis-hud-ui.exe` and `jarvis-daemon.exe` processes
;   before overwriting binaries.

#ifndef Arch
  #define Arch "x64"
#endif

#define MyAppName "J.A.R.V.I.S."
#define MyAppVersion "0.3.0"
#define MyAppPublisher "SwissDev"
#define MyAppURL "https://github.com/swissdev-ch/jarvis"
#define MyAppExeName "jarvis-hud-ui.exe"

[Setup]
AppId={{8E9B3B24-9A1D-4C61-B2A3-7F0E9D44C211}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
DefaultDirName={autopf}\JARVIS
DefaultGroupName={#MyAppName}
UsePreviousAppDir=yes
UsePreviousGroup=yes
UsePreviousSetupType=yes
UsePreviousTasks=yes
CloseApplications=force
CloseApplicationsFilter=*.exe
RestartApplications=no
LicenseFile=..\LICENSE
SetupIconFile=..\assets\jarvis.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
OutputDir=..\dist
OutputBaseFilename=JARVIS-Setup-{#MyAppVersion}-win-{#Arch}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "full"; Description: "Vollständige Offline-Installation (App + Lokale KI + Neurale Stimme)"
Name: "byok"; Description: "Cloud-BYOK / Home-LAN-GPU (App + Neurale Stimme, ohne Laptop-LLM)"
Name: "custom"; Description: "Benutzerdefinierte Installation"; Flags: iscustom

[Components]
Name: "core"; Description: "J.A.R.V.I.S. Core (OLED HUD + Zero-Trust Daemon)"; Types: full byok custom; Flags: fixed
Name: "voice"; Description: "Offline-Sprachsteuerung & neurale Stimmen (Whisper Large-v3-Turbo + Piper DE/EN)"; Types: full byok
Name: "local_llm"; Description: "Lokale KI-Modelle auf diesem PC nutzen (Ollama + schnelles qwen3:4b)"; Types: full

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\stage-{#Arch}\jarvis-hud-ui.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\dist\stage-{#Arch}\jarvis-daemon.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\dist\stage-{#Arch}\jarvis-holo-canvas.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\assets\jarvis.ico"; DestDir: "{app}\assets"; Components: core; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\scripts\setup-local-voice.ps1"; DestDir: "{app}\scripts"; Components: core; Flags: ignoreversion
Source: "..\scripts\setup-local-llm.ps1"; DestDir: "{app}\scripts"; Components: core; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\jarvis.ico"
Name: "{group}\Offline-Stimmen einrichten (Whisper + Piper)"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup-local-voice.ps1"""
Name: "{group}\Lokales KI-Modell einrichten (Ollama)"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup-local-llm.ps1"""
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\jarvis.ico"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup-local-voice.ps1"""; Components: voice; StatusMsg: "Installiere Offline-Spracherkennung (Whisper) und neurale Stimmen (Piper)..."; Flags: waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup-local-llm.ps1"""; Components: local_llm; StatusMsg: "Richte lokale KI-Engine (Ollama + qwen3:4b) ein..."; Flags: waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Gracefully stop running J.A.R.V.I.S. binaries before upgrading in-place so no locked-file errors occur.
  Exec('taskkill.exe', '/F /IM jarvis-hud-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM jarvis-daemon.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM jarvis-holo-canvas.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
