; Inno Setup 6 Interactive Installer Script for J.A.R.V.I.S.
; Supports both AMD/Intel 64-bit (`/DArch=x64`) and Windows ARM64 (`/DArch=arm64`).
; Asks the user during setup whether to install local AI models (Ollama + qwen3:8b)
; and offline neural voice models (Whisper Large-v3-Turbo + Piper DE/EN).

#ifndef Arch
  #define Arch "x64"
#endif

#define MyAppName "J.A.R.V.I.S."
#define MyAppVersion "0.1.0"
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
Name: "byok"; Description: "Cloud-BYOK / Leichtgewicht (App + Neurale Stimme, ohne lokales LLM)"
Name: "custom"; Description: "Benutzerdefinierte Installation"; Flags: iscustom

[Components]
Name: "core"; Description: "J.A.R.V.I.S. Core (OLED HUD + Zero-Trust Daemon)"; Types: full byok custom; Flags: fixed
Name: "voice"; Description: "Offline-Sprachsteuerung & neurale Stimmen (Whisper Large-v3-Turbo + Piper DE/EN)"; Types: full byok
Name: "local_llm"; Description: "Lokale KI-Modelle nutzen (Ollama prüfen/installieren + qwen3:8b laden)"; Types: full

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\stage-{#Arch}\jarvis-hud-ui.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\dist\stage-{#Arch}\jarvis-daemon.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion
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
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\setup-local-llm.ps1"""; Components: local_llm; StatusMsg: "Richte lokale KI-Engine (Ollama + qwen3:8b) ein..."; Flags: waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
