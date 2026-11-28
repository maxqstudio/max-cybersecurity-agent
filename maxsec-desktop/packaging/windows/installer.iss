; Inno Setup script for MaxSec Desktop (Windows 10/11, x64).
; Build: packaging\windows\build.ps1  (or: ISCC.exe /DAppVersion=0.1.1 packaging\windows\installer.iss)
; Per-user install by default: no admin rights needed, nothing runs as a service.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#define AppName "MaxSec"
#define AppExe "MaxSec.exe"
#define Root "..\.."

[Setup]
AppId={{AF1A932E-2E4C-4896-B132-F6381A6F0EFB}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=MaxSec
AppComments=Local-first, read-only defensive security agent
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#Root}\dist\installer
OutputBaseFilename=MaxSec-Setup-{#AppVersion}
SetupIconFile={#Root}\assets\maxsec.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#Root}\dist\MaxSec\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "MaxSec defensive security agent"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

; Findings, history and the audit trail live in %LOCALAPPDATA%\maxsec and are kept on
; uninstall on purpose (evidence). Delete that folder by hand to remove them.
