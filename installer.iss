; openhop — установщик русской сборки (Inno Setup 7)
; Сборка:  «.tools\innosetup\ISCC.exe» installer.iss
; Результат: ..\release\openhop-setup-4.1.4-ru.exe

#define MyAppName "openhop"
#define MyAppVersion "4.1.4"
#define MyAppPublisher "openhop (неофициальная русская локализация)"
#define MyAppURL "https://openhop.cfd/"
#define MyAppExeName "openhop.exe"

[Setup]
AppId={{B5E6F1C2-7A4D-4C8E-9F3B-1D2E6A8C0B47}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion} — русская версия
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\openhop
DefaultGroupName=openhop
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\release
OutputBaseFilename=openhop-setup-{#MyAppVersion}-ru
SetupIconFile=src\assets\openhop.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion} (RU)
LicenseFile=LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany=openhop
VersionInfoProductName={#MyAppName}
VersionInfoDescription=openhop — неофициальная русская локализация
; Только русский язык установщика
ShowLanguageDialog=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "openhop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "tools\stop-openhop.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\openhop"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Comment: "openhop — русская версия"
Name: "{autodesktop}\openhop"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Comment: "openhop — русская версия"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,openhop}"; Flags: nowait postinstall skipifsilent

[Code]
// Перед удалением останавливаем только процессы openhop из папки установки,
// иначе Windows не даст удалить openhop.exe («файл занят»).
procedure StopOpenhopProcesses();
var
  ResultCode: Integer;
  Script: String;
  Params: String;
begin
  Script := ExpandConstant('{app}\stop-openhop.ps1');
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + Script + '" -AppDir "' + ExpandConstant('{app}') + '"';
  // {sysnative} — 64-битный PowerShell, чтобы Get-Process видел пути всех процессов
  Exec(ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe'), Params, '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  Log('StopOpenhopProcesses: rc=' + IntToStr(ResultCode) + ' app=' + ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    StopOpenhopProcesses();
end;
