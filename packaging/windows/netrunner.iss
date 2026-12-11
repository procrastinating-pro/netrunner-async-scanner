; Instalator Windows (Inno Setup 6) dla NETRUNNER // SUITE.
;
; Kompilacja (z katalogu głównego repozytorium, po `cargo build --release`):
;   iscc /DAppVersion=0.3.1 packaging\windows\netrunner.iss
; Wynik: dist\netrunner-suite-<wersja>-windows-x64-setup.exe

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#define AppName "NETRUNNER Suite"

[Setup]
AppId={{6B0E2C1A-5D3F-4E8B-9A27-3C1F0D84B5E2}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=procrastinating-pro
AppPublisherURL=https://github.com/procrastinating-pro/netrunner-async-scanner
AppSupportURL=https://github.com/procrastinating-pro/netrunner-async-scanner/issues
DefaultDirName={autopf}\NETRUNNER
DefaultGroupName=NETRUNNER
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=netrunner-suite-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Domyślnie instalacja dla bieżącego użytkownika (bez UAC); w oknie można wybrać „dla wszystkich”.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
UninstallDisplayIcon={app}\netrunner-gui.exe
UninstallDisplayName={#AppName}

[Languages]
Name: "polish"; MessagesFile: "compiler:Languages\Polish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
polish.AddToPath=Dodaj async-scanner (wersja terminalowa) do zmiennej PATH
english.AddToPath=Add async-scanner (terminal version) to PATH
polish.TuiShortcut=NETRUNNER (terminal)
english.TuiShortcut=NETRUNNER (terminal)
polish.OtherTasks=Inne:
english.OtherTasks=Other:

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "{cm:AddToPath}"; GroupDescription: "{cm:OtherTasks}"

[Dirs]
; Katalog roboczy skrótów: tu trafiają raporty (reports\) i baza inwentarza.
Name: "{userdocs}\NETRUNNER"; Flags: uninsneveruninstall

[Files]
Source: "{#BinDir}\netrunner-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\async-scanner.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\netrunner-gui.exe"; WorkingDir: "{userdocs}\NETRUNNER"
Name: "{group}\{cm:TuiShortcut}"; Filename: "{app}\async-scanner.exe"; WorkingDir: "{userdocs}\NETRUNNER"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\netrunner-gui.exe"; WorkingDir: "{userdocs}\NETRUNNER"; Tasks: desktopicon

[Run]
Filename: "{app}\netrunner-gui.exe"; WorkingDir: "{userdocs}\NETRUNNER"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[Code]
const
  UserEnvKey = 'Environment';
  SystemEnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function EnvRoot: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function EnvKey: String;
begin
  if IsAdminInstallMode then
    Result := SystemEnvKey
  else
    Result := UserEnvKey;
end;

procedure AddToPath(const Dir: String);
var
  Paths: String;
begin
  if not RegQueryStringValue(EnvRoot, EnvKey, 'Path', Paths) then
    Paths := '';
  if Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') > 0 then
    Exit;
  if (Paths <> '') and (Paths[Length(Paths)] <> ';') then
    Paths := Paths + ';';
  RegWriteExpandStringValue(EnvRoot, EnvKey, 'Path', Paths + Dir);
end;

procedure RemoveFromPath(const Dir: String);
var
  Paths: String;
  P: Integer;
begin
  if not RegQueryStringValue(EnvRoot, EnvKey, 'Path', Paths) then
    Exit;
  Paths := ';' + Paths + ';';
  P := Pos(';' + Uppercase(Dir) + ';', Uppercase(Paths));
  if P = 0 then
    Exit;
  Delete(Paths, P, Length(Dir) + 1);
  Paths := Copy(Paths, 2, Length(Paths) - 2);
  RegWriteExpandStringValue(EnvRoot, EnvKey, 'Path', Paths);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
end;
