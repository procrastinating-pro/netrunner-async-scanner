; Instalator Windows (Inno Setup 6) dla NETRUNNER // SUITE.
;
; Kompilacja (z katalogu głównego repozytorium, po `cargo build --release`):
;   iscc /DAppVersion=0.3.1 packaging\windows\netrunner.iss
; Wynik: dist\netrunner-suite-<wersja>-windows-x64-setup.exe
;
; Instalacja jednym kliknięciem: bez stron kreatora, bez UAC (dla bieżącego użytkownika),
; skróty i PATH tworzone zawsze, po instalacji GUI startuje samo.
;
; Nmap (głęboka weryfikacja usług) nie jest dołączony — jego licencja i licencja Npcap nie
; pozwalają na redystrybucję. Gdy go brak, instalator pobiera oficjalny instalator z nmap.org
; (sprawdzając SHA-256) i uruchamia go; darmowy instalator Nmap nie ma trybu cichego.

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
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableFinishedPage=yes
ShowLanguageDialog=no
OutputDir=..\..\dist
OutputBaseFilename=netrunner-suite-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Instalacja dla bieżącego użytkownika — bez okna UAC.
PrivilegesRequired=lowest
ChangesEnvironment=yes
UninstallDisplayIcon={app}\netrunner-gui.exe
UninstallDisplayName={#AppName}

[Languages]
Name: "polish"; MessagesFile: "compiler:Languages\Polish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
polish.NmapDownloading=Pobieranie Nmap z nmap.org...
english.NmapDownloading=Downloading Nmap from nmap.org...
polish.NmapInstalling=Instalacja Nmap — dokończ ją w oknie instalatora Nmap...
english.NmapInstalling=Installing Nmap — finish it in the Nmap installer window...
polish.NmapFailed=Nie udało się zainstalować Nmap. Głęboka weryfikacja usług będzie działać bez niego; Nmap możesz zainstalować później z https://nmap.org/download.html
english.NmapFailed=Nmap could not be installed. Deep service verification will work without it; you can install Nmap later from https://nmap.org/download.html
polish.TuiShortcut=NETRUNNER (terminal)
english.TuiShortcut=NETRUNNER (terminal)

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
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\netrunner-gui.exe"; WorkingDir: "{userdocs}\NETRUNNER"

[Code]
const
  NmapUrl = 'https://nmap.org/dist/nmap-7.993-setup.exe';
  NmapSha256 = '22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b';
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

function NmapInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonpf32}\Nmap\nmap.exe')) or
            FileExists(ExpandConstant('{commonpf64}\Nmap\nmap.exe'));
end;

procedure InstallNmap;
var
  ResultCode: Integer;
begin
  if NmapInstalled then
    Exit;
  WizardForm.StatusLabel.Caption := CustomMessage('NmapDownloading');
  try
    DownloadTemporaryFile(NmapUrl, 'nmap-setup.exe', NmapSha256, nil);
  except
    Log('Nmap download failed: ' + GetExceptionMessage);
    if not WizardSilent then
      MsgBox(CustomMessage('NmapFailed'), mbError, MB_OK);
    Exit;
  end;
  WizardForm.StatusLabel.Caption := CustomMessage('NmapInstalling');
  // Nmap instaluje się dla całego systemu — wymaga UAC.
  if (not ShellExec('runas', ExpandConstant('{tmp}\nmap-setup.exe'), '', '',
                    SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode)) or
     (not NmapInstalled) then
  begin
    Log('Nmap install failed, code ' + IntToStr(ResultCode));
    if not WizardSilent then
      MsgBox(CustomMessage('NmapFailed'), mbError, MB_OK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AddToPath(ExpandConstant('{app}'));
    InstallNmap;
    // GUI startuje dopiero po Nmap, żeby od razu go wykrył.
    if not WizardSilent then
      Exec(ExpandConstant('{app}\netrunner-gui.exe'), '', ExpandConstant('{userdocs}\NETRUNNER'),
           SW_SHOWNORMAL, ewNoWait, ResultCode);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
end;
