; VirtualCraft setup (Inno Setup 6): installs for the current user only, without
; administrator rights, into %LOCALAPPDATA%\Programs\VirtualCraft.
;
; Built by installer\build.ps1, which passes the version and the binaries:
;   ISCC /DAppVersion=0.1.0 /DBinDir=..\target\release installer\virtualcraft.iss
;
; VM data (%APPDATA%\VirtualCraft, %USERPROFILE%\VirtualCraft\VMs) lives outside
; the program folder and survives updates and uninstallation.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
; Without "-rc.1" and the like: Windows only takes numbers here.
#define NumVersion Pos("-", AppVersion) > 0 ? Copy(AppVersion, 1, Pos("-", AppVersion) - 1) : AppVersion
#define Root AddBackslash(SourcePath) + "..\"
#ifndef BinDir
  #define BinDir Root + "target\release"
#endif
#ifndef GuestIso
  #define GuestIso Root + "target\guest\VirtualCraft-GuestAdditions-Windows.iso"
#endif
#ifndef OutputDir
  #define OutputDir Root + "target\installer"
#endif

[Setup]
; Never change the AppId: updates and uninstallation find the installation by it.
AppId={{4FEB4395-19DD-40A3-99A6-E7790E4985B0}
AppName=VirtualCraft
AppVersion={#AppVersion}
AppVerName=VirtualCraft {#AppVersion}
VersionInfoVersion={#NumVersion}
PrivilegesRequired=lowest
DefaultDirName={userpf}\VirtualCraft
DefaultGroupName=VirtualCraft
DisableProgramGroupPage=yes
DisableDirPage=auto
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; WHPX API (WHvGetCapability & co.) needs Windows 10 1809.
MinVersion=10.0.17763
UninstallDisplayIcon={app}\virtualcraft.exe
SetupIconFile={#Root}assets\virtualcraft.ico
; Images from assets\make-images.ps1 (100/150/200 % scaling).
WizardImageFile={#Root}assets\setup-large-100.png,{#Root}assets\setup-large-150.png,{#Root}assets\setup-large-200.png
WizardSmallImageFile={#Root}assets\setup-small-100.png,{#Root}assets\setup-small-150.png,{#Root}assets\setup-small-200.png
UninstallDisplayName=VirtualCraft
ChangesEnvironment=yes
ChangesAssociations=yes
; Running VMs are separate virtualcraft-vmm processes: the Restart Manager would
; kill them, so [Code] asks the user to shut them down instead.
CloseApplications=no
RestartApplications=no
; Dark like the app itself.
WizardStyle=modern dark
Compression=lzma2/ultra64
SolidCompression=yes
OutputDir={#OutputDir}
OutputBaseFilename=VirtualCraft-Setup-{#AppVersion}

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[CustomMessages]
en.TaskAssociate=Open .vcraft VM packages with VirtualCraft
de.TaskAssociate=.vcraft-VM-Pakete mit VirtualCraft öffnen
en.TaskPath=Add the command-line tool (virtualcraft-cli) to PATH
de.TaskPath=Kommandozeilenprogramm (virtualcraft-cli) zum PATH hinzufügen
en.Integration=Integration:
de.Integration=Einbindung:
en.Running=VirtualCraft is still running from %1:%n%n%2%nClose the program and shut down running VMs (or stop them with "virtualcraft-cli stop"), then click Retry.
de.Running=VirtualCraft läuft noch aus %1:%n%n%2%nBitte das Programm schließen und laufende VMs herunterfahren (oder mit „virtualcraft-cli stop“ beenden), dann „Wiederholen“ klicken.
en.RunningGui=  • VirtualCraft window (%1)
de.RunningGui=  • VirtualCraft-Fenster (%1)
en.RunningVmm=  • running VMs (%1)
de.RunningVmm=  • laufende VMs (%1)
en.RunningCli=  • virtualcraft-cli (%1)
de.RunningCli=  • virtualcraft-cli (%1)
en.NoWhpx=Note: the Windows feature "Windows Hypervisor Platform" is not enabled. VirtualCraft needs it to run VMs. Enable it in "Turn Windows features on or off" (optionalfeatures.exe) and restart Windows.
de.NoWhpx=Hinweis: Das Windows-Feature „Windows-Hypervisorplattform“ ist nicht aktiviert. VirtualCraft braucht es, um VMs auszuführen. Unter „Windows-Features aktivieren oder deaktivieren“ (optionalfeatures.exe) einschalten und Windows neu starten.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "associate"; Description: "{cm:TaskAssociate}"; GroupDescription: "{cm:Integration}"
Name: "addtopath"; Description: "{cm:TaskPath}"; GroupDescription: "{cm:Integration}"

[Files]
Source: "{#BinDir}\virtualcraft.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\virtualcraft-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\virtualcraft-vmm.exe"; DestDir: "{app}"; Flags: ignoreversion
; The firmware is embedded in the programs; only its licenses are shipped.
; (Not into {app}\firmware: that folder holds firmware overrides.)
Source: "{#Root}firmware\README.md"; DestDir: "{app}\licenses"; DestName: "firmware.md"; Flags: ignoreversion
Source: "{#Root}firmware\LICENSE-edk2.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "{#Root}LICENSE-MIT"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "{#Root}LICENSE-APACHE"; DestDir: "{app}\licenses"; Flags: ignoreversion
#if FileExists(GuestIso)
Source: "{#GuestIso}"; DestDir: "{app}\guest"; Flags: ignoreversion
#endif

[Icons]
Name: "{group}\VirtualCraft"; Filename: "{app}\virtualcraft.exe"
Name: "{autodesktop}\VirtualCraft"; Filename: "{app}\virtualcraft.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\virtualcraft-cli.exe"; Parameters: "associate"; Flags: runhidden; Tasks: associate
; An update (possibly into another folder) keeps the sign-in entry valid: it is
; rewritten if it exists or any VM wants it (no-op otherwise).
Filename: "{app}\virtualcraft-cli.exe"; Parameters: "autostart --sync"; Flags: runhidden
Filename: "{app}\virtualcraft.exe"; Description: "{cm:LaunchProgram,VirtualCraft}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\virtualcraft-cli.exe"; Parameters: "associate --remove"; Flags: runhidden; RunOnceId: "RemoveAssociation"

[Code]
const
  EnvKey = 'Environment';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  RunValue = 'VirtualCraft';

{ VirtualCraft processes started from Dir, one line per kind; empty if none.
  Processes whose path cannot be read (e.g. the elevated Hyper-V proxy) count
  too, so that their files are never replaced while they run. }
function RunningProcesses(Dir: String): String;
var
  Locator, Service, Procs, Item: Variant;
  I, Gui, Vmm, Cli: Integer;
  Name, Path: String;
begin
  Result := '';
  if not DirExists(Dir) then
    exit;
  Dir := Lowercase(AddBackslash(Dir));
  Gui := 0; Vmm := 0; Cli := 0;
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    Service := Locator.ConnectServer('.', 'root\CIMV2');
    Procs := Service.ExecQuery('SELECT Name, ExecutablePath FROM Win32_Process WHERE ' +
      'Name = ''virtualcraft.exe'' OR Name = ''virtualcraft-vmm.exe'' OR Name = ''virtualcraft-cli.exe''');
    for I := 0 to Procs.Count - 1 do begin
      Item := Procs.ItemIndex(I);
      Name := Item.Name;
      Name := Lowercase(Name);
      Path := '';
      if not VarIsNull(Item.ExecutablePath) then
        Path := Item.ExecutablePath;
      Path := Lowercase(Path);
      if (Path = '') or (Pos(Dir, Path) = 1) then begin
        if Name = 'virtualcraft.exe' then Gui := Gui + 1
        else if Name = 'virtualcraft-vmm.exe' then Vmm := Vmm + 1
        else Cli := Cli + 1;
      end;
    end;
  except
    Log('Process check failed: ' + GetExceptionMessage);
  end;
  if Gui > 0 then Result := Result + FmtMessage(CustomMessage('RunningGui'), [IntToStr(Gui)]) + #13#10;
  if Vmm > 0 then Result := Result + FmtMessage(CustomMessage('RunningVmm'), [IntToStr(Vmm)]) + #13#10;
  if Cli > 0 then Result := Result + FmtMessage(CustomMessage('RunningCli'), [IntToStr(Cli)]) + #13#10;
end;

{ Waits until no VirtualCraft process runs from Dir; False if the user cancels
  (or, when silent, if any runs). Msg receives the last message. }
function WaitForProcesses(Dir: String; var Msg: String): Boolean;
var
  Running: String;
begin
  Msg := '';
  repeat
    Running := RunningProcesses(Dir);
    if Running = '' then begin
      Result := True;
      exit;
    end;
    Msg := FmtMessage(CustomMessage('Running'), [Dir, Running]);
  until SuppressibleMsgBox(Msg, mbError, MB_RETRYCANCEL, IDCANCEL) = IDCANCEL;
  Result := False;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Msg: String;
begin
  Result := '';
  if not WaitForProcesses(WizardDirValue, Msg) then
    Result := Msg;
end;

function InitializeUninstall(): Boolean;
var
  Msg: String;
begin
  Result := WaitForProcesses(ExpandConstant('{app}'), Msg);
end;

{ --- PATH (user environment) --- }

function SamePath(A, B: String): Boolean;
begin
  Result := CompareText(RemoveBackslashUnlessRoot(Trim(A)), RemoveBackslashUnlessRoot(Trim(B))) = 0;
end;

{ Path without the entries equal to Dir; Found tells whether there were any. }
function PathWithout(Paths, Dir: String; var Found: Boolean): String;
var
  Entry: String;
  P: Integer;
begin
  Result := '';
  Found := False;
  while Paths <> '' do begin
    P := Pos(';', Paths);
    if P = 0 then begin
      Entry := Paths;
      Paths := '';
    end else begin
      Entry := Copy(Paths, 1, P - 1);
      Delete(Paths, 1, P);
    end;
    if SamePath(Entry, Dir) then
      Found := True
    else if Trim(Entry) <> '' then begin
      if Result <> '' then Result := Result + ';';
      Result := Result + Entry;
    end;
  end;
end;

procedure SetInPath(Dir: String; Present: Boolean);
var
  Paths, Rest: String;
  Found: Boolean;
begin
  if not RegQueryStringValue(HKCU, EnvKey, 'Path', Paths) then
    Paths := '';
  Rest := PathWithout(Paths, Dir, Found);
  if Present = Found then
    exit;
  if Present then begin
    if Rest <> '' then Rest := Rest + ';';
    Rest := Rest + Dir;
  end;
  { Expandable, so that %VARIABLES% of other entries keep working. }
  RegWriteExpandStringValue(HKCU, EnvKey, 'Path', Rest);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    SetInPath(ExpandConstant('{app}'), WizardIsTaskSelected('addtopath'));
end;

{ --- Start at Windows sign-in (written by the program, see autostart.rs) --- }

{ Removes the sign-in entry, but only if it runs a program of this
  installation (e.g. not that of a portable copy elsewhere). }
procedure RemoveAutostartEntry;
var
  Command: String;
begin
  if RegQueryStringValue(HKCU, RunKey, RunValue, Command) and
     (Pos(Lowercase(AddBackslash(ExpandConstant('{app}'))), Lowercase(Command)) > 0) then
    if not RegDeleteValue(HKCU, RunKey, RunValue) then
      Log('Could not remove the sign-in entry');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then begin
    SetInPath(ExpandConstant('{app}'), False);
    RemoveAutostartEntry;
  end;
end;

{ --- Windows Hypervisor Platform --- }

procedure CurPageChanged(CurPageID: Integer);
begin
  { WinHvPlatform.dll only exists while the optional feature is enabled. }
  if (CurPageID = wpFinished) and not FileExists(ExpandConstant('{sysnative}\WinHvPlatform.dll')) then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + CustomMessage('NoWhpx');
end;
