; Goalie for Windows - per-user installer (no admin rights). build.py compiles it with:
;   iscc /DAppVersion=1.0.0 /DSourceDir=<dist\Goalie> /DOutputDir=<dist> /DIconFile=<build\goalie.ico> goalie.iss
; Installs to %LOCALAPPDATA%\Programs\Goalie, adds Goalie to the Start menu (and optionally the desktop) and lists it
; in Settings > Apps. The window keeps its data (what you saved in it) in %LOCALAPPDATA%\Goalie, which
; uninstalling leaves in place so a reinstall finds it again.

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "dist\Goalie"
#endif
#ifndef OutputDir
  #define OutputDir "dist"
#endif
#ifndef IconFile
  #define IconFile "build\goalie.ico"
#endif

[Setup]
AppId={{AD3CB598-84B7-5599-B540-69205AFC13C8}
AppName=Goalie
AppVersion={#AppVersion}
AppVerName=Goalie {#AppVersion}
AppPublisher=Juwen Lie
AppPublisherURL=https://juw12.github.io/goalie/
AppSupportURL=https://github.com/juw12/goalie
DefaultDirName={autopf}\Goalie
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#OutputDir}
OutputBaseFilename=Goalie-Windows-Setup
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\Goalie.exe
UninstallDisplayName=Goalie
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=no
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Goalie"; Filename: "{app}\Goalie.exe"; Comment: "Check AI agent skills, MCP servers and tools before you load them"
Name: "{userdesktop}\Goalie"; Filename: "{app}\Goalie.exe"; Comment: "Check AI agent skills, MCP servers and tools before you load them"; Tasks: desktopicon

[Run]
Filename: "{app}\Goalie.exe"; Description: "{cm:LaunchProgram,Goalie}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\Goalie.exe"; Parameters: "--stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopGoalie"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  { Updating: close an open Goalie window first so its files can be replaced. }
  if FileExists(ExpandConstant('{app}\Goalie.exe')) then
    Exec(ExpandConstant('{app}\Goalie.exe'), '--stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Attempt: Integer;
  Folder: String;
begin
  { Goalie.exe ran from this folder a moment ago (--stop above, or a window that was just closed). Windows can
    hold its runtime files for a second or two after it ends, and they would stay behind. Try again for up to
    ten seconds. Only the app's own _internal folder is removed this way, never anything else in the folder;
    what a person saved is kept outside this folder and stays. }
  if CurUninstallStep <> usPostUninstall then
    Exit;
  Folder := ExpandConstant('{app}');
  for Attempt := 1 to 20 do
  begin
    if not DirExists(Folder) then
      Break;
    Sleep(500);
    DelTree(Folder + '\_internal', True, True, True);
    RemoveDir(Folder);
  end;
end;
