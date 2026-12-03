; Inno Setup script for Celo (celo.exe + celo-menu.exe)
; Build from the repository root with:
;   iscc /DAppVersion=1.0.0 /DArch=amd64 /DBinDir=dist\windows-amd64 /DOutDir=dist packaging\windows\celo.iss

#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif

#ifndef Arch
  #define Arch "amd64"
#endif

#ifndef BinDir
  #define BinDir "dist"
#endif

#ifndef OutDir
  #define OutDir "dist"
#endif

#if Arch == "arm64"
  #define InnoArch "arm64"
#else
  #define InnoArch "x64compatible"
#endif

; Strip any semver pre-release suffix (e.g. "-dev", "-rc.1") for numeric PE metadata.
#define DashPos Pos("-", AppVersion)
#if DashPos > 0
  #define AppNumericVersion Copy(AppVersion, 1, DashPos - 1)
#else
  #define AppNumericVersion AppVersion
#endif

[Setup]
AppId={{8F6E2B3A-4C1D-4E8A-9B5C-2D7F1A0E3C6B}
AppName=Celo
AppVersion={#AppVersion}
AppVerName=Celo {#AppVersion}
VersionInfoVersion={#AppNumericVersion}
AppPublisher=Ruben Rivera
AppPublisherURL=https://github.com/rrivera/celo
AppSupportURL=https://github.com/rrivera/celo/issues
AppUpdatesURL=https://github.com/rrivera/celo/releases
SourceDir=..\..
LicenseFile=LICENSE
DefaultDirName={autopf}\Celo
DefaultGroupName=Celo
DisableProgramGroupPage=yes
; Per-user install avoids UAC prompts and ensures `celo install-menu` writes
; to the interactive user's HKCU hive rather than an elevated admin's hive.
PrivilegesRequired=lowest
ArchitecturesAllowed={#InnoArch}
ArchitecturesInstallIn64BitMode={#InnoArch}
ChangesEnvironment=yes
ChangesAssociations=yes
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
OutputDir={#OutDir}
OutputBaseFilename=celo-setup-{#AppVersion}-windows-{#Arch}
SetupIconFile=assets\celo.ico
UninstallDisplayIcon={app}\celo.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add Celo to your user PATH (recommended)"; Flags: checkedonce
Name: "contextmenu"; Description: "Add Celo to Windows Explorer right-click menu"; Flags: checkedonce
Name: "fileassoc"; Description: "Associate .celo and .celob files with Celo (double-click to decrypt/unobfuscate)"; Flags: unchecked
Name: "desktopicon"; Description: "Create a desktop shortcut for Celo"; Flags: unchecked

[Files]
Source: "{#BinDir}\celo.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\celo-menu.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\celo-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\celo.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Celo"; Filename: "{app}\celo-ui.exe"; WorkingDir: "{userdocs}"; IconFilename: "{app}\celo.ico"
Name: "{autodesktop}\Celo"; Filename: "{app}\celo-ui.exe"; WorkingDir: "{userdocs}"; IconFilename: "{app}\celo.ico"; Tasks: desktopicon

[Registry]
; Belt-and-suspenders cleanup for the Explorer context menu on uninstall,
; plus the Celo icon on the right-click submenu when enabled.
Root: HKCU; Subkey: "Software\Classes\*\shell\Celo"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\Celo"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\celo.ico"; Tasks: contextmenu

; Optional .celo / .celob file associations
Root: HKCU; Subkey: "Software\Classes\.celo"; ValueType: string; ValueName: ""; ValueData: "Celo.EncryptedFile"; Tasks: fileassoc; Flags: uninsdeletevalue uninsdeletekeyifempty
Root: HKCU; Subkey: "Software\Classes\Celo.EncryptedFile"; ValueType: string; ValueName: ""; ValueData: "Celo Encrypted File"; Tasks: fileassoc; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Celo.EncryptedFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\celo.ico"",0"; Tasks: fileassoc; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Celo.EncryptedFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\celo-menu.exe"" decrypt -- ""%1"""; Tasks: fileassoc; Flags: uninsdeletekey

Root: HKCU; Subkey: "Software\Classes\.celob"; ValueType: string; ValueName: ""; ValueData: "Celo.ObfuscatedFile"; Tasks: fileassoc; Flags: uninsdeletevalue uninsdeletekeyifempty
Root: HKCU; Subkey: "Software\Classes\Celo.ObfuscatedFile"; ValueType: string; ValueName: ""; ValueData: "Celo Obfuscated File"; Tasks: fileassoc; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Celo.ObfuscatedFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\celo.ico"",0"; Tasks: fileassoc; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Celo.ObfuscatedFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\celo-menu.exe"" unobfuscate -- ""%1"""; Tasks: fileassoc; Flags: uninsdeletekey

[Run]
Filename: "{app}\celo.exe"; Parameters: "install-menu -bin ""{app}\celo-menu.exe"""; Tasks: contextmenu; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "{app}\celo.exe"; Parameters: "uninstall-menu"; Flags: runhidden waituntilterminated; RunOnceId: "CeloUninstallMenu"

[Code]
// NormalizePathEntry trims whitespace, optional surrounding quotes, and
// trailing backslashes so PATH comparisons match equivalent entries.
function NormalizePathEntry(S: string): string;
begin
  Result := Trim(S);
  if (Length(Result) >= 2) and (Result[1] = '"') and (Result[Length(Result)] = '"') then
    Result := Copy(Result, 2, Length(Result) - 2);
  Result := Trim(Result);
  if Result <> '' then
    Result := Uppercase(RemoveBackslashUnlessRoot(Result));
end;

// AddToPath appends PathToAdd to HKCU\Environment\Path if no equivalent entry
// is already present, avoiding leading or duplicate semicolons.
procedure AddToPath(PathToAdd: string);
var
  OrigPath, Rest, Entry, NewPath, CleanAdd, TargetNorm: string;
  SepPos: Integer;
begin
  CleanAdd := RemoveBackslashUnlessRoot(Trim(PathToAdd));
  TargetNorm := NormalizePathEntry(CleanAdd);
  if TargetNorm = '' then
    exit;

  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
    OrigPath := '';

  Rest := OrigPath;
  NewPath := '';
  while Rest <> '' do
  begin
    SepPos := Pos(';', Rest);
    if SepPos > 0 then
    begin
      Entry := Copy(Rest, 1, SepPos - 1);
      Delete(Rest, 1, SepPos);
    end
    else
    begin
      Entry := Rest;
      Rest := '';
    end;

    if Trim(Entry) <> '' then
    begin
      if NormalizePathEntry(Entry) = TargetNorm then
        exit;
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
    end;
  end;

  if NewPath <> '' then
    NewPath := NewPath + ';';
  NewPath := NewPath + CleanAdd;
  RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', NewPath);
end;

// RemoveFromPath strips every matching occurrence of PathToRemove from
// HKCU\Environment\Path and deletes the Path value if no entries remain.
procedure RemoveFromPath(PathToRemove: string);
var
  OrigPath, Rest, Entry, NewPath, TargetNorm: string;
  SepPos: Integer;
  Removed: Boolean;
begin
  TargetNorm := NormalizePathEntry(PathToRemove);
  if TargetNorm = '' then
    exit;
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
    exit;

  Rest := OrigPath;
  NewPath := '';
  Removed := False;
  while Rest <> '' do
  begin
    SepPos := Pos(';', Rest);
    if SepPos > 0 then
    begin
      Entry := Copy(Rest, 1, SepPos - 1);
      Delete(Rest, 1, SepPos);
    end
    else
    begin
      Entry := Rest;
      Rest := '';
    end;

    if Trim(Entry) <> '' then
    begin
      if NormalizePathEntry(Entry) = TargetNorm then
        Removed := True
      else
      begin
        if NewPath <> '' then
          NewPath := NewPath + ';';
        NewPath := NewPath + Entry;
      end;
    end;
  end;

  if not Removed then
    exit;
  if NewPath = '' then
    RegDeleteValue(HKEY_CURRENT_USER, 'Environment', 'Path')
  else
    RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('addtopath') then
      AddToPath(ExpandConstant('{app}'))
    else
      RemoveFromPath(ExpandConstant('{app}'));

    // If upgrading with the context menu task unchecked, remove any prior menu.
    if not WizardIsTaskSelected('contextmenu') then
      Exec(ExpandConstant('{app}\celo.exe'), 'uninstall-menu', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
end;
