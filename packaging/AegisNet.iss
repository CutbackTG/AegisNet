[Setup]
AppId=AegisNet.LocalMonitor
AppName=AegisNet
AppVersion=0.1.0
DefaultDirName={localappdata}\Programs\AegisNet
DefaultGroupName=AegisNet
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=AegisNet-Setup-x64
Compression=lzma2/fast
SolidCompression=yes
UninstallDisplayIcon={app}\AegisNet.exe
WizardStyle=modern

[Files]
Source: "..\dist\AegisNet\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\AegisNet"; Filename: "{app}\AegisNet.exe"; WorkingDir: "{app}"
