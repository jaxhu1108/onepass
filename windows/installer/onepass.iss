; =====================================================================
;  OnePass 安装包脚本（Inno Setup 6.7+）
;  编译命令: ISCC.exe installer\onepass.iss
;  产物:     dist\OnePass-Setup-2.4.1.exe
;  包含:     安装向导（简体中文）、开始菜单快捷方式、桌面快捷方式（可选）、
;            卸载入口（应用和功能 / 开始菜单）、卸载时清理空目录
; =====================================================================

#define MyAppName "OnePass"
#define MyAppVersion "2.4.1"
#define MyAppPublisher "OnePass"
#define MyAppExeName "onepass.exe"
; 固定 AppId（GUID），保证升级安装能正确覆盖旧版本
#define MyAppId "{{8E2C5A1B-4F7D-4E9B-9C3A-7B6D5E4F3A21}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion=2.4.1.0
VersionInfoDescription=OnePass 安装程序
VersionInfoProductName={#MyAppName}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableReadyPage=no
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=OnePass-Setup-{#MyAppVersion}
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0
CloseApplications=yes
RestartApplications=no
; 与程序内的单实例互斥体同名：安装/卸载前提示用户关闭正在运行的 OnePass
AppMutex=Local\OnePass.SingleInstance.v1
; 控制面板"程序和功能"里显示为中文注释
AppComments=KeePass / MacPass 兼容的本地密码管理器

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式(&D)"; GroupDescription: "附加任务："; Flags: checkedonce

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; DestName: "使用说明.md"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Comment: "OnePass 密码管理器"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "OnePass 密码管理器"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "立即运行 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; 仅清理安装目录中可能由用户放置的字体文件与空目录；用户数据库与 %APPDATA%\OnePass 配置不删除
Type: files; Name: "{app}\fonts\cjk.ttf"
Type: files; Name: "{app}\fonts\cjk.otf"
Type: dirifempty; Name: "{app}\fonts"
Type: dirifempty; Name: "{app}"
