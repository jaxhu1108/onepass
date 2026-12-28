# OnePass 一键构建脚本（PowerShell 5.1+ / 7+）
# 作用：编译 release → 注入图标与版本资源 → 运行单元测试 → 用 Inno Setup 生成安装包
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File scripts\build.ps1
# 可选参数：
#   -SkipTests        跳过 cargo test
#   -SkipInstaller    只生成便携 exe，不打包安装包
#
# 前置条件：
#   1. Rust 工具链（x86_64-pc-windows-gnu 或 x86_64-pc-windows-msvc 均可）：
#        rustup toolchain install stable-x86_64-pc-windows-gnu
#        rustup default stable-x86_64-pc-windows-gnu
#   2. GNU 工具链需要 dlltool.exe 在 PATH 中（MSYS2 / w64devkit 的 bin 目录均可，或只把
#      dlltool.exe、as.exe、ld.exe 放到单独目录加入 PATH，避免 gcc 干扰 rustc 自带链接器）
#   3. Node.js 18+，并在任意位置安装过 resedit：npm i resedit（脚本会通过 NODE_PATH 查找）
#   4. Inno Setup 6.7+：winget install JRSoftware.InnoSetup
#
# 产物：
#   dist\onepass-portable.exe        单文件便携版（即 target\release\onepass.exe 的副本）
#   dist\OnePass-Setup-2.4.0.exe     带安装向导 / 桌面快捷方式 / 卸载入口的安装包

param(
    [switch]$SkipTests,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Version = "2.4.0"
$Exe = Join-Path $Root "target\release\onepass.exe"

function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }

# ---------- 1. 环境检查 ----------
Write-Step "检查构建环境"
foreach ($cmd in @("cargo", "node")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "未找到 $cmd，请先安装并加入 PATH。"
    }
}
$isGnu = (rustc -vV | Select-String "host: .*windows-gnu") -ne $null
if ($isGnu -and -not (Get-Command dlltool -ErrorAction SilentlyContinue)) {
    throw "GNU 工具链需要 dlltool.exe 在 PATH 中（见脚本头部说明）。"
}

# ---------- 2. 单元测试 ----------
if (-not $SkipTests) {
    Write-Step "运行单元测试（KDBX 读写 / 密钥文件）"
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "单元测试失败" }
}

# ---------- 3. Release 编译 ----------
Write-Step "编译 release 版本（LTO + strip）"
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build --release 失败" }
if (-not (Test-Path $Exe)) { throw "未找到 $Exe" }

# ---------- 4. 注入图标与版本信息 ----------
Write-Step "注入图标与版本信息资源"
$nodeModules = $env:NODE_PATH
if (-not $nodeModules) {
    # 默认假设 resedit 安装在全局 npm 目录或 tools\node_modules
    $candidates = @((Join-Path $Root "tools\node_modules"), (Join-Path $Root "node_modules"))
    foreach ($c in $candidates) { if (Test-Path (Join-Path $c "resedit")) { $nodeModules = $c; break } }
    if (-not $nodeModules) {
        $global = (npm root -g 2>$null)
        if ($global -and (Test-Path (Join-Path $global "resedit"))) { $nodeModules = $global }
    }
}
if (-not $nodeModules) {
    throw "未找到 resedit。请先执行: npm i resedit（项目根目录），或设置 NODE_PATH。"
}
$env:NODE_PATH = $nodeModules
node (Join-Path $Root "tools\inject_res.cjs") $Exe (Join-Path $Root "assets\icon.ico") "$Version.0"
if ($LASTEXITCODE -ne 0) { throw "资源注入失败" }

# ---------- 5. 便携版 ----------
Write-Step "输出单文件便携版"
$Dist = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null
Copy-Item $Exe (Join-Path $Dist "onepass-portable.exe") -Force
Write-Host "OK -> dist\onepass-portable.exe"

# ---------- 6. 安装包 ----------
if (-not $SkipInstaller) {
    Write-Step "编译 Inno Setup 安装包"
    $iscc = $null
    foreach ($p in @(
        "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 7\ISCC.exe"
    )) {
        if ($p -and (Test-Path $p)) { $iscc = $p; break }
    }
    if (-not $iscc) {
        $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($cmd) { $iscc = $cmd.Source }
    }
    if (-not $iscc) { throw "未找到 ISCC.exe，请先执行: winget install JRSoftware.InnoSetup" }

    & $iscc (Join-Path $Root "installer\onepass.iss")
    if ($LASTEXITCODE -ne 0) { throw "ISCC 编译失败" }
    Write-Host "OK -> dist\OnePass-Setup-$Version.exe"
}

Write-Step "全部完成"
Get-ChildItem $Dist | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
