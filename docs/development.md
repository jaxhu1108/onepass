# OnePass 开发指南（跨平台）

> 本文覆盖：**怎么把环境配起来**、**怎么编译运行**、**代码里怎么写平台相关逻辑**。
> 目标是换一台机器、换一个人，照着本文就能把 OnePass 跑起来。

OnePass 用 **Rust + egui/eframe** 开发，**一份源码同时支持 Windows 与 macOS**（并可编译到 Linux）。
各平台只需安装自己的原生 Rust 工具链，不需要交叉编译环境。

> **单仓库目录说明**：本仓库（`onepass`）是多端单仓库 ——
> - `windows/`：**Rust 工程本体**（OnePass），Windows 与 macOS 都由它构建；
>   本文所有相对路径（`src/`、`scripts/`、`tools/`、`assets/`、`Cargo.toml`、`dist/` 等）
>   均以 `windows/` 为工作目录。
> - `docs/`：两端共享文档（本指南、同步接口规范）。

---

## 目录

1. [环境要求总览](#1-环境要求总览)
2. [Windows 开发环境](#2-windows-开发环境)
3. [macOS 开发环境](#3-macos-开发环境)
4. [日常开发命令](#4-日常开发命令)
5. [打包与分发](#5-打包与分发)
6. [跨平台适配：怎么写平台相关代码](#6-跨平台适配怎么写平台相关代码)
7. [已知平台差异表](#7-已知平台差异表)
8. [持续集成（CI）](#8-持续集成ci)
9. [常见坑](#9-常见坑)

---

## 1. 环境要求总览

| | Windows | macOS |
| --- | --- | --- |
| Rust | rustup（GNU 或 MSVC 工具链，二选一） | rustup（Apple 工具链，默认） |
| 额外系统依赖 | GNU 方案需 `dlltool`（见 §2.2） | Xcode Command Line Tools |
| 最低系统版本 | Windows 10 1809+ | macOS 11.0+ |
| 构建脚本 | `windows\scripts\build.ps1` | `windows/scripts/build-macos.sh` |

**不需要的东西**（都已在依赖树内解决）：

- **不需要 Visual Studio**（走 GNU 工具链时）
- **不需要 C/C++ 编译器** —— 见 §9.2
- **不需要 node.js** —— 只有打 Windows 安装包（注入图标资源）时才需要

---

## 2. Windows 开发环境

### 2.1 方案 A：GNU 工具链（轻量，推荐）

本仓库开发时使用的方案。只需 rustup + 3 个文件。

**① 安装 rustup（GNU host）**

```powershell
# 下载官方 rustup-init.exe（msvc 目录下的安装器也能装 GNU host）
curl.exe -o rustup-init.exe https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe

# 安装，指定 GNU host
.\rustup-init.exe -y --profile minimal --default-host x86_64-pc-windows-gnu --default-toolchain stable
```

验证：

```powershell
rustc --version      # 应为 1.85+ （edition 2024 要求）
rustc -vV | Select-String host   # host: x86_64-pc-windows-gnu
```

**② 补上 `dlltool`（必需）**

GNU 工具链缺 `dlltool.exe`，`windows-link` crate 需要它生成 import lib，
否则编译会报：

```
error: error calling dlltool 'dlltool.exe': program not found
```

从 [w64devkit](https://github.com/skeeto/w64devkit/releases) 下载解压，
**只取 `dlltool.exe` / `as.exe` / `ld.exe` 三个文件**放到一个独立目录：

```
C:\Users\<你>\tools\mingw-bin\
├── dlltool.exe
├── as.exe
└── ld.exe
```

> ⚠️ **不要把整个 w64devkit\bin 加进 PATH**。
> 里面的 `gcc.exe` 会干扰 rustc 自带的链接器（rustc 用的是 `rust-lld`），
> 导致难以排查的链接错误。只放上面三个文件即可。

**③ 把两个目录加进 PATH（用户级，永久生效）**

```powershell
# cargo
$cargoBin = "$env:USERPROFILE\.cargo\bin"
# mingw 工具
$mingwBin = "C:\Users\<你>\tools\mingw-bin"
$cur = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", "$cur;$cargoBin;$mingwBin", "User")
```

**④ 新开一个终端**（PATH 改动需要新终端生效），验证：

```powershell
cargo --version
dlltool --version
```

### 2.2 方案 B：MSVC 工具链（更标准）

装了 Visual Studio Build Tools 的话，用 MSVC 更省心 —— 不需要 `dlltool`，
也不用手工改 PATH。

```powershell
# 装 Build Tools（含 C++ 生成工具）
winget install --id Microsoft.VisualStudio.2022.BuildTools `
  --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

# 切到 MSVC 工具链
rustup toolchain install stable-x86_64-pc-windows-msvc
rustup default stable-x86_64-pc-windows-msvc
```

CI 上用的就是这条路径（`windows-latest` runner 预装 VS Build Tools）。

> 两条路径产物都能正常运行。GNU 方案更轻量（无需 2GB+ 的 VS Build Tools），
> MSVC 方案更贴近 Windows 官方生态、与其他 Rust 项目的默认行为一致。

### 2.3 打 Windows 安装包需要的额外依赖

| 依赖 | 用途 | 安装方式 |
| --- | --- | --- |
| Node.js 18+ | 运行 `tools/inject_res.cjs` 注入图标与版本资源 | <https://nodejs.org> |
| `resedit` | 同上 | 在 `tools/` 目录执行 `npm install` |
| Inno Setup 6.7+ | 编译 `.exe` 安装包 | `winget install JRSoftware.InnoSetup` |

---

## 3. macOS 开发环境

### 3.1 安装 Xcode Command Line Tools

提供 `clang` / `ld` / macOS SDK，Rust 编译必需。

```bash
xcode-select --install
```

验证：

```bash
xcode-select -p          # 输出如 /Library/Developer/CommandLineTools
clang --version
```

### 3.2 安装 Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

验证：

```bash
rustc --version          # 1.85+ （edition 2024）
rustc -vV | grep host    # host: aarch64-apple-darwin 或 x86_64-apple-darwin
```

### 3.3 一键构建 .app

```bash
cd onepass/windows
chmod +x scripts/build-macos.sh
./scripts/build-macos.sh              # 编译 + 测试 + 打包
./scripts/build-macos.sh --skip-tests # 跳过测试
./scripts/build-macos.sh --universal  # universal binary（Intel + Apple Silicon）
```

产物：

```
dist/OnePass.app          标准应用包，双击即可启动
dist/OnePass.app.zip      分发用压缩包
```

安装到应用目录：

```bash
cp -R dist/OnePass.app /Applications/
```

### 3.4 免费自签名证书（替代 $99/年的 Apple Developer ID）

macOS 的 TCC 按**代码签名身份**记录辅助功能授权：

- **ad-hoc 签名**（`codesign --sign -`）：身份 = 二进制 CDHash，每次重新构建都变，新版本会被当成新应用——系统设置里开关看着还开着，实际对不上，所以每次更新版本都要重新授权；
- **证书签名**：身份 = `应用标识 + 证书`，只要后续版本用**同一张证书**签名，系统就认为是同一个应用，授权直接沿用。这张证书**不需要来自 Apple**，本机自签名即可（个人自用完全够用，免费）。

**一次性配置**（在 Mac 上、`windows/` 目录执行）：

```bash
chmod +x scripts/macos-local-signing.sh
./scripts/macos-local-signing.sh init   # 生成「OnePass Local Signing」→ 导入登录钥匙串并信任 → 打印两个 Secrets 值
./scripts/macos-local-signing.sh push   # 用 gh CLI 写入仓库 Secrets（或手动添加到 Settings → Secrets → Actions）
```

需要写入的两个仓库 Secrets：

| Secret | 内容 |
| --- | --- |
| `MACOS_CERT_P12` | `identity.p12` 的单行 base64（`init`/`export` 会打印） |
| `MACOS_CERT_PASSWORD` | p12 的随机口令（保存在 `~/.onepass-signing/password`） |

配置后重新触发 Release 流水线：macOS job 会把证书导入临时钥匙串并以证书 SHA-1 指纹作为 `ONEPASS_SIGN_IDENTITY` 传给 `build-macos.sh`，日志里能看到 `Authority=OnePass Local Signing`。本机构建也会自动发现登录钥匙串里的同名证书并优先使用；没有证书时退回 ad-hoc 并给出警告。

说明与限制：

- 这只是**你自己机器上的身份一致性**：别人电脑没有这张证书，仍按未识别开发者处理（下载的 `.app` 首次打开照旧右键 → 打开或 `xattr -cr OnePass.app`）；
- 配置证书后，**最终那个证书签名版本第一次运行仍需在系统设置里打开一次 OnePass 开关**，之后同证书的新版本直接沿用；
- 证书与私钥只存在本机（`~/.onepass-signing` 与登录钥匙串，权限 600），不要删除或重新生成——换证书等于换身份；
- 若遇到「开关已打开但应用仍提示未授权」，设置页点「清除旧授权并重新申请」（调用 `tccutil reset Accessibility com.onepass.desktop` 后重新弹系统授权提示）。

### 3.5 图形后端说明

macOS 上 wgpu 走 **Metal** 后端（依赖树里已含 `objc2-metal` / `objc2-core-graphics`，
无需额外配置）。系统要求 macOS 11+。

---

## 4. 日常开发命令

```bash
# 编译 debug（迭代最快）
cargo build

# 编译 release
cargo build --release

# 跑单元测试
cargo test --release

# 只跑某个模块的测试
cargo test --release envelope      # WPKF 信封
cargo test --release contract      # API 契约测试
cargo test --release merge         # 条目级合并

# 静态检查
cargo clippy --all-targets
cargo fmt

# 打包脚本的运行时自检（桩命令，非 macOS 也能跑）
bash scripts/check-build-macos.sh

# 干净重来（依赖出问题时）
cargo clean
```

> **改了 shell 脚本后请务必跑一次 `bash scripts/check-build-macos.sh`**。
> `bash -n` 只查语法，查不出 unbound variable 这类运行时错误（见 §9.4）。

### 4.1 测试说明

共 158 项（运行 157 通过 + 1 项手动忽略；v2.4.2 新增 1 项：设置中外观主题分段控件可点击（回归 egui 作用域 id 冲突）；主题系统新增 2 项（**黑金主题与主题注册表**）：`theme` 主题注册表 / 黑金切换、`config` 主题字段缺省跟随系统与 JSON 往返；v2.3.11 新增 3 项（**应用内更新**）：`update` versionCode 编码、下载地址取命中 base 的源站、安装包文件名按安装方式区分；v2.3.10 新增 2 项（**Windows 窗口按钮**）：右上角三个窗口控制按钮贴边、等宽、互不重叠，工具栏右侧控件不与其重叠；v2.3.3 新增 8 项：编辑刷新修改时间与删除墓碑、同时间戳合并取远端、时间戳回写与移动/删除传播、内容一致不重写本地文件、旧配置自动上传迁移；v2.3.4 新增 2 项：各平台默认浏览器打开命令、快捷同步的本地更改判定；v2.3.5 新增 1 项：无未保存修改时保存跳过写盘与上传；v2.3.6 新增 1 项：浅色 / 深色调色板与跟随系统外观切换；v2.3.7 新增 40 项（**自动输入方案**）：`scheme` 18、`scheme_ui` 7、`kdbx` 5（方案编译 / 保存重开 / 影响范围 / 解析顺序）、`sync::engine` 10（`custom_data` 合并与删除墓碑）；v2.3.8 新增 2 项（**帮助弹窗修复**）：`scheme_ui` 帮助弹窗无头渲染（卡片居中、正文在按钮上方可见、按钮贴底右对齐）、`modal_actions` 按钮行只占一行高度；v2.3.13 新增 7 项（**两步验证**，`totp`）；v2.4.0 `update` 新增 2 项（未配置更新地址跳过、服务器主机名提取）：

| 模块 | 数量 | 说明 |
| --- | --- | --- |
| `scheme` | 18 | 自动输入方案模型：内置默认（与旧版序列等价）、占位符与动作描述、序列化往返、校验错误文案、条件匹配（标题包含 / 不包含 / 网址包含 / 标签包含 / 字段非空 / 总是）、编译计划（跳过与摘要）、继承文案、兼容旧版自定义序列；等待 / 模板 `{DELAY}` 共用 30 秒上限；`has_work` 不把纯等待 / 空文本算作可执行；恢复跟随写入删除墓碑、重新保存清除墓碑 |
| `scheme_ui` | 9 | 方案界面纯逻辑与 egui 组件：等待毫秒解析、步骤类型切换保留模板、进度分数与状态行、成功 / 空计划 / 停止 / 失败的结论文案、帮助内容包含核心占位符与继承说明；无头渲染回归（v2.3.8）：帮助弹窗卡片不撑满整屏、正文可见且在「知道了」按钮上方、按钮贴卡片底部右侧，`theme::modal_actions` 只占一行高度不吞剩余空间 |
| `kdbx` / `sequence` / `urlmatch` | 24 | 原有：KDBX 读写、Auto-Type 序列、URL 识别（含页面 URL 跨 scheme 匹配）；编辑条目刷新 `last_modification`（无改动不刷新）、移动刷新 `location_changed`（移到已在分组视为无改动）、分组改成同名视为无改动、删除条目/分组写入 `DeletedObjects` 墓碑；新增：方案写入 `custom_data` 后可保存重开、条目 / 分组 / 全局继承与旧版序列解析优先级、窗口关联专属序列覆盖、损坏层不静默回退、无凭据但自带方案的条目仍参与匹配、影响范围计数（跟随 / 已单独设置）；恢复跟随 / 恢复默认写删除墓碑 |
| `autotype` | 4（3 + 1 项手动忽略） | 地址栏文本规范化：省略 scheme 补全、Windows 盘符路径转 `file:///`、搜索词过滤（`manual_probe_browser_url` 为手动忽略测试）；权限诊断默认值（可执行文件路径 / App Translocation 判定 / 面板名称回退）；`codesign -dv` 输出解析（证书签名 / ad-hoc / 未签名） |
| `envelope` | 8 | WPKF 信封：往返、错误密码、密文/头部篡改检测 |
| `sync::api` | 12 | HTTP 客户端：sha256 向量、JSON 解析、完整性校验、409 `current` 解析、密钥文件信封校验 |
| `sync::engine` | 32 | 条目级合并（同时间戳取远端、时间戳回写、移动/删除传播、不复活本地已删条目）；`keyfile_action`/方案选择；远端应用（合并 / 内容一致不重写 / 新建并还原密钥文件 / 覆盖恢复 / 冲突副本 / 密钥文件替换回滚）；`custom_data` 合并（条目与分组、同时间戳取远端、条目 / 实体时间戳较小的旧值不覆盖新值、双方各自的键都保留、远端独有分组 / 条目携带 `custom_data`）；自动输入方案键 + 删除墓碑 `WinPass.AutoTypeScheme.DeletedAt` 的墓碑合并（恢复跟随后远端旧方案不复活、更晚保存的新方案 / 更晚删除生效） |
| `sync::contract_tests` | 18 | **契约测试**：本地 mock HTTP 服务端校验请求与响应 |
| `sync::flow_tests` | 5 | **同步流程集成测试**：409 基线过旧自动重试、409 真冲突合并后上传、下载合并、下载失败写冲突副本、创建库事件携带 `vault.id` |
| `config` | 6 | 配置 JSON 往返、老版本 config.json 向后兼容、旧配置「保存后自动上传」默认开启迁移（只迁移一次）；主题字段缺省为「跟随系统」且选择后可保存读回 |
| `app` | 7 | 锁定页首次拉取：云端库文件名清理（路径穿越 / 空名回退）、默认保存路径；各平台默认浏览器打开命令（macOS `open` / Windows 文件协议处理器 / Linux `xdg-open`）；快捷同步判断（本地文件与上次同步基线一致时只拉取合并，否则上传）；无改动保存跳过写盘与上传（另存为强制写入）；Windows 窗口按钮（`window_chrome_tests`）：右上角三个窗口控制按钮贴边、互不重叠，工具栏右侧控件不与其重叠 |
| `update` | 5 | 应用内更新：`versionCode` 编码（2.3.11 → 20311、`v` 前缀与预发布后缀）、下载地址按命中 base 的源站拼接（内网 / 公网）、安装包文件名按安装方式区分（便携版 exe / 安装包 / macOS zip）；未配置更新地址的 base 跳过且内网优先、`host_of` 去 scheme 与路径、构建时环境变量注入 |
| `totp` | 7 | 两步验证（TOTP）：RFC 6238 测试向量、Base32 与 `otpauth://totp/…` 解析（参数往返保留）、KeePass `otp` 旧字段识别与迁移 |
| `theme` | 2 | 浅色 / 深色调色板与跟随系统外观：系统主题切换时配色与 egui 视觉同步切换（`sync_system_theme`）；主题注册表 `THEMES` 列出黑金主题、`apply_appearance` 即时切换并归一化未知 key |

---

## 5. 打包与分发

### 5.1 Windows

```powershell
# 一键：测试 → 编译 → 注入资源 → 便携版 → 安装包
powershell -ExecutionPolicy Bypass -File scripts\build.ps1

# 只出便携版
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -SkipInstaller
```

产物：

```
dist\onepass-portable.exe        单文件便携版
dist\OnePass-Setup-2.3.11.exe     带安装向导 / 快捷方式 / 卸载入口
```

### 5.2 macOS

见 §3.3。产物 `dist/OnePass.app` 与 `dist/OnePass.app.zip`；`--universal` 通过 `lipo` 合并 x86_64 + arm64 两个切片，**合并后在打包最后一步重新签名**（优先级：`ONEPASS_SIGN_IDENTITY` → 钥匙串里的「OnePass Local Signing」自签名证书 → ad-hoc），见 §3.4。

### 5.3 跨平台注意事项

- **图标**：`assets/icon.png`（256）/ `assets/icon.ico`（Windows 多尺寸）。
  macOS 需要 1024×1024 母版 —— 执行 `node tools/gen_icon.cjs`（源为 `assets/icon-source.png` 1024 母版）会生成
  `assets/icon-1024.png`（该文件不进版本库，CI 里会自动生成）。
- **代码签名**：`build-macos.sh` 在 universal 合并后重新签名（`ONEPASS_SIGN_IDENTITY` → 自签名证书「OnePass Local Signing」→ ad-hoc），并尽量用 `codesign --verify --deep --strict` 校验（自签名证书未设为信任根时该命令会报信任链错误，只提示不中断）。TCC（辅助功能）按签名身份记录授权：未做 bundle 签名的 `.app` 会被当成路径身份，导致「系统设置里开关已打开，应用仍提示未授权」；ad-hoc 签名每次构建 CDHash 都变，更新版本需重新授权；用 §3.4 的免费自签名证书后同证书版本沿用授权。无 Apple 开发者证书时首次打开仍需右键 → 打开或 `xattr -cr dist/OnePass.app`。

---

## 6. 跨平台适配：怎么写平台相关代码

### 6.1 三条基本规则

**① 平台专属依赖用 target 段声明**

```toml
[target.'cfg(windows)'.dependencies]
windows-sys = { version = "0.61", features = ["Win32_Foundation", ...] }
```

这样 macOS 上**根本不参与编译**，也不会污染依赖树。

**② 平台专属 API 用 `#[cfg]` 包住，并提供降级实现**

```rust
pub fn is_foreground(hwnd: isize) -> bool {
    #[cfg(windows)]
    { imp::is_foreground(hwnd) }

    #[cfg(not(windows))]
    {
        let _ = hwnd;
        false          // 非 Windows 上恒为 false
    }
}
```

> 关键：**一定要写 `#[cfg(not(windows))]` 分支**，否则 macOS 编译会报
> "cannot find function"。

**③ 平台差异放进配置，不要散落在业务逻辑里**

见 §6.3 的 `open_db_folder` 写法。

### 6.2 本项目已有的平台分支

| 位置 | Windows | macOS | Linux |
| --- | --- | --- | --- |
| `src/main.rs` `mod single_instance` | 命名互斥体（`CreateMutexW`） | 锁文件 `onepass.lock` + PID 存活检测 + 已运行弹窗 | 降级 |
| `src/main.rs` `mod graphics` | 限定 DX12/GL 后端 | 保持 wgpu 默认（Metal） | 保持默认 |
| `src/autotype.rs` | 完整实现（`RegisterHotKey` + `SendInput`） | 完整实现（Carbon `RegisterEventHotKey` + `CGEvent` + `AXUIElement`，需「辅助功能」权限） | 降级 |
| `src/app.rs` `open_db_folder` | `explorer /select,` | `open -R` | `xdg-open` |
| `src/theme.rs` 字体 | 微软雅黑 | 苹方 / 冬青黑体 | 思源黑体 / 文泉驿 |
| `src/sequence.rs` `ENV_PROGRAMFILES_X86` | 读环境变量 | 返回空串 | 返回空串 |

### 6.3 平台命令分派的标准写法

```rust
fn open_db_folder(&mut self) {
    if let Some(open) = &self.open {
        let p = open.path.clone();
        #[cfg(windows)]
        let _ = std::process::Command::new("explorer")
            .arg(format!("/select,{}", p.display()))
            .spawn();

        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(&p)
            .spawn();

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let Some(dir) = p.parent() {
                let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
            }
        }
    }
}
```

要点：
- 每个分支都写 `let _ = ...spawn();` —— `spawn()` 返回 `Result`，不处理会出 warning；
- **三个分支互斥**，任意平台上只有一个会编译进去；
- 不需要 `else` 兜底 —— `#[cfg]` 在编译期就把不匹配的分支剔除了。

### 6.4 字体适配

不内嵌任何字体文件，英文/数字与中文都使用操作系统自带的原生界面字体（`src/theme.rs` 的 `load_latin_fonts` / `load_system_face`）：

1. **系统原生字体显式查找**：
   - Windows 11（存在 `SegUIVar.ttf`）：Segoe UI Variable 可变字体（按 `wght` 轴取 400 / 500 / 600 / 700）+ 微软雅黑 UI
   - Windows 10：Segoe UI（`segoeui.ttf` / `seguisb.ttf` / `segoeuib.ttf`，无 Medium，中等字重沿用常规）+ 微软雅黑 UI
   - macOS：SF Pro（`SFNS.ttf` 可变字体）+ 苹方（`PingFang.ttc`）
   - Linux：Noto Sans / DejaVu Sans + 思源黑体 / 文泉驿
   - 等宽：Cascadia Mono / Consolas / Menlo / DejaVu Sans Mono
2. **系统字体自动回退**（egui 自带的 `SystemFontProvider`）——
   macOS 走 CoreText、Windows 走 DirectWrite、Linux 走 fontconfig，
   找不到上面的字体时自动选一个覆盖该字符的字体

第 2 层是 eframe 默认开启的 `system_fonts` feature 提供，**保证不会出现方块字**。

> `.ttc` 是字体集合，`FontData.index` 选择集合内的第几个 face：Windows 的 `msyh.ttc` / `msyhbd.ttc`
> 第 0 个是 Microsoft YaHei，第 1 个是系统 UI 默认使用的 Microsoft YaHei UI，代码取序号 1。

### 6.5 图形后端

Windows 上有个特殊问题：**wgpu-core 注册后端的顺序是 Vulkan → DX12 → GL**，
默认会优先枚举 Vulkan。部分老旧 Intel 核显驱动（UHD 630 / 驱动 27.20.100.9664 等）
的 Vulkan 实现在远程桌面 / 虚拟机环境下会触发 `0xC0000005` 访问冲突，
导致进程启动即崩溃。

`src/main.rs` 的 `mod graphics` 在 Windows 上显式把后端限制为 `DX12 | GL`：

```rust
options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(
    eframe::egui_wgpu::WgpuSetupCreateNew {
        instance_descriptor: eframe::egui_wgpu::wgpu::InstanceDescriptor {
            backends: eframe::egui_wgpu::wgpu::Backends::DX12
                | eframe::egui_wgpu::wgpu::Backends::GL,
            ..eframe::egui_wgpu::wgpu::InstanceDescriptor::new_without_display_handle()
        },
        ..eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle()
    },
);
```

- 只在 **Windows** 上生效；macOS 保持 wgpu 默认（Metal）；
- 用户显式设了 `WGPU_BACKEND` 环境变量时**不干预**，尊重用户选择；
- 排查时可用环境变量强制后端：
  `set WGPU_BACKEND=dx12` / `set WGPU_BACKEND=gl` / `set WGPU_BACKEND=vulkan`

> 如果更新了显卡驱动，确认不再崩溃后，可以移除这段限制。

---

## 7. 已知平台差异表

| 功能 | Windows | macOS |
| --- | --- | --- |
| 解锁 / 新建库 / 编辑条目 | ✅ 完整 | ✅ 完整 |
| 分组树 / 搜索 / 密码生成器 | ✅ 完整 | ✅ 完整 |
| KDBX 读写（3.1 / 4.0 / 4.1） | ✅ 完整 | ✅ 完整 |
| 云同步（`docs/sync-api.md`） | ✅ 完整 | ✅ 完整 |
| 应用内更新 | ✅ 完整（便携版替换 exe / 安装包静默升级；启动时后台检查，确认后下载校验并安装重启） | ✅ 完整（解压替换 OnePass.app，失败自动还原；同样支持启动时检查与手动检查） |
| 系统托盘 | ✅ 完整 | ❌ 不创建菜单栏图标（关闭即退出，最小化到 Dock） |
| **Auto-Type 全局热键** | ✅ `Ctrl+Alt+X`（`RegisterHotKey`） | ✅ `Option+Command+X`（Carbon `RegisterEventHotKey`，无需权限） |
| **Auto-Type 窗口匹配** | ✅ 完整（标题 + 浏览器页面 URL 只读探测：UI Automation 读地址栏 Edit 文本并规范化） | ✅ 完整（`AXUIElement` 读前台窗口标题；按 bundle id 识别浏览器，只读探测 `AXWebArea.AXURL` / 地址栏 `AXValue`） |
| **Auto-Type 键盘注入** | ✅ `SendInput`（Unicode） | ✅ `CGEvent`（Unicode 文本事件；`^`=Control、`%`=Option、`+`=Shift、`{WIN}`=Command）；需「辅助功能」权限 |
| **单实例** | ✅ 命名互斥体 | ✅ 锁文件 + PID 检测 + 弹窗提示 |
| **「在文件夹中显示」** | ✅ explorer | ✅ open -R |
| 卸载 | 走安装包 | 拖到废纸篓 |

> **macOS 首次使用 Auto-Type**：需在「系统设置 → 隐私与安全性 → 设备控制和数据访问（macOS 26）/ 辅助功能（更早版本）」中打开 OnePass 开关
> （用于读取前台窗口标题与注入键盘事件）；未授权时按热键会调用 `AXIsProcessTrustedWithOptions` 弹出系统原生授权提示并把当前构建登记进对应面板，设置页提供「请求辅助功能权限 / 打开系统设置 / 重新检测」。
> 浏览器页面 URL 只读探测（Accessibility 读 `AXWebArea.AXURL` / 地址栏文本框）同样依赖该权限。
> **授权对不上时先查三件事**：① 把 `OnePass.app` 放到「应用程序」文件夹再打开（从下载目录直接运行会触发 App Translocation，应用内会明确提示）；② `.app` 必须经过 `codesign` 签名（`codesign --verify --deep --strict dist/OnePass.app` 通过）；③ ad-hoc 签名下每次更新版本后签名（CDHash）都会变，需要把系统设置里的开关**关掉再打开一次**，系统才会记录新构建的授权，必要时 `tccutil reset Accessibility com.onepass.desktop` 后重新授权。
> 早期版本用 `Ctrl+L` / `Cmd+L` 聚焦地址栏复制网址，会把用户正在输入的登录框焦点带到地址栏，已改为只读探测（不发按键、不改焦点、不碰剪贴板）。
> 少数应用的「安全输入」（Secure Input，如 1Password 解锁框）会屏蔽 `CGEvent` 注入，此时请改用复制粘贴。

---

## 8. 持续集成（CI）

`.github/workflows/ci.yml` —— **双平台两个独立 Job**（均为 `working-directory: windows`）：

| Job | Runner | 工具链 | 步骤 | 触发 |
| --- | --- | --- | --- | --- |
| `Windows (MSVC)` | `windows-latest` | MSVC | check → build → test → artifact | push / PR |
| `macOS (Apple)` | `macos-latest` | Apple | check → 脚本自检 → build → test → **打包 .app** → artifact | **仅手动**（Actions 页 Run workflow） |

触发条件：`push` 到 `main` / PR，仅当 `windows/src/`、`windows/scripts/`、`windows/tools/`、`windows/assets/`、
`windows/Cargo.toml`、`windows/Cargo.lock`、`.github/workflows/ci.yml` 任一变更时触发这两类自动任务；
macOS Job 因私有仓库 macOS runner 按 10 倍计费，仅在手动触发（`workflow_dispatch`）时运行。

> ⚠️ **改了构建脚本也要触发 CI**。`windows/scripts/`、`windows/tools/`、`windows/assets/` 都在
> paths 过滤里 —— 它们影响最终产物。曾经因为只过滤了 `src/`，
> 导致「只改打包脚本」的提交 CI 静默不运行，问题拖到下一次才暴露。

### 8.1 发版流水线 `release.yml`

`.github/workflows/release.yml` —— **双端产物 + GitHub Release**，仅手动触发（`workflow_dispatch`）：

| Job | Runner | 产物 / 动作 |
| --- | --- | --- |
| `Windows installer + portable` | `windows-latest` | `cargo build --release` → `build.ps1 -SkipTests`（注入图标/版本资源 + Inno Setup）→ `OnePass-Setup-<v>.exe`、`onepass-portable.exe` |
| `macOS .app bundle` | `macos-latest` | 可选：从 Secrets（`MACOS_CERT_P12` / `MACOS_CERT_PASSWORD`）导入免费自签名证书；`gen_icon.cjs` + `build-macos.sh --skip-tests --universal`（`VERSION` 取输入；`lipo` 合成 x86_64 + arm64；有证书用证书签名，否则 ad-hoc）；`Verify` 校验 archs 与签名身份 → `OnePass.app.zip` |
| `Publish GitHub Release` | `ubuntu-latest` | 校验版本号与 `windows/Cargo.toml` 一致、标签不存在 → 创建标签 `v<version>` 并发布 Release（可勾选预发布 / 草稿） |

发版前先把三处版本号改成一致并提交：`windows/Cargo.toml`、`windows/installer/onepass.iss`（`MyAppVersion` / `VersionInfoVersion`）、`windows/scripts/build.ps1`（`$Version`）；`build-macos.sh` 默认读取 `Cargo.toml`。
然后在 Actions 页选择 **Release (Windows + macOS)** → Run workflow，填写版本号（如 `2.3.11`）。

查看运行状态：<https://github.com/jaxhu1108/onepass/actions>

> 本机到 GitHub 的网络可能不稳，`git push` 报
> `CONNECT tunnel failed, response 502` 时重试几次即可。
> CI 在 GitHub 侧执行，不受影响。

---

## 9. 常见坑

### 9.1 `error calling dlltool 'dlltool.exe': program not found`

GNU 工具链缺 `dlltool`。见 §2.1 ②。CI 用 MSVC 工具链，不受此影响。

### 9.2 `ring` 编译失败 / 需要 C 编译器

本项目用 `native-tls` 而非 `rustls`，**不引入 `ring`**。
（`Cargo.lock` 里能看到 `ring` 是 `rustls-webpki` 的传递依赖，
但在 GNU 工具链下**并未实际编译** —— ring 0.17 使用预生成汇编。）

若将来改用 `rustls-tls` feature，`ring` 会真正参与编译并需要 C 编译器。
届时改用 `native-tls` 或改用 MSVC 工具链。

### 9.3 测试在 macOS 上失败：`left: "D:\\Vault\\passwords"` / `right: "passwords"`

**测试用例写死了平台路径**。`Path::new(r"D:\Vault\passwords.kdbx")` 在 macOS 上
反斜杠不是分隔符，整串被当成单个文件名。

修法：用平台分隔符拼接。

```rust
let sep = std::path::MAIN_SEPARATOR_STR;
let path = PathBuf::from(format!("D:{sep}Vault{sep}passwords.kdbx"));
```

> 写跨平台测试时，**不要硬编码路径分隔符**，用 `MAIN_SEPARATOR_STR`。

### 9.4 shell 脚本报 `XXX?: unbound variable`

**bash 的变量名边界问题**。`$VAR` 后面紧跟全角标点时，bash 在 UTF-8 locale 下
会把那些字节当成变量名的一部分：

```bash
echo "图标（源 $ICON_SRC）"    # ✗ bash 找的是 "ICON_SRC）" 这个变量
echo "图标（源 ${ICON_SRC}）"  # ✓ 用 {} 明确界定边界
```

这个坑很隐蔽 —— **`bash -n` 语法检查完全通过**，只有真机执行时才炸。

**对策**：

1. **变量后紧跟非 ASCII 字符时一律用 `${VAR}`**；
2. 本地跑 `bash scripts/check-build-macos.sh` —— 它用桩命令把
   `build-macos.sh` 完整执行一遍，能捕获 unbound variable；
3. CI 的两个 job 都会跑这道自检。

> 本项目踩过这个坑：`build-macos.sh` 里的 `echo "图标（源 $ICON_SRC）"`
> 在 macOS CI 上报 `ICON_SRC?: unbound variable`，
> 而本地 `bash -n` 一直是绿的。

### 9.5 改 `Cargo.toml` 后编译行为诡异

```bash
cargo clean && cargo build --release
```

`Cargo.lock` 变化后旧的构建缓存可能不一致。

### 9.6 macOS 首次打开提示「无法验证开发者」

仅做了 ad-hoc 签名的应用（无 Apple 开发者证书）的正常表现：

```bash
xattr -cr dist/OnePass.app     # 打包脚本已自动执行
```

或右键 → 打开。若系统设置里 OnePass 的辅助功能开关已打开但仍提示未授权，见 §8 的 macOS 授权说明（关掉再打开一次 / 确认已移到「应用程序」）。

### 9.7 中文显示成方块

系统字体一个都没找到。检查：

```bash
ls /System/Library/Fonts/PingFang.ttc    # macOS
```

通常不会发生 —— egui 的 `SystemFontProvider` 会自动回退（§6.4）。

### 9.8 `panic = "abort"` 与 `cargo test`

`Cargo.toml` 的 release profile 设了 `panic = "abort"`，
但 `cargo test` 使用独立的 test profile，不受影响。

---

## 附：常用路径速查

| 用途 | 位置 |
| --- | --- |
| 配置文件 | Windows `%APPDATA%\OnePass\OnePass\config.json`<br>macOS `~/Library/Application Support/com.OnePass.OnePass/config.json` |
| KDBX 数据库 | 用户自选（默认 `文档\passwords.kdbx`） |
| 云同步接口规范 | `docs/sync-api.md` / `docs/sync-api.openapi.yaml` |
| 一键构建（Win） | `windows/scripts/build.ps1` |
| 一键构建（mac） | `windows/scripts/build-macos.sh` |
| 图标生成 | `windows/tools/gen_icon.cjs` |
| 资源注入 | `windows/tools/inject_res.cjs`（需 node + resedit） |
