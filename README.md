# OnePass — 跨平台 KeePass 兼容密码管理器（Rust 一份源码，Windows + macOS）

**架构**：Rust + egui/eframe **一份源码多端构建** —— `windows/` 下的工程同时是 Windows 端（`onepass.exe` / 安装包）与 macOS 端（`OnePass.app`，Metal 后端）的源码本体，数据格式统一为 **KDBX 4.1**，与 KeePass / KeePassXC / MacPass 互通。后端同步接口规范（`docs/sync-api.*`）两端共享，客户端已内置在 Rust 工程中（v2.2，WPKF 零知识信封 + 乐观锁 + 条目级合并）。

本仓库只保留 Rust 双端工程；早期 MacPass（Objective-C / AppKit）源码已移出，原始 fork 保留在 [jaxhu1108/MacPass](https://github.com/jaxhu1108/MacPass) 作为纪念。macOS 端产品形态是由 Rust 工程构建的 `OnePass.app`。

## 仓库结构

```
onepass/
├── windows/                OnePass 2.3 Rust 工程（Windows + macOS 多端共用本体）
│   ├── src/                应用源码（界面、KDBX、Auto-Type、URL 匹配、序列引擎、云同步客户端等）
│   ├── assets/             应用图标（icon.png / icon.ico / 源图）
│   ├── installer/          Inno Setup 安装包脚本
│   ├── scripts/            build.ps1（Windows 一键构建）、build-macos.sh（macOS .app 打包）、check-build-macos.sh
│   ├── tools/              图标生成（gen_icon.cjs，派生各尺寸与 macOS 留白母版）、资源注入脚本
│   └── README.md           工程完整说明（功能 / 构建 / 排障）
├── docs/                   两端共享文档
│   ├── development.md      开发指南（环境配置 / 跨平台适配 / 常见坑）
│   ├── sync-api.md         「密钥文件 + 密码库同步」后端接口规范 v1
│   └── sync-api.openapi.yaml  OpenAPI 3.0 机器可读描述
└── .github/workflows/      CI：ci.yml（Windows 随 push/PR；macOS 仅手动）、release.yml（双端发布，仅手动）
```

## OnePass 2.3（Rust 工程，`windows/`）— Windows / macOS 多端

Rust 编写的本地密码管理器，一份源码编译到 Windows（单文件原生 exe + Inno Setup 安装包）与 macOS（`OnePass.app`，Metal 图形后端），默认不启用云同步，仅启动时向自建更新服务器查询版本（可在设置中关闭）；可在设置中显式启用端到端零知识云同步。

- **界面**：Apple HIG 风格主题（macOS 原生标题栏与交通灯；Windows 无边框窗口 + 右上角 Windows 风格最小化 / 最大化 / 关闭按钮；毛玻璃侧边栏、卡片式编辑器、模态 Sheet、Toast），界面字体使用系统原生字体（Windows 10 Segoe UI + 微软雅黑 UI，Windows 11 Segoe UI Variable + 微软雅黑 UI，macOS SF Pro + 苹方）
- **数据库**：读写 KDBX 3.1 / 4.0 / 4.1，保存为 KDBX 4.1（Argon2id + AES-256）；支持主密码、密钥文件（XML v2 / XML v1 / 二进制）、两者组合；可在应用内生成密钥文件、更改主密钥
- **Auto-Type**：全局热键 Windows `Ctrl+Alt+X` / macOS `Option+Command+X`（`⌥⌘X`）；窗口关联（精确 / 通配 / 正则 / 专属序列）、标题、网址、主机名（可注册域名 + 边界校验）、标签五类匹配规则；多候选选择弹窗、执行前确认、目标窗口切换自动中止
- **自动输入方案**：在条目 / 分组 / 全局三层用「步骤 + 条件」定制自动输入——输入文本（占位符）、等待、清空输入框，每步可按窗口标题 / 网址 / 标签 / 字段条件跳过；子层跟随上层、可「单独设置」或「恢复跟随」，编辑器实时显示当前生效方案、来源、影响范围与预检结果；执行前确认列出将执行 / 将跳过的步骤，执行中顶部进度卡可「停止输入」，结束后给出完成 / 跳过 / 停止 / 失败位置与建议；方案随 KDBX `custom_data` 加密保存并参与同步合并（旧版自定义序列仍兼容）
- **浏览器页面地址识别（只读）**：前台为 Chrome / Edge / Firefox / 双核浏览器等时只读读取当前页面真实 URL（Windows：UI Automation 读地址栏；macOS：Accessibility 读网页区域 / 地址栏），不发按键、不抢焦点、不碰剪贴板，网页标题与条目名、域名无关也能命中
- **MacPass 序列语法**：按键命令、修饰符组合键、`{DELAY}`、`{CLEARFIELD}`、`{S:字段}`、`{URL:*}`、`{GROUP*}`、`{DB_*}` 、`{TOTP}` 等占位符
- **云同步**（2.1 引入，2.2 完善，2.3 增加解锁页拉取；Windows / macOS 双端）：按 `docs/sync-api.md` v1 实现的客户端 —— `WPKF` 零知识密钥文件信封（Argon2id + XChaCha20-Poly1305，主密码派生或纯密钥库同步口令）、乐观锁版本号 + 幂等键、409 读 `current` 自动重试 / 下载后条目级合并再上传、合并失败另存冲突副本、版本历史与恢复、重命名 / 删除 / 回收站；**新设备可在解锁页「从同步服务器获取…」直接拉取云端密码库到本地初始化**；默认关闭，在「设置 → 云同步」中配置或由解锁页拉取时写入并启用
- **两步验证（TOTP）**：条目编辑区「两步验证（TOTP）」卡片实时显示当前验证码与刷新倒计时，一键复制；输入 Base32 密钥或 `otpauth://totp/…` 链接即可，也自动识别 KeePass / KeePassXC 的 `otp` 字段与旧版 `TOTP Seed` / `TimeOtp-*` 字段（保存时迁移到 `otp`）；Auto-Type 占位符 `{TOTP}` / `{TIMEOTP}` 可输入当前验证码；随 KDBX 加密保存并参与云同步合并
- **应用内更新**（2.3.11 引入；Windows / macOS 双端）：设置 → 软件更新 手动检查，「启动时检查更新」默认开启（启动后后台查询自建更新服务器，内网优先、不可达回退公网）；发现新版本只在工具栏（「发现新版本」）与设置页提示，不自动下载；确认后下载并校验 SHA-256，自动安装并重启（Windows 便携版替换 exe / 安装包静默升级 / macOS 解压替换 OnePass.app，失败自动还原）；发布流水线同时把三端产物上传到更新服务器
- **其他**：分组树与右键菜单、回收站、密码生成器、空闲自动锁定、剪贴板定时清空、最小化到托盘、单实例；启动自诊断日志与渲染后端自动回退（2.0.1）；Windows 上默认禁用 Vulkan 后端（仅用 DirectX 12 / OpenGL），规避旧 Intel 核显驱动（`igvk64.dll`）在远程桌面下的启动崩溃
- **跨平台**：同一份 Rust 源码可编译到 macOS（字体用系统苹方、`open -R` 定位文件、`ENV_PROGRAMFILES_X86` 返回空；Auto-Type / 全局热键 / 单实例在 macOS 上为降级实现；macOS 不创建菜单栏图标，关闭窗口即退出）与 Linux（xdg-open / 思源黑体），详见 [`docs/development.md`](docs/development.md)。macOS 端产品形态即此工程构建的 `OnePass.app`

构建（在 `windows/` 目录下执行）：

```powershell
cd windows
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
# 产物：windows\dist\onepass-portable.exe、windows\dist\OnePass-Setup-2.4.3.exe（带卸载）
# 可选参数：-SkipTests 跳过单元测试；-SkipInstaller 只生成便携版
```

在 macOS / Linux 上构建同一份源码（在 `windows/` 目录下执行）：

```bash
./scripts/build-macos.sh              # 编译 + 单元测试 + 组装 dist/OnePass.app(.zip)
./scripts/build-macos.sh --skip-tests # 跳过测试；--universal 构建 x86_64 + arm64 通用包
```

下载：本地构建产物 `windows/dist/OnePass-Setup-2.4.2.exe`（安装包）/ `windows/dist/onepass-portable.exe`（便携版）；GitHub Release 见 [Releases](https://github.com/jaxhu1108/onepass/releases)（v2.0.1 为启动自诊断修复版；v2.1 新增云同步客户端与 Vulkan 启动崩溃修复；v2.2 补齐双端平台能力、云同步合并/重试/历史恢复与发行流水线；v2.2.1 修复 Auto-Type 抢焦点进地址栏问题——页面网址探测改为只读，macOS 包改为 Intel + Apple Silicon 通用；v2.3 解锁页新增「从同步服务器获取…」，新设备可直接从云端拉取密码库初始化；v2.3.1 修复 macOS 辅助功能授权检测——打包时对 `.app` 签名，未授权时弹系统原生授权提示并支持重新检测；v2.3.2 用免费自签名证书替代付费 Developer ID——同证书签名的后续版本保留辅助功能授权，并新增设置页「清除旧授权并重新申请」；v2.3.3 修复 macOS 与 Windows 不同步——编辑条目刷新修改时间、同时间戳合并采用远端、移动与删除按墓碑传播、上传/拉取前自动落盘、保存后自动上传默认开启、解锁自动拉取更新；v2.3.4 macOS 改用系统原生圆角窗口与原生交通灯、主界面新增快捷同步入口（工具栏「同步」按钮 / 侧栏底部状态行 / ⋯ 菜单「立即同步」）、修复 macOS 点击条目网址无法调用默认浏览器；v2.3.5 修复连按保存键反复重写文件并上传重复云端版本——没有未保存修改时不写盘、不上传，上传前兜底校验本地文件与已同步基线一致则跳过；v2.3.6 界面自动跟随系统浅色 / 深色外观——macOS 与 Windows 均按系统模式即时切换整套深色 / 浅色主题，无需重启或手动设置；v2.3.7 新增「自动输入方案」——条目 / 分组 / 全局三层用「步骤 + 条件」定制自动输入，支持占位符、等待、清空输入框、按窗口标题 / 网址 / 标签 / 字段条件跳过、继承与恢复跟随、执行前预览与确认、执行中进度与停止、结束报告；方案随 KDBX 加密保存与同步；v2.3.8 修复「方案怎么用？」帮助弹窗一片空白、按钮跑到卡片中间——改为正文滚动区在上、按钮行在下，「知道了」贴在卡片底部右侧，并新增 2 项渲染回归测试；v2.3.9 macOS 端移除右上角菜单栏（状态栏）图标——不再创建托盘，关闭窗口即退出、最小化到 Dock，设置中的托盘选项与「隐藏到托盘」在无托盘时隐藏，Windows 托盘不变；v2.3.10 Windows 端窗口控制区改为右上角 Windows 风格最小化 / 最大化·还原 / 关闭按钮，不再与左上角工具栏按钮重叠，工具栏右侧控件为窗口按钮让位；v2.3.11 新增应用内更新——设置 → 软件更新 / 启动时检查更新，发现新版本在工具栏与设置页提示，确认后自动下载、校验 SHA-256 并安装重启（Windows 便携版替换 exe / 安装包静默升级 / macOS 替换 OnePass.app；发布流水线同时上传更新服务器）；v2.3.12 更新测试包（版本号升级与更新服务器上传修复）；v2.3.13 新增桌面端两步验证（TOTP）——条目卡片实时验证码与倒计时、一键复制与列表右键复制、Auto-Type `{TOTP}`、KeePass `otp` 字段兼容与云同步合并；v2.4.0 更名为 OnePass（原 WinPass）并公开源码仓库——程序 / 安装包 / 数据目录改为 OnePass，首次启动自动读取原 WinPass 配置，更新服务器地址不再入库、改为构建时注入；v2.4.1 新增外观主题——设置 → 外观可选「跟随系统 / 浅色 / 深色 / 黑金」（炭黑底 + 香槟金），切换即时生效，主题数据驱动、后续主题只需登记一份色板；v2.4.2 修复设置中外观主题等分段控件无法点击的问题（egui 作用域 id 冲突）；界面字体改用系统原生字体——Windows 10 为 Segoe UI + 微软雅黑 UI、Windows 11 为 Segoe UI Variable + 微软雅黑 UI、macOS 为 SF Pro + 苹方，不再内嵌 Inter，字号统一取整数像素更清晰；v2.4.3 Windows 构建改用 MSVC 静态 CRT（+crt-static），不再依赖系统预装的 VCRUNTIME140.dll，干净 Win10 / Win11 直接运行），详见 [`windows/README.md`](windows/README.md)。

完整功能、快捷键、序列与匹配规则说明见 [`windows/README.md`](windows/README.md)。

## macOS 端 — OnePass.app（由 `windows/` 构建）

macOS 端不再单独维护第二套客户端，直接由 `windows/` 下的 Rust 工程构建标准 `.app` bundle（见上述 macOS 构建命令，以及 [`docs/development.md`](docs/development.md) §3 与 §5）：

- 图形后端：wgpu 走 **Metal**；字体显式查找系统 **苹方 / 冬青黑体 / 华文宋体**（`*.ttc`）；「在文件夹中显示」用 `open -R`；`ENV_PROGRAMFILES_X86` 占位符返回空串
- 打包：`windows/scripts/build-macos.sh` 生成 `dist/OnePass.app` 与 `dist/OnePass.app.zip`（Info.plist、`.icns` 图标、去隔离属性、`--universal` 可出 Intel + Apple Silicon 通用包），版本号默认取 `Cargo.toml`
- 平台差异：Auto-Type、全局热键、单实例在 macOS 上为**降级实现**（能用但不完整）；macOS 不创建菜单栏图标，关闭窗口即退出、最小化到 Dock，详见 [`docs/development.md`](docs/development.md) §7「已知平台差异表」
- 最低系统：macOS 11.0+，需 Xcode Command Line Tools

## 为什么不开源后端 / 同步服务

OnePass 的客户端代码全部开源，密码库在本机保存；不开源的是后端与同步服务的实现。云同步不是使用密码管理器的前提，不启用时，KDBX 数据库和密钥只留在你的设备。开启后，客户端按公开接口与服务器通信，同步服务负责存取和版本协作，不应成为你必须先信任某个服务商才能使用密码库的门槛。这是产品原则，不是把密码相关能力藏起来：客户端代码可审阅，同步接口也公开；服务端实现则不是我们希望用户依赖或审查的产品核心。

同步服务是实现，不是标准。希望自建的开发者可以依据 [`docs/sync-api.md`](docs/sync-api.md) 或 [`docs/sync-api.openapi.yaml`](docs/sync-api.openapi.yaml) 实现兼容服务，再在客户端「设置 → 云同步」填写自己的服务器地址与访问令牌接入。这条路径是可选的开发者入口，并非日常使用要求。有关边界与设计取舍，见[详细说明](docs/why-no-backend.md)。

你的密码就是你的。不属于任何人。OnePass，由你 Pass。

## 共享文档（`docs/`）

- [`docs/development.md`](docs/development.md)：**开发指南** —— Windows（GNU / MSVC）与 macOS 环境准备、日常命令、打包分发、跨平台适配写法（cfg 与平台命令分派）、已知平台差异表、CI 说明、常见坑排查
- [`docs/sync-api.md`](docs/sync-api.md)：云同步（密钥文件 + KDBX 密码库）后端接口规范 v1 —— 12 个接口清单、请求 / 响应示例、错误码、零知识加密信封（WPKF）、版本乐观锁与原子提交、幂等、典型同步流程、对接现有后端的确认清单、MVP 验收清单
- [`docs/sync-api.openapi.yaml`](docs/sync-api.openapi.yaml)：同上的 OpenAPI 3.0 描述，可直接导入 Apifox / Swagger / Postman

## 路线图

- [x] Windows 端 OnePass 2.0（Apple HIG 界面、KDBX、Auto-Type、浏览器页面地址匹配、密钥文件）
- [x] OnePass（Rust）多端架构：同一份源码构建 Windows exe / 安装包 与 macOS `OnePass.app`（字体 / 文件定位 / .app 打包脚本 / 开发指南；Auto-Type 等为降级实现）
- [x] 云同步后端接口规范 v1（`docs/sync-api.*`）
- [x] 云同步客户端（WPKF 零知识信封、乐观锁 + 幂等、409 自动重试 / 合并后上传、冲突副本、版本历史与恢复、重命名 / 删除 / 回收站；Rust 一份代码同时服务 Windows 与 macOS，2.1 引入、2.2 完善）
- [x] macOS 端接入文件同步、密钥文件信封与同步流程（与 Windows 共用同一 Rust 实现）
- [x] 云同步后端接口规范 v1 与后端实现（`docs/sync-api.*`，接口已开发完成）
- [ ] 其他：附件 / 加密条目历史等（未开始）

## 许可与第三方

- `windows/` 第三方组件：egui / eframe（MIT / Apache-2.0）、keepass-rs（MIT）、tray-icon + muda、rfd、arboard、zeroize、image、rand、directories、serde、url、regex、base64、sha2、windows-sys，详见 [`windows/README.md`](windows/README.md)
- 纪念仓库：[jaxhu1108/MacPass](https://github.com/jaxhu1108/MacPass)（fork 自 [MacPass/MacPass](https://github.com/MacPass/MacPass)）
