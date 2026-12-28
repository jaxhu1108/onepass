#!/usr/bin/env bash
#
# OnePass —— macOS 构建与 .app bundle 打包
#
# 用法：
#   ./scripts/build-macos.sh              # 编译 release 并打包 .app（默认跑单元测试）
#   ./scripts/build-macos.sh --skip-tests # 跳过单元测试
#   ./scripts/build-macos.sh --universal  # 额外构建 universal binary（x86_64 + arm64）
#
# 前置条件：
#   1. Rust 工具链：https://rustup.rs
#   2. Xcode Command Line Tools（提供 clang / ld / SDK）：xcode-select --install
#
# 产物：
#   dist/OnePass.app                     标准 macOS 应用包（双击即可启动）
#   dist/OnePass.app.zip                 分发用压缩包
#
# 代码签名（按顺序选择）：
#   1. 环境变量 ONEPASS_SIGN_IDENTITY：CI 从 Secrets 导入的自签名证书（或其 SHA-1 指纹）；
#   2. 登录钥匙串里的自签名证书「OnePass Local Signing」（先执行 scripts/macos-local-signing.sh init）；
#   3. 以上都没有时退回 ad-hoc 签名。
#   TCC（辅助功能）按签名身份记账：ad-hoc 签名的身份是二进制 CDHash，每次重建都变，
#   更新版本后需要重新授权；用同一张自签名证书（免费，无需 Apple Developer ID）签名的
#   后续版本会被系统视为同一应用，授权直接沿用。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

APP_NAME="OnePass"
BUNDLE_ID="com.onepass.desktop"
# 版本默认取 Cargo.toml（与 Windows 安装包保持同一版本号），可用 VERSION= 覆盖
CARGO_VERSION="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
VERSION="${VERSION:-${CARGO_VERSION:-2.4.0}}"
BUILD_VERSION="${BUILD_VERSION:-$VERSION}"
DIST="$ROOT/dist"
APP="$DIST/$APP_NAME.app"

RUN_TESTS=1
UNIVERSAL=0
for arg in "$@"; do
    case "$arg" in
        --skip-tests) RUN_TESTS=0 ;;
        --universal)  UNIVERSAL=1 ;;
        -h|--help)    sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "未知参数：${arg}（用 --help 查看用法）"; exit 2 ;;
    esac
done

echo "==> 环境检查"
command -v cargo >/dev/null || { echo "未找到 cargo，请先安装 Rust：https://rustup.rs"; exit 1; }
echo "    rustc: $(rustc --version)"
echo "    cargo: $(cargo --version)"
if ! xcode-select -p >/dev/null 2>&1; then
    echo "    警告：未检测到 Xcode Command Line Tools，请执行 xcode-select --install"
fi

echo "==> 单元测试"
if [ "$RUN_TESTS" -eq 1 ]; then
    cargo test --release
else
    echo "    跳过（--skip-tests）"
fi

echo "==> 编译 release"
if [ "$UNIVERSAL" -eq 1 ]; then
    # universal binary：Intel 与 Apple Silicon 通用
    rustup target add x86_64-apple-darwin aarch64-apple-darwin 2>/dev/null || true
    cargo build --release --target x86_64-apple-darwin
    cargo build --release --target aarch64-apple-darwin
    echo "    目标：universal（x86_64 + arm64）"
else
    cargo build --release
    echo "    目标：$(rustc -vV | sed -n 's/^host: //p')"
fi

echo "==> 组装 .app bundle"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# ---- 可执行文件 ----
if [ "$UNIVERSAL" -eq 1 ]; then
    lipo -create -output "$APP/Contents/MacOS/$APP_NAME" \
        target/x86_64-apple-darwin/release/onepass \
        target/aarch64-apple-darwin/release/onepass
    chmod +x "$APP/Contents/MacOS/$APP_NAME"
else
    cp target/release/onepass "$APP/Contents/MacOS/$APP_NAME"
    chmod +x "$APP/Contents/MacOS/$APP_NAME"
fi

# ---- Info.plist ----
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>                  <string>$APP_NAME</string>
    <key>CFBundleDisplayName</key>           <string>$APP_NAME</string>
    <key>CFBundleIdentifier</key>             <string>$BUNDLE_ID</string>
    <key>CFBundleExecutable</key>             <string>$APP_NAME</string>
    <key>CFBundleIconFile</key>               <string>AppIcon</string>
    <key>CFBundlePackageType</key>            <string>APPL</string>
    <key>CFBundleShortVersionString</key>     <string>$VERSION</string>
    <key>CFBundleVersion</key>                <string>$BUILD_VERSION</string>
    <key>LSMinimumSystemVersion</key>         <string>11.0</string>
    <key>NSHighResolutionCapable</key>        <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key> <true/>
    <!-- 深色模式由应用内的 Apple HIG 主题自行控制，不跟随系统 -->
    <key>NSRequiresAquaSystemAppearance</key> <false/>
</dict>
</plist>
PLIST

# ---- 图标 ----
# macOS .app 需要 .icns：由 1024x1024 母版（assets/icon-1024.png，
# 用 `node tools/gen_icon.cjs` 生成）合成各尺寸 iconset。
ICON_SRC="$ROOT/assets/icon-1024.png"
[ -f "$ICON_SRC" ] || ICON_SRC="$ROOT/assets/icon.png"
ICONSET="$ROOT/target/AppIcon.iconset"
if [ -f "$ICON_SRC" ] && command -v iconutil >/dev/null 2>&1; then
    rm -rf "$ICONSET"
    mkdir -p "$ICONSET"
    for size in 16 32 128 256 512; do
        sips -z $size $size "$ICON_SRC" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
        d=$((size * 2))
        sips -z $d $d "$ICON_SRC" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
    done
    # 512@2x = 1024，直接用母版，避免二次缩放
    cp "$ICON_SRC" "$ICONSET/icon_512x512@2x.png"
    iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
    rm -rf "$ICONSET"
    echo "    图标：AppIcon.icns（源 ${ICON_SRC}）"
else
    echo "    图标：跳过（缺少 $ICON_SRC 或 iconutil）"
fi

# ---- 去掉隔离属性（本地构建后双击不弹「无法验证开发者」）----
xattr -cr "$APP" 2>/dev/null || true

# ---- 代码签名 ----
# macOS 的 TCC（辅助功能授权）按「代码签名身份」记账：
#   - 只用 ad-hoc（--sign -）时，身份是二进制 CDHash，每次重新构建都变 → 更新版本后
#     「系统设置里开关看着还开着，应用却提示未授权」；
#   - 用同一张证书签名时，身份是「应用标识 + 证书」，后续版本沿用授权（证书不必来自 Apple）。
# 所以优先用证书（环境变量 / 本地自签名证书），都没有才退回 ad-hoc。
LOCAL_SIGN_NAME="OnePass Local Signing"
LEGACY_SIGN_NAME="WinPass Local Signing"
SIGN_IDENTITY="${ONEPASS_SIGN_IDENTITY:-}"
if [ -z "$SIGN_IDENTITY" ] && command -v security >/dev/null 2>&1; then
    LOGIN_KC="$HOME/Library/Keychains/login.keychain-db"
    if [ -f "$LOGIN_KC" ]; then
        IDENTITIES="$(security find-identity -p codesigning "$LOGIN_KC" 2>/dev/null || true)"
        if printf '%s' "$IDENTITIES" | grep -F "\"$LOCAL_SIGN_NAME\"" >/dev/null 2>&1; then
            SIGN_IDENTITY="$LOCAL_SIGN_NAME"
        elif printf '%s' "$IDENTITIES" | grep -F "\"$LEGACY_SIGN_NAME\"" >/dev/null 2>&1; then
            SIGN_IDENTITY="$LEGACY_SIGN_NAME"
        fi
    fi
fi

if command -v codesign >/dev/null 2>&1; then
    if [ -n "$SIGN_IDENTITY" ]; then
        echo "==> 代码签名：证书签名（${SIGN_IDENTITY}）"
        codesign --force --sign "$SIGN_IDENTITY" --identifier "$BUNDLE_ID" "$APP"
    else
        echo "==> 代码签名：ad-hoc（未配置证书；每次更新版本需重新授权辅助功能）"
        codesign --force --sign - --identifier "$BUNDLE_ID" "$APP"
    fi
    # 自签名证书未设为信任根时 --verify 会报信任链错误，此时只提示不中断
    # （TCC 授权只看「标识符 + 证书」，不依赖信任链设置）
    if codesign --verify --deep --strict --verbose=2 "$APP"; then
        echo "    签名校验通过"
    else
        echo "    警告：codesign --verify 未通过（自签名证书未在本机设为信任时属预期）"
    fi
    echo "    签名信息：$(codesign -dv --verbose=2 "$APP" 2>&1 \
        | grep -E '^(Identifier|Signature|Authority)=' | tr '\n' ' ')"
else
    echo "    警告：未找到 codesign，跳过签名（辅助功能授权可能无法生效）"
fi

echo "==> 打包"
cd "$DIST"
rm -f "$APP_NAME.app.zip"
zip -qry "$APP_NAME.app.zip" "$APP_NAME.app"
cd "$ROOT"

echo
echo "完成："
ls -lh "$DIST/$APP_NAME.app.zip"
echo
echo "本地运行：  open '$APP'"
echo "安装到应用目录： cp -R '$APP' /Applications/"
