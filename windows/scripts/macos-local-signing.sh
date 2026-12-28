#!/usr/bin/env bash
#
# OnePass —— macOS 免费自签名代码签名证书（替代每年 $99 的 Apple Developer ID）
#
# 为什么需要它：
#   macOS 的 TCC（辅助功能授权）按代码签名身份记账。
#   - ad-hoc 签名：身份 = 二进制 CDHash，每次重新构建都变 → 更新版本后
#     「系统设置里开关看似还开着，应用实际未授权」；
#   - 自签名证书（本脚本生成，完全免费）：身份 = 应用标识 + 证书本身，用同一张证书
#     签名的后续版本会被系统视为同一个应用，辅助功能授权直接沿用，不用再进系统设置。
#
# 用法（在 Mac 上、仓库的 windows/ 目录下执行）：
#   ./scripts/macos-local-signing.sh init     生成证书 → 导入登录钥匙串并设为信任 → 打印 GitHub Secrets 值
#   ./scripts/macos-local-signing.sh push     用 gh CLI 把两个 Secrets 写入仓库（需先 gh auth login）
#   ./scripts/macos-local-signing.sh export   重新打印 p12 的 base64 与口令
#   ./scripts/macos-local-signing.sh status   查看本机证书状态
#
# 说明：
#   - 证书与私钥只保存在本机（$HOME/.onepass-signing 与登录钥匙串）；p12 用随机口令加密，
#     除写入你自己仓库的 Secrets 之外不会上传到任何地方；
#   - 仅个人自用有效（别人电脑上没有这张证书，无法验证信任链），但不影响 TCC 授权一致性；
#   - 下载的 .app 首次打开若仍被 Gatekeeper 拦截，照旧右键 → 打开（或 xattr -cr OnePass.app）；
#   - 证书有效期 10 年。生成一次即可，之后不要删：换了证书等于换了应用身份，需要重新授权。

set -euo pipefail

CERT_NAME="${ONEPASS_SIGN_NAME:-OnePass Local Signing}"
STATE_DIR="${ONEPASS_SIGN_DIR:-$HOME/.onepass-signing}"
KEYCHAIN="${ONEPASS_KEYCHAIN:-$HOME/Library/Keychains/login.keychain-db}"
DEFAULT_REPO="${ONEPASS_REPO:-jaxhu1108/onepass}"
CERT_DAYS="${ONEPASS_CERT_DAYS:-3650}"
P12_FILE="$STATE_DIR/identity.p12"
B64_FILE="$STATE_DIR/identity.p12.b64"
CERT_FILE="$STATE_DIR/cert.pem"
CFG_FILE="$STATE_DIR/openssl.cnf"
PW_FILE="$STATE_DIR/password"

say() { printf '%s\n' "$*"; }
die() { printf '错误：%s\n' "$*" >&2; exit 1; }

require_macos() {
    [ "$(uname -s)" = "Darwin" ] || die "本脚本需在 macOS 上运行（当前：$(uname -s)）"
}

require_tools() {
    command -v openssl >/dev/null 2>&1 || die "未找到 openssl（macOS 自带；也可 brew install openssl）"
    command -v security >/dev/null 2>&1 || die "未找到 security 命令"
    command -v codesign >/dev/null 2>&1 || die "未找到 codesign（请先执行 xcode-select --install）"
}

ensure_state() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    if [ ! -f "$PW_FILE" ]; then
        # 随机口令只含字母数字，避免任何 shell 转义问题
        local pw
        pw="$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24 || true)"
        [ -n "$pw" ] || die "无法生成随机口令"
        printf '%s' "$pw" > "$PW_FILE"
        chmod 600 "$PW_FILE"
    fi
    P12_PASSWORD="$(cat "$PW_FILE")"
}

has_identity() {
    security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null \
        | grep -F "\"$CERT_NAME\"" >/dev/null 2>&1
}

create_identity() {
    say "==> 生成自签名代码签名证书：$CERT_NAME"
    cat > "$CFG_FILE" <<EOF
[ req ]
distinguished_name = dn
x509_extensions = v3_codesign
prompt = no

[ dn ]
CN = $CERT_NAME

[ v3_codesign ]
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
basicConstraints = critical, CA:TRUE
EOF
    chmod 600 "$CFG_FILE"
    local key="$STATE_DIR/key.pem"
    openssl req -x509 -newkey rsa:2048 -sha256 -days "$CERT_DAYS" -nodes \
        -keyout "$key" -out "$CERT_FILE" -config "$CFG_FILE" >/dev/null 2>&1 \
        || die "openssl 生成证书失败"
    chmod 600 "$key" "$CERT_FILE"
    # macOS 自带的是 LibreSSL，导出的 p12 是传统算法；若 PATH 里的 openssl 是 Homebrew OpenSSL 3+，
    # 加 -legacy 才能被 security import 识别
    p12_legacy=""
    case "$(openssl version 2>/dev/null)" in
        OpenSSL\ [3-9]*) p12_legacy="-legacy" ;;
    esac
    openssl pkcs12 -export $p12_legacy -name "$CERT_NAME" \
        -inkey "$key" -in "$CERT_FILE" -out "$P12_FILE" \
        -passout "pass:$P12_PASSWORD" >/dev/null 2>&1 \
        || die "openssl 导出 p12 失败"
    chmod 600 "$P12_FILE"
    rm -f "$key" # 私钥只保留在钥匙串与有口令保护的 p12 中
    say "    已生成证书：${CERT_FILE}（有效期 $CERT_DAYS 天）"
}

import_identity() {
    say "==> 导入登录钥匙串并设为受信任的代码签名证书"
    security import "$P12_FILE" -k "$KEYCHAIN" -P "$P12_PASSWORD" \
        -A -T /usr/bin/codesign -T /usr/bin/security >/dev/null 2>&1 \
        || die "导入 p12 到登录钥匙串失败（请确认登录钥匙串已解锁）"
    # 用户级信任（不需要 sudo；系统可能弹出一次密码确认框）
    if security add-trusted-cert -r trustRoot -p codeSign -k "$KEYCHAIN" "$CERT_FILE" >/dev/null 2>&1; then
        say "    已设为受信任的代码签名根证书"
    else
        say "    提示：未能自动设置信任，可手动操作：钥匙串访问 → 证书 →「${CERT_NAME}」→ 显示简介 → 信任 → 代码签名：始终信任"
    fi
}

make_b64() {
    [ -f "$P12_FILE" ] || die "还没有生成证书，请先运行：$0 init"
    base64 < "$P12_FILE" | tr -d '\n' > "$B64_FILE"
    chmod 600 "$B64_FILE"
}

print_secret() {
    make_b64
    say ""
    say "================= GitHub Actions Secrets ================="
    say "仓库设置页：https://github.com/$DEFAULT_REPO/settings/secrets/actions"
    say ""
    say "名称：MACOS_CERT_PASSWORD"
    say "值：  $P12_PASSWORD"
    say ""
    say "名称：MACOS_CERT_P12（整行内容，单行 base64，共 $(wc -c < "$B64_FILE" | tr -d ' ') 字符）"
    say "值：  $(cat "$B64_FILE")"
    say "=========================================================="
    say "也可以直接执行：$0 push（需要已登录 gh CLI）"
}

cmd_init() {
    require_macos
    require_tools
    ensure_state
    if has_identity; then
        say "==> 登录钥匙串里已有签名身份「${CERT_NAME}」，沿用（授权身份保持不变）"
        [ -f "$P12_FILE" ] || die "钥匙串里已有「${CERT_NAME}」但 $P12_FILE 丢失：请在「钥匙串访问」里导出该身份为 p12，或删除旧身份后重新 init"
    else
        [ -f "$P12_FILE" ] || create_identity
        import_identity
    fi
    has_identity || die "导入后仍未在钥匙串里找到「${CERT_NAME}」，请检查钥匙串访问权限"
    say "==> 本机签名身份：$(security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null | grep -F "\"$CERT_NAME\"" | head -1 | sed 's/^[[:space:]]*//')"
    print_secret
    say ""
    say "后续步骤："
    say "  1) 把上面两个值写入仓库 Secrets（或执行 $0 push 自动写入）"
    say "  2) 触发 Release 流水线：新版本会用这张证书签名；在系统设置里把 OnePass 开关重新打开一次（只需这一次）"
    say "  3) 以后每个版本都用同一张证书签名，辅助功能授权自动沿用，更新后无需再进系统设置"
    say "  4) 本机构建同样生效：build-macos.sh 会自动发现登录钥匙串里的「${CERT_NAME}」"
}

cmd_push() {
    local repo="${1:-$DEFAULT_REPO}"
    command -v gh >/dev/null 2>&1 || die "未找到 gh CLI（brew install gh 后执行 gh auth login）"
    [ -f "$P12_FILE" ] || die "还没有生成证书，请先运行：$0 init"
    [ -f "$PW_FILE" ] || die "缺少口令文件 ${PW_FILE}，请重新运行：$0 init"
    P12_PASSWORD="$(cat "$PW_FILE")"
    make_b64
    gh secret set MACOS_CERT_P12 --repo "$repo" < "$B64_FILE"
    gh secret set MACOS_CERT_PASSWORD --repo "$repo" --body "$P12_PASSWORD"
    say "已写入 $repo 的 Secrets：MACOS_CERT_P12、MACOS_CERT_PASSWORD"
    say "之后触发 Release 流水线即会用证书签名（发布日志里应出现 Authority=${CERT_NAME}）"
}

cmd_export() {
    [ -f "$P12_FILE" ] || die "还没有生成证书，请先运行：$0 init"
    [ -f "$PW_FILE" ] || die "缺少口令文件 ${PW_FILE}，请重新运行：$0 init"
    P12_PASSWORD="$(cat "$PW_FILE")"
    print_secret
}

cmd_status() {
    say "==> 本机签名证书状态"
    if security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null \
        | grep -F "\"$CERT_NAME\"" >/dev/null 2>&1; then
        security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null \
            | grep -F "\"$CERT_NAME\"" | sed 's/^/    /'
        say "    本地已安装「${CERT_NAME}」"
    else
        say "    本地未安装「${CERT_NAME}」（运行 $0 init 生成）"
    fi
    if [ -f "$P12_FILE" ]; then
        say "    p12：${P12_FILE}（$(wc -c < "$P12_FILE" | tr -d ' ') 字节）"
    else
        say "    p12：未生成"
    fi
    say "    证书名称：$CERT_NAME"
}

case "${1:-init}" in
    init)   cmd_init ;;
    push)   cmd_push "${2:-$DEFAULT_REPO}" ;;
    export) cmd_export ;;
    status) cmd_status ;;
    -h|--help)
        sed -n '2,/^set -euo/p' "$0" | sed '$d'
        exit 0
        ;;
    *)
        say "未知子命令：$1"
        say "用法：$0 [init|push|export|status]"
        exit 2
        ;;
esac
