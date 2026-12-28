#!/usr/bin/env bash
#
# 在非 macOS 机器上验证 scripts/build-macos.sh 的**运行时**正确性。
#
# 背景：`bash -n` 只查语法，查不出 `set -u` 下的 unbound variable。
# 例如 `echo "（源 $ICON_SRC）"` —— 全角括号被 bash 当成变量名的一部分，
# 报 `ICON_SRC?: unbound variable`，本地语法检查却完全通过。
#
# 做法：造一批桩命令（sips / iconutil / zip / xattr / lipo / codesign / cargo ...），
#       用假 PATH 顶替真实命令，让脚本完整跑一遍。
#       真实会被执行的是：shell 逻辑、变量引用、文件路径拼接、条件分支。
#
# 用法：bash scripts/check-build-macos.sh

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/build-macos.sh"
STUB_DIR="$(mktemp -d)"
trap 'rm -rf "$STUB_DIR"' EXIT

echo "==> 造桩命令"
# cp 也要桩化：自检只验证脚本逻辑，不该依赖真实构建产物是否存在
# （CI 里这一步跑在 cargo build 之前，target/release/onepass 还不存在）
# cp 桩会为目标创建空文件，保证脚本后续的 chmod 等操作仍能正常执行。
for cmd in sips iconutil xattr lipo python3 codesign; do
    cat > "$STUB_DIR/$cmd" <<'STUB'
#!/usr/bin/env bash
# 桩命令：打印调用参数后成功退出
echo "    [stub] $(basename "$0") $*"
exit 0
STUB
    chmod +x "$STUB_DIR/$cmd"
done

cat > "$STUB_DIR/cp" <<'STUB'
#!/usr/bin/env bash
# 桩命令：打印参数，并为最后一个参数（目标）创建空文件
echo "    [stub] cp $*"
last=""
for arg in "$@"; do
    last="$arg"
done
if [ -n "$last" ]; then
    mkdir -p "$(dirname "$last")" 2>/dev/null || true
    : > "$last" 2>/dev/null || true
fi
exit 0
STUB
chmod +x "$STUB_DIR/cp"

# zip 需要真的产出文件（脚本末尾会 ls 它）
cat > "$STUB_DIR/zip" <<'STUB'
#!/usr/bin/env bash
# 用法：zip -qry <归档名> <目录>
archive=""
for arg in "$@"; do
    case "$arg" in
        -*) ;;
        *) archive="$arg"; break ;;
    esac
done
[ -n "$archive" ] && : > "$archive"
echo "    [stub] zip $* -> $archive"
exit 0
STUB
chmod +x "$STUB_DIR/zip"

# cargo 需要区分调用：build / test / --version
cat > "$STUB_DIR/cargo" <<'STUB'
#!/usr/bin/env bash
case "$1" in
    --version) echo "cargo 1.100.1 (stub)";;
    test)      echo "    [stub] cargo test --release";;
    build)     echo "    [stub] cargo build --release";;
    *)         echo "    [stub] cargo $*";;
esac
exit 0
STUB
chmod +x "$STUB_DIR/cargo"

cat > "$STUB_DIR/rustc" <<'STUB'
#!/usr/bin/env bash
if [ "$1" = "-vV" ]; then
    echo "host: x86_64-apple-darwin"
    echo "release: 1.100.1"
fi
exit 0
STUB
chmod +x "$STUB_DIR/rustc"

# rustup target add
cat > "$STUB_DIR/rustup" <<'STUB'
#!/usr/bin/env bash
echo "    [stub] rustup $*"
exit 0
STUB
chmod +x "$STUB_DIR/rustup"

# xcode-select -p 应输出路径（脚本用它做检测）
cat > "$STUB_DIR/xcode-select" <<'STUB'
#!/usr/bin/env bash
if [ "$1" = "-p" ]; then
    echo "/Library/Developer/CommandLineTools"
    exit 0
fi
exit 0
STUB
chmod +x "$STUB_DIR/xcode-select"

echo "==> 执行 build-macos.sh（桩环境）"
cd "$ROOT"
set +e
PATH="$STUB_DIR:$PATH" bash "$SCRIPT" --skip-tests > "$STUB_DIR/out.log" 2>&1
rc=$?
set -e

echo "--- 输出 ---"
sed 's/^/    /' "$STUB_DIR/out.log"

if [ $rc -ne 0 ]; then
    echo
    echo "FAIL：脚本退出码 $rc"
    exit 1
fi

echo
echo "PASS：脚本在 set -u 下完整执行通过（无 unbound variable）"
