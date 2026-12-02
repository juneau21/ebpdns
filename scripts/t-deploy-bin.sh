#!/usr/bin/env bash
# =============================================================================
# ebpdns 2.5.4：部署工具故障注入回归（tools/deploy-bin.sh）
#
# 目标（对应 2.5.1-dev 的 0 字节事故）：部署预检必须**拒绝**坏产物，且拒绝时目标文件
# 一个字节都不能变；安装后健康检查失败必须**自动回滚**到备份。
#
# 所有用例都在 `--prefix` 临时目录里执行（不碰 /usr/local/bin、不碰 systemd、不碰生产），
# 因此可以在生产机上安全地跑。
#
# 用法： bash scripts/t-deploy-bin.sh [tree-root]
#   EBP_BIN=<可执行 ebpdns>  覆盖"好产物"路径（默认 <root>/target/release/ebpdns）
# 退出码：0 PASS；1 FAIL；3 SKIP（没有可用的 ebpdns 二进制）
# =============================================================================
set -uo pipefail
ROOT="$(cd "${1:-$(dirname "$0")/..}" && pwd -P)"
TOOL="${EBP_DEPLOY_TOOL:-$ROOT/tools/deploy-bin.sh}"
BIN="${EBP_BIN:-$ROOT/target/release/ebpdns}"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$*"; }
want_eq() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3（got=$1 want=$2）"; fi; }
want_re() { if printf '%s' "$1" | grep -Eq "$2"; then ok "$3"; else bad "$3（输出未匹配 $2）"; fi; }

[ -f "$TOOL" ] || { echo "T_DEPLOY_BIN=FAIL（缺 $TOOL）"; exit 1; }
[ -x "$BIN" ] || { echo "T_DEPLOY_BIN=SKIP（没有可执行 ebpdns：$BIN）"; exit 3; }
# shellcheck disable=SC2016
VER="$("$BIN" --version 2>&1 | awk '{print $2}')"
[ -n "$VER" ] || { echo "T_DEPLOY_BIN=SKIP（无法取得二进制版本）"; exit 3; }
GOOD_SHA="$(sha256sum "$BIN" | awk '{print $1}')"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/t-deploy-bin.XXXXXX")" || exit 1
cleanup() { rm -rf -- "$TMP"; }
trap cleanup EXIT
P="$TMP/prefix"
mkdir -p "$P/usr/local/bin"
CANARY="$P/usr/local/bin/ebpdns"
printf 'CANARY-OLD-BINARY-DO-NOT-TOUCH\n' >"$CANARY"
chmod 0755 "$CANARY"
CAN_SHA="$(sha256sum "$CANARY" | awk '{print $1}')"

run_tool() { # run_tool <outfile> <args...>
  local out="$1"
  shift
  "$TOOL" "$@" >"$out" 2>&1
  echo $?
}
canary_unchanged() {
  [ "$(sha256sum "$CANARY" | awk '{print $1}')" = "$CAN_SHA" ]
}

echo "=== t-deploy-bin start $(date '+%F %T') tool=$TOOL bin=$BIN version=$VER"

# ---- 坏产物：空 / 截断 / 目录 / 错误架构 / 错误版本 / 校验和不符 ----------------
: >"$TMP/empty"
head -c 8192 "$BIN" >"$TMP/truncated"
mkdir -p "$TMP/adir"
python3 - "$BIN" "$TMP/wrongarch" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[18] = 183  # e_machine = aarch64（与 x86_64 主机不符）
data[19] = 0
open(sys.argv[2], "wb").write(data)
PY

RC="$(run_tool "$TMP/o1" --artifact "$TMP/missing" --expect-version "$VER" --check-only)"
want_eq "$RC" 3 "缺文件被拒绝 rc=3"
want_re "$(cat "$TMP/o1")" 'REJECT_MISSING' "缺文件标记 REJECT_MISSING"
RC="$(run_tool "$TMP/o2" --artifact "$TMP/empty" --expect-version "$VER" --check-only)"
want_eq "$RC" 3 "空文件被拒绝 rc=3"
want_re "$(cat "$TMP/o2")" 'REJECT_EMPTY' "空文件标记 REJECT_EMPTY"
RC="$(run_tool "$TMP/o3" --artifact "$TMP/adir" --expect-version "$VER" --check-only)"
want_eq "$RC" 3 "目录被拒绝 rc=3"
want_re "$(cat "$TMP/o3")" 'REJECT_NOT_REGULAR' "目录标记 REJECT_NOT_REGULAR"
RC="$(run_tool "$TMP/o4" --artifact "$TMP/truncated" --expect-version "$VER" --min-size 0 --check-only)"
want_eq "$RC" 3 "截断的 ELF 被拒绝 rc=3"
want_re "$(cat "$TMP/o4")" '^ERROR: REJECT_' "截断文件带 REJECT_* 标记"
RC="$(run_tool "$TMP/o5" --artifact "$TMP/wrongarch" --expect-version "$VER" --check-only)"
want_eq "$RC" 3 "错误架构被拒绝 rc=3"
want_re "$(cat "$TMP/o5")" 'REJECT_ARCH' "错误架构标记 REJECT_ARCH"
RC="$(run_tool "$TMP/o6" --artifact "$BIN" --expect-version 9.9.9 --check-only)"
want_eq "$RC" 3 "错误版本（期望 9.9.9）被拒绝 rc=3"
want_re "$(cat "$TMP/o6")" 'REJECT_VERSION' "错误版本标记 REJECT_VERSION"
RC="$(run_tool "$TMP/o7" --artifact "$BIN" --expect-version "$VER" \
  --expect-sha256 0000000000000000000000000000000000000000000000000000000000000000 --check-only)"
want_eq "$RC" 3 "SHA256 不符被拒绝 rc=3"
want_re "$(cat "$TMP/o7")" 'REJECT_SHA256' "SHA256 不符标记 REJECT_SHA256"

# 所有拒绝路径都不得改目标（前缀 canary）。
for f in o1 o2 o3 o4 o5 o6 o7; do
  canary_unchanged && ok "拒绝路径未触碰目标（$f）" || bad "拒绝路径改动了目标（$f）"
done

# 好产物 check-only：通过且不写目标。
RC="$(run_tool "$TMP/o8" --artifact "$BIN" --expect-version "$VER" --expect-sha256 "$GOOD_SHA" --check-only)"
want_eq "$RC" 0 "good --check-only rc=0"
want_re "$(cat "$TMP/o8")" 'CHECK_ONLY_OK=1' "good --check-only CHECK_ONLY_OK"
canary_unchanged && ok "check-only 未触碰目标" || bad "check-only 改动了目标"

# ---- 正常安装（前缀，无 systemd）：原子安装 + 备份 ---------------------------
RC="$(run_tool "$TMP/o9" --artifact "$BIN" --expect-version "$VER" --expect-sha256 "$GOOD_SHA" \
  --prefix "$P" --backup-dir "$TMP/backup-ok")"
want_eq "$RC" 0 "前缀安装 rc=0"
want_re "$(cat "$TMP/o9")" 'INSTALL_BIN_OK=1' "前缀安装 INSTALL_BIN_OK=1"
want_eq "$(sha256sum "$CANARY" | awk '{print $1}')" "$GOOD_SHA" "安装后目标 == 源包 SHA256"
[ -f "$TMP/backup-ok/ebpdns.prev" ] && ok "安装前备份存在" || bad "安装前备份缺失"
want_eq "$(sha256sum "$TMP/backup-ok/ebpdns.prev" | awk '{print $1}')" "$CAN_SHA" "备份内容 == 旧目标"

# ---- 故障注入：安装后失败必须回滚 ------------------------------------------
printf 'CANARY-OLD-BINARY-DO-NOT-TOUCH\n' >"$CANARY"
chmod 0755 "$CANARY"
RC="$(run_tool "$TMP/o10" --artifact "$BIN" --expect-version "$VER" --prefix "$P" \
  --backup-dir "$TMP/backup-rb" --inject-failure-after-install)"
want_eq "$RC" 9 "注入安装后失败 rc=9"
want_re "$(cat "$TMP/o10")" 'ROLLBACK=1' "注入失败触发 ROLLBACK=1"
want_re "$(cat "$TMP/o10")" 'ROLLBACK_OK=1' "回滚成功 ROLLBACK_OK=1"
want_eq "$(sha256sum "$CANARY" | awk '{print $1}')" "$CAN_SHA" "回滚后目标 == 备份（旧 canary）"
[ -f "$TMP/backup-rb/ebpdns.prev" ] && ok "回滚备份存在" || bad "回滚备份缺失"

echo "=== T_DEPLOY_BIN SUMMARY PASS=$PASS FAIL=$FAIL"
if [ "$FAIL" = "0" ]; then
  echo "T_DEPLOY_BIN=PASS"
  exit 0
fi
echo "T_DEPLOY_BIN=FAIL"
exit 1
