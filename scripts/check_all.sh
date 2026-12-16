#!/usr/bin/env bash
# ebpdns 门禁单入口：版本+文档、文档计数+交付残留、fmt、clippy、test、dist 新鲜度、web lint、
# 键集、安装矩阵、ULA、包权限。前一步失败不中断后续步骤。
# 用法：bash scripts/check_all.sh（可用 SKIP_TEST / RELEASE / OFFLINE / JOBS）
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

case "${1:-}" in
  -h|--help)
    sed -n '4,9p' "$0" | sed 's/^# \{0,1\}//'
    printf '\nweb/ 独立 workspace（第 7/8 步，均 env -u CARGO_TARGET_DIR）：\n'
    printf '  web fmt     cd web && cargo fmt --all --check\n'
    printf '  web clippy  cd web && cargo clippy --target wasm32-unknown-unknown --all-targets -- -D warnings\n'
    printf '\n接口键集（第 9 步）：\n'
    printf '  python3 scripts/_interface_keys.py <root>   # 文档键集 == 隔离实例实测（缺二进制时 SKIP）\n'
    printf '\n配置键集 + 干净机安装矩阵（第 10/11 步）：\n'
    printf '  python3 scripts/_config_keys.py <root>      # 模板+default_config+运行期注入 == /api/config\n'
    printf '  bash scripts/t-install-matrix.sh            # 账号回退/无 systemd/端口/GLIBC/幂等/dry-run\n'
    printf '\nstart 运行语义 + 安装器隔离 + ULA（第 12 步）：\n'
    printf '  bash scripts/t-install-running.sh           # 早期实例先停后启/keep/dry/foreign（临时前缀）\n'
    printf '  bash scripts/t-install-isolation.sh         # 前缀/unit 归属/假 systemctl\n'
    printf '  bash scripts/t-install-ula.sh               # ULA auto/external/force/prefix/uninstall（shim）\n'
    printf '\n包权限规范化（第 13 步）：\n'
    printf '  bash scripts/t-pkg-modes.sh                 # 解包后断言（无包产物时对树断言）\n'
    exit 0
    ;;
esac

CARGO_EXTRA=()
[ "${OFFLINE:-0}" = "1" ] && CARGO_EXTRA+=(--offline)
JOBS="${JOBS:-1}"
# `RELEASE` 现在对**两条**`cargo test`（第 5 步全量 + 第 6 步 dist 新鲜度）同义。
REL_ARGS=()
[ "${RELEASE:-0}" = "1" ] && REL_ARGS+=(--release)

FAILED=()
N=0
step() { N=$((N + 1)); printf '\n=== [%d] %s\n' "$N" "$*"; }
ok() { printf '  RESULT: PASS  (%s)\n' "$1"; }
bad() { printf '  RESULT: FAIL  (%s)\n' "$1"; FAILED+=("$1"); }

# ---- 1) 版本 + 文档一致门禁（七处同版本；两条文档契约各四处）----
step "版本 + 文档一致门禁（scripts/_version_consistency.py）"
if python3 scripts/_version_consistency.py "$ROOT"; then
  ok "version+doc"
else
  bad "version+doc"
fi

# ---- 2) 文档计数 + 交付链残留门禁 ----
#
# 文档计数必须等于动态实测值；交付链不得残留历史归因、版本自指、破损文本。
# 负向对照见 check_all_selftest.sh，两处模式必须同步；扫描排除两个门禁脚本自身。
step "文档计数 + 交付链残留门禁（接口键集/包内文件数 == 动态实测；无历史归因/破损文本）"
DC_OK=1
if python3 scripts/_doc_counts.py "$ROOT"; then :; else DC_OK=0; fi
RESIDUE_RE='_rebuild_equiv|REBUILD_EQUIV|PATCH-|离.{1}重建|patch[0-9]{3}|a15_|m249|AUD-[0-9]|交付报告|本版|事故|旧版|当前版本|2\.(4|5)\.[0-7]|Python[[:space:]]*v?2\.|已于[[:space:]]*移除|于[[:space:]]+移除|\<A-[0-9]+\>|\<P[0-9]+[a-z]?\>|审计[[:space:]]*[①②③④⑤]|ADVERSARIAL-[0-9]+|D-[0-9]+|\*\*2\.5\.8\*\*|2\.5\.8[A-Za-z]|已含2\.5\.8|修复项|阶段[[:space:]]*[A-D0-9]|\*\*-p[0-9]|首版|复刻|第一版|原件|对抗|前序|踩过|旧文档|旧口径|原实现|曾经|先前|237[[:space:]]*现网|237[[:space:]]*当前配置|2\.1\.29|1297|上一版|上游交付|审查|审计|历史|遗留|上一轮|本次起|\<[A-F]-[0-9]{1,3}\>|逐页|逐行复刻|逐字复刻|（能力[ 0-9]）|\*\*/[^*/]|（[[:space:]]|见 报告|（round[ 0-9]）|\([pP][0-9]+\)|\*\*本次（|#的|^#[[:space:]]+的|CONCURRENCY-SPEED-REVIEW|\*\*（[0-9]+\.[0-9]+\.[0-9]+）|（[0-9]+\.[0-9]+\.[0-9]+）：|本次核验|任务书裁决|早期文案|早期代码|早期写法|早期 W-TinyLFU|端口归属误判缺陷|生产中断|35[[:space:]]*(min|分钟)|237 实测|用户实测|根因是的|已登记为后续项|第 10/11 项|第 13 项的一部分|\*\*无冲突\*\*|策略\*\*无配置键|键\*\*未启用|（11 键）'
RESIDUE_LOG="$(mktemp)"
grep -rnE "$RESIDUE_RE" . \
    --exclude-dir=target --exclude-dir=dist --exclude-dir=dist-packages --exclude-dir=.git \
    --exclude-dir=__pycache__ --exclude-dir=node_modules \
    --exclude='check_all.sh' --exclude='check_all_selftest.sh' \
    --exclude='ebpdns' --exclude='*.tar.gz' --exclude='*.tgz' --exclude='*.zip' \
    --exclude='*.lock' --exclude='*.pem' --exclude='*.key' --exclude='*.min.js' \
    --exclude='*.wasm' --exclude='*.woff' --exclude='*.woff2' \
    --exclude='*.png' --exclude='*.jpg' --exclude='*.ico' \
    --exclude='_md5_package.txt' \
    >"$RESIDUE_LOG" 2>&1
RES_OK=1
if [ -s "$RESIDUE_LOG" ]; then RES_OK=0; cat "$RESIDUE_LOG"; fi
rm -f "$RESIDUE_LOG"
if [ "$DC_OK" = "1" ] && [ "$RES_OK" = "1" ]; then
  ok "doc-counts+delivery-residue"
else
  bad "doc-counts+delivery-residue"
fi

# ---- 2) 格式化 ----
step "cargo fmt --all --check"
if cargo fmt --all --check; then ok "fmt"; else bad "fmt"; fi

# ---- 3) clippy（--all-targets 全目标 + -D warnings；允许项与理由见 docs/CLIPPY.md）----
# 口径与 docs/CLIPPY.md §1 / web 第 9 步对齐 —— 任何 warning 都是失败。
step "cargo clippy --workspace --all-targets --offline -- -D warnings"
if cargo clippy --workspace --all-targets --offline -j "$JOBS" -- -D warnings; then
  ok "clippy"
else
  bad "clippy"
fi

# ---- 4) 全量测试 ----
if [ "${SKIP_TEST:-0}" = "1" ]; then
  step "cargo test（SKIP_TEST=1 ⇒ 跳过）"
  printf '  RESULT: SKIP\n'
else
  TEST_ARGS=(test --workspace)
  [ "${RELEASE:-0}" = "1" ] && TEST_ARGS+=(--release)
  step "cargo ${TEST_ARGS[*]} -j $JOBS --no-fail-fast ${CARGO_EXTRA[*]}"
  if cargo "${TEST_ARGS[@]}" -j "$JOBS" --no-fail-fast "${CARGO_EXTRA[@]}"; then
    ok "test"
  else
    bad "test"
  fi
fi

# CARGO_EXTRA 必须在 -- 之前；-- 之后的参数会转给测试二进制。
step "web_dist_freshness（web/dist 不早于 web/src；每个 cfg-* id 都在 wasm 里）"
if cargo test -p ebpdns-resolver --test web_dist_freshness "${REL_ARGS[@]}" -j "$JOBS" "${CARGO_EXTRA[@]}" -- --nocapture; then
  ok "web_dist_freshness"
else
  bad "web_dist_freshness"
fi

# ---- 6) web/ 独立 workspace：格式化（根 workspace exclude 掉 web，必须单列）----
step "cargo fmt --all --check（web/ 独立 workspace）"
if ( cd web && env -u CARGO_TARGET_DIR cargo fmt --all --check ); then
  ok "web-fmt"
else
  bad "web-fmt"
fi

# ---- 7) web/ 独立 workspace：wasm32 clippy（-D warnings）----
#
# `env -u CARGO_TARGET_DIR`：web/build.sh 要求 web 用默认的 `web/target`；若继承根
# workspace 的 CARGO_TARGET_DIR，产物会落进根 target 并与 wasm32 依赖序列互相污染。
step "cargo clippy --target wasm32-unknown-unknown --all-targets -- -D warnings（web/ 独立 workspace）"
if ( cd web && env -u CARGO_TARGET_DIR cargo clippy --target wasm32-unknown-unknown --all-targets -j "$JOBS" "${CARGO_EXTRA[@]}" -- -D warnings ); then
  ok "web-clippy"
else
  bad "web-clippy"
fi

# 接口键集门禁：docs/INTERFACE.md 的键集与隔离实例逐键比对。
step "接口键集门禁（scripts/_interface_keys.py：INTERFACE 键集 == 隔离实例实测）"
IK_LOG="$(mktemp)"
python3 scripts/_interface_keys.py "$ROOT" >"$IK_LOG" 2>&1
ik_rc=$?
cat "$IK_LOG"
if [ "$ik_rc" = "0" ] && grep -q '^INTERFACE_KEYS=PASS' "$IK_LOG"; then
  ok "interface-keys"
elif [ "$ik_rc" = "0" ] && grep -q '^INTERFACE_KEYS=SKIP' "$IK_LOG"; then
  printf '  RESULT: SKIP（未发现可执行二进制；构建后本项严格执行）\n'
else
  bad "interface-keys"
fi
rm -f "$IK_LOG"

# 配置键集门禁：随包模板 + default_config + 运行期注入与实测比对。
step "配置键集门禁（scripts/_config_keys.py：模板+default_config+运行期注入 == 隔离实例实测）"
CK_LOG="$(mktemp)"
python3 scripts/_config_keys.py "$ROOT" >"$CK_LOG" 2>&1
ck_rc=$?
cat "$CK_LOG"
if [ "$ck_rc" = "0" ] && grep -q '^CONFIG_KEYS=PASS' "$CK_LOG"; then
  ok "config-keys"
elif [ "$ck_rc" = "0" ] && grep -q '^CONFIG_KEYS=SKIP' "$CK_LOG"; then
  printf '  RESULT: SKIP（未发现可执行二进制；构建后本项严格执行）\n'
else
  bad "config-keys"
fi
rm -f "$CK_LOG"

# 干净机安装矩阵：临时前缀 + PATH 遮蔽，不碰真机。
step "干净机安装矩阵（scripts/t-install-matrix.sh：1–9；10 视容器能力 SKIP）"
IM_LOG="$(mktemp)"
bash scripts/t-install-matrix.sh >"$IM_LOG" 2>&1
im_rc=$?
cat "$IM_LOG"
if [ "$im_rc" = "0" ] && grep -q '^INSTALL_MATRIX=PASS' "$IM_LOG"; then
  ok "install-matrix"
elif [ "$im_rc" = "0" ] && grep -q '^INSTALL_MATRIX=SKIP' "$IM_LOG"; then
  printf '  RESULT: SKIP（需 root；当前非 root）\n'
else
  bad "install-matrix"
fi
rm -f "$IM_LOG"

# install.sh 运行语义 + 安装器隔离 + ULA + 真实 systemd 回归。
# 真实 systemd 用例 SKIP=NOTRUN ⇒ 本项 FAIL。
step "install.sh 运行语义 + 安装器隔离 + ULA 矩阵（t-install-running + t-install-isolation + t-install-ula + 真实 systemd）"
IR_LOG="$(mktemp)"
bash scripts/t-install-running.sh >"$IR_LOG" 2>&1
ir_rc=$?
bash scripts/t-install-isolation.sh >>"$IR_LOG" 2>&1
iso_rc=$?
bash scripts/t-install-ula.sh >>"$IR_LOG" 2>&1
ula_rc=$?
# 真实 systemd 的卸载语义（dummy link + 临时 unit；不碰生产 unit）。
bash scripts/t-install-ula-systemd.sh >>"$IR_LOG" 2>&1
sysd_rc=$?
cat "$IR_LOG"
ULA_OK=0
if [ "$ula_rc" = "0" ] && grep -q '^T_INSTALL_ULA=PASS' "$IR_LOG"; then ULA_OK=1; fi
ULA_SKIP=0
if [ "$ula_rc" = "3" ] && grep -q '^T_INSTALL_ULA=SKIP' "$IR_LOG"; then ULA_SKIP=1; fi
SYSD_OK=0
if [ "$sysd_rc" = "0" ] && grep -q '^T_INSTALL_ULA_SYSTEMD=PASS' "$IR_LOG"; then SYSD_OK=1; fi
SYSD_NOTRUN=0
if [ "$sysd_rc" = "3" ] && grep -q '^T_INSTALL_ULA_SYSTEMD=SKIP' "$IR_LOG"; then SYSD_NOTRUN=1; fi
if [ "$ir_rc" = "0" ] && grep -q '^T_INSTALL_RUNNING=PASS' "$IR_LOG" &&
  [ "$iso_rc" = "0" ] && grep -q '^T_INSTALL_ISOLATION=PASS' "$IR_LOG" && [ "$ULA_OK" = "1" ] &&
  [ "$SYSD_OK" = "1" ]; then
  ok "install-running+isolation+ula+ula-systemd"
elif [ "$SYSD_NOTRUN" = "1" ]; then
 # SKIP = NOTRUN，硬失败（不得用"没跑"冒充绿）。
  bad "install-running+isolation+ula+ula-systemd（真实 systemd ULA 回归 SKIP=NOTRUN）"
elif [ "$ir_rc" = "0" ] && grep -q '^T_INSTALL_RUNNING=SKIP' "$IR_LOG" &&
  [ "$iso_rc" = "0" ] && grep -q '^T_INSTALL_ISOLATION=SKIP' "$IR_LOG" && [ "$ULA_SKIP" = "1" ]; then
  printf '  RESULT: SKIP（需 root + 已构建二进制；构建后本项严格执行）\n'
  bad "install-running+isolation+ula+ula-systemd（NOTRUN）"
else
  bad "install-running+isolation+ula+ula-systemd"
fi
rm -f "$IR_LOG"

# 包权限规范化：解包后断言无 world-writable、脚本 0755、数据 0644。
step "包权限规范化（scripts/t-pkg-modes.sh：无 world-writable / *.sh+*.py 0755 / 目录 0755）"
PM_LOG="$(mktemp)"
bash scripts/t-pkg-modes.sh >"$PM_LOG" 2>&1
pm_rc=$?
cat "$PM_LOG"
if [ "$pm_rc" = "0" ] && grep -q '^T_PKG_MODES=PASS' "$PM_LOG"; then
  ok "pkg-modes"
elif [ "$pm_rc" = "3" ] && grep -q '^T_PKG_MODES=SKIP' "$PM_LOG"; then
  printf '  RESULT: SKIP（无输入）\n'
else
  bad "pkg-modes"
fi
rm -f "$PM_LOG"

# ---- 汇总 ----
printf '\n==================== SUMMARY ====================\n'
if [ "${#FAILED[@]}" -eq 0 ]; then
  printf 'CHECK_ALL=PASS（%d 项全绿）\n' "$N"
  exit 0
fi
printf 'CHECK_ALL=FAIL（%d/%d 项红）：%s\n' "${#FAILED[@]}" "$N" "${FAILED[*]}"
exit 1
