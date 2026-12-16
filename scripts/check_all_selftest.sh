#!/usr/bin/env bash
# check_all.sh 的自测：开关与文档一致性、RELEASE 双路径、doc-counts 负向对照、
# CARGO_EXTRA 位置、OFFLINE/SKIP_TEST 组合、交付链无补丁重建残留。
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

FAILED=()
N=0
step() { N=$((N + 1)); printf '\n=== [%d] %s\n' "$N" "$*"; }
ok() { printf '  RESULT: PASS  (%s)\n' "$1"; }
bad() { printf '  RESULT: FAIL  (%s)\n' "$1"; FAILED+=("$1"); }

LOGDIR="${TMPDIR:-/tmp}/ebpdns-checkall-selftest.$$"
mkdir -p "$LOGDIR" || exit 1
cleanup() { rm -rf "$LOGDIR"; }
trap cleanup EXIT

# ---- 1) 静态判据：` -- ` 不得出现在 CARGO_EXTRA 之前 --------------------------
step "静态判据：scripts/check_all.sh 里 \` -- \` 不得先于 \${CARGO_EXTRA[@]}"
# awk 逐行判定：同一行里 ` -- ` 的下标必须**大于**`CARGO_EXTRA` 的下标
# （或该行根本没有 ` -- `）。`--test` / `--nocapture` 这类不含空格的形式不算分隔符。
BAD_ORDER="$(awk '
  /CARGO_EXTRA/ {
    p = index($0, " -- ")
    q = index($0, "CARGO_EXTRA")
    if (p > 0 && q > p) printf "  line %d: %s\n", NR, $0
  }
' scripts/check_all.sh)"
if [ -z "$BAD_ORDER" ]; then
  ok "static-order"
else
  bad "static-order"
  printf '%s\n' "$BAD_ORDER"
fi

# 同一条判据的正向形态必须在位（否则"没有坏行"可能只是"没有这一行"）。
if grep -q 'CARGO_EXTRA\[@\]}" -- ' scripts/check_all.sh; then
  ok "static-order-positive-form"
else
  bad "static-order-positive-form"
fi

# ---- 2) 负向对照：`--offline` 放在 `--` 之后必须被 cargo 拒绝 -----------------
step "负向对照：cargo ... -- --offline 必须报 Unrecognized option"
NEG_LOG="$LOGDIR/negctl.log"
if cargo test -p ebpdns-resolver --test web_dist_freshness -- --offline >"$NEG_LOG" 2>&1; then
  bad "negctl-cargo-rejects-offline-after--"
  tail -n 5 "$NEG_LOG"
elif grep -q "Unrecognized option" "$NEG_LOG"; then
  ok "negctl-cargo-rejects-offline-after--"
else
 # 非零退出但不是"参数被误当测试参数" ⇒ 判据无效（可能是编译失败），必须红。
  bad "negctl-cargo-rejects-offline-after--"
  printf '  未在输出里找到 `Unrecognized option`（负向对照失效）：\n'
  tail -n 5 "$NEG_LOG"
fi

# ---- 3) OFFLINE=1 SKIP_TEST=1（红掉的那条组合）------------------------
step "OFFLINE=1 SKIP_TEST=1 bash scripts/check_all.sh"
RUN_LOG="$LOGDIR/offline.log"
if OFFLINE=1 SKIP_TEST=1 bash scripts/check_all.sh >"$RUN_LOG" 2>&1; then
  if grep -q '^CHECK_ALL=PASS' "$RUN_LOG"; then
    ok "offline-skiptest"
  else
    bad "offline-skiptest"
    tail -n 20 "$RUN_LOG"
  fi
else
  bad "offline-skiptest"
  tail -n 40 "$RUN_LOG"
fi

# ---- 4) SKIP_TEST=1（离线关闭时的基线）---------------------------------------
step "SKIP_TEST=1 bash scripts/check_all.sh"
RUN_LOG="$LOGDIR/plain.log"
if SKIP_TEST=1 bash scripts/check_all.sh >"$RUN_LOG" 2>&1; then
  if grep -q '^CHECK_ALL=PASS' "$RUN_LOG"; then
    ok "skiptest"
  else
    bad "skiptest"
    tail -n 20 "$RUN_LOG"
  fi
else
  bad "skiptest"
  tail -n 40 "$RUN_LOG"
fi

# ---- 5) 开关清单一致性：脚本头部注释 vs docs/PACKAGING.md §6b ---------------
#
# `RELEASE=1` 只对第 5 步生效，在文档与实现之间留下了
# 一个静默缺口 —— 两处都"写了 RELEASE"，但一个指一条命令、一个指两条。
# 判据拆成两半：① 两处的**开关集合**必须相同；② 每个开关在脚本里必须有实现。
step "开关清单一致性：check_all.sh 头部 vs docs/PACKAGING.md §6b"
SW_SCAN='SKIP_TEST|RELEASE|OFFLINE|JOBS'
# 全文件匹配开关名本身（脚本里既有 SKIP_TEST=1 注释，也有 ${SKIP_TEST:-0} 实现）。
SW_SCRIPT="$(grep -oE "($SW_SCAN)" scripts/check_all.sh | sort -u | tr '\n' ' ')"
SW_DOC="$(awk '/^### 6b\./{f=1} f && /^```bash/{c=1; next} c && /^```/{exit} c' docs/PACKAGING.md \
  | grep -oE "($SW_SCAN)" | sort -u | tr '\n' ' ')"
printf '  script=%s\n  doc   =%s\n' "$SW_SCRIPT" "$SW_DOC"
if [ -n "$SW_SCRIPT" ] && [ "$SW_SCRIPT" = "$SW_DOC" ]; then
  ok "switch-list-consistency"
else
  bad "switch-list-consistency"
fi
MISSING_IMPL=""
for s in $SW_SCRIPT; do
  grep -q "\${$s:-" scripts/check_all.sh || MISSING_IMPL="$MISSING_IMPL $s"
done
if [ -z "$MISSING_IMPL" ] && [ -n "$SW_SCRIPT" ]; then
  ok "switch-implemented"
else
  bad "switch-implemented"
  printf '  以下开关在 check_all.sh 里没有实现（`${NAME:-…}`）：%s\n' "$MISSING_IMPL"
fi

# ---- 6) RELEASE 必须作用于两条 cargo test（第 5 步 + 第 6 步）-----------------
step "RELEASE 同时作用于第 5 步（全量）与第 6 步（dist 新鲜度）"
if grep -q 'web_dist_freshness "${REL_ARGS\[@\]}"' scripts/check_all.sh \
   && grep -q 'TEST_ARGS+=(--release)' scripts/check_all.sh; then
  ok "release-applies-to-both-cargo-test-steps"
else
  bad "release-applies-to-both-cargo-test-steps"
  printf '  第 6 步缺 "${REL_ARGS[@]}" 或第 5 步缺 --release ⇒ 同一开关两种语义\n'
fi

# ---- 7) 文档计数门禁的负向对照（A1；两项）----------------------
step "文档计数负向对照：_doc_counts.py --selftest（改错文件数/键数必须红，改回必须绿）"
if python3 scripts/_doc_counts.py "$ROOT" --selftest >"$LOGDIR/doccnt.log" 2>&1; then
  ok "doc-counts-negctl"
  grep -E 'DOC_COUNTS|selftest-' "$LOGDIR/doccnt.log" | sed 's/^/    /'
else
  bad "doc-counts-negctl"
  tail -n 20 "$LOGDIR/doccnt.log"
fi

# ---- 8) 交付链不得残留补丁重建门、版本自指与破损文本 ------------------------
# 覆盖整棵源码树（排除产物/依赖/证书/二进制/清单与两个门禁脚本自身的模式字面量）。
step "交付链无补丁重建残留、版本自指与破损文本"
RESIDUE_RE='_rebuild_equiv|REBUILD_EQUIV|PATCH-|离.{1}重建|patch[0-9]{3}|a15_|m249|AUD-[0-9]|交付报告|本版|事故|旧版|当前版本|2\.(4|5)\.[0-7]|Python[[:space:]]*v?2\.|已于[[:space:]]*移除|于[[:space:]]+移除|\<A-[0-9]+\>|\<P[0-9]+[a-z]?\>|审计[[:space:]]*[①②③④⑤]|ADVERSARIAL-[0-9]+|D-[0-9]+|\*\*2\.5\.8\*\*|2\.5\.8[A-Za-z]|已含2\.5\.8|修复项|阶段[[:space:]]*[A-D0-9]|\*\*-p[0-9]|首版|复刻|第一版|原件|对抗|前序|踩过|旧文档|旧口径|原实现|曾经|先前|237[[:space:]]*现网|237[[:space:]]*当前配置|2\.1\.29|1297|上一版|上游交付|审查|审计|历史|遗留|上一轮|本次起|\<[A-F]-[0-9]{1,3}\>|逐页|逐行复刻|逐字复刻|（能力[ 0-9]）|\*\*/[^*/]|（[[:space:]]|见 报告|（round[ 0-9]）|\([pP][0-9]+\)|\*\*本次（|#的|^#[[:space:]]+的|CONCURRENCY-SPEED-REVIEW|\*\*（[0-9]+\.[0-9]+\.[0-9]+）|（[0-9]+\.[0-9]+\.[0-9]+）：|本次核验|任务书裁决|早期文案|早期代码|早期写法|早期 W-TinyLFU|端口归属误判缺陷|生产中断|35[[:space:]]*(min|分钟)|237 实测|用户实测|根因是的|已登记为后续项|第 10/11 项|第 13 项的一部分|\*\*无冲突\*\*|策略\*\*无配置键|键\*\*未启用|（11 键）'
# 用 grep -r 递归（不依赖 xargs，避免环境块过大导致假绿）；以日志是否非空判定。
# 扫描也覆盖 dist-packages 里的包内文本文档；二进制/压缩包按文件名排除。
grep -rnE "$RESIDUE_RE" . \
    --exclude-dir=target --exclude-dir=dist --exclude-dir=.git \
    --exclude='check_all.sh' --exclude='check_all_selftest.sh' \
    --exclude='ebpdns' --exclude='*.tar.gz' --exclude='*.tgz' --exclude='*.zip' \
    --exclude='*.lock' --exclude='*.pem' --exclude='*.key' --exclude='*.min.js' \
    --exclude='*.wasm' --exclude='*.woff' --exclude='*.woff2' \
    --exclude='*.png' --exclude='*.jpg' --exclude='*.ico' \
    --exclude='_md5_package.txt' \
    >"$LOGDIR/rebuild.log" 2>&1
if [ -s "$LOGDIR/rebuild.log" ]; then
  bad "no-patch-rebuild-residue"
  cat "$LOGDIR/rebuild.log"
else
  ok "no-patch-rebuild-residue"
  # 负向对照：确认探测器对本轮修复过的模式敏感，避免"扫不到"被当成"没有"。
  printf '\n**2.5.8**start 修复项 1 阶段 B-1 首版 复刻 第一版 原件 对抗 前序 踩过 237 现网 旧文档 原实现 1297 上一版 审计 F-02 审查修复（round 1） **/ （ 能力 4 遗留 unit **本次（，X）** #的 CONCURRENCY-SPEED-REVIEW **（2.5.8）** （2.5.8）： 本次核验 任务书裁决 早期文案 早期代码 端口归属误判缺陷 生产中断 35 分钟 237 实测 用户实测 根因是的 已登记为后续项 第 10/11 项 第 13 项的一部分 **无冲突** 策略**无配置键 键**未启用 （11 键）\n' \
    >"$LOGDIR/negctl.txt"
  if grep -qE "$RESIDUE_RE" "$LOGDIR/negctl.txt"; then
    ok "residue-detector-negative-control"
  else
    bad "residue-detector-negative-control"
  fi
fi

# ---- 汇总 --------------------------------------------------------------------
printf '\n==================== SUMMARY ====================\n'
if [ "${#FAILED[@]}" -eq 0 ]; then
  printf 'CHECK_ALL_SELFTEST=PASS（%d 项全绿）\n' "$N"
  exit 0
fi
printf 'CHECK_ALL_SELFTEST=FAIL（%d/%d 项红）：%s\n' "${#FAILED[@]}" "$N" "${FAILED[*]}"
exit 1
