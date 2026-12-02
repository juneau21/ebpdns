#!/usr/bin/env bash
# ============================================================================
# ebpdns **2.5.0**：ULA 安装器回归矩阵（`check_all` 第 13 项的一部分）
#
#   bash scripts/t-install-ula.sh                       # 默认用 packaging/install.sh
#   EBP_INSTALL_SRC=/path/to/install.sh bash scripts/t-install-ula.sh   # 指定另一份 install.sh
#
# 安全：不碰真机网络/systemd。全部动作发生在 mktemp 临时目录：
#   * PATH 用 `ip` / `systemctl` / `chown` / `getent` / `od` shim；
#   * `CONF_DIR` / `SERVICE_DIR` / `CONF_FILE` 全部指到临时目录；
#   * 安装器函数被 source（**2.5.0/P3-12**：install.sh 自身用 BASH_SOURCE 守卫 main，
#     测试不再用 `sed` 删末行；末行形式变化也不会误执行安装）。
#   * 需要 root 才能真实构造 root/非 root 属主矩阵；非 root ⇒ SKIP(3)。
#
# 2.4.9 信任模型（本套件的核心断言）：
#   * 旧位置 `/etc/ebpdns/ula.addr` **只做存在性提示**，内容/属主不参与任何授权（P15b/P15c/P20）；
#     2.4.4/2.4.7 的 uid/gid 判据已删除 —— root:root 0600 的旧记录也**不再迁移**（P15d）。
#   * 迁移/重建的唯一权威 = root-owned managed unit：归属标记 + root 属主 + 单链接 +
#     组/其他不可写 + **只解析 ExecStart** 的安装器形态地址 + `dev <iface>` + 地址当前在接口上
#     （P16/P21/P22/P23/P41）。
#   * 写新记录后回读校验；失败删除本轮新记录、旧文件保留、下次重试（P17）。
#   * 卸载：地址删除须 managed unit + 受管记录一致；否则保留地址 + WARN + 手工指引
#     （U9/U10/U12/P1/P7/P18/P24/P25/P26）。**2.4.9：unit 清理永不 `systemctl stop`**
#     （旧 unit 的 ExecStop 会绕过 AND 判据删地址）⇒ disable + rm + daemon-reload（P34/P35）。
#   * 不可信记录：明确伪造（符号链接/FIFO/非 root/可写位）删除；nlink>1 / 目录 / 空记录保留
#     （P18/P32/P33/P37/P38）。
#   * 缺 `/proc/self/fd`+`/dev/fd`：**任何写/删/建动作之前** fail-closed（P19/P42）。
#   * 真实 systemd 覆盖由 `scripts/t-install-ula-systemd.sh` 单独执行（dummy link + 临时 unit
#     名；绝不触碰生产 unit），`check_all` 第 13 项串联调用。
#
# 覆盖（历史 + 2.4.9）：
#   U1–U16  2.4.3～2.4.5 的 auto/external/force/prefix/uninstall/形态/隔离回归
#   P1–P14  2.4.4–2.4.6 的授权/可信性/正则/原子写/前缀残链回归
#   P15 系列 2.4.8：真实服务账号 uid/gid（989:990）矩阵 + 旧记录不参与授权
#   P16–P20 2.4.8：unit 取证 / 回读失败回滚+重试 / nlink / 无 fd 目录 WARN 次数 / 旧路径非来源
#   P21–P26 2.4.8：unit 属主/形态/地址存在性、卸载保留类记录、旧文件保留
#   P28–P33 2.4.8：非安装器形态不接管、FIFO 删除、目录保留
#   P34–P43 2.4.9：ExecStop 不触发 / 旧 unit 兼容 / FORCE 外部语义 / 目录 rmdir / 空记录重建 /
#                   plen 不一致 / ls 目录 / ExecStart-only 取证 / fd 全动作 fail-closed / dry-run 文案
#
# 退出码：0 = PASS；1 = 至少一项 FAIL；3 = SKIP。
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
INSTALL_SRC="${EBP_INSTALL_SRC:-$ROOT/packaging/install.sh}"
if [ ! -f "$INSTALL_SRC" ]; then
  echo "T_INSTALL_ULA=SKIP（缺少安装器：$INSTALL_SRC）"
  exit 3
fi
PY3="$(command -v python3 2>/dev/null || true)"
if [ -z "$PY3" ]; then
  echo "T_INSTALL_ULA=SKIP（缺少 python3：shim 需要做 IPv6 规范化）"
  exit 3
fi
REAL_OD="$(command -v od 2>/dev/null || true)"
[ -n "$REAL_OD" ] || {
  echo "T_INSTALL_ULA=SKIP（缺少 od）"
  exit 3
}
if [ "$(id -u)" != "0" ]; then
  echo "T_INSTALL_ULA=SKIP（需要 root 以构造真实 root/非 root 属主矩阵）"
  exit 3
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/ebpdns-ula-XXXXXX")" || exit 1
cleanup() { [ "${EBP_ULA_KEEP:-0}" = "1" ] || rm -rf "$TMP"; }
trap cleanup EXIT

PASS=0
FAIL=0
SKIP=0
ok() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$*"; }
skip() { SKIP=$((SKIP + 1)); printf 'SKIP  %s\n' "$*"; }
want() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3（got='$1' want='$2'）"; fi; }
has() { if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else bad "$3（输出缺少 '$2'）"; fi; }
hasnt() { if printf '%s' "$1" | grep -qF -- "$2"; then bad "$3（输出出现 '$2'）"; else ok "$3"; fi; }
exists() { if [ -e "$1" ]; then ok "$2"; else bad "$2（不存在：$1）"; fi; }
absent() { if [ -e "$1" ]; then bad "$2（仍存在：$1）"; else ok "$2"; fi; }
count_is() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3（got=$1 want=$2）"; fi; }

# ---------------------------------------------------------------------------
# shim 环境
# ---------------------------------------------------------------------------
SHIM="$TMP/shim"
REALBIN="$TMP/realbin"
mkdir -p "$SHIM" "$REALBIN"
export FAKE_IP_DB="$TMP/ip.db"
export FAKE_SYSTEMCTL_LOG="$TMP/systemctl.log"
export FAKE_SD_STATE="$TMP/sd"
export FAKE_PY3="$PY3"
export FAKE_REAL_OD="$REAL_OD"
export FAKE_REAL_CHOWN="$(command -v chown 2>/dev/null || true)"
export ULA_TEST_OD="${ULA_TEST_OD:-08 00 09 00 05}"
: >"$FAKE_IP_DB"
: >"$FAKE_SYSTEMCTL_LOG"
mkdir -p "$FAKE_SD_STATE"

for c in bash sh env cat sed grep awk tr head tail cut sort wc chmod chown mkdir rm mv cp \
  dirname basename stat ls rmdir date install readlink ln mkfifo md5sum sha256sum cmp sync mktemp id; do
  p="$(command -v "$c" 2>/dev/null || true)"
  [ -n "$p" ] && ln -sf "$p" "$REALBIN/$c"
done

cat >"$SHIM/ip" <<'EOS'
#!/usr/bin/env bash
set -u
DB="${FAKE_IP_DB:?}"
PY="${FAKE_PY3:?}"
canon() {
  "$PY" - "$1" <<'PY'
import ipaddress
import sys
try:
    i = ipaddress.ip_interface(sys.argv[1])
    print(str(i.ip) + "/" + str(i.network.prefixlen))
except Exception:
    print(sys.argv[1])
PY
}
args=("$@")
if printf '%s\n' "${args[@]}" | grep -qx route; then
  case " $* " in
    *" -4 "*) echo "default via 192.0.2.1 dev ens18 proto static metric 100" ;;
    *) echo "default via fe80::1 dev ens18 proto ra metric 1024" ;;
  esac
  exit 0
fi
iface=""
for ((i = 0; i < ${#args[@]}; i++)); do
  [ "${args[i]}" = "dev" ] && iface="${args[i + 1]:-}"
done
sub=""
for a in "${args[@]}"; do
  case "$a" in add | del | show) sub="$a"; break ;; esac
done
compact=0
for a in "${args[@]}"; do [ "$a" = "-o" ] && compact=1; done
touch "$DB"
case "$sub" in
  add | del)
    addr=""
    for ((i = 0; i < ${#args[@]}; i++)); do
      case "${args[i]}" in add | del) addr="${args[i + 1]:-}"; break ;; esac
    done
    ca="$(canon "$addr")"
    if [ "$sub" = "add" ]; then
      if grep -qxF "$iface $ca" "$DB"; then
        echo "RTNETLINK answers: File exists" >&2
        exit 2
      fi
      printf '%s %s\n' "$iface" "$ca" >>"$DB"
      exit 0
    fi
    if grep -qxF "$iface $ca" "$DB"; then
      grep -vxF "$iface $ca" "$DB" >"$DB.tmp"
      mv "$DB.tmp" "$DB"
      exit 0
    fi
    echo "RTNETLINK answers: Cannot assign requested address" >&2
    exit 2
    ;;
  show)
    while read -r f a; do
      [ -n "${f:-}" ] || continue
      [ -z "$iface" ] || [ "$f" = "$iface" ] || continue
      if [ "$compact" = "1" ]; then
        printf '2: %s    inet6 %s scope global \\       valid_lft forever preferred_lft forever\n' "$f" "$a"
      else
        printf '2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet6 %s scope global \n       valid_lft forever preferred_lft forever\n' "$f" "$a"
      fi
    done <"$DB"
    exit 0
    ;;
esac
exit 0
EOS

cat >"$SHIM/systemctl" <<'EOS'
#!/usr/bin/env bash
set -u
LOG="${FAKE_SYSTEMCTL_LOG:?}"
ST="${FAKE_SD_STATE:?}"
echo "systemctl $*" >>"$LOG"
act="${1:-}"
unit="${!#}"
case "$act" in
  daemon-reload | reset-failed) exit 0 ;;
  is-active) if [ -f "$ST/$unit.active" ]; then echo active; exit 0; else echo inactive; exit 3; fi ;;
  is-enabled) if [ -f "$ST/$unit.enabled" ]; then echo enabled; exit 0; else echo disabled; exit 1; fi ;;
  enable)
    : >"$ST/$unit.enabled"
    for a in "$@"; do [ "$a" = "--now" ] && : >"$ST/$unit.active"; done
    exit 0
    ;;
  disable)
    rm -f "$ST/$unit.enabled"
    exit 0
    ;;
  start) : >"$ST/$unit.active"; exit 0 ;;
  stop) rm -f "$ST/$unit.active"; exit 0 ;;
  restart) : >"$ST/$unit.active"; exit 0 ;;
  status | show) exit 0 ;;
esac
exit 0
EOS

cat >"$SHIM/od" <<'EOS'
#!/bin/sh
[ "${1:-}" = "-An" ] && [ "${2:-}" = "-N5" ] && {
  printf ' %s\n' "${ULA_TEST_OD:-08 00 09 00 05}"
  exit 0
}
exec "${FAKE_REAL_OD:?}" "$@"
EOS

cat >"$SHIM/chown" <<'EOS'
#!/bin/sh
# 真实 chown（root 跑测试时）让属主检查真正被测。
# FAKE_ULA_CHOWN_NOBODY=1 时把原子写临时记录（`*/.ula.*`）的 0:0 改成 65534:65534 ——
# 模拟 NFS root-squash / FUSE 下"chown 静默失效"，验证迁移回读失败必须回滚新记录。
if [ "${FAKE_ULA_CHOWN_NOBODY:-0}" = "1" ]; then
  case "${2:-}" in
    */.ula.*) [ "${1:-}" = "0:0" ] && set -- 65534:65534 "$2" ;;
  esac
fi
if [ "$(id -u)" = "0" ] && [ -n "${FAKE_REAL_CHOWN:-}" ]; then
  exec "$FAKE_REAL_CHOWN" "$@"
fi
exit 0
EOS

cat >"$SHIM/getent" <<'EOS'
#!/bin/sh
exit 2
EOS

chmod +x "$SHIM"/* "$REALBIN"/* 2>/dev/null || true
export PATH="$SHIM:$REALBIN"

# ---------------------------------------------------------------------------
# 2.5.0（P3-12）：直接 source 安装器。install.sh 末尾用 BASH_SOURCE 守卫 main，
# source 时只加载函数、绝不执行安装；不再 `sed` 删除末行（形式一变就会以 root 真跑 main）。
# shellcheck disable=SC1090
. "$INSTALL_SRC"
set +e +u
if [ "$(type -t main)" = "function" ]; then
  ok "H0 install.sh sourced without executing main (2.5.0/P3-12 BASH_SOURCE guard)"
else
  bad "H0 install.sh sourced but main() missing"
fi

# ---------------------------------------------------------------------------
# 用例环境
# ---------------------------------------------------------------------------
CASE=""
CUR=""
reset_case() {
  CUR="$1"
  CASE="$TMP/$1"
  rm -rf "$CASE"
  mkdir -p "$CASE/conf" "$CASE/systemd/multi-user.target.wants" "$CASE/state"
  : >"$FAKE_IP_DB"
  : >"$FAKE_SYSTEMCTL_LOG"
  rm -rf "$FAKE_SD_STATE"
  mkdir -p "$FAKE_SD_STATE"
  CONF_DIR="$CASE/conf"
  CONF_FILE="$CONF_DIR/config.json"
  ULA_DIR="$CASE/ula"
  ULA_FILE="$ULA_DIR/ula.addr"
  LEGACY_ULA_FILE="$CONF_DIR/ula.addr"
  STATE_DIR="$CASE/state"
  SERVICE_DIR="$CASE/systemd"
  SERVICE_PATH="$SERVICE_DIR/ebpdns.service"
  SERVICE="ebpdns.service"
  INSTALL_ROOT=""
  PFX_REAL=""
  SERVICE_FRAG=""
  EBP_ULA=auto
  EBP_ULA_FORCE=0
  EBP_ULA_SYSTEMD=1
  EBP_ULA_FORCE_SYSTEMD=1
  SYSTEMD_MODE=auto
  ULA_STAT_MODE=""
  ULA_FD_CAP=""
  ULA_FD_WARNED=0
  ULA_FD_FAIL_WARNED=0
  ULA_FD_DIRS="/proc/self/fd /dev/fd"
  ULA_FD_META=""
  ULA_UNIT_NAME="ebpdns-ula.service"
  unset EBP_ULA_UNIT_NAME 2>/dev/null || true
  unset EBP_ULA_IFACE 2>/dev/null || true
  printf '{"api":{"host":"0.0.0.0","token":"x"},"listen":{"udp6":"[::]:53","tcp6":"[::]:53"}}\n' >"$CONF_FILE"
}

prefix_case() {
  INSTALL_ROOT="$CASE/pfx"
  PFX_REAL="$INSTALL_ROOT"
  CONF_DIR="$INSTALL_ROOT/etc/ebpdns"
  CONF_FILE="$CONF_DIR/config.json"
  ULA_DIR="$INSTALL_ROOT/etc/ebpdns-ula"
  ULA_FILE="$ULA_DIR/ula.addr"
  LEGACY_ULA_FILE="$CONF_DIR/ula.addr"
  STATE_DIR="$INSTALL_ROOT/var/lib/ebpdns"
  SERVICE_DIR="$INSTALL_ROOT/etc/systemd/system"
  SERVICE_PATH="$SERVICE_DIR/ebpdns.service"
  mkdir -p "$CONF_DIR" "$SERVICE_DIR/multi-user.target.wants" "$STATE_DIR"
}

run_auto() {
  OUT="$(auto_configure_ula "$1" 2>&1)"
  RC=$?
}
run_uninstall() {
  OUT="$(uninstall_ula 2>&1)"
  RC=$?
}
unit_path() { printf '%s/ebpdns-ula.service\n' "$SERVICE_DIR"; }
rec_path() { printf '%s\n' "$ULA_FILE"; }
legacy_rec_path() { printf '%s\n' "$LEGACY_ULA_FILE"; }

# 直接种记录：新位置必须 root:root 0600（严格判据）。
seed_record() {
  mkdir -p "$ULA_DIR"
  printf '%s\n' "$1" >"$ULA_FILE"
  chmod 600 "$ULA_FILE"
  chown 0:0 "$ULA_FILE" 2>/dev/null || true
}
# 旧位置文件：任意 mode/owner（内容不参与授权，只验证"是否被读/删"）。
seed_legacy() {
  mkdir -p "$CONF_DIR"
  printf '%s\n' "$1" >"$LEGACY_ULA_FILE"
  chmod "${2:-600}" "$LEGACY_ULA_FILE"
  if [ -n "${3:-}" ]; then chown "$3" "$LEGACY_ULA_FILE" 2>/dev/null || true; fi
}
# managed unit（2.4.9 真实格式：**没有 ExecStop**；地址删除只由 uninstall 显式授权）。
mk_unit() {
  local addr="${1:?}" iface="${2:-ens18}" owner="${3:-0:0}" mode="${4:-644}" u
  u="$(unit_path)"
  cat >"$u" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip -6 addr add $addr dev $iface 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
  chmod "$mode" "$u"
  chown "$owner" "$u" 2>/dev/null || true
}

# 已部署的 2.4.8/旧版 unit（含 ExecStop）——兼容性回归专用。
mk_old_unit() {
  local addr="${1:?}" iface="${2:-ens18}" owner="${3:-0:0}" mode="${4:-644}" u
  u="$(unit_path)"
  cat >"$u" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip -6 addr add $addr dev $iface 2>/dev/null || true'
ExecStop=/bin/sh -c 'ip -6 addr del $addr dev $iface 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
  chmod "$mode" "$u"
  chown "$owner" "$u" 2>/dev/null || true
}
unit_txt() { cat "$(unit_path)" 2>/dev/null || true; }
rec_txt() { cat "$(rec_path)" 2>/dev/null || true; }
db_count() { grep -c . "$FAKE_IP_DB" 2>/dev/null || true; }
db_has() { grep -qxF "$1" "$FAKE_IP_DB" 2>/dev/null; }
db_add() { printf '%s %s\n' "$1" "$2" >>"$FAKE_IP_DB"; }

# **2.4.8**：属主矩阵用**真实**服务账号（237 实测 989:990，uid != gid）。
SVC_UID="$(id -u "$RUN_USER" 2>/dev/null || true)"
SVC_GID="$(id -g "$RUN_USER" 2>/dev/null || true)"
if [ -n "$SVC_UID" ] && [ -n "$SVC_GID" ]; then
  SVC_SPEC="$SVC_UID:$SVC_GID"
  echo "== service account: $RUN_USER uid:gid=$SVC_SPEC（真实布局）=="
  [ "$SVC_UID" = "$SVC_GID" ] && echo "== WARN: 本机服务账号 uid==gid（uid!=gid 分支由负向矩阵覆盖）=="
else
  SVC_SPEC="65534:65534"
  SVC_UID=65534
  SVC_GID=65534
  echo "== WARN: 本机无 $RUN_USER 账号 ⇒ 退回 65534:65534 =="
fi
FOREIGN_SPEC="65533:65533"
[ "$SVC_UID" = "65533" ] && FOREIGN_SPEC="65532:65532"

echo "== T_INSTALL_ULA src=$INSTALL_SRC py=$PY3 =="

# --- U0: 真命令可用 / 规范化函数 -------------------------------------------
reset_case u0
want "$(_ula_norm_addr 'fdd7:854a:0895::1/64')" "fdd7:854a:895:0:0:0:0:1/64" "U0a norm legacy leading-zero"
want "$(_ula_norm_addr 'FD08:0009:0005::1/64')" "fd08:9:5:0:0:0:0:1/64" "U0b norm uppercase+leading-zeros"
want "$(_ula_norm_addr 'fd8:9512:3456:0:0:0:0:1/64')" "fd8:9512:3456:0:0:0:0:1/64" "U0c norm expanded idempotent"

# --- U1: fresh auto -> canonical record/unit/address ----------------------
reset_case u1
CFG_MD5_BEFORE="$(md5sum "$CONF_FILE" | cut -d' ' -f1)"
run_auto 1
want "$RC" 0 "U1a auto rc"
want "$(rec_txt)" "ens18 fd08:9:5::1/64" "U1b record canonical (kernel text)"
want "$(db_count)" 1 "U1c exactly one address"
db_has "ens18 fd08:9:5::1/64" && ok "U1d kernel db canonical" || bad "U1d kernel db canonical"
grep -q '^# Managed by ebpdns install.sh' "$(unit_path)" && ok "U1e unit ownership marker" || bad "U1e unit ownership marker"
grep -qF 'addr add fd08:9:5::1/64 dev ens18' "$(unit_path)" && ok "U1f unit ExecStart canonical" || bad "U1f unit ExecStart canonical"
grep -q '^ExecStop=' "$(unit_path)" && bad "U1f-2 unit must NOT contain ExecStop" || ok "U1f-2 unit has no ExecStop (2.4.9/P2-01)"
"$SHIM/systemctl" is-enabled ebpdns-ula.service >/dev/null 2>&1 && ok "U1g unit enabled" || bad "U1g unit enabled"
grep -qF 'enable --now ebpdns-ula.service' "$FAKE_SYSTEMCTL_LOG" && ok "U1h systemctl enable --now called" || bad "U1h systemctl enable --now called"
want "$(stat -c '%a' "$(rec_path)" 2>/dev/null)" "600" "U1i ula.addr mode 0600 (root-owned)"
want "$(md5sum "$CONF_FILE" | cut -d' ' -f1)" "$CFG_MD5_BEFORE" "U1j config.json unchanged"

# --- U2: repeat install idempotent ---------------------------------------
run_auto 1
want "$RC" 0 "U2a repeat rc"
hasnt "$OUT" "外部" "U2b repeat not treated as external"
want "$(db_count)" 1 "U2c no duplicate address"
want "$(rec_txt)" "ens18 fd08:9:5::1/64" "U2d record stable"

# --- U3: 2.4.4 legacy + managed unit => migrate from UNIT (legacy kept) ---
reset_case u3
seed_legacy 'ens18 fd08:0009:0005::1/64' 0600 0:0
mk_unit 'fd08:9:5::1/64'
db_add ens18 'fd08:9:5::1/64'
run_auto 1
want "$RC" 0 "U3a legacy+unit auto rc"
hasnt "$OUT" "仅复用；不接管" "U3b recognized as managed (not treated as external)"
want "$(rec_txt)" "ens18 fd08:9:5::1/64" "U3c record from managed unit (canonical)"
exists "$(legacy_rec_path)" "U3d legacy file KEPT (2.4.8 never deletes it)"
has "$OUT" "不读取" "U3e WARN says legacy is not read"
want "$(db_count)" 1 "U3f no duplicate add"

# --- U4/U5: external fd / fc not taken over ------------------------------
for pair in "u4 fd00:1111:2222::1/64" "u5 fc00:1111:2222::5/64"; do
  set -- $pair
  name="$1"
  ext="$2"
  reset_case "$name"
  db_add ens18 "$ext"
  run_auto 1
  want "$RC" 0 "$name a rc"
  has "$OUT" "外部 ULA" "$name b external detected"
  hasnt "$OUT" "已生成并添加" "$name c no new address generated"
  absent "$(rec_path)" "$name d no record written"
  absent "$(unit_path)" "$name e no unit created"
  want "$(db_count)" 1 "$name f address table unchanged"
done

# --- U6: fresh gate / EBP_ULA_FORCE --------------------------------------
reset_case u6
run_auto 0
want "$RC" 0 "U6a non-fresh rc"
absent "$(rec_path)" "U6b non-fresh skips"
want "$(db_count)" 0 "U6c no address added"
EBP_ULA_FORCE=1
run_auto 0
want "$RC" 0 "U6d force rc"
exists "$(rec_path)" "U6e force creates record"
want "$(db_count)" 1 "U6f force adds address"

# --- U7: prefix install skips host network -------------------------------
reset_case u7
prefix_case
run_auto 1
want "$RC" 0 "U7a prefix rc"
absent "$(rec_path)" "U7b prefix no record"
absent "$(unit_path)" "U7c prefix no unit"
want "$(db_count)" 0 "U7d prefix no address"

# --- U8: uninstall managed cleans everything -----------------------------
reset_case u8
run_auto 1
ln -sfn "../ebpdns-ula.service" "$CASE/systemd/multi-user.target.wants/ebpdns-ula.service"
run_uninstall
want "$RC" 0 "U8a uninstall rc"
absent "$(unit_path)" "U8b unit removed"
absent "$(rec_path)" "U8c record removed"
want "$(db_count)" 0 "U8d address removed"
absent "$CASE/systemd/multi-user.target.wants/ebpdns-ula.service" "U8e wants symlink removed"
grep -qF 'disable ebpdns-ula.service' "$FAKE_SYSTEMCTL_LOG" && ok "U8f unit disabled" || bad "U8f unit disabled"
grep -qF 'stop ebpdns-ula.service' "$FAKE_SYSTEMCTL_LOG" && bad "U8g unit must NOT be stopped (ExecStop would delete address)" || ok "U8g no systemctl stop (2.4.9/P2-01)"

# --- U9: runtime-only (EBP_ULA_SYSTEMD=0) uninstall KEEPS address + record (2.4.8) ---
reset_case u9
EBP_ULA_SYSTEMD=0
run_auto 1
want "$RC" 0 "U9a runtime-only rc"
absent "$(unit_path)" "U9b runtime-only no unit"
exists "$(rec_path)" "U9c runtime-only record"
run_uninstall
want "$RC" 0 "U9d uninstall rc"
want "$(db_count)" 1 "U9e runtime-only address KEPT (no unit to cross-check)"
exists "$(rec_path)" "U9f record KEPT for manual cleanup"
has "$OUT" "无受信 managed unit" "U9g WARN explains missing unit"
has "$OUT" "ip -6 addr del" "U9h manual ip -6 addr del hint"

# --- U10: uninstall keeps user-written unit + record + address (2.4.8) ----
reset_case u10
seed_record 'ens18 fd08:0009:0005::1/64'
db_add ens18 'fd08:9:5::1/64'
printf '[Unit]\nDescription=my own ula unit\n' >"$(unit_path)"
FOREIGN_MD5="$(md5sum "$(unit_path)" | cut -d' ' -f1)"
run_uninstall
want "$RC" 0 "U10a uninstall rc"
want "$(md5sum "$(unit_path)" 2>/dev/null | cut -d' ' -f1)" "$FOREIGN_MD5" "U10b foreign unit preserved"
want "$(db_count)" 1 "U10c address KEPT (foreign unit is not evidence)"
exists "$(rec_path)" "U10d record kept for manual cleanup"
has "$OUT" "无受信 managed unit" "U10e WARN explains missing managed unit"

# --- U11: prefix uninstall must not touch host address/systemd -----------
reset_case u11
db_add ens18 'fd00:1111:2222::1/64'
prefix_case
seed_record 'ens18 fd00:1111:2222::1/64'
mk_unit 'fd00:1111:2222::1/64'
ln -sfn "../ebpdns-ula.service" "$SERVICE_DIR/multi-user.target.wants/ebpdns-ula.service"
run_uninstall
want "$RC" 0 "U11a prefix uninstall rc"
want "$(db_count)" 1 "U11b host address untouched"
hasnt "$(cat "$FAKE_SYSTEMCTL_LOG")" "stop ebpdns-ula" "U11c no host systemctl stop"
absent "$(unit_path)" "U11d prefix unit removed"
absent "$(rec_path)" "U11e prefix record removed"
absent "$SERVICE_DIR/multi-user.target.wants/ebpdns-ula.service" "U11f prefix wants symlink removed (no dangling)"

# --- U12: non-installer-shaped trusted record is NOT deleted / address kept ---
reset_case u12
db_add ens18 '240e:370:27a3:1ec1::1/64'
seed_record 'ens18 240e:370:27a3:1ec1::1/64'
run_uninstall
want "$RC" 0 "U12a uninstall rc"
want "$(db_count)" 1 "U12b non-ULA address NOT deleted"
has "$OUT" "非安装器形态" "U12c warn about non-installer shape"
exists "$(rec_path)" "U12d record kept for manual review (2.4.8)"

# --- U13: auto must not overwrite user-written unit ----------------------
reset_case u13
printf '[Unit]\nDescription=my own ula unit\n' >"$(unit_path)"
FOREIGN_MD5="$(md5sum "$(unit_path)" | cut -d' ' -f1)"
run_auto 1
want "$RC" 0 "U13a auto rc"
want "$(md5sum "$(unit_path)" 2>/dev/null | cut -d' ' -f1)" "$FOREIGN_MD5" "U13b foreign unit not overwritten"
exists "$(rec_path)" "U13c record written (runtime-only address)"
has "$OUT" "不覆盖" "U13d warn about foreign unit"

# --- U14: malformed record / unit-only do not crash ----------------------
reset_case u14
seed_record 'garbage-without-iface'
run_uninstall
want "$RC" 0 "U14a malformed record rc"
exists "$(rec_path)" "U14b malformed record KEPT (no uninstall-time rebuild source; 2.4.9/P3-04)"
has "$OUT" "内容为空或非法" "U14c WARN explains corrupt record"
want "$(db_count)" 0 "U14d no address touched"
mk_unit 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "U14d unit-only rc"
absent "$(unit_path)" "U14e unit-only removed"

# --- U16: root install.sh == packaging/install.sh ------------------------
if [ -f "$ROOT/install.sh" ]; then
  if cmp -s "$ROOT/install.sh" "$ROOT/packaging/install.sh"; then
    ok "U16a 源码树根 install.sh 与 packaging/install.sh 逐字节一致"
  else
    bad "U16a 源码树根 install.sh 与 packaging/install.sh 不一致"
  fi
else
  skip "U16a 无源码树根 install.sh（prod 布局）⇒ 跳过一致性"
fi

# --- P1: managed unit references A; record claims B => no deletion -------
reset_case p1
seed_record 'ens18 fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
mk_unit 'fd08:9:5::1/64'
run_uninstall
want "$RC" 0 "P1a rc"
want "$(db_count)" 1 "P1b managed-unit mismatch must not authorize deletion"
has "$OUT" "拒绝" "P1c warn mismatch"
absent "$(unit_path)" "P1d managed unit still removed"
exists "$(rec_path)" "P1e record kept (address not handled)"

# --- P2: record is group/other-writable => not trusted ------------------
reset_case p2
seed_record 'ens18 fd00:1111:2222::1/64'
chmod 0666 "$(rec_path)"
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P2a rc"
want "$(db_count)" 1 "P2b untrusted record must not authorize deletion"
has "$OUT" "不可信" "P2c warn untrusted record"
absent "$(rec_path)" "P2d forged record removed"

# --- P3: installer shape checks -----------------------------------------
if _ula_addr_is_installer_shape 'fd8:9512:3456::1/64'; then bad "P3a fd8: must not be installer shape"; else ok "P3a fd8: rejected"; fi
if _ula_addr_is_installer_shape 'fd08:0009:0005::1/64'; then ok "P3b legacy fd08: accepted"; else bad "P3b legacy fd08: rejected"; fi
if _ula_addr_is_installer_shape 'fd08:9:5::1/64'; then ok "P3c canonical accepted"; else bad "P3c canonical rejected"; fi
if _ula_addr_is_installer_shape 'fd00::1/64'; then ok "P3d compressed fd00::1/64 accepted"; else bad "P3d compressed fd00::1/64 rejected"; fi
if _ula_addr_is_installer_shape 'fd00:0:0::1/64'; then ok "P3e expanded fd00:0:0::1/64 accepted"; else bad "P3e expanded rejected"; fi
if _ula_addr_is_installer_shape '240e:370:27a1:9871::99/64'; then bad "P3f public v6 must be rejected"; else ok "P3f public v6 rejected"; fi

# --- P4: fc0::1 is not ULA => generate own ------------------------------
reset_case p4
db_add ens18 'fc0::1/64'
run_auto 1
want "$RC" 0 "P4a rc"
hasnt "$OUT" "外部 ULA" "P4b fc0: not treated as external ULA"
exists "$(rec_path)" "P4c own ULA generated"

# --- P5: ownership marker must be the first line ------------------------
reset_case p5
printf '[Unit]\n# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.\n[Service]\nExecStart=/bin/true\n' >"$(unit_path)"
FOREIGN_MD5="$(md5sum "$(unit_path)" | cut -d' ' -f1)"
seed_record 'ens18 fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P5a rc"
want "$(md5sum "$(unit_path)" 2>/dev/null | cut -d' ' -f1)" "$FOREIGN_MD5" "P5b marker on line 2 is not ownership"
has "$OUT" "保留" "P5c warn preserve foreign unit"

# --- P6: modes independent of umask ------------------------------------
reset_case p6
umask 0077
run_auto 1
umask 0022
want "$RC" 0 "P6a rc"
want "$(stat -c '%a' "$(unit_path)" 2>/dev/null)" "644" "P6b unit mode 0644 under umask 077"
want "$(stat -c '%a' "$(rec_path)" 2>/dev/null)" "600" "P6c record mode 0600 under umask 077"
want "$(stat -c '%u' "$(rec_path)" 2>/dev/null)" "0" "P6d record owner root"

# --- P7: unit/record iface mismatch => no deletion ----------------------
reset_case p7
seed_record 'eth0 fd08:9:5::1/64'
db_add eth0 'fd08:9:5::1/64'
mk_unit 'fd08:9:5::1/64' ens18
run_uninstall
want "$RC" 0 "P7a rc"
want "$(db_count)" 1 "P7b iface mismatch must not authorize deletion"
has "$OUT" "拒绝" "P7c warn iface mismatch"
exists "$(rec_path)" "P7d record kept"

# --- P10: strict trust matrix on the new path ---------------------------
reset_case p10
seed_record 'ens18 fd00:1111:2222::1/64'
for spec in "640 0:0" "644 0:0" "640 $SVC_SPEC" "600 $SVC_SPEC" "600 $FOREIGN_SPEC" "666 0:0"; do
  set -- $spec
  chmod "$1" "$(rec_path)"
  chown "$2" "$(rec_path)" 2>/dev/null || true
  if _ula_record_read_trusted "$(rec_path)" >/dev/null 2>&1; then bad "P10 root-only 0600 判据（mode=$1 owner=$2 必须不可信）"; else ok "P10 mode=$1 owner=$2 untrusted"; fi
done
chmod 600 "$(rec_path)"; chown 0:0 "$(rec_path)" 2>/dev/null || true
if _ula_record_read_trusted "$(rec_path)" >/dev/null 2>&1; then ok "P10b root:root 0600 trusted"; else bad "P10b root:root 0600 trusted"; fi

# --- P11: no stat/ls in PATH => fail closed -----------------------------
reset_case p11
seed_record 'ens18 fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
NOSTAT="$TMP/nostat"
mkdir -p "$NOSTAT"
(
  PATH="$NOSTAT"
  export PATH
  ULA_STAT_MODE=""
  ula_record_dir_prepare 2>"$TMP/p11.err" || true
)
grep -q '缺少 stat/ls' "$TMP/p11.err" && ok "P11 缺 stat 时 fail-closed WARN" || bad "P11 缺 stat 时 fail-closed WARN"
( PATH="$TMP/nostat"; ULA_STAT_MODE=""; run_uninstall ) >/dev/null 2>&1 || true
want "$(db_count)" 1 "P11b 缺 stat 时不得删除地址"
exists "$(rec_path)" "P11c 缺 stat 时保留记录"

# --- P12: prefix uninstall removes *.wants symlink ----------------------
reset_case p12
prefix_case
mkdir -p "$SERVICE_DIR/multi-user.target.wants"
mk_unit 'fd00:1111:2222::1/64'
ln -sfn "../ebpdns-ula.service" "$SERVICE_DIR/multi-user.target.wants/ebpdns-ula.service"
seed_record 'ens18 fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P12a prefix rc"
absent "$SERVICE_DIR/multi-user.target.wants/ebpdns-ula.service" "P12b prefix wants removed"

# --- P13: atomic record write replaces a symlink, never follows it ------
reset_case p13
mkdir -p "$ULA_DIR"
DECOY="$TMP/p13-decoy"; printf 'DECOY-UNCHANGED\n' >"$DECOY"
ln -s "$DECOY" "$(rec_path)"
ula_record_write 'ens18 fd00:1111:2222::1/64' >/dev/null 2>&1
want "$?" 0 "P13a write over symlink rc"
want "$([ -L "$(rec_path)" ] && echo link || echo file)" "file" "P13b final path is a regular file"
want "$(cat "$DECOY")" "DECOY-UNCHANGED" "P13c decoy target untouched"
want "$(stat -c '%a' "$(rec_path)")" "600" "P13d mode 0600"
ls "$ULA_DIR"/.ula.* >/dev/null 2>&1 && bad "P13e no predictable temp files" || ok "P13e no predictable temp files"

# --- P14: installer shape accepts kernel's compressed form --------------
if _ula_addr_is_installer_shape 'fd00::1/64'; then ok "P14a fd00::1/64 accepted (compressed)"; else bad "P14a fd00::1/64 accepted"; fi
if _ula_addr_is_installer_shape 'fd00::2/64'; then bad "P14b fd00::2/64 rejected"; else ok "P14b fd00::2/64 rejected"; fi

# --- P15: 2.4.8 real-uid/gid matrix (service-owned records are NOT trusted) ---
reset_case p15
seed_record 'ens18 fd00:1111:2222::1/64'
chown "$SVC_SPEC" "$(rec_path)" 2>/dev/null || true
if _ula_record_read_trusted "$(rec_path)" >/dev/null 2>&1; then
  bad "P15a 真实服务账号 $SVC_SPEC 属主记录必须不可信"
else
  ok "P15a 真实服务账号 $SVC_SPEC 属主记录不可信"
fi
chown 0:0 "$(rec_path)" 2>/dev/null || true
if _ula_record_read_trusted "$(rec_path)" >/dev/null 2>&1; then ok "P15b root:root 0600 可信"; else bad "P15b root:root 0600 可信"; fi

# --- P15b: legacy CONTENT is ignored: unit wins, legacy file kept --------
reset_case p15b
seed_legacy 'ens18 fd00:1111:2222::99/64' 0640 "$SVC_SPEC"
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 0 "P15b-1 migration succeeds from managed unit"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P15b-2 record comes from unit (not legacy)"
hasnt "$out" "::99" "P15b-3 legacy content never used/echoed"
exists "$(legacy_rec_path)" "P15b-4 legacy file kept"
has "$out" "不读取" "P15b-5 WARN says legacy is not read"

# --- P15c: legacy-only (no unit) => no migration, WARN + retry hint ------
reset_case p15c
seed_legacy 'ens18 fd00:1111:2222::1/64' 0640 "$SVC_SPEC"
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 1 "P15c-1 legacy-only does not migrate"
absent "$(rec_path)" "P15c-2 no record written"
exists "$(legacy_rec_path)" "P15c-3 legacy file kept"
has "$out" "不读取" "P15c-4 WARN says legacy is not read"
has "$out" "EBP_ULA_FORCE=1" "P15c-5 WARN gives regeneration hint"

# --- P15d: even root:root 0600 legacy is NOT authoritative (2.4.7 behavior removed) ---
reset_case p15d
seed_legacy 'ens18 fd00:1111:2222::1/64' 0600 0:0
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 1 "P15d-1 root-owned legacy no longer migrates"
absent "$(rec_path)" "P15d-2 no record"
exists "$(legacy_rec_path)" "P15d-3 legacy kept"

# --- P16: untrusted legacy + managed unit => adopt from unit -----------
reset_case p16
seed_legacy 'ens18 fd00:1111:2222::1/64' 0666 0:0
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
ula_migrate_legacy_record >/dev/null 2>&1
want "$?" 0 "P16a adopt from managed unit"
want "$(_ula_record_read_trusted "$(rec_path)")" "ens18 fd00:1111:2222::1/64" "P16b rebuilt root:root 0600"
exists "$(legacy_rec_path)" "P16c untrusted legacy kept (never deleted)"

# --- P17: read-back failure => rollback new record, keep old, retry OK --
reset_case p17
seed_legacy 'ens18 fd00:1111:2222::1/64' 0640 "$SVC_SPEC"
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
export FAKE_ULA_CHOWN_NOBODY=1
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
unset FAKE_ULA_CHOWN_NOBODY
want "$rc" 1 "P17a 回读校验失败 ⇒ 迁移失败"
absent "$(rec_path)" "P17b 本轮新记录已回滚（不留半成品）"
exists "$(legacy_rec_path)" "P17c 旧文件保留"
has "$out" "回读校验失败" "P17d WARN 明确指出回读校验失败"
out2="$(ula_migrate_legacy_record 2>&1)"; rc2=$?
want "$rc2" 0 "P17e 下一次安装重试成功"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P17f retry record content"
exists "$(legacy_rec_path)" "P17g 旧文件仍保留"

# --- P18: nlink=2 (root hard-link backup) => kept, no address deletion --
reset_case p18
seed_record 'ens18 fd00:1111:2222::1/64'
ln "$(rec_path)" "$ULA_DIR/ula.addr.bak"
db_add ens18 'fd00:1111:2222::1/64'
out="$(ula_managed_record_line 2>&1)"; rc=$?
want "$rc" 1 "P18a nlink=2 记录不被信任"
exists "$(rec_path)" "P18b 主记录保留（不自动删除）"
exists "$ULA_DIR/ula.addr.bak" "P18c 硬链接备份保留"
has "$out" "保留文件" "P18d WARN 说明保留文件"
EBP_ULA_SYSTEMD=0
run_auto 1
want "$RC" 0 "P18e auto rc"
want "$(db_count)" 1 "P18f auto 不因 nlink>1 删除地址"
exists "$(rec_path)" "P18g auto 后记录仍在"

# --- P18b: nlink=2 record + managed unit => NOT overwritten (P2-02 retry rule) ---
reset_case p18b
seed_record 'ens18 fd00:1111:2222::1/64'
ln "$(rec_path)" "$ULA_DIR/ula.addr.bak"
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
out="$(ula_managed_record_line 2>&1)"; rc=$?
want "$rc" 1 "P18b-1 kept record is not replaced by unit evidence"
exists "$(rec_path)" "P18b-2 record kept"
exists "$ULA_DIR/ula.addr.bak" "P18b-3 backup kept"
want "$(cat "$ULA_DIR/ula.addr.bak")" "ens18 fd00:1111:2222::1/64" "P18b-4 content unchanged"

# --- P19: missing fd dirs => WARN exactly once + fail-closed -----------
reset_case p19
seed_record 'ens18 fd00:1111:2222::1/64'
ULA_FD_DIRS="/nonexistent-fd-a /nonexistent-fd-b"
ULA_FD_CAP=""
ULA_FD_WARNED=0
out="$(_ula_fd_probe 2>&1)"
for _ in 1 2 3; do
  out="$out$(_ula_record_read_trusted "$(rec_path)" 2>&1)" || true
done
count_is "$(printf '%s' "$out" | grep -c '缺少 /proc/self/fd')" 1 "P19a 缺 fd 目录时 WARN 只出现一次"
if _ula_record_read_trusted "$(rec_path)" >/dev/null 2>&1; then bad "P19b 缺 fd 目录 ⇒ fail-closed"; else ok "P19b 缺 fd 目录 ⇒ fail-closed"; fi
ULA_FD_DIRS="/proc/self/fd /dev/fd"
ULA_FD_CAP=""
ULA_FD_WARNED=0

# --- P20: legacy path is NOT a runtime source --------------------------
reset_case p20
seed_legacy 'ens18 fd00:1111:2222::1/64' 0640 "$SVC_SPEC"
rm -rf "$ULA_DIR"; : >"$ULA_DIR"   # 记录目录不可用
out="$(ula_managed_record_line 2>/dev/null)"; rc=$?
err="$(ula_managed_record_line 2>&1 >/dev/null)"
want "$rc" 1 "P20a 迁移受阻 ⇒ 无运行期来源"
want "$out" "" "P20b 不返回旧记录内容（stdout 为空）"
has "$err" "不读取" "P20c WARN（stderr）说明旧路径不参与"
exists "$(legacy_rec_path)" "P20d 旧记录保留"
rm -rf "$ULA_DIR"

# --- P20b: unit evidence exists but record dir is unusable => no write --
reset_case p20b
seed_legacy 'ens18 fd00:1111:2222::1/64' 0640 "$SVC_SPEC"
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
rm -rf "$ULA_DIR"; : >"$ULA_DIR"
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 1 "P20b-1 记录目录不可用 ⇒ 不迁移"
has "$out" "记录目录不可用" "P20b-2 WARN 明示记录目录不可用"
absent "$(rec_path)" "P20b-3 未写记录"
exists "$(legacy_rec_path)" "P20b-4 旧文件保留"
rm -rf "$ULA_DIR"

# --- P21: marker but non-root-owned unit => untrusted, no migration ----
reset_case p21
mk_unit 'fd00:1111:2222::1/64' ens18 "$SVC_SPEC"
db_add ens18 'fd00:1111:2222::1/64'
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 1 "P21a 非 root 属主 unit 不迁移"
absent "$(rec_path)" "P21b 未写记录"
has "$out" "带归属标记但不可信" "P21c WARN 明示 unit 不可信"
exists "$(unit_path)" "P21d unit 保留"

# --- P21b: nlink=2 unit => untrusted --------------------------------
reset_case p21b
mk_unit 'fd00:1111:2222::1/64'
ln "$(unit_path)" "$SERVICE_DIR/ebpdns-ula.service.bak"
db_add ens18 'fd00:1111:2222::1/64'
if _ula_unit_trusted "$(unit_path)"; then bad "P21b-1 nlink=2 unit 必须不可信"; else ok "P21b-1 nlink=2 unit 不可信"; fi

# --- P22: unit address not currently on iface => no migration ---------
reset_case p22
mk_unit 'fd00:1111:2222::1/64'
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 1 "P22a 地址不在接口上 ⇒ 不迁移"
absent "$(rec_path)" "P22b 未写记录"
has "$out" "无法作为迁移证据" "P22c WARN 明示证据不足"

# --- P23: unit non-installer shape (public v6) => no migration --------
reset_case p23
mk_unit '240e:370:27a1:9871::99/64'
db_add ens18 '240e:370:27a1:9871::99/64'
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 1 "P23a 非安装器形态 unit 不迁移"
absent "$(rec_path)" "P23b 未写记录"
has "$out" "无法作为迁移证据" "P23c WARN 明示证据不足"

# --- P24: trusted record, no managed unit => keep address + record ----
reset_case p24
seed_record 'ens18 fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P24a rc"
want "$(db_count)" 1 "P24b address kept (no managed unit)"
exists "$(rec_path)" "P24c record kept"
has "$OUT" "ip -6 addr del" "P24d manual hint"

# --- P24b: managed unit but no record => unit removed, address kept, manual hint ---
reset_case p24b
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P24b-1 rc"
want "$(db_count)" 1 "P24b-2 address kept (no record to cross-check)"
absent "$(unit_path)" "P24b-3 managed unit removed"
has "$OUT" "未删除任何地址" "P24b-4 WARN says no address deleted"
has "$OUT" "ip -6 addr del" "P24b-5 manual hint"

# --- P25: nlink=2 + managed unit => unit removed, address+file kept ----
reset_case p25
seed_record 'ens18 fd00:1111:2222::1/64'
ln "$(rec_path)" "$ULA_DIR/ula.addr.bak"
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P25a rc"
want "$(db_count)" 1 "P25b address kept (untrusted record)"
exists "$(rec_path)" "P25c record kept"
exists "$ULA_DIR/ula.addr.bak" "P25d backup kept"
absent "$(unit_path)" "P25e managed unit removed (no unit residue)"
has "$OUT" "ip -6 addr del" "P25f manual address hint"

# --- P25b: nlink=2 managed unit => unit still removed (no unit residue), address kept ---
reset_case p25b
seed_record 'ens18 fd00:1111:2222::1/64'
mk_unit 'fd00:1111:2222::1/64'
ln "$(unit_path)" "$SERVICE_DIR/ebpdns-ula.service.bak"
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P25b-1 rc"
want "$(db_count)" 1 "P25b-2 address kept (unit fails strict evidence)"
absent "$(unit_path)" "P25b-3 unit removed (no residue)"
exists "$SERVICE_DIR/ebpdns-ula.service.bak" "P25b-4 hard-link backup kept"
has "$OUT" "ip -6 addr del" "P25b-5 manual hint"

# --- P26: legacy file is NEVER deleted by uninstall -------------------
reset_case p26
seed_legacy 'ens18 fd00:1111:2222::9/64' 0666 0:0
run_uninstall
want "$RC" 0 "P26a rc"
exists "$(legacy_rec_path)" "P26b legacy file kept (P2-04)"
has "$OUT" "原文件保留" "P26c WARN says file is kept"

# --- P28: auto must not take over a non-installer (public) record ------
reset_case p28
seed_record 'ens18 240e:370:27a1:9871::99/64'
db_add ens18 '240e:370:27a1:9871::99/64'
run_auto 1
want "$RC" 0 "P28a rc"
has "$OUT" "非安装器形态" "P28b warn non-installer shape"
hasnt "$(unit_txt)" "240e" "P28c unit never references public v6"
hasnt "$(rec_txt)" "240e" "P28d record replaced by own ULA"
db_has "ens18 240e:370:27a1:9871::99/64" && ok "P28e public address untouched" || bad "P28e public address untouched"

# --- P32: directory at record path => kept, WARN (P3-03) --------------
reset_case p32
mkdir -p "$ULA_DIR/ula.addr"
out="$(uninstall_ula 2>&1)"; rc=$?
want "$rc" 0 "P32a rc"
exists "$ULA_DIR/ula.addr" "P32b directory kept (never rm -rf)"
has "$out" "保留" "P32c WARN says kept"

# --- P33: FIFO at record path => clearly forged => deleted ------------
reset_case p33
mkdir -p "$ULA_DIR"
mkfifo "$ULA_DIR/ula.addr" 2>/dev/null || true
if [ -p "$ULA_DIR/ula.addr" ]; then
  if _ula_record_disposable "$ULA_DIR/ula.addr"; then ok "P33a FIFO disposable"; else bad "P33a FIFO disposable"; fi
  out="$(uninstall_ula 2>&1)"; rc=$?
  want "$rc" 0 "P33b rc"
  absent "$ULA_DIR/ula.addr" "P33c FIFO removed"
else
  skip "P33 无法创建 FIFO（本机不支持 mkfifo）"
fi

# --- P34: 2.4.8 旧 unit（含 ExecStop）+ 无记录 => 保留地址，且**不 stop** -------------
reset_case p34
mk_old_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P34a rc"
want "$(db_count)" 1 "P34b old ExecStop unit: address kept (no record authorization)"
absent "$(unit_path)" "P34c old unit removed"
has "$OUT" "未执行 systemctl stop" "P34d WARN says stop/ExecStop was not run"
grep -qF 'disable ebpdns-ula.service' "$FAKE_SYSTEMCTL_LOG" && ok "P34e unit disabled" || bad "P34e unit disabled"
grep -qF 'stop ebpdns-ula.service' "$FAKE_SYSTEMCTL_LOG" && bad "P34f must not call stop (ExecStop)" || ok "P34f no systemctl stop"

# --- P35: 旧 unit + 受管记录一致 => 显式删地址（仍不 stop） --------------------------
reset_case p35
seed_record 'ens18 fd00:1111:2222::1/64'
mk_old_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P35a rc"
want "$(db_count)" 0 "P35b managed path deletes address explicitly"
absent "$(rec_path)" "P35c record removed"
absent "$(unit_path)" "P35d unit removed"
grep -qF 'stop ebpdns-ula.service' "$FAKE_SYSTEMCTL_LOG" && bad "P35e must not call stop" || ok "P35e no systemctl stop"

# --- P36: FORCE 不接管接口上已有外部 ULA（P3-02） ---------------------------------
reset_case p36
db_add ens18 'fd00:1111:2222::1/64'
EBP_ULA_FORCE=1
run_auto 0
want "$RC" 0 "P36a force rc"
has "$OUT" "已有外部 ULA" "P36b external detected"
has "$OUT" "不会自动接管" "P36c FORCE does not take over external"
hasnt "$OUT" "已生成并添加" "P36d no new address"
absent "$(rec_path)" "P36e no record"
absent "$(unit_path)" "P36f no unit"
want "$(db_count)" 1 "P36g address table unchanged"

# --- P37: 记录路径是目录 => WARN 用 rmdir（P3-03） --------------------------------
reset_case p37
mkdir -p "$ULA_DIR/ula.addr"
out="$(uninstall_ula 2>&1)"; rc=$?
want "$rc" 0 "P37a rc"
exists "$ULA_DIR/ula.addr" "P37b directory kept"
has "$out" "rmdir" "P37c WARN gives rmdir (not rm -f)"
hasnt "$out" "rm -f $ULA_DIR/ula.addr" "P37d no invalid rm -f hint for directory"

# --- P38: 空/首行空可信记录 => 安装期重建；卸载期保留（P3-04） ----------------------
reset_case p38
mkdir -p "$ULA_DIR"
printf '\n' >"$(rec_path)"
chmod 600 "$(rec_path)"
chown 0:0 "$(rec_path)" 2>/dev/null || true
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 0 "P38a empty record rebuilt from unit"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P38b record content rebuilt"
has "$out" "内容为空或非法" "P38c WARN says corrupt/empty"
# 卸载：损坏记录无重建来源时**保留**，不据此删地址
reset_case p38b
mkdir -p "$ULA_DIR"
printf '\n' >"$(rec_path)"
chmod 600 "$(rec_path)"
chown 0:0 "$(rec_path)" 2>/dev/null || true
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P38d rc"
exists "$(rec_path)" "P38e empty record KEPT (no evidence loss)"
want "$(db_count)" 1 "P38f address kept (record not trusted for deletion)"
has "$OUT" "未删除任何地址" "P38g WARN no address deleted"

# --- P39: 记录/unit 与内核仅前缀长度不同 => 视为同一地址并按内核文本删除（2.5.0/P3-02） ---
reset_case p39
seed_record 'ens18 fd00:1111:2222::1/64'
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/48'
run_uninstall
want "$RC" 0 "P39a rc"
want "$(db_count)" 0 "P39b /48 address deleted as the same address"
absent "$(rec_path)" "P39c record removed after explicit deletion"
has "$OUT" "前缀长度" "P39d WARN explains plen mismatch"
has "$OUT" "视为同一地址" "P39e WARN says same address / not external"
absent "$(unit_path)" "P39f unit removed"

# --- P40: ls 兜底可校验目录（P3-06） ---------------------------------------------
reset_case p40
mkdir -p "$ULA_DIR"
chmod 700 "$ULA_DIR"
chown 0:0 "$ULA_DIR" 2>/dev/null || true
ULA_STAT_MODE="ls"
out="$(_ula_meta_path "$ULA_DIR" 2>&1)"; rc=$?
want "$rc" 0 "P40a ls parses directory metadata"
want "${out##* }" "0:$(stat -c '%i' "$ULA_DIR")" "P40b inode parsed"
case "$out" in "0 0 700 2 "*) ok "P40c dir mode 700 parsed (type d accepted)" ;; *) bad "P40c dir mode 700 parsed (got='$out')" ;; esac
( ula_record_dir_prepare 2>/dev/null ); want "$?" 0 "P40d record dir prepare passes under ls mode"
ULA_STAT_MODE=""

# --- P41: unit 取证只认 ExecStart（注释/ExecStop 不可伪造，P3-07） ------------------
reset_case p41
cat >"$(unit_path)" <<'EOS'
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address
# see add fd00:1111:2222::99/64 dev ens18
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStop=/bin/sh -c 'ip -6 addr add fd00:1111:2222::77/64 dev ens18'
ExecStart=/bin/sh -c 'ip -6 addr add fd08:9:5::1/64 dev ens18 2>/dev/null || true'
EOS
chmod 644 "$(unit_path)"
chown 0:0 "$(unit_path)" 2>/dev/null || true
db_add ens18 'fd08:9:5::1/64'
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 0 "P41a migrate from ExecStart only"
want "$(rec_txt)" "ens18 fd08:9:5::1/64" "P41b record uses ExecStart address"
hasnt "$(rec_txt)" "::99" "P41c comment address never used"
hasnt "$(rec_txt)" "::77" "P41d ExecStop address never used"
# 多条不同 ExecStart => fail-closed（不迁移）
reset_case p41b
cat >"$(unit_path)" <<'EOS'
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
[Service]
ExecStart=/bin/sh -c 'ip -6 addr add fd08:9:5::1/64 dev ens18'
ExecStart=/bin/sh -c 'ip -6 addr add fd08:9:6::1/64 dev ens18'
EOS
chmod 644 "$(unit_path)"
chown 0:0 "$(unit_path)" 2>/dev/null || true
db_add ens18 'fd08:9:5::1/64'
db_add ens18 'fd08:9:6::1/64'
if _ula_unit_record >/dev/null 2>&1; then bad "P41e ambiguous ExecStart must fail-closed"; else ok "P41e ambiguous ExecStart fails closed"; fi

# --- P42: 缺 fd => 加地址/写记录/建 unit/卸载全部 fail-closed（P3-01） --------------
reset_case p42
seed_record 'ens18 fd00:1111:2222::1/64'
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
UNIT_MD5="$(md5sum "$(unit_path)" | cut -d' ' -f1)"
ULA_FD_DIRS="/nonexistent-fd-a /nonexistent-fd-b"
ULA_FD_CAP=""
ULA_FD_WARNED=0
ULA_FD_FAIL_WARNED=0
run_auto 1
want "$RC" 0 "P42a auto rc (fail-closed, no crash)"
FD_OUT="$OUT"
want "$(db_count)" 1 "P42b no address added"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P42c record untouched"
want "$(md5sum "$(unit_path)" | cut -d' ' -f1)" "$UNIT_MD5" "P42d unit untouched"
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
FD_OUT="$FD_OUT$out"
want "$rc" 1 "P42e migrate fail-closed"
has "$out" "跳过 ULA 管理" "P42f WARN says fail-closed"
run_uninstall
FD_OUT="$FD_OUT$OUT"
want "$RC" 0 "P42g uninstall rc"
want "$(db_count)" 1 "P42h uninstall keeps address"
exists "$(rec_path)" "P42i uninstall keeps record"
exists "$(unit_path)" "P42j uninstall keeps unit (cannot verify record)"
# 直接调用同一 shell 的入口（命令替换会开子 shell，父 shell 标志不跨子 shell）：3 次只 1 条。
ULA_FD_CAP=""
ULA_FD_WARNED=0
ULA_FD_FAIL_WARNED=0
{ _ula_fd_require; _ula_fd_require; _ula_fd_require; } >"$TMP/p42k.out" 2>&1
count_is "$(grep -c 'fd 能力缺失' "$TMP/p42k.out")" 1 "P42l fail-closed WARN once across 3 direct calls"
ULA_FD_DIRS="/proc/self/fd /dev/fd"
ULA_FD_CAP=""
ULA_FD_WARNED=0
ULA_FD_FAIL_WARNED=0

# --- P43: dry-run 文案与实现一致（P3-08） ----------------------------------------
reset_case p43
out="$(print_uninstall_plan 2>&1)"; rc=$?
want "$rc" 0 "P43a dry-run plan rc"
has "$out" "nlink>1" "P43b plan states nlink>1 root backup is unlinked"
hasnt "$out" "单链接）与" "P43c plan no longer requires single link for unit cleanup"
hasnt "$out" "stop ebpdns-ula" "P43d plan does not claim stop"

# --- P44: 非法 unit 名（测试缝）在任何写动作之前 fail-closed -------------------------
reset_case p44
ULA_UNIT_NAME="bad/name.service"
out="$(auto_configure_ula 1 2>&1)"; rc=$?
want "$rc" 0 "P44a invalid unit name rc (fail-closed, no crash)"
has "$out" "unit 名非法" "P44b WARN explains invalid unit name"
absent "$(rec_path)" "P44c no record written"
absent "$(unit_path)" "P44d no unit written"
want "$(db_count)" 0 "P44e no address added"
# 2.5.0（P3-04）：拒绝主服务 unit 名 / 已存在的系统 unit（含只在 /usr/lib 的 ssh.service）
ULA_UNIT_NAME="ebpdns.service"
if _ula_unit_name >/dev/null 2>&1; then bad "P44f ebpdns.service must be rejected"; else ok "P44f ebpdns.service rejected"; fi
: >"$SERVICE_DIR/ssh.service"
ULA_UNIT_NAME="ssh.service"
if _ula_unit_name >/dev/null 2>&1; then bad "P44g system unit ssh.service must be rejected"; else ok "P44g ssh.service rejected"; fi
rm -f "$SERVICE_DIR/ssh.service"
ULA_UNIT_NAME="ebpdns-ula.service"

# --- P45: 多行/尾随垃圾记录不再算就绪（2.5.0/P3-03） --------------------------------
reset_case p45
seed_record $'ens18 fd00:1111:2222::1/64\n# junk line'
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
if _ula_record_ready >/dev/null 2>&1; then bad "P45a multiline record must NOT be ready"; else ok "P45a multiline record not ready"; fi
out="$(ula_migrate_legacy_record 2>&1)"; rc=$?
want "$rc" 0 "P45b corrupt multiline record rebuilt from unit"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P45c record rebuilt as single canonical line"
hasnt "$(rec_txt)" "junk" "P45d trailing garbage removed"
has "$out" "内容为空或非法" "P45e WARN says corrupt content"
# 卸载：多行可信记录按损坏态保留、不据此删地址
reset_case p45b
seed_record $'ens18 fd00:1111:2222::1/64\n# junk line'
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_uninstall
want "$RC" 0 "P45f uninstall rc"
want "$(db_count)" 1 "P45g address kept (multiline record not trusted for deletion)"
exists "$(rec_path)" "P45h multiline record kept (no evidence loss)"

# --- P46: 默认升级（fresh=0/FORCE=0）重写旧 ExecStop unit（2.5.0/P2-01） -------------
reset_case p46
seed_record 'ens18 fd00:1111:2222::1/64'
mk_old_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_auto 0
want "$RC" 0 "P46a default upgrade rc"
grep -q '^ExecStop=' "$(unit_path)" 2>/dev/null && bad "P46b old unit still has ExecStop" || ok "P46b default upgrade rewrote unit without ExecStop"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P46c record preserved"
want "$(db_count)" 1 "P46d address preserved (no add/delete)"
has "$OUT" "重写为 2.5.0" "P46e WARN states unit rewritten to 2.5.0 template"
grep -q 'systemctl daemon-reload' "$FAKE_SYSTEMCTL_LOG" && ok "P46f daemon-reload called" || bad "P46f daemon-reload not called"
grep -qE 'systemctl (stop|start|enable|restart)' "$FAKE_SYSTEMCTL_LOG" && bad "P46g must not stop/start/enable on rewrite" || ok "P46g no stop/start/enable on rewrite"

# --- P47: 无归属标记的 2.4.4 旧模板 unit 也能识别并重写（P2-01） ---------------------
reset_case p47
seed_record 'ens18 fd00:1111:2222::1/64'
cat >"$(unit_path)" <<'EOS'
[Unit]
Description=ebpdns ULA IPv6 address
After=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip -6 addr add fd00:1111:2222::1/64 dev ens18 2>/dev/null || true'
ExecStop=/bin/sh -c 'ip -6 addr del fd00:1111:2222::1/64 dev ens18 2>/dev/null || true'
EOS
chmod 644 "$(unit_path)"
chown 0:0 "$(unit_path)" 2>/dev/null || true
db_add ens18 'fd00:1111:2222::1/64'
run_auto 0
want "$RC" 0 "P47a rc"
grep -q '^ExecStop=' "$(unit_path)" 2>/dev/null && bad "P47b legacy unmarked unit still has ExecStop" || ok "P47b legacy unmarked unit rewritten"
has "$OUT" "重写为 2.5.0" "P47c WARN states rewrite"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P47d record preserved"

# --- P47b: 无受管记录 + managed unit => 升级期补写记录但不改地址 ---------------------
reset_case p47b
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_auto 0
want "$RC" 0 "P47b-1 rc"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/64" "P47b-2 record rebuilt from managed unit"
grep -q '^ExecStop=' "$(unit_path)" 2>/dev/null && bad "P47b-3 unit gained ExecStop" || ok "P47b-3 unit still has no ExecStop"
want "$(db_count)" 1 "P47b-4 address untouched"

# --- P48: 非本安装器 unit => 默认升级保留不动（P2-01 边界） -------------------------
reset_case p48
seed_record 'ens18 fd00:1111:2222::1/64'
cat >"$(unit_path)" <<'EOS'
[Unit]
Description=someone else's v6 helper
[Service]
Type=oneshot
ExecStart=/bin/true
EOS
chmod 644 "$(unit_path)"
chown 0:0 "$(unit_path)" 2>/dev/null || true
UNIT_MD5="$(md5sum "$(unit_path)" | cut -d' ' -f1)"
db_add ens18 'fd00:1111:2222::1/64'
run_auto 0
want "$RC" 0 "P48a rc"
want "$(md5sum "$(unit_path)" | cut -d' ' -f1)" "$UNIT_MD5" "P48b foreign unit untouched"
has "$OUT" "不是本安装器管理" "P48c WARN says foreign/not managed"

# --- P49: 默认升级无 unit => 不新建（FORCE 才重新生成） ----------------------------
reset_case p49
seed_record 'ens18 fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/64'
run_auto 0
want "$RC" 0 "P49a rc"
absent "$(unit_path)" "P49b no unit created without FORCE"
has "$OUT" "未发现已部署" "P49c info explains no unit"
has "$OUT" "EBP_ULA_FORCE=1" "P49d FORCE documented as regeneration path"

# --- P50: 安装/auto 的 plen 不一致按同一地址自愈（2.5.0/P3-02） --------------------
reset_case p50
seed_record 'ens18 fd00:1111:2222::1/64'
mk_unit 'fd00:1111:2222::1/64'
db_add ens18 'fd00:1111:2222::1/48'
EBP_ULA_FORCE=1
run_auto 0
want "$RC" 0 "P50a rc"
want "$(rec_txt)" "ens18 fd00:1111:2222::1/48" "P50b record updated to kernel plen"
grep -q 'addr add fd00:1111:2222::1/48' "$(unit_path)" && ok "P50c unit updated to kernel plen" || bad "P50c unit not updated to kernel plen"
hasnt "$OUT" "已有外部 ULA" "P50d own address not judged external"
want "$(db_count)" 1 "P50e address table unchanged"
EBP_ULA_FORCE=0

echo "================ T_INSTALL_ULA SUMMARY ================"
printf 'PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" = 0 ]; then
  echo "T_INSTALL_ULA=PASS"
  exit 0
fi
echo "T_INSTALL_ULA=FAIL"
exit 1
