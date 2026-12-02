#!/usr/bin/env bash
# ============================================================================
# ebpdns **2.5.0**：ULA 语义的**真实 systemd** 回归（不是 fake systemctl）
#
#   bash scripts/t-install-ula-systemd.sh
#   EBP_INSTALL_SRC=/path/to/install.sh bash scripts/t-install-ula-systemd.sh
#
# 背景（ADVERSARIAL-248 P2-01）：2.4.8 的 unit 含
#   ExecStop=/bin/sh -c 'ip -6 addr del <addr> dev <iface>'
# 而 uninstall 在“决定保留地址”的分支仍 `systemctl stop` ⇒ 真实 systemd 会执行 ExecStop，
# 把本应保留的地址删掉；官方 t-install-ula 的 fake systemctl 不执行 ExecStop，所以假绿。
#
# 2.5.0 的契约：**地址删除只允许由 uninstall 在“managed unit + 受管记录一致”时显式执行
# `ip -6 addr del`**；unit 清理只 `disable` + 删除文件 + `daemon-reload`，**永不 stop**；
# **默认升级（fresh=0/FORCE=0）会把旧 ExecStop unit 重写为 2.5.0 模板**（ADVERSARIAL-249 P2-01）。
# 本脚本在**隔离的 dummy 接口 + 唯一临时 unit 名**上验证真实 systemd 语义：
#   S1  安装器生成的 unit：无 ExecStop、地址生效、active、记录 root:root 0600；
#       正常卸载（记录+unit 一致）⇒ 显式删地址、删记录、删 unit。
#   S2  旧式 unit（含 ExecStop）+ **无记录**（保留路径）⇒ 卸载后地址仍在、unit 文件已删、
#       输出明确“未执行 systemctl stop”；若实现退化为 stop，ExecStop 会立刻删掉地址。
#   S3  对照：同一台真实 systemd 上直接 `systemctl stop` 旧式 unit ⇒ ExecStop 确实会删地址
#       （证明 S2 不是空转）。
#   S4  默认升级（fresh=0、无 FORCE）⇒ 旧 ExecStop unit 被重写为无 ExecStop；地址/记录保留，
#       systemd 报告的 ExecStop 为空（ADVERSARIAL-249 P2-01）。
#   S5  H2：旧 unit + `nlink>1` 记录 ⇒ 卸载不 stop、地址保留、记录/备份保留、unit 删除。
#   S6  H3：`nlink>1` unit（root 备份）+ 可信记录 ⇒ 不据此删地址，地址/记录保留、unit unlink。
#
# 安全/清理：
#   * 只使用 `ebt$$` 这个 dummy link 和 `ebpdns-ula-t$$.service` 这个 /run/systemd/system
#     下的临时 unit（测试缝；`EBP_ULA_UNIT_NAME` 在 2.5.0 会拒绝主 unit/系统 unit 名）；
#     **绝不触碰生产 ebpdns-ula.service 或生产接口地址**；S1–S6 全部用临时名字。
#   * 2.5.0（P3-12）：直接 source 安装器（install.sh 用 BASH_SOURCE 守卫 main），不再 `sed`。
#   * trap EXIT 会 stop/disable/删临时 unit、删 dummy link、rm -rf 临时目录，并断言
#     `*.wants/<临时 unit>` 不残留。
#   * 需要 root + 真实 systemd（/run/systemd/system）+ ip + dummy 模块；任一缺失 ⇒ SKIP(3)。
#
# 退出码：0 = PASS；1 = 至少一项 FAIL；3 = SKIP。
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
INSTALL_SRC="${EBP_INSTALL_SRC:-$ROOT/packaging/install.sh}"
if [ ! -f "$INSTALL_SRC" ]; then
  echo "T_INSTALL_ULA_SYSTEMD=SKIP（缺少安装器：$INSTALL_SRC）"
  exit 3
fi
if [ "$(id -u)" != "0" ]; then
  echo "T_INSTALL_ULA_SYSTEMD=SKIP（需要 root 才能创建 dummy link / 临时 systemd unit）"
  exit 3
fi
if [ ! -d /run/systemd/system ]; then
  echo "T_INSTALL_ULA_SYSTEMD=SKIP（没有运行中的真实 systemd：/run/systemd/system 不存在）"
  exit 3
fi
for c in systemctl ip stat od md5sum awk sed; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "T_INSTALL_ULA_SYSTEMD=SKIP（缺少 $c）"
    exit 3
  fi
done

IFACE="ebt$$"
UNIT_NAME="${EBP_ULA_SYSTEMD_UNIT:-ebpdns-ula-t$$.service}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ebpdns-ula-sd-XXXXXX")" || exit 1
UNIT_FILE="/run/systemd/system/$UNIT_NAME"
IPBIN="$(command -v ip)"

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

# 临时 unit 的完整清理（幂等；即使测试中途失败也执行）。
cleanup() {
  set +e
  if [ -n "${UNIT_NAME:-}" ]; then
    systemctl stop "$UNIT_NAME" >/dev/null 2>&1
    systemctl disable "$UNIT_NAME" >/dev/null 2>&1
    rm -f "/run/systemd/system/$UNIT_NAME" "/run/systemd/system/$UNIT_NAME.bak" >/dev/null 2>&1
    systemctl daemon-reload >/dev/null 2>&1
    systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1
  fi
  if [ -n "${IFACE:-}" ]; then
    ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null |
      awk '{print $4}' |
      while IFS= read -r a; do
        [ -n "$a" ] && ip -6 addr del "$a" dev "$IFACE" >/dev/null 2>&1
      done
    ip link del "$IFACE" >/dev/null 2>&1
  fi
  rm -rf "$TMP" >/dev/null 2>&1
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# dummy 接口（隔离；失败 ⇒ SKIP）
# ---------------------------------------------------------------------------
if ! ip link add "$IFACE" type dummy 2>"$TMP/link.err"; then
  echo "T_INSTALL_ULA_SYSTEMD=SKIP（无法创建 dummy link：$(cat "$TMP/link.err" 2>/dev/null)）"
  exit 3
fi
ip link set "$IFACE" up || {
  echo "T_INSTALL_ULA_SYSTEMD=SKIP（无法启用 dummy link $IFACE）"
  exit 3
}

# ---------------------------------------------------------------------------
# source 安装器（2.5.0/P3-12：BASH_SOURCE 守卫 main；不再 sed 删末行）
# ---------------------------------------------------------------------------
# shellcheck disable=SC1090
. "$INSTALL_SRC"
set +e +u
if [ "$(type -t main)" = "function" ]; then
  ok "S0 install.sh sourced without executing main (2.5.0/P3-12 BASH_SOURCE guard)"
else
  bad "S0 install.sh sourced but main() missing"
fi

SERVICE_DIR="/run/systemd/system"
SERVICE="ebpdns.service"
SERVICE_PATH="$TMP/ebpdns.service"
SERVICE_FRAG=""
CONF_DIR="$TMP/conf"
CONF_FILE="$CONF_DIR/config.json"
mkdir -p "$CONF_DIR"
printf '{"api":{"host":"0.0.0.0","token":"x"},"listen":{"udp6":"[::]:53","tcp6":"[::]:53"}}\n' >"$CONF_FILE"
ULA_DIR="$TMP/ula"
ULA_FILE="$ULA_DIR/ula.addr"
LEGACY_ULA_FILE="$CONF_DIR/ula.addr"
STATE_DIR="$TMP/state"
INSTALL_ROOT=""
PFX_REAL=""
ULA_STAT_MODE=""
ULA_FD_CAP=""
ULA_FD_WARNED=0
ULA_FD_FAIL_WARNED=0
ULA_FD_DIRS="/proc/self/fd /dev/fd"
ULA_UNIT_NAME="$UNIT_NAME"
EBP_ULA=auto
EBP_ULA_SYSTEMD=1
EBP_ULA_FORCE=0
EBP_ULA_IFACE="$IFACE"
mkdir -p "$ULA_DIR"
chmod 700 "$ULA_DIR"

echo "== T_INSTALL_ULA_SYSTEMD src=$INSTALL_SRC unit=$UNIT_NAME iface=$IFACE =="
systemctl --version | head -1

# ---------------------------------------------------------------------------
# S1: 安装器生成 unit（无 ExecStop）+ 正常卸载
# ---------------------------------------------------------------------------
out="$(auto_configure_ula 1 2>&1)"
rc=$?
want "$rc" 0 "S1a auto_configure_ula rc"
addr="$(ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | awk '{print $4}' | head -1)"
if [ -n "$addr" ]; then ok "S1b address added on dummy ($addr)"; else bad "S1b address added on dummy"; fi
exists "$UNIT_FILE" "S1c unit file written"
if grep -q '^ExecStop=' "$UNIT_FILE" 2>/dev/null; then bad "S1d generated unit has ExecStop"; else ok "S1d generated unit has NO ExecStop (2.4.9/P2-01)"; fi
want "$(systemctl is-active "$UNIT_NAME" 2>/dev/null)" "active" "S1e unit active"
want "$(systemctl show -p ExecStop --value "$UNIT_NAME" 2>/dev/null)" "" "S1f systemd reports empty ExecStop"
want "$(cat "$ULA_FILE" 2>/dev/null)" "$IFACE $addr" "S1g record = iface + kernel text"
want "$(stat -c '%a %u %g' "$ULA_FILE" 2>/dev/null)" "600 0 0" "S1h record 0600 root:root"

out="$(uninstall_ula 2>&1)"
rc=$?
want "$rc" 0 "S1i uninstall_ula rc"
absent "$UNIT_FILE" "S1j unit file removed"
absent "$ULA_FILE" "S1k trusted record removed after explicit address deletion"
left="$(ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | awk '{print $4}' | head -1)"
want "$left" "" "S1l managed path deleted the address explicitly"
# 2.4.9 的 uninstall 不 stop（避免 ExecStop）；测试要在同一 unit 名上继续，先显式停掉
# S1 的残留 active 状态，否则 `systemctl start` 会认为 unit 已 active 而不执行新 ExecStart。
systemctl stop "$UNIT_NAME" >/dev/null 2>&1
systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1
systemctl daemon-reload >/dev/null 2>&1

# ---------------------------------------------------------------------------
# S2: 旧式 unit（含 ExecStop）+ 无记录 ⇒ 保留地址（真实 systemd 下不 stop）
# ---------------------------------------------------------------------------
OLD1="fd99:249::1/64"
cat >"$UNIT_FILE" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address (old-style selftest)
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IPBIN -6 addr add $OLD1 dev $IFACE 2>/dev/null || true'
ExecStop=/bin/sh -c '$IPBIN -6 addr del $OLD1 dev $IFACE 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
chmod 644 "$UNIT_FILE"
chown 0:0 "$UNIT_FILE" 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1
systemctl start "$UNIT_NAME" >/dev/null 2>&1
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD1"; then
  ok "S2a old-style unit ExecStart added $OLD1"
else
  bad "S2a old-style unit ExecStart added $OLD1（systemd 未真实执行 unit）"
fi
want "$(systemctl is-active "$UNIT_NAME" 2>/dev/null)" "active" "S2b old unit active"
absent "$ULA_FILE" "S2c no managed record (retain path)"
out="$(uninstall_ula 2>&1)"
rc=$?
want "$rc" 0 "S2d uninstall_ula rc"
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD1"; then
  ok "S2e ADDRESS KEPT under real systemd (ExecStop not triggered)"
else
  bad "S2e ADDRESS DELETED under real systemd (ExecStop was triggered — P2-01 regression)"
fi
absent "$UNIT_FILE" "S2f old unit file removed"
has "$out" "未执行 systemctl stop" "S2g WARN states stop/ExecStop was not run"
has "$out" "未删除任何地址" "S2h WARN states no address was deleted"

# 清掉旧 unit 的残留状态：先删地址（ExecStop 之后已无副作用），再 stop / reset-failed。
ip -6 addr del "$OLD1" dev "$IFACE" >/dev/null 2>&1
systemctl stop "$UNIT_NAME" >/dev/null 2>&1
systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1
systemctl daemon-reload >/dev/null 2>&1

# ---------------------------------------------------------------------------
# S3: 对照实验 —— 真实 systemd 的 `stop` 确实执行 ExecStop 并删地址
# ---------------------------------------------------------------------------
OLD2="fd99:249::2/64"
cat >"$UNIT_FILE" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address (ExecStop control)
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IPBIN -6 addr add $OLD2 dev $IFACE 2>/dev/null || true'
ExecStop=/bin/sh -c '$IPBIN -6 addr del $OLD2 dev $IFACE 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
chmod 644 "$UNIT_FILE"
chown 0:0 "$UNIT_FILE" 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1
systemctl start "$UNIT_NAME" >/dev/null 2>&1
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD2"; then
  ok "S3a control: ExecStart added $OLD2"
else
  bad "S3a control: ExecStart added $OLD2"
fi
systemctl stop "$UNIT_NAME" >/dev/null 2>&1
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD2"; then
  bad "S3b control: ExecStop did NOT delete address（本机 systemd 未执行 ExecStop，S2 证据不成立）"
else
  ok "S3b control: ExecStop deleted address (S2 is meaningful)"
fi
rm -f "$UNIT_FILE"
systemctl daemon-reload >/dev/null 2>&1
systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1

# ---------------------------------------------------------------------------
# S4: 默认升级（fresh=0、无 FORCE）重写旧 ExecStop unit（ADVERSARIAL-249 P2-01）
# ---------------------------------------------------------------------------
OLD3="fd99:250::1/64"
cat >"$UNIT_FILE" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address (old-style upgrade selftest)
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IPBIN -6 addr add $OLD3 dev $IFACE 2>/dev/null || true'
ExecStop=/bin/sh -c '$IPBIN -6 addr del $OLD3 dev $IFACE 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
chmod 644 "$UNIT_FILE"
chown 0:0 "$UNIT_FILE" 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1
systemctl start "$UNIT_NAME" >/dev/null 2>&1
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD3"; then
  ok "S4a old unit added $OLD3"
else
  bad "S4a old unit did not add $OLD3"
fi
mkdir -p "$ULA_DIR"
printf '%s\n' "$IFACE $OLD3" >"$ULA_FILE"
chmod 600 "$ULA_FILE"
chown 0:0 "$ULA_FILE" 2>/dev/null || true
out="$(EBP_ULA_FORCE=0 auto_configure_ula 0 2>&1)"
rc=$?
want "$rc" 0 "S4b default upgrade (fresh=0, no FORCE) rc"
if grep -q '^ExecStop=' "$UNIT_FILE" 2>/dev/null; then bad "S4c rewritten unit still has ExecStop"; else ok "S4c default upgrade rewrote unit without ExecStop"; fi
want "$(systemctl show -p ExecStop --value "$UNIT_NAME" 2>/dev/null)" "" "S4d systemd reports empty ExecStop after rewrite"
has "$out" "重写为 2.5.0" "S4e WARN states unit rewritten to 2.5.0 template"
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD3"; then
  ok "S4f address preserved by rewrite"
else
  bad "S4f address lost by rewrite"
fi
want "$(cat "$ULA_FILE" 2>/dev/null)" "$IFACE $OLD3" "S4g record preserved"
want "$(systemctl is-active "$UNIT_NAME" 2>/dev/null)" "active" "S4h unit still active"
# 收尾：地址先删、再停（重写后 ExecStop 为空，stop 不再删地址）。
ip -6 addr del "$OLD3" dev "$IFACE" >/dev/null 2>&1
systemctl stop "$UNIT_NAME" >/dev/null 2>&1
rm -f "$UNIT_FILE"
systemctl daemon-reload >/dev/null 2>&1
systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1
rm -f "$ULA_FILE"

# ---------------------------------------------------------------------------
# S5: H2 —— 旧 ExecStop unit + nlink>1 记录 ⇒ 卸载不 stop、地址/记录保留
# ---------------------------------------------------------------------------
OLD4="fd99:250::2/64"
cat >"$UNIT_FILE" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address (H2 selftest)
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IPBIN -6 addr add $OLD4 dev $IFACE 2>/dev/null || true'
ExecStop=/bin/sh -c '$IPBIN -6 addr del $OLD4 dev $IFACE 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
chmod 644 "$UNIT_FILE"
chown 0:0 "$UNIT_FILE" 2>/dev/null || true
systemctl daemon-reload >/dev/null 2>&1
systemctl start "$UNIT_NAME" >/dev/null 2>&1
printf '%s\n' "$IFACE $OLD4" >"$ULA_FILE"
chmod 600 "$ULA_FILE"
chown 0:0 "$ULA_FILE" 2>/dev/null || true
ln "$ULA_FILE" "$ULA_FILE.bak"
if [ "$(stat -c '%h' "$ULA_FILE" 2>/dev/null)" = "2" ]; then ok "S5a record nlink=2 prepared"; else bad "S5a record nlink=2 not prepared"; fi
out="$(uninstall_ula 2>&1)"
rc=$?
want "$rc" 0 "S5b H2 uninstall rc"
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD4"; then
  ok "S5c H2 ADDRESS KEPT (ExecStop not triggered)"
else
  bad "S5c H2 address deleted (P2-01 regression)"
fi
exists "$ULA_FILE" "S5d H2 nlink>1 record kept"
exists "$ULA_FILE.bak" "S5e H2 record backup kept"
absent "$UNIT_FILE" "S5f H2 unit file removed"
has "$out" "未执行 systemctl stop" "S5g H2 WARN says stop/ExecStop was not run"
ip -6 addr del "$OLD4" dev "$IFACE" >/dev/null 2>&1
systemctl stop "$UNIT_NAME" >/dev/null 2>&1
systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1
rm -f "$ULA_FILE" "$ULA_FILE.bak"
systemctl daemon-reload >/dev/null 2>&1

# ---------------------------------------------------------------------------
# S6: H3 —— nlink>1 unit（root 备份）+ 可信记录 ⇒ 不据此删地址，unit unlink
# ---------------------------------------------------------------------------
OLD5="fd99:250::3/64"
cat >"$UNIT_FILE" <<EOS
# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.
[Unit]
Description=ebpdns ULA IPv6 address (H3 selftest)
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$IPBIN -6 addr add $OLD5 dev $IFACE 2>/dev/null || true'
ExecStop=/bin/sh -c '$IPBIN -6 addr del $OLD5 dev $IFACE 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOS
chmod 644 "$UNIT_FILE"
chown 0:0 "$UNIT_FILE" 2>/dev/null || true
ln "$UNIT_FILE" "$UNIT_FILE.bak"
if [ "$(stat -c '%h' "$UNIT_FILE" 2>/dev/null)" = "2" ]; then ok "S6a unit nlink=2 prepared"; else bad "S6a unit nlink=2 not prepared"; fi
systemctl daemon-reload >/dev/null 2>&1
systemctl start "$UNIT_NAME" >/dev/null 2>&1
printf '%s\n' "$IFACE $OLD5" >"$ULA_FILE"
chmod 600 "$ULA_FILE"
chown 0:0 "$ULA_FILE" 2>/dev/null || true
out="$(uninstall_ula 2>&1)"
rc=$?
want "$rc" 0 "S6b H3 uninstall rc"
if ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | grep -qF "$OLD5"; then
  ok "S6c H3 ADDRESS KEPT (nlink>1 unit is not deletion evidence)"
else
  bad "S6c H3 address deleted"
fi
exists "$ULA_FILE" "S6d H3 trusted record kept"
absent "$UNIT_FILE" "S6e H3 unit file unlinked"
exists "$UNIT_FILE.bak" "S6f H3 unit backup inode kept"
has "$out" "未执行 systemctl stop" "S6g H3 WARN says stop/ExecStop was not run"
ip -6 addr del "$OLD5" dev "$IFACE" >/dev/null 2>&1
systemctl stop "$UNIT_NAME" >/dev/null 2>&1
systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1
rm -f "$ULA_FILE" "$UNIT_FILE.bak"
systemctl daemon-reload >/dev/null 2>&1

# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
# 2.5.0（P3-12）：真实 systemd 测试不得在宿主留下 wants 链接/临时 unit。
# 先显式执行一次 cleanup（trap 在退出时还会幂等再跑一次），再断言残留。
cleanup
left="$(ls -1 /run/systemd/system/*.wants/"$UNIT_NAME" 2>/dev/null || true)"
want "$left" "" "S7 no leftover *.wants link for the temp unit"
if systemctl show -p FragmentPath --value "$UNIT_NAME" 2>/dev/null | grep -qF "$UNIT_NAME"; then
  bad "S8 temp unit still has a FragmentPath"
else
  ok "S8 temp unit not resolvable after cleanup"
fi
echo "================ T_INSTALL_ULA_SYSTEMD SUMMARY ================"
printf 'PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" = 0 ]; then
  echo "T_INSTALL_ULA_SYSTEMD=PASS"
  exit 0
fi
echo "T_INSTALL_ULA_SYSTEMD=FAIL"
exit 1
