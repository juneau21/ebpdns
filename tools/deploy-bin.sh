#!/usr/bin/env bash
# =============================================================================
# ebpdns 2.5.4（部署硬化）：二进制**原子部署**工具
#
# 背景（2.5.1-dev 事故）：部署脚本直接 `install -m 0755 <源> /usr/local/bin/ebpdns`，
# 源文件因上传截断变成 0 字节时，安装命令仍然成功 —— 生产二进制被覆盖成 0 字节，
# systemd 反复重启（939 次）。本工具把"部署"变成一次**可验证、可回滚**的事务：
#
#   1) 预检（全部通过才动生产）：
#      * 源文件存在、普通文件、非空、字节数 >= --min-size（默认 1 MiB）；
#      * 可选 --expect-sha256 / --expect-md5 逐字节匹配；
#      * ELF64 + 与 `uname -m` 匹配的 e_machine（x86_64=62 / aarch64=183）；
#      * 执行源文件 `--version`，必须等于 --expect-version（未给则只要求输出 `ebpdns <x>`）；
#      * 执行源文件 `--help`，退出码必须为 0。
#   2) 备份：当前目标 bin（以及给了 --unit 时的 unit）复制到备份目录并记录哈希。
#   3) 原子安装：写**目标同目录**临时文件 -> chmod 0755 -> fsync -> 校验哈希 -> rename。
#      （跨目录/跨文件系统的 `install` 可能在失败时留下半成品；rename 不会。）
#   4) 生效：可选安装 unit（同样临时文件+fsync+rename）、daemon-reload、systemctl restart、
#      轮询 health URL 直到 200。
#   5) 回滚：2)–4) 任一步失败 -> 用备份原子恢复 bin（及 unit）-> daemon-reload ->
#      restart -> 再次 health gate；打印 ROLLBACK=1 并以退出码 9 结束。
#
# 用法：
#   sudo ./tools/deploy-bin.sh --artifact ./bin/ebpdns --expect-version 2.5.4 \
#        --expect-sha256 <sha256> [--unit ./systemd/ebpdns.service] \
#        [--backup-dir /root/ebpdns-backup-<ts>]
#
# 只预检（不写任何文件）：      --check-only
# 隔离自测（前缀 + 不碰服务）： --prefix /tmp/x --no-service
# 故障注入（测回滚）：          --inject-failure-after-install（配合 --prefix --no-service）
#
# 退出码：0 成功；2 用法/输入错误；3 预检拒绝；4 安装失败；5 服务/health 失败；
#         9 已自动回滚（部署失败，生产已恢复）。
# =============================================================================
set -uo pipefail

PROG="$(basename "$0")"
ARTIFACT=""
EXPECT_VERSION=""
EXPECT_SHA256=""
EXPECT_MD5=""
MIN_SIZE=1048576
TARGET_BIN="/usr/local/bin/ebpdns"
UNIT_SRC=""
UNIT_TARGET="/etc/systemd/system/ebpdns.service"
SERVICE="ebpdns"
HEALTH_URL="http://127.0.0.1:8353/api/health"
HEALTH_TRIES=20
BACKUP_DIR=""
PREFIX=""
CHECK_ONLY=0
NO_SERVICE=0
INJECT_FAILURE=0
SETCAP=1

say() { printf '%s\n' "$*"; }
err() { printf 'ERROR: %s\n' "$*" >&2; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die() {
  local rc="$1"
  shift
  err "$*"
  exit "$rc"
}

usage() {
  sed -n '2,60p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --artifact) ARTIFACT="${2:-}"; shift 2 ;;
    --expect-version) EXPECT_VERSION="${2:-}"; shift 2 ;;
    --expect-sha256) EXPECT_SHA256="${2:-}"; shift 2 ;;
    --expect-md5) EXPECT_MD5="${2:-}"; shift 2 ;;
    --min-size) MIN_SIZE="${2:-}"; shift 2 ;;
    --target-bin) TARGET_BIN="${2:-}"; shift 2 ;;
    --unit) UNIT_SRC="${2:-}"; shift 2 ;;
    --unit-target) UNIT_TARGET="${2:-}"; shift 2 ;;
    --service) SERVICE="${2:-}"; shift 2 ;;
    --health-url) HEALTH_URL="${2:-}"; shift 2 ;;
    --backup-dir) BACKUP_DIR="${2:-}"; shift 2 ;;
    --prefix) PREFIX="${2:-}"; shift 2 ;;
    --check-only) CHECK_ONLY=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --no-setcap) SETCAP=0; shift ;;
    --inject-failure-after-install) INJECT_FAILURE=1; shift ;;
    -h|--help) usage ;;
    *) die 2 "未知参数：$1（--help 查看用法）" ;;
  esac
done

[ -n "$ARTIFACT" ] || die 2 "缺少 --artifact"
[ -n "$EXPECT_VERSION" ] || warn "未给 --expect-version：只校验 --version 输出形如 'ebpdns <x>'"


# 隔离前缀模式：所有绝对路径落到前缀内，且默认不碰 systemd。仅用于故障注入自测。
if [ -n "$PREFIX" ]; then
  [ -d "$PREFIX" ] || die 2 "--prefix 目录不存在：$PREFIX"
  TARGET_BIN="$PREFIX/usr/local/bin/ebpdns"
  UNIT_TARGET="$PREFIX/etc/systemd/system/ebpdns.service"
  [ -n "$BACKUP_DIR" ] || BACKUP_DIR="$PREFIX/var/backups/ebpdns/$(date +%Y%m%d-%H%M%S)"
  NO_SERVICE=1
fi

# 并发保护：同一时刻只允许一个部署事务（两个操作员同时 rename/回滚会互相覆盖）。
LOCKFILE="${EBP_DEPLOY_LOCK:-}"
if [ -z "$LOCKFILE" ]; then
  if [ -n "$PREFIX" ]; then LOCKFILE="$PREFIX/.ebpdns-deploy.lock"; else LOCKFILE="/run/ebpdns-deploy.lock"; fi
fi
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCKFILE" || die 2 "无法创建部署锁 $LOCKFILE"
  flock -n 9 || die 2 "另一个部署正在进行（锁 $LOCKFILE）"
  say "DEPLOY_LOCK=$LOCKFILE"
fi

iso_now() { date '+%Y-%m-%dT%H:%M:%S%:z'; }
sha256_of() { sha256sum -- "$1" | awk '{print $1}'; }
md5_of() { md5sum -- "$1" | awk '{print $1}'; }

fsync_file() {
  local f="$1"
  # 目的：把临时文件内容真正落盘后再 rename，避免掉电后留下空洞文件。
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$f" <<'PY' 2>/dev/null && return 0
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
  fi
  sync -f "$f" 2>/dev/null || sync
}

fsync_dir() {
  local d="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$d" <<'PY' 2>/dev/null && return 0
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
  fi
  sync
}

# 原子替换：同目录临时文件 + fsync + rename；成功返回 0。
atomic_replace() {
  local src="$1" dst="$2" mode="$3" tmp=""
  local d
  d="$(dirname -- "$dst")"
  [ -d "$d" ] || mkdir -p -- "$d" || return 1
  tmp="$(mktemp "$d/.ebpdns-deploy.XXXXXX")" || return 1
  if ! cp -- "$src" "$tmp"; then rm -f -- "$tmp"; return 1; fi
  chmod "$mode" "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! cmp -s -- "$src" "$tmp"; then rm -f -- "$tmp"; return 1; fi
  fsync_file "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! mv -fT -- "$tmp" "$dst" 2>/dev/null; then
    if ! mv -f -- "$tmp" "$dst"; then rm -f -- "$tmp"; return 1; fi
  fi
  fsync_dir "$d" || true
  cmp -s -- "$src" "$dst"
}

# ---------------------------------------------------------------- 1) 预检 ----
say "=== deploy-bin $(iso_now) artifact=$ARTIFACT"
[ -e "$ARTIFACT" ] || die 3 "REJECT_MISSING：源文件不存在"
[ -f "$ARTIFACT" ] || die 3 "REJECT_NOT_REGULAR：源文件不是普通文件"
[ -r "$ARTIFACT" ] || die 3 "REJECT_UNREADABLE：源文件不可读"
SIZE="$(stat -c %s -- "$ARTIFACT")"
say "ARTIFACT_BYTES=$SIZE"
[ "$SIZE" -gt 0 ] || die 3 "REJECT_EMPTY：源文件为 0 字节（2.5.1-dev 事故根因）"
case "$MIN_SIZE" in ''|*[!0-9]*) die 2 "--min-size 必须是整数" ;; esac
[ "$SIZE" -ge "$MIN_SIZE" ] || die 3 "REJECT_TOO_SMALL：$SIZE < --min-size $MIN_SIZE"
if [ "$(readlink -f -- "$ARTIFACT")" = "$(readlink -f -- "$TARGET_BIN" 2>/dev/null || echo "$TARGET_BIN")" ]; then
  die 3 "REJECT_SAME_FILE：--artifact 与 --target-bin 是同一文件"
fi

A_SHA="$(sha256_of "$ARTIFACT")"
A_MD5="$(md5_of "$ARTIFACT")"
say "ARTIFACT_SHA256=$A_SHA"
say "ARTIFACT_MD5=$A_MD5"
if [ -n "$EXPECT_SHA256" ]; then
  [ "$(printf '%s' "$EXPECT_SHA256" | tr 'A-F' 'a-f')" = "$A_SHA" ] ||
    die 3 "REJECT_SHA256：期望 $EXPECT_SHA256，实际 $A_SHA"
  say "SHA256_MATCH=1"
fi
if [ -n "$EXPECT_MD5" ]; then
  [ "$(printf '%s' "$EXPECT_MD5" | tr 'A-F' 'a-f')" = "$A_MD5" ] ||
    die 3 "REJECT_MD5：期望 $EXPECT_MD5，实际 $A_MD5"
  say "MD5_MATCH=1"
fi

# ELF 头：magic + ELFCLASS64 + little-endian + e_machine 与主机架构一致。
read -r -a EB < <(od -An -tu1 -N20 -- "$ARTIFACT" | tr '\n' ' ')
[ "${#EB[@]}" -ge 20 ] || die 3 "REJECT_ELF：文件短于 20 字节，无法读取 ELF 头"
[ "${EB[0]}" = "127" ] && [ "${EB[1]}" = "69" ] && [ "${EB[2]}" = "76" ] && [ "${EB[3]}" = "70" ] ||
  die 3 "REJECT_ELF：缺少 ELF magic（空/截断/非二进制文件）"
[ "${EB[4]}" = "2" ] || die 3 "REJECT_ELF：不是 ELF64（class=${EB[4]}）"
[ "${EB[5]}" = "1" ] || die 3 "REJECT_ELF：不是小端（data=${EB[5]}）"
MACHINE=$(( EB[18] + 256 * EB[19] ))
case "$(uname -m)" in
  x86_64|amd64) WANT_MACHINE=62 ;;
  aarch64|arm64) WANT_MACHINE=183 ;;
  *) WANT_MACHINE="" ;;
esac
say "ELF_OK=1 ELF_MACHINE=$MACHINE HOST_ARCH=$(uname -m) WANT_MACHINE=${WANT_MACHINE:-unknown}"
[ -n "$WANT_MACHINE" ] || die 3 "REJECT_ARCH：不支持的主机架构 $(uname -m)（只允许 x86_64/aarch64）"
if [ "$MACHINE" != "$WANT_MACHINE" ]; then
  die 3 "REJECT_ARCH：ELF e_machine=$MACHINE，主机 $(uname -m) 需要 $WANT_MACHINE"
fi

# 在源文件上执行 --version / --help（缺执行位时用临时 0755 副本，不改源文件）。
RUNBIN="$ARTIFACT"
TMPRUN=""
if [ ! -x "$ARTIFACT" ]; then
  TMPRUN="$(mktemp "${TMPDIR:-/tmp}/deploybin-run.XXXXXX")" || die 3 "REJECT_TMP：无法创建预检临时文件"
  cp -- "$ARTIFACT" "$TMPRUN" && chmod 0755 "$TMPRUN" || { rm -f "$TMPRUN"; die 3 "REJECT_TMP：无法准备预检副本"; }
  RUNBIN="$TMPRUN"
fi
trap '[ -n "${TMPRUN:-}" ] && rm -f -- "$TMPRUN"' EXIT
if command -v timeout >/dev/null 2>&1; then
  VOUT="$(timeout 10 "$RUNBIN" --version 2>&1)"; VRC=$?
  timeout 10 "$RUNBIN" --help >/dev/null 2>&1; HRC=$?
else
  VOUT="$("$RUNBIN" --version 2>&1)"; VRC=$?
  "$RUNBIN" --help >/dev/null 2>&1; HRC=$?
fi
say "VERSION_OUTPUT=$VOUT"
[ "$VRC" = "0" ] || die 3 "REJECT_VERSION：--version 退出码 $VRC"
printf '%s\n' "$VOUT" | grep -Eq '^ebpdns [0-9][0-9.]*$' ||
  die 3 "REJECT_VERSION：--version 输出不是 'ebpdns <版本>'"
if [ -n "$EXPECT_VERSION" ]; then
  ACT_VERSION="${VOUT#ebpdns }"
  [ "$ACT_VERSION" = "$EXPECT_VERSION" ] ||
    die 3 "REJECT_VERSION：期望 $EXPECT_VERSION，实际 $ACT_VERSION"
  say "VERSION_MATCH=1"
fi
[ "$HRC" = "0" ] || die 3 "REJECT_HELP：--help 退出码 $HRC"
say "HELP_OK=1"
say "PRECHECK_OK=1"
if [ "$CHECK_ONLY" = "1" ]; then
  rm -f -- "${TMPRUN:-}"
  trap - EXIT
  say "CHECK_ONLY_OK=1"
  exit 0
fi

# ---------------------------------------------------------------- 2) 备份 ----
[ -n "$BACKUP_DIR" ] || BACKUP_DIR="/var/backups/ebpdns/$(date +%Y%m%d-%H%M%S)"
mkdir -p -- "$BACKUP_DIR" || die 4 "无法创建备份目录 $BACKUP_DIR"
BACKUP_BIN=""
BACKUP_UNIT=""
if [ -f "$TARGET_BIN" ]; then
  cp -a -- "$TARGET_BIN" "$BACKUP_DIR/ebpdns.prev" || die 4 "备份当前 bin 失败"
  BACKUP_BIN="$BACKUP_DIR/ebpdns.prev"
  cmp -s -- "$TARGET_BIN" "$BACKUP_BIN" || die 4 "备份校验失败（$BACKUP_BIN 与原文件不一致）"
  say "BACKUP_BIN=$BACKUP_BIN"
  say "BACKUP_BIN_SHA256=$(sha256_of "$BACKUP_BIN")"
fi
if [ -n "$UNIT_SRC" ] && [ -f "$UNIT_TARGET" ]; then
  cp -a -- "$UNIT_TARGET" "$BACKUP_DIR/ebpdns.service.prev" || die 4 "备份当前 unit 失败"
  cmp -s -- "$UNIT_TARGET" "$BACKUP_DIR/ebpdns.service.prev" || die 4 "备份 unit 校验失败"
  BACKUP_UNIT="$BACKUP_DIR/ebpdns.service.prev"
  say "BACKUP_UNIT=$BACKUP_UNIT"
fi
say "BACKUP_DIR=$BACKUP_DIR"

wait_health() {
  local i code
  for i in $(seq 1 "$HEALTH_TRIES"); do
    if [ "$NO_SERVICE" = "0" ]; then
      systemctl is-active --quiet "$SERVICE" || { sleep 1; continue; }
    fi
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$HEALTH_URL" 2>/dev/null || true)"
    if [ "$code" = "200" ]; then
      say "HEALTH_HTTP=200 try=$i"
      return 0
    fi
    sleep 1
  done
  say "HEALTH_HTTP=${code:-none} tries=$HEALTH_TRIES"
  return 1
}

rollback() {
  local reason="$1"
  err "部署失败（$reason）：开始自动回滚"
  say "ROLLBACK_REASON=$reason"
  local rb_ok=1
  if [ -n "$BACKUP_BIN" ] && [ -f "$BACKUP_BIN" ]; then
    if atomic_replace "$BACKUP_BIN" "$TARGET_BIN" 0755; then
      say "ROLLBACK_BIN_OK=1"
      say "ROLLBACK_BIN_SHA256=$(sha256_of "$TARGET_BIN")"
    else
      rb_ok=0
      err "回滚 bin 失败！备份仍在 $BACKUP_BIN"
    fi
  else
    rb_ok=0
    err "没有可用的 bin 备份；目标保持为本次安装的文件"
  fi
  if [ -n "$BACKUP_UNIT" ] && [ -f "$BACKUP_UNIT" ]; then
    atomic_replace "$BACKUP_UNIT" "$UNIT_TARGET" 0644 && say "ROLLBACK_UNIT_OK=1" || rb_ok=0
  fi
  if [ "$SETCAP" = "1" ] && [ -f "$TARGET_BIN" ] && command -v setcap >/dev/null 2>&1; then
    setcap 'cap_net_bind_service=+ep' "$TARGET_BIN" 2>/dev/null &&
      say "ROLLBACK_SETCAP_OK=1" || warn "回滚后 setcap 失败（unit 仍有 AmbientCapabilities）"
  fi
  if [ "$NO_SERVICE" = "0" ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl restart "$SERVICE" >/dev/null 2>&1 || rb_ok=0
    if wait_health; then
      say "ROLLBACK_HEALTH_OK=1"
    else
      rb_ok=0
      err "回滚后 health gate 仍未通过（需人工介入）"
    fi
  fi
  if [ "$rb_ok" = "1" ]; then
    say "ROLLBACK=1"
    say "ROLLBACK_OK=1"
  else
    say "ROLLBACK=1"
    say "ROLLBACK_OK=0"
  fi
  exit 9
}

# ---------------------------------------------------------------- 3) 安装 ----
say "=== install $(iso_now) target=$TARGET_BIN"
atomic_replace "$ARTIFACT" "$TARGET_BIN" 0755 ||
  { [ -n "$BACKUP_BIN" ] && rollback "atomic_replace_bin"; die 4 "原子安装 bin 失败（无备份可回滚）"; }
say "INSTALL_BIN_OK=1 BIN_SHA256=$(sha256_of "$TARGET_BIN")"
[ "$(sha256_of "$TARGET_BIN")" = "$A_SHA" ] || rollback "post_install_sha_mismatch"

if [ "$SETCAP" = "1" ] && command -v setcap >/dev/null 2>&1; then
  if setcap 'cap_net_bind_service=+ep' "$TARGET_BIN" 2>/dev/null; then
    say "SETCAP_OK=1 CAPS=[$(getcap "$TARGET_BIN" 2>/dev/null)]"
  else
    warn "setcap 失败（unit 仍有 AmbientCapabilities，不阻断）"
  fi
fi

if [ -n "$UNIT_SRC" ]; then
  [ -f "$UNIT_SRC" ] || rollback "unit_src_missing"
  atomic_replace "$UNIT_SRC" "$UNIT_TARGET" 0644 || rollback "atomic_replace_unit"
  say "INSTALL_UNIT_OK=1 UNIT_SHA256=$(sha256_of "$UNIT_TARGET")"
fi

if [ "$INJECT_FAILURE" = "1" ]; then
  say "INJECT_FAILURE=1（故障注入：模拟安装后健康检查失败）"
  rollback "injected_failure"
fi

# ---------------------------------------------------------------- 4) 生效 ----
if [ "$NO_SERVICE" = "1" ]; then
  say "NO_SERVICE=1（隔离模式：跳过 systemctl/health gate）"
  say "DEPLOY_BIN_OK=1"
  say "DEPLOYED_SHA256=$(sha256_of "$TARGET_BIN")"
  exit 0
fi

systemctl daemon-reload || rollback "daemon_reload"
systemctl restart "$SERVICE" || rollback "systemctl_restart"
sleep 1
systemctl is-active --quiet "$SERVICE" || rollback "service_not_active_after_restart"
wait_health || rollback "health_gate_failed"
say "SERVICE_ACTIVE=1"
say "HEALTH_OK=1"
say "DEPLOY_BIN_OK=1"
say "DEPLOYED_VERSION=$( "$TARGET_BIN" --version 2>&1 )"
say "DEPLOYED_SHA256=$(sha256_of "$TARGET_BIN")"
exit 0
