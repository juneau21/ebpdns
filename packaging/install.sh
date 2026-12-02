#!/usr/bin/env bash
# ebpdns v2.5.6 安装脚本（Rust 版；以 Python v1.9.162 为行为参照）
# 用法：
#   sudo ./install.sh            # 安装并 enable（不自动 start）
#   sudo ./install.sh start      # 安装、enable 并立即 start
#   sudo ./install.sh uninstall  # 卸载（默认保留配置与 state_dir）
#   sudo ./install.sh --help     # 打印全部开关与退出码
#
# **2.1.38（安装器隔离：两条生产事故的根因）**——
#   事故 #1（22:38:42）：端口预检读**包内**默认配置（`$(dirname "$0")/etc/ebpdns/config.json`，
#     53/8353），不跟随 `EBP_INSTALL_ROOT` ⇒ 隔离前缀安装把**生产实例**当"自家旧实例" SIGTERM。
#   事故 #2（23:06:19）：包自测 PATH 无隔离 shim ⇒ `install.sh uninstall` 直接 stop + disable
#     **真 systemd unit**（生产中断 35 min）。
#   五条修法（行为契约见 docs/PACKAGING.md §3.3）：
#     ① 端口**只**从目标前缀配置（`$EBP_INSTALL_ROOT/etc/ebpdns/config.json`）取，
#        显式 `EBP_INSTALL_PORTS` 优先；不再无条件读包内默认配置；
#     ② "自家实例"判定加**路径约束**：`realpath(/proc/<pid>/exe)` 必须落在目标前缀内
#        （或 unit 文件在前缀内）才可停，否则 rc≠0 并报出 pid/exe/端口；
#     ③ unit 名与前缀绑定：非默认前缀派生 `ebpdns-<hash>.service`（`--unit-name` 可查）；
#        `uninstall` 先校验 unit 路径在前缀内，否则拒绝（rc≠0）；
#     ④ 默认安全：`--dry-run` / 前缀模式默认不执行破坏性动作，破坏性动作先打印
#        目标 `pid/exe/unit`，无法证明归属时一律拒绝（`--force` 只放开两处具名例外）；
#     ⑤ 回归：`scripts/t-install-isolation.sh`（fake systemctl + 前缀，五个场景）。
#
# **2.1.32（start 语义）**：`start` 时若检测到**本服务已在运行**（systemd active，或
# 配置端口被 basename 为 `ebpdns` 的进程持有）⇒ 打印 INFO、先停止旧实例、确认端口释放，
# 再继续安装/启动，最终 rc=0。端口被**别的进程**占用仍 rc=1 并报 pid/exe/端口。
# 新增 `--restart`（显式先停后启）、`--keep-running`（只更新文件、不动运行中的进程，
# 端口占用降为 WARN）、`--dry-run`（打印动作）。无 systemd 时同一语义：
# 自家进程 ⇒ SIGTERM → 等 5 s → SIGKILL；其它进程占端口 ⇒ rc≠0。
#
# **2.1.31（干净机安装）**：不再假设目标机有 `passwd` 包或 systemd —— 用户/组缺失时
# 分级回退（groupadd → addgroup → 直接追加 /etc/group；useradd → adduser → /etc/passwd），
# 全失败只 WARN 并继续（chown 退化为 root:root、unit 退化为 User=root）；无 systemctl
# 时只装文件并打印手动启动命令。另加：二进制可运行性预检（GLIBC）、端口占用预检、
# `--dry-run`、`--uninstall` / `--purge`。
set -euo pipefail

# 测试/容器可用：EBP_INSTALL_ROOT 把系统路径整体前缀到临时目录（生产不设 = 空）。
INSTALL_ROOT="${EBP_INSTALL_ROOT:-}"
PFX_REAL=""          # 目标前缀的 realpath（2.1.38：所有归属判定都用它，init_paths 里算）
BIN_DST="$INSTALL_ROOT/usr/local/bin/ebpdns"
WEB_DST="$INSTALL_ROOT/usr/local/share/ebpdns/web"
CONF_DIR="$INSTALL_ROOT/etc/ebpdns"
CONF_FILE="$CONF_DIR/config.json"
STATE_DIR="$INSTALL_ROOT/var/lib/ebpdns"
# **2.4.6（P2-01）**：ULA 记录移出服务账号可写的 `/etc/ebpdns` —— root-only 目录
# （0700 root:root）+ 记录 0600 root:root。前缀安装整体落在 `$INSTALL_ROOT` 内。
ULA_DIR="$INSTALL_ROOT/etc/ebpdns-ula"
ULA_FILE="$ULA_DIR/ula.addr"
LEGACY_ULA_FILE="$CONF_DIR/ula.addr"
# **2.1.38（unit 名与前缀绑定）**：SERVICE 不再是常量 —— 默认前缀（INSTALL_ROOT 为空）
# 沿用 `ebpdns.service`；非默认前缀派生 `ebpdns-<hash8>.service`（hash = realpath(前缀) 的
# md5 前 8 位）。理由：`systemctl stop ebpdns.service` 命中的是**系统级** unit，与
# `EBP_INSTALL_ROOT` 无关 —— 事故 #2 正是这样停掉了生产。派生名让前缀安装**不可能**命中它。
# `--unit-name` 打印派生结果（只读），供部署脚本与回归测试使用。
SERVICE=""
SERVICE_DIR="$INSTALL_ROOT/etc/systemd/system"
SERVICE_PATH=""
SERVICE_SRC="$(dirname "$0")/systemd/ebpdns.service"
# 事故 #2 的第二层：uninstall 只认"前缀里确实存在的那个 unit 文件"，并校验其路径在前缀内。
UNIT_SCOPE_ERR=""
RUN_USER=ebpdns
RUN_GROUP=ebpdns
# 测试钩子：把 /etc/passwd、/etc/group、flock 锁文件指到临时文件（默认就是真实路径）。
PASSWD_FILE="${EBP_PASSWD_FILE:-/etc/passwd}"
GROUP_FILE="${EBP_GROUP_FILE:-/etc/group}"
PWD_LOCK="${EBP_PWD_LOCK:-/etc/.pwd.lock}"
# **2.1.38（端口来源）**：端口**只**从目标前缀配置 `$CONF_FILE` 取；显式 `EBP_INSTALL_PORTS`
# 优先。事故 #1 的根因是 2.1.37 的调用点写死 `$(dirname "$0")/etc/ebpdns/config.json`
# （包内 53/8353），与 `EBP_INSTALL_ROOT` 无关。PORTS_SOURCE 记录本次用的来源（日志可核）。
PORTS_OVERRIDE="${EBP_INSTALL_PORTS:-}"
PORTS_SOURCE=""

MIGRATE_STATE_DIR=""
DRY_RUN=0
PURGE=0
FORCE=0          # --force：只放开两处具名例外（见 usage / uninstall），绝不覆盖进程归属判定
SERVICE_ACCOUNT_OK=0
SYSTEMD_MODE="auto" # auto | on | off（测试可用 EBP_SYSTEMD=0 强制关闭）
case "${EBP_SYSTEMD:-auto}" in
  0|off|no) SYSTEMD_MODE="off" ;;
  1|on|yes) SYSTEMD_MODE="on" ;;
  *) SYSTEMD_MODE="auto" ;;
esac
# **2.1.32**：start 的运行实例语义。
RESTART=0       # --restart：显式「先停后启」（等价 start 的默认行为）
KEEP_RUNNING=0  # --keep-running：只更新文件，不停止/不重启运行中的进程
OLD_PIDS=""     # 端口上 exe=ebpdns 且**路径在前缀内**的 pid 列表（空格分隔）
OLD_PID=""      # systemd 报告的 MainPID（优先用于日志）
SERVICE_WAS_ACTIVE=0
SERVICE_FRAG=""    # systemd 报告的 FragmentPath（2.1.38：unit 归属判据）
FOREIGN_HOLDERS="" # 每行「端口|pid|exe」：exe 不是 ebpdns 的占用者
NONPREFIX_HOLDERS="" # 每行「端口|pid|exe」：是 ebpdns 但**不在目标前缀内**（2.1.38 新判据）
PORTS=""           # configured_ports 的结果（空格分隔）
EFFECTIVE_START=0  # action=start 或 --restart

log() { printf '\033[1;32m[install]\033[0m %s\n' "$*"; }
info() { printf '\033[1;36m[info]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
err() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; }

# **2.2.8（P3-06）**：从 config.json 精确读取**顶层 `api` 对象**的 `host` / `token`。
#
# 旧实现用 `sed -n 's/.*"host".../p' | head -n1`：配置被压缩成一行、或键序变化时，
# 会取到 upstream 的 `host`（甚至别的 `token`），P0 风险告警因此漏报/误报。
# 这里用 awk 做**最小 JSON 词法扫描**：跟踪花括号深度与字符串（含 `\\`/`\"` 转义），
# 只接受 `depth==1` 的 `"api"` 对象的直接字段；压缩/换行/重排/嵌套诱饵均不受影响。
# 输出两行（host、token）；文件不可读/无 api 时输出两个空行仍返回 0（调用方按空值处理）。
_api_bind_from_config() {
  local f="${1:-}"
  awk '
    BEGIN { depth=0; api_depth=0; instr=0; esc=0; capture=0; expect_value=0
            key=""; laststr=""; buf=""; host=""; token="" }
    {
      line=$0
      for (i=1; i<=length(line); i++) {
        c=substr(line,i,1)
        if (instr) {
          if (esc) { buf=buf c; esc=0; continue }
          if (c=="\\") { esc=1; continue }
          if (c=="\"") {
            instr=0
            if (capture) {
              if (api_depth>0 && depth==api_depth && key=="host") host=buf
              else if (api_depth>0 && depth==api_depth && key=="token") token=buf
              capture=0; buf=""
            } else {
              laststr=buf; buf=""
            }
            continue
          }
          buf=buf c
          continue
        }
        if (c=="\"") {
          instr=1; buf=""
          if (expect_value) { capture=1; expect_value=0 } else { capture=0 }
          continue
        }
        if (c==":") { key=laststr; expect_value=1; continue }
        if (c=="{") {
          depth++
          if (expect_value && depth==2 && key=="api") api_depth=depth
          expect_value=0
          continue
        }
        if (c=="}") {
          if (api_depth==depth) api_depth=0
          depth--
          expect_value=0
          continue
        }
        if (c=="," || c=="[" || c=="]") { expect_value=0; continue }
        if (c==" " || c=="\t" || c=="\r") continue
        expect_value=0
      }
    }
    END { printf "%s\n%s\n", host, token }
  ' "$f" 2>/dev/null || printf '\n\n'
}

# ============================================================================
# **2.1.38**：路径/前缀/归属判定的公共件
# ============================================================================
# 绝对路径（不要求存在）：realpath -m → cd/pwd -P → 手工拼接。
_abs_path() {
  local p="${1:-}"
  [ -n "$p" ] || { printf '\n'; return 0; }
  if command -v realpath >/dev/null 2>&1; then
    realpath -m -- "$p" 2>/dev/null && return 0
  fi
  if [ -d "$p" ]; then
    ( cd "$p" 2>/dev/null && pwd -P ) && return 0
  fi
  case "$p" in
    /*) printf '%s\n' "$p" ;;
    *) printf '%s/%s\n' "$PWD" "$p" ;;
  esac
}

# 依据目标前缀派生 SERVICE / SERVICE_PATH / PFX_REAL。**只读**，可在 --unit-name 里单独调用。
#
# 派生名只用"不与系统级 ebpdns.service 同名"这个目的，不需要密码学强度；因此这里对
# **外部命令缺失**是**硬容忍**的（2.1.38 实测：`t-install-matrix.sh` 的受限 PATH 里没有
# md5sum/cksum，而 `set -o pipefail` 会让 `h="$(… | md5sum …)"` 直接以 rc=127 终止整个
# 安装器 —— 那是"工具缺失导致安装失败"，不是隔离语义）。三级退化：md5sum → cksum → bash 内建。
_prefix_digest8() {
  local s="${1:-}" h=""
  if command -v md5sum >/dev/null 2>&1; then
    h="$( { printf '%s' "$s" | md5sum 2>/dev/null || true; } | cut -c1-8 )" || true
  fi
  if [ -z "$h" ] && command -v cksum >/dev/null 2>&1; then
    h="$( { printf '%s' "$s" | cksum 2>/dev/null || true; } | cut -d' ' -f1 )" || true
    h="${h:0:8}"
  fi
  if [ -z "$h" ]; then
    # 纯 bash FNV-1a 32 位：确定性、零外部依赖。
    local i ch a=2166136261
    for (( i = 0; i < ${#s}; i++ )); do
      ch="$(printf '%d' "'${s:$i:1}" 2>/dev/null)" || ch=0
      case "$ch" in ''|*[!0-9]*) ch=0 ;; esac
      a=$(( ((a ^ ch) * 16777619) & 0xFFFFFFFF ))
    done
    h="$(printf '%08x' "$a")"
  fi
  printf '%s\n' "$h"
}

init_paths() {
  PFX_REAL="$(_abs_path "${INSTALL_ROOT:-/}")"
  if [ -z "$INSTALL_ROOT" ]; then
    SERVICE="ebpdns.service"
  else
    SERVICE="ebpdns-$(_prefix_digest8 "$PFX_REAL").service"
  fi
  SERVICE_PATH="$SERVICE_DIR/$SERVICE"
}

# 路径是否落在**目标前缀**内（前缀为空 = 生产，视为根）。
_in_prefix() {
  local p
  p="$(_abs_path "${1:-}")"
  [ -n "$p" ] || return 1
  [ -n "$INSTALL_ROOT" ] || return 0
  case "$p" in
    "$PFX_REAL"/*) return 0 ;;
  esac
  return 1
}

# **2.1.38 修法②**：只有"exe 落在目标前缀内"的 ebpdns 才算**自家实例**。
# 事故 #1 的判据只有 `basename == ebpdns`，于是生产（/usr/local/bin/ebpdns，前缀外）被当成自家。
own_exe_ok() {
  local exe="${1:-}"
  [ -n "$exe" ] || return 1
  [ "$exe" = "unknown" ] && return 1
  is_own_exe "$exe" || return 1
  if [ -z "$INSTALL_ROOT" ]; then
    # 生产：只认目标二进制所在目录（默认 /usr/local/bin），不接受 /opt 之类的手工实例。
    case "$(_abs_path "$exe")" in
      "$(_abs_path "$(dirname "$BIN_DST")")"/*) return 0 ;;
    esac
    return 1
  fi
  _in_prefix "$exe"
}

# **2.1.38 修法③**：systemd 操作的目标 unit 必须可证明在前缀内。
# 判据：① 前缀内确实存在该 unit 文件；② 若 systemd 报得出 FragmentPath，它也必须在前缀内。
unit_scope_ok() {
  UNIT_SCOPE_ERR=""
  [ -n "$INSTALL_ROOT" ] || return 0
  if [ ! -f "$SERVICE_PATH" ]; then
    UNIT_SCOPE_ERR="前缀内没有 unit 文件 $SERVICE_PATH"
    return 1
  fi
  if [ -n "${SERVICE_FRAG:-}" ] && ! _in_prefix "$SERVICE_FRAG"; then
    UNIT_SCOPE_ERR="systemd 报告的 unit 路径 $SERVICE_FRAG 不在前缀 $PFX_REAL 内"
    return 1
  fi
  return 0
}

# 破坏性动作的目标一律先打印（pid/exe/unit 路径），便于事后审计"到底动了谁"。
log_target() {
  log "[target] $*"
}

usage() {
  cat <<'USAGE'
ebpdns install.sh —— 预编译包安装 / 升级 / 卸载（2.1.38 隔离语义）

用法：
  sudo ./install.sh                    安装 + enable（不自动启动）
  sudo ./install.sh start              安装 + enable + 立即启动
                                         （检测到旧实例 ⇒ 先停后启，rc=0）
  sudo ./install.sh uninstall          卸载（默认保留 /etc/ebpdns 与 state_dir）
  sudo ./install.sh --uninstall        同 uninstall（长开关别名）
  sudo ./install.sh --help             打印本页（不执行任何写操作）

开关（可与上面的 action 任意顺序组合）：
  --strict-config              配置预检/装后复核报 ERROR 时中止安装（= STRICT_CONFIG=1，退出码 2）
  --migrate-config             目标配置已存在时**只做加法**补齐缺失键（写前备份 config.json.bak.<ts>）
  --state-dir <DIR>            **只对 --migrate-config 生效**：显式把该目录透传给
                                `ebpdns migrate-config --state-dir <DIR>`。
                                不给时**只**用配置里的 `state_dir`；两者都没有 ⇒
                                二进制退出码 3（只读报告、零写入），**绝不**默认生产路径。
  --adopt-new-defaults         目标配置已存在时：先备份，再用包内模板覆盖（会丢本地改动）
  --restart                    **2.1.32 新增**：显式「先停后启」。start 的默认行为已是
                                「检测到旧实例就先停后启」，本开关用于把该意图写明；
                                也可与 install 同用（停旧 → 更新文件 → 启动）。
  --keep-running               **2.1.32 新增**：只更新文件，**不停止、不重启**运行中的
                                进程（pid 不变）。端口被占用只 WARN，不报错；新二进制
                                在下次重启后生效。
  --dry-run                    只打印将执行的动作（用户/组、文件、停止/启动旧实例），不改系统
  --force                      **2.1.38 新增**：只放开两处**具名例外** ——
                                 (a) uninstall 时删除旧布局遗留的 `etc/systemd/system/ebpdns.service`
                                     （只删文件，**不**对它执行 systemctl）；
                                 (b) uninstall 时 systemd 报的 FragmentPath 落在**前缀外**，仍按
                                     前缀内**派生** unit 名执行 stop/disable（默认拒绝）。
                               进程归属判定（exe 必须在前缀内）**不可**被 --force 覆盖。
  --purge                      仅与 uninstall 同用：连同 /etc/ebpdns 与 state_dir 一起删除
  -h, --help                   打印本页
  --unit-name                  **2.1.38 新增**：只读打印本前缀派生出的 unit 名后退出
                                （默认前缀 ⇒ `ebpdns.service`；前缀 ⇒ `ebpdns-<hash8>.service`）

环境变量（隔离安装/测试用）：
  EBP_INSTALL_ROOT=<前缀>      系统路径整体前缀（默认空 = 生产）。**非空时**：
                                 · 配置里的 cache_file / state_dir / rule_*_file 改写到前缀内
                                   （改前备份 config.json.bak.<ts>；改后仍在前缀外 ⇒ rc=1）；
                                 · unit 的 ExecStart / WorkingDirectory / ReadWritePaths 同步前缀化；
                                 · **纯文件模式**：只写 unit 文件，**不调用宿主 systemd**
                                   （不 daemon-reload / enable / start / stop）⇒ 安装 rc=0；
                                   **2.2.5（P2-A7）**：安装器在前缀内创建**相对**启用 symlink
                                   （`multi-user.target.wants/<unit> -> ../<unit>`，不悬空），
                                   不再要求 `systemctl --root enable`（后者会生成宿主绝对路径的
                                   悬空链接）；只读核对可用 `systemctl --root=<前缀> is-enabled <unit>`；
                                 · 生产安装（空）不改写配置。
  EBP_INSTALL_PORTS="<dns> <api>"  **最高优先级**的端口来源（显式覆盖；只影响端口预检，
                                 不改写配置里的 listen/api —— 隔离实例请安装后编辑前缀配置）
  EBP_SYSTEMD=0|1|auto        强制"纯文件模式"/"必须用 systemd"/自动
  EBP_ULA=auto|off             全新安装自动生成并持久化 ULA IPv6（默认 auto；前缀安装跳过）
  EBP_ULA_IFACE=<iface>        指定 ULA 所在接口（默认取默认路由接口）
  EBP_ULA_SYSTEMD=0            仅添加运行期 ULA，不创建 systemd unit（测试用）
  EBP_ULA_FORCE=1              非全新安装也强制执行 ULA 生成/添加（升级后用）

**2.1.38 隔离语义（两个事故的修法）**：
  · 端口**只**从 `$EBP_INSTALL_ROOT/etc/ebpdns/config.json` 取（`EBP_INSTALL_PORTS` 优先）；
  · 只有 `realpath(/proc/<pid>/exe)` 落在目标前缀内（或 unit 文件在前缀内）才可停；
    否则 **rc=1** 并打印 `pid=` / `exe=` / `端口=`，**不发送任何信号**；
  · 非默认前缀的 unit 名派生为 `ebpdns-<hash8>.service`（`--unit-name` 可查），
    `uninstall` 先校验 unit 路径在前缀内，否则 **rc=1** 且不调用 systemctl；
  · `--dry-run` 与前缀模式默认**不执行**破坏性动作；破坏性动作先打印目标 pid/exe/unit。

**参数解析是 fail-closed 的**：未知开关 / 未知动作 / 多余的位置参数 / `--state-dir`
缺值 / `--restart` 与 `--keep-running` 同时给出 一律 **rc=1 并在任何写操作之前退出**。

退出码（2.1.38 起 `1` 覆盖"拒绝停前缀外实例/拒绝卸载前缀外 unit"）：
  0  安装完成（含"配置有 WARN 但非严格模式"、无 systemd 的"只装文件"、账号降级；
     **含 start 检测到自家旧实例并成功先停后启 / --keep-running 跳过重启**）
  1  前置失败：非 root、包内没有 bin/ebpdns、**用法错误**、系统命令失败、
     **端口被别的进程占用（不是 ebpdns）**、**端口被前缀外的 ebpdns 占用（拒绝误停）**、
     **旧实例停止失败**、**uninstall 的 unit 路径不在前缀内 / 旧布局遗留 unit**、
     **包内二进制的 GLIBC/动态库不满足**
  2  布局预检失败；或 --strict-config 下配置预检/装后复核失败
  3  --migrate-config 未落盘（配置里没有 state_dir 且未给 --state-dir；零写入）
  4  --migrate-config 已写回配置但提交点未更新（最常见：服务在运行、持有 state/.lock）

文档：docs/PACKAGING.md §3 / §3.3 / §5.2；README「安装与升级」。
USAGE
}

# 只读地取出目标配置里的 `state_dir`（仅用于**打印**"将用哪个目录"）。
cfg_state_dir() {
  local conf="$1"
  [ -f "$conf" ] || return 0
  sed -n 's/.*"state_dir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$conf" 2>/dev/null | head -n1
}

# **2.2.0 终审（P1，前缀隔离）**：前缀安装时把配置里的**绝对数据路径**改写到前缀内。
#
# 事故（2026-11-17 真机复现）：`EBP_INSTALL_ROOT=/tmp/inst220` 安装后，模板里的
# `cache_file=/var/lib/ebpdns/ebpdns-cache.json`、`state_dir=/var/lib/ebpdns/state`
# 原样保留 ⇒ 前缀实例一启动就去抢**生产** state 锁，日志报
# `state/ 目录已被另一个实例独占（/var/lib/ebpdns/state/.lock；持有者 pid=<生产>）`。
# 这与 README/安装器承诺的"前缀安装不触碰生产路径"直接冲突。
#
# 语义：
# * **仅当前缀模式**（INSTALL_ROOT 非空）生效；生产安装（空）逐字节保留用户配置；
# * 改前备份 `config.json.bak.<ts>`；只改 4 个路径键，其它键/格式不动；
# * 改写后 **fail-closed 校验** `cache_file` / `state_dir` 必须落在前缀内，否则 rc=1
#   （宁可让测试安装失败，也不让前缀实例写生产目录）。
_rewrite_prefix_config() {
  local conf="$1"
  [ -n "$INSTALL_ROOT" ] || return 0
  [ -f "$conf" ] || return 0
  local esc_state esc_conf
  esc_state="$(_sed_repl_escape "$STATE_DIR")"
  esc_conf="$(_sed_repl_escape "$CONF_DIR")"
  local tmp="${conf}.tmp.$$"
  if ! sed -E \
    -e "s#(\"cache_file\"[[:space:]]*:[[:space:]]*\")[^\"]*\"#\1${esc_state}/ebpdns-cache.json\"#" \
    -e "s#(\"state_dir\"[[:space:]]*:[[:space:]]*\")[^\"]*\"#\1${esc_state}/state\"#" \
    -e "s#(\"rule_local_file\"[[:space:]]*:[[:space:]]*\")[^\"]*\"#\1${esc_conf}/rules_local.json\"#" \
    -e "s#(\"rule_sub_file\"[[:space:]]*:[[:space:]]*\")[^\"]*\"#\1${esc_conf}/rules_sub.json\"#" \
    "$conf" >"$tmp" 2>/dev/null; then
    rm -f "$tmp"
    err "前缀隔离失败：改写配置 $conf 时 sed 出错"
    return 1
  fi
  if [ ! -s "$tmp" ]; then
    rm -f "$tmp"
    err "前缀隔离失败：改写后的配置为空（$conf）"
    return 1
  fi
  # **2.2.1（P2-10）**：配置内容没变就**不备份也不改写**。2.2.0 每次重跑安装都会
  # 生成一份内容相同的 `config.json.bak.<ts>`（实测两次安装出现 181257/181258 并存），
  # 长期运维堆积噪音。先去重：与最近的备份逐字节相同 ⇒ 跳过；本次改写无变化 ⇒ 跳过。
  if cmp -s "$conf" "$tmp"; then
    rm -f "$tmp"
    log "前缀隔离：配置已在前缀内（内容无变化），跳过备份/改写 $conf"
    return 0
  fi
  local bak ts latest
  latest="$(ls -1t "$conf".bak.* 2>/dev/null | head -n1 || true)"
  if [ -n "$latest" ] && cmp -s "$conf" "$latest"; then
    log "前缀隔离：内容与最近备份 $(basename "$latest") 相同，跳过重复备份"
  else
    ts="$(date +%Y%m%d-%H%M%S)"
    bak="$conf.bak.$ts"
    if ! cp -a "$conf" "$bak" 2>/dev/null; then
      rm -f "$tmp"
      err "前缀隔离失败：无法备份配置 $conf"
      return 1
    fi
  fi
  # fail-closed：数据路径必须落在前缀内（cache_file / state_dir 任一在外 ⇒ 拒绝安装）。
  local k v
  for k in cache_file state_dir; do
    v="$(sed -n "s/.*\"$k\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$tmp" 2>/dev/null | head -n1)"
    case "$v" in
      "$PFX_REAL"/*|"$INSTALL_ROOT"/*) : ;;
      "")
        rm -f "$tmp"
        err "前缀隔离失败：配置缺少 \`$k\`（$conf），无法证明不会写生产路径"
        return 1
        ;;
      *)
        rm -f "$tmp"
        err "前缀隔离失败：\`$k\` = $v 不在前缀 $INSTALL_ROOT 内（拒绝安装）"
        return 1
        ;;
    esac
  done
  if ! mv -f "$tmp" "$conf"; then
    rm -f "$tmp"
    err "前缀隔离失败：无法写回 $conf"
    return 1
  fi
  chmod 0640 "$conf" 2>/dev/null || true
  log "前缀隔离：cache_file/state_dir 已改写到 $INSTALL_ROOT 内（备份 $(basename "$bak")）"
  return 0
}

# sed 替换串转义（`&` / `#` / `\`；仅用于把前缀路径写进 s### 表达式）。
_sed_repl_escape() {
  printf '%s' "$1" | sed -e 's/[&#\\]/\\&/g'
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "请以 root（或 sudo）运行本脚本。" >&2
    exit 1
  fi
}

# ============================================================================
# 用户/组：幂等检测 + 分级回退（**绝不**因为缺 passwd 包中止安装）
# ============================================================================
have_group() { getent group "$RUN_GROUP" >/dev/null 2>&1; }
have_user() { getent passwd "$RUN_USER" >/dev/null 2>&1; }

pick_free_system_id() {
  local id
  for id in $(seq 991 -1 100); do
    if ! getent group "$id" >/dev/null 2>&1 && ! getent passwd "$id" >/dev/null 2>&1; then
      printf '%s\n' "$id"
      return 0
    fi
  done
  return 1
}

append_group_db() {
  have_group && return 0
  if ! command -v flock >/dev/null 2>&1; then
    warn "缺少 flock，无法安全追加 $GROUP_FILE（跳过直接写库回退）。"
    return 1
  fi
  local gid
  gid="$(pick_free_system_id)" || {
    warn "在系统段 100–991 找不到未占用的 GID，无法直接追加 $GROUP_FILE。"
    return 1
  }
  (
    flock -x 9 || exit 1
    have_group && exit 0
    printf '%s:x:%s:\n' "$RUN_GROUP" "$gid" >>"$GROUP_FILE"
  ) 9>"$PWD_LOCK" || return 1
  have_group
}

append_passwd_db() {
  have_user && return 0
  have_group || return 1
  if ! command -v flock >/dev/null 2>&1; then
    warn "缺少 flock，无法安全追加 $PASSWD_FILE（跳过直接写库回退）。"
    return 1
  fi
  local uid gid
  uid="$(pick_free_system_id)" || {
    warn "在系统段 100–991 找不到未占用的 UID，无法直接追加 $PASSWD_FILE。"
    return 1
  }
  gid="$(getent group "$RUN_GROUP" 2>/dev/null | cut -d: -f3 | head -n1)"
  [ -n "$gid" ] || return 1
  (
    flock -x 9 || exit 1
    have_user && exit 0
    printf '%s:x:%s:%s::%s:/usr/sbin/nologin\n' \
      "$RUN_USER" "$uid" "$gid" "$STATE_DIR" >>"$PASSWD_FILE"
  ) 9>"$PWD_LOCK" || return 1
  have_user
}

try_create_group() {
  have_group && return 0
  if command -v groupadd >/dev/null 2>&1; then
    if groupadd --system "$RUN_GROUP" 2>/dev/null; then
      have_group && { log "已用 groupadd 创建系统组 $RUN_GROUP"; return 0; }
    else
      warn "groupadd 失败（继续尝试 addgroup/直接写库）。"
    fi
  else
    info "未找到 groupadd（passwd 包可能未安装），尝试 addgroup/直接写库。"
  fi
  if command -v addgroup >/dev/null 2>&1; then
    if addgroup --system "$RUN_GROUP" 2>/dev/null; then
      have_group && { log "已用 addgroup 创建系统组 $RUN_GROUP"; return 0; }
    else
      warn "addgroup 失败（继续尝试直接写库）。"
    fi
  fi
  if append_group_db; then
    log "已直接追加 $GROUP_FILE 创建系统组 $RUN_GROUP（getent 复验通过）"
    return 0
  fi
  return 1
}

try_create_user() {
  have_user && return 0
  have_group || return 1
  if command -v useradd >/dev/null 2>&1; then
    if useradd --system --gid "$RUN_GROUP" --home-dir "$STATE_DIR" \
      --shell /usr/sbin/nologin --comment "ebpdns DNS service" "$RUN_USER" 2>/dev/null; then
      have_user && { log "已用 useradd 创建系统用户 $RUN_USER"; return 0; }
    else
      warn "useradd 失败（继续尝试 adduser/直接写库）。"
    fi
  else
    info "未找到 useradd（passwd 包可能未安装），尝试 adduser/直接写库。"
  fi
  if command -v adduser >/dev/null 2>&1; then
    if adduser --system --ingroup "$RUN_GROUP" --no-create-home \
      --home "$STATE_DIR" --shell /usr/sbin/nologin "$RUN_USER" 2>/dev/null; then
      have_user && { log "已用 adduser 创建系统用户 $RUN_USER"; return 0; }
    else
      warn "adduser 失败（继续尝试直接写库）。"
    fi
  fi
  if append_passwd_db; then
    log "已直接追加 $PASSWD_FILE 创建系统用户 $RUN_USER（getent 复验通过）"
    return 0
  fi
  return 1
}

ensure_service_account() {
  if have_group && have_user; then
    log "运行账号已存在：$RUN_USER:$RUN_GROUP（跳过创建）"
    SERVICE_ACCOUNT_OK=1
    return 0
  fi
  try_create_group || true
  try_create_user || true
  if have_group && have_user; then
    SERVICE_ACCOUNT_OK=1
    log "运行账号就绪：$RUN_USER:$RUN_GROUP"
    return 0
  fi
  SERVICE_ACCOUNT_OK=0
  warn "无法创建运行账号 $RUN_USER:$RUN_GROUP（缺 passwd 包且 $GROUP_FILE/$PASSWD_FILE 不可写）。"
  warn "  后续 chown 将退化为 root:root；systemd unit 将临时改为 User=root/Group=root（仅本次安装）。"
  warn "  修复后可重跑：sudo groupadd ebpdns && sudo useradd -r -g ebpdns -d $STATE_DIR -s /usr/sbin/nologin ebpdns && sudo ./install.sh"
  return 1
}

chown_service() {
  local path="$1"
  if have_user && have_group; then
    if chown "$RUN_USER:$RUN_GROUP" "$path" 2>/dev/null; then
      return 0
    fi
    warn "chown $RUN_USER:$RUN_GROUP $path 失败，退化为 root:root。"
  fi
  chown root:root "$path" 2>/dev/null || warn "chown root:root $path 失败（继续安装）。"
}

chown_r_service() {
  local path="$1"
  if have_user && have_group; then
    if chown -R "$RUN_USER:$RUN_GROUP" "$path" 2>/dev/null; then
      return 0
    fi
    warn "chown -R $RUN_USER:$RUN_GROUP $path 失败，退化为 root:root。"
  fi
  chown -R root:root "$path" 2>/dev/null || warn "chown -R root:root $path 失败（继续安装）。"
}

# **2.1.32**：同名临时文件 + rename 替换。运行中的进程持有旧 inode 时，直接覆盖会
# 得到 ETXTBSY（Text file busy）；rename 则能安全地换上新二进制（--keep-running 必需）。
install_binary() {
  local src="$1" dst="$2" tmp
  tmp="$dst.ebpdns-new.$$"
  if ! install -m 0755 "$src" "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if ! mv -f "$tmp" "$dst"; then
    rm -f "$tmp"
    return 1
  fi
  return 0
}

# ============================================================================
# 预检：包布局 / 配置 / 二进制可运行性 / 端口占用
# ============================================================================
preflight_layout() {
  local here bin_src
  here="$(cd "$(dirname "$0")" && pwd)"
  bin_src="$here/bin/ebpdns"
  if [ -f "$bin_src" ]; then
    return 0
  fi
  err "未找到安装产物：$bin_src"
  err "本脚本必须从**预编译包根目录**运行（包布局：bin/ + etc/ + systemd/ + web/ + install.sh）。"
  err ""
  err "正确做法二选一："
  err "  1) 用预编译包（推荐）："
  err "       tar xzf ebpdns-2.5.6-prod.tar.gz && cd ebpdns-2.5.6 && sudo ./install.sh start"
  err "  2) 从源码树构建并打包（源码树里本来就没有 bin/ebpdns）："
  err "       make wasm && cargo build --release --bin ebpdns --features embed-frontend"
  err "       ./scripts/make_packages_221r2.sh   # 交付链：wasm → bin → 清单 → prod+src 包"
  err "       tar xzf <生成的 prod 包> && cd ebpdns-2.5.6 && sudo ./install.sh start"
  err ""
  err "（若确实只想在源码树里装：install -m0755 target/release/ebpdns /usr/local/bin/ebpdns）"
  exit 2
}

preflight_config() {
  local bin_src conf strict=0
  bin_src="$(cd "$(dirname "$0")" && pwd)/bin/ebpdns"
  conf="$(dirname "$0")/etc/ebpdns/config.json"
  [ "${STRICT_CONFIG:-0}" = "1" ] && strict=1
  [ -f "$conf" ] || return 0
  if [ ! -f "$bin_src" ]; then
    warn "跳过 check-config 预检：包内**没有** $bin_src"
    warn "  少做的检查：配置文件的类型 / 范围 / 枚举 / 未知键 / config_version 校验。"
    warn "  补救：确认包完整（prod 包应含 bin/ebpdns）；或安装后手工执行"
    warn "        /usr/local/bin/ebpdns check-config --config $conf"
    return 0
  fi
  local exec_bin="$bin_src" tmpdir="" used_tmp=0
  if [ ! -x "$bin_src" ]; then
    if tmpdir="$(mktemp -d 2>/dev/null)"; then
      if install -m 0755 "$bin_src" "$tmpdir/ebpdns" 2>/dev/null; then
        exec_bin="$tmpdir/ebpdns"
        used_tmp=1
        info "包内二进制缺少执行位（$bin_src）—— 典型的**跨平台解包丢权限**"
        info "  已用临时副本预检（install -m 0755 → $exec_bin），安装行为不变"
        info "  建议：用能保留权限的方式解包（Linux tar -xzf；Windows 解包后 chmod +x）"
      else
        rmdir "$tmpdir" 2>/dev/null || true
        tmpdir=""
      fi
    fi
    if [ "$used_tmp" = "0" ]; then
      err "════════════════════════════════════════════════════════════════"
      err "⚠️  跳过 check-config 预检：$bin_src 不可执行，且无法创建临时副本"
      err "════════════════════════════════════════════════════════════════"
      err "原因：跨平台解包（Windows/zip/SFTP 客户端）会丢失执行位。"
      err "补救（任一即可）："
      err "  1) chmod +x bin/ebpdns install.sh     # 就地修复后重跑本脚本"
      err "  2) tar -xzf ebpdns-*-prod.tar.gz      # 用 Linux tar 重新解包"
      err "本次安装**少做了**配置预检（类型/范围/枚举/未知键/config_version）——"
      err "请安装后手工复核：/usr/local/bin/ebpdns check-config --config $conf"
      return 0
    fi
  fi

  local out rc
  out="$("$exec_bin" check-config --config "$conf" 2>&1)" && rc=0 || rc=$?
  [ "$used_tmp" = "1" ] && rm -rf "$tmpdir"
  if [ "$rc" -eq 0 ]; then
    case "$out" in
      *WARN:*)
        warn "check-config 通过但有告警（不阻断安装）："
        printf '%s\n' "$out" | sed 's/^/    /' >&2
        ;;
      *)
        log "check-config 预检通过：$(printf '%s' "$out" | tail -n1)"
        ;;
    esac
    return 0
  fi
  err "════════════════════════════════════════════════════════════════"
  err "⚠️  配置预检未通过（ebpdns check-config 退出码 $rc）"
  err "════════════════════════════════════════════════════════════════"
  printf '%s\n' "$out" | sed 's/^/    /' >&2
  err "修法：按上面逐条 ERROR 修正 $conf（类型/范围/枚举/未知键）；"
  err "      `config_version 过高` ⇒ 配置来自更新的 ebpdns，请改用对应版本的二进制。"
  err "开关：默认**不阻断安装**；需要硬门时：sudo STRICT_CONFIG=1 ./install.sh start"
  if [ "$strict" = "1" ]; then
    err "STRICT_CONFIG=1：已按严格模式中止安装。"
    exit 2
  fi
  warn "继续安装（**默认非阻断**）；服务可能因该配置异常而启动失败，请留意 journalctl。"
  return 0
}

# **2.1.31**：安装**之前**证明包内二进制能在本机跑起来（避免"装完才发现 GLIBC 不够"）。
preflight_binary_runnable() {
  local bin_src out rc tmpdir="" exec_bin
  bin_src="$(cd "$(dirname "$0")" && pwd)/bin/ebpdns"
  [ -f "$bin_src" ] || { err "包内没有 bin/ebpdns。"; exit 2; }
  exec_bin="$bin_src"
  if [ ! -x "$bin_src" ]; then
    tmpdir="$(mktemp -d 2>/dev/null)" || { err "无法创建临时目录做二进制预检。"; exit 1; }
    install -m 0755 "$bin_src" "$tmpdir/ebpdns" || { err "无法创建二进制临时副本。"; exit 1; }
    exec_bin="$tmpdir/ebpdns"
  fi
  out="$("$exec_bin" --version 2>&1)" && rc=0 || rc=$?
  [ -n "$tmpdir" ] && rm -rf "$tmpdir"
  if [ "$rc" -eq 0 ]; then
    log "二进制可运行性预检通过：$(printf '%s' "$out" | head -n1)"
    return 0
  fi
  err "════════════════════════════════════════════════════════════════"
  err "⚠️  包内二进制无法在本机运行（$bin_src --version 退出码 $rc）"
  err "════════════════════════════════════════════════════════════════"
  printf '%s\n' "$out" | sed 's/^/    /' >&2
  case "$out" in
    *GLIBC_*)
      err "原因：目标机 glibc 低于二进制要求（上面给出了缺失的 GLIBC_* 符号版本）。"
      err "修法：① 升级目标机 glibc；或 ② 使用与目标机匹配的构建；"
      err "      ③ 静态 musl 构建**当前未提供**（已登记为后续项）。"
      ;;
    *)
      err "原因：动态库/CPU 指令集/文件损坏等（见上面的加载器输出）。"
      err "修法：用 'ldd $bin_src' 与 'file $bin_src' 复核目标机兼容性。"
      ;;
  esac
  exit 1
}

# 端口占用预检：ss → lsof → /proc/net/*；都没有则 WARN 并跳过（不硬失败）。
_port_busy_by_proc() {
  local p="$1" hex
  hex="$(printf '%04X' "$p")"
  local f
  for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
    [ -r "$f" ] || continue
    awk -v h="$hex" 'NR>1 { n=split($2,a,":"); if (a[n]==h) { found=1; exit } } END { exit !found }' "$f" && return 0
  done
  return 1
}

_port_busy() {
  local p="$1" out
  if command -v ss >/dev/null 2>&1; then
    out="$(ss -H -ltnup "( sport = :$p )" 2>/dev/null || true)"
    [ -n "$out" ] && { printf '%s\n' "$out"; return 0; }
    return 1
  fi
  if command -v lsof >/dev/null 2>&1; then
    out="$(lsof -nP -iTCP:"$p" -iUDP:"$p" 2>/dev/null || true)"
    [ -n "$out" ] && { printf '%s\n' "$out"; return 0; }
    return 1
  fi
  _port_busy_by_proc "$p"
}

# **2.1.38（端口来源）**：把结果写进全局 `PORTS` / `PORTS_SOURCE`。
# 注意：**不能**用 `PORTS="$(configured_ports)"` 的形式 —— 命令替换在子 shell 里跑，
# `PORTS_SOURCE` 的赋值会丢，日志里就只剩空来源（回归 S6 专门断言这一行）。
resolve_ports() {
  local conf="" dns api src=""
  # ① 显式覆盖永远最高优先级（部署代理/回归测试用）。
  if [ -n "$PORTS_OVERRIDE" ]; then
    PORTS_SOURCE="EBP_INSTALL_PORTS（显式覆盖）"
    PORTS="$PORTS_OVERRIDE"
    return 0
  fi
  # ② **只认目标前缀配置**（事故 #1 的修法：不再无条件读包内默认配置）。
  if [ -f "$CONF_FILE" ]; then
    conf="$CONF_FILE"
    src="目标前缀配置 $CONF_FILE"
  else
    # 目标前缀还没有配置 ⇒ 本次安装会**把包内模板装进去**，因此那份模板就是"将来生效的
    # 目标配置"。这里显式记录来源，并且**只有这条分支**会碰包内模板 —— 目标配置一旦存在，
    # 模板永不参与判定（回归 S6 用"模板端口故意写成 53/8353"证明这一点）。
    conf="$(dirname "$0")/etc/ebpdns/config.json"
    src="将安装的包内模板（$CONF_FILE 尚不存在）"
  fi
  dns="$(sed -n 's/.*"dns_port"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$conf" 2>/dev/null | head -n1)"
  api="$(awk '
    /"api"[[:space:]]*:/ { inapi=1 }
    inapi && /"port"[[:space:]]*:/ { gsub(/[^0-9]/, "", $0); print; exit }
    inapi && /}/ { inapi=0 }
  ' "$conf" 2>/dev/null | head -n1)"
  if [ -z "$dns" ]; then
    dns=53
    warn "配置里没有 dns_port（$conf）⇒ 按内置默认 53 预检。"
  fi
  if [ -z "$api" ]; then
    api=8353
    warn "配置里没有 api.port（$conf）⇒ 按内置默认 8353 预检。"
  fi
  PORTS_SOURCE="$src"
  PORTS="$dns $api"
}

check_ports() {
  local ports p detail seen=" "
  # 2.1.38：端口来源由 resolve_ports 决定（目标前缀配置 / 显式覆盖），**不再传包内路径**。
  resolve_ports
  ports="$PORTS"
  [ -n "$ports" ] || return 0
  info "端口来源 = ${PORTS_SOURCE}；预检端口 = $ports"
  if ! command -v ss >/dev/null 2>&1 && ! command -v lsof >/dev/null 2>&1 && [ ! -r /proc/net/tcp ]; then
    warn "未找到 ss/lsof 且无法读 /proc/net/tcp*，端口占用检查**已跳过**（继续安装）。"
    return 0
  fi
  if ! command -v ss >/dev/null 2>&1 && ! command -v lsof >/dev/null 2>&1; then
    warn "未找到 ss/lsof，端口占用检查退化为 /proc/net/tcp* 解析（进程名不可见）。"
  fi
  for p in $ports; do
    case "$seen" in *" $p "*) continue ;; esac
    seen="$seen$p "
    if detail="$(_port_busy "$p")"; then
      if [ "$KEEP_RUNNING" = "1" ]; then
        warn "--keep-running：端口 $p 仍被占用（按约定不中止、不重启；新二进制下次重启生效）："
        printf '%s\n' "$detail" | sed 's/^/    /' >&2
        continue
      fi
      err "端口 $p 已被占用，安装中止（未写任何文件）："
      printf '%s\n' "$detail" | sed 's/^/    /' >&2
      err "修法：停止占用该端口的进程后重跑；若占用者是旧 ebpdns，直接重跑"
      err "      'sudo ./install.sh start'（默认先停后启）或加 --restart。"
      return 1
    fi
  done
  info "端口占用预检通过（$ports）"
  return 0
}

# ============================================================================
# **2.1.32**：运行实例检测（判定优先级：systemd is-active → 端口持有者的 /proc/<pid>/exe）
# ============================================================================
proc_exe() {
  local pid="${1:-}" exe=""
  [ -n "$pid" ] || return 0
  if exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null)" && [ -n "$exe" ]; then
    :
  else
    exe="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | awk '{print $1}')"
  fi
  printf '%s\n' "$exe"
}

# 只认 basename == ebpdns（兼容内核在可执行文件已被替换后追加的 " (deleted)"）。
is_own_exe() {
  local b
  b="$(basename -- "${1:-}")"
  b="${b% (deleted)}"
  [ "$b" = "ebpdns" ]
}

# 打印「pid exe」行；无法拿到 pid 时打印「? unknown」；端口空闲则无输出。
port_holders() {
  local p="$1" out pids pid
  if command -v ss >/dev/null 2>&1; then
    out="$(ss -H -ltnup "( sport = :$p )" 2>/dev/null || true)"
    [ -n "$out" ] || return 0
    pids="$(printf '%s\n' "$out" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true)"
    if [ -z "$pids" ]; then
      printf '? unknown\n'
      return 0
    fi
    for pid in $pids; do printf '%s %s\n' "$pid" "$(proc_exe "$pid")"; done
    return 0
  fi
  if command -v lsof >/dev/null 2>&1; then
    pids="$(lsof -nP -t -iTCP:"$p" -iUDP:"$p" 2>/dev/null | sort -u || true)"
    [ -n "$pids" ] || return 0
    for pid in $pids; do printf '%s %s\n' "$pid" "$(proc_exe "$pid")"; done
    return 0
  fi
  if _port_busy_by_proc "$p"; then printf '? unknown\n'; fi
  return 0
}

ports_busy_detail() {
  local p line pid exe out=""
  for p in $PORTS; do
    while IFS=' ' read -r pid exe; do
      [ -n "${pid:-}" ] || continue
      out="$out $p:pid=$pid,exe=${exe:-unknown}"
    done <<<"$(port_holders "$p")"
  done
  printf '%s' "${out:-unknown}"
}

# 等所有配置端口释放（每 0.1 s 轮询）。
wait_ports_free() {
  local secs="$1" i=0 limit p busy
  limit=$((secs * 10))
  while [ "$i" -lt "$limit" ]; do
    busy=0
    for p in $PORTS; do
      if [ -n "$(port_holders "$p")" ]; then
        busy=1
        break
      fi
    done
    [ "$busy" = "0" ] && return 0
    sleep 0.1
    i=$((i + 1))
  done
  return 1
}

# 只读检测；发现「别的进程」或「**目标前缀外的 ebpdns**」占端口时返回 1（在任何写操作前）。
detect_running() {
  local p pid exe st fp fpid fexe
  OLD_PIDS=""
  OLD_PID=""
  SERVICE_WAS_ACTIVE=0
  SERVICE_FRAG=""
  FOREIGN_HOLDERS=""
  NONPREFIX_HOLDERS=""
  init_paths
  resolve_ports
  info "端口来源 = ${PORTS_SOURCE}；判定端口 = $PORTS"

  # ① systemd 的 active 是最高优先级（容器/命名空间里 ss 可能看不到宿主 pid）。
  # **2.2.4（P2-G）**：`EBP_INSTALL_ROOT` 前缀模式**不查询宿主 systemd** ——
  # 前缀内 unit 名是派生的，宿主 systemd 根本不知道它；查询没有意义，而且
  # "不触碰宿主"的约束要求前缀安装对宿主零 systemd 调用。
  if [ -z "$INSTALL_ROOT" ] && systemd_available; then
    st="$(systemctl is-active "$SERVICE" 2>/dev/null || true)"
    case "$st" in
      active|activating|reloading|deactivating)
        SERVICE_WAS_ACTIVE=1
        OLD_PID="$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null || true)"
        case "$OLD_PID" in ''|0|*[!0-9]*) OLD_PID="" ;; esac
        SERVICE_FRAG="$(systemctl show -p FragmentPath --value "$SERVICE" 2>/dev/null || true)"
        # **2.1.38 修法③**：unit 必须可证明在目标前缀内，否则一律不停（rc≠0，且不调用 systemctl）。
        if ! unit_scope_ok; then
          err "拒绝停止：$SERVICE 处于 active，但 $UNIT_SCOPE_ERR。"
          err "  unit=$SERVICE unit_path=$SERVICE_PATH pid=${OLD_PID:-unknown} 端口=$PORTS"
          err "  FragmentPath=${SERVICE_FRAG:-<unknown>} 目标前缀=${PFX_REAL:-/}"
          err "  判定规则：前缀模式只允许停「unit 文件在前缀内」的 unit；本次未 stop/disable/写文件。"
          return 1
        fi
        case "${OLD_PID:-}" in
          '') ;;
          *)
            exe="$(proc_exe "$OLD_PID")"
            # **2.1.38 修法②**：systemd 报的 MainPID 也必须过路径约束。
            if ! own_exe_ok "$exe"; then
              err "拒绝停止：systemd 的 MainPID=$OLD_PID 的 exe=${exe:-unknown} 不在目标前缀 ${PFX_REAL:-/} 内。"
              err "  unit=$SERVICE unit_path=$SERVICE_PATH 端口=$PORTS"
              err "  该进程属于**另一个实例**（很可能是生产）：本次未发送任何信号、未写任何文件。"
              return 1
            fi
            ;;
        esac
        ;;
    esac
  fi

  # ② 端口持有者：exe=ebpdns **且路径在前缀内** ⇒ 自家；ebpdns 但前缀外 ⇒ 拒绝；否则 ⇒ 别的进程。
  for p in $PORTS; do
    while IFS=' ' read -r pid exe; do
      [ -n "${pid:-}" ] || continue
      if [ "$pid" = "?" ]; then
        FOREIGN_HOLDERS="${FOREIGN_HOLDERS}${p}|?|unknown"$'\n'
      elif ! is_own_exe "$exe"; then
        FOREIGN_HOLDERS="${FOREIGN_HOLDERS}${p}|${pid}|${exe:-unknown}"$'\n'
      elif own_exe_ok "$exe"; then
        case " $OLD_PIDS " in *" $pid "*) ;; *) OLD_PIDS="$OLD_PIDS $pid" ;; esac
      else
        NONPREFIX_HOLDERS="${NONPREFIX_HOLDERS}${p}|${pid}|${exe:-unknown}"$'\n'
      fi
    done <<<"$(port_holders "$p")"
  done
  OLD_PIDS="${OLD_PIDS# }"

  # **2.1.38 修法②**：前缀外的 ebpdns 一律拒绝 —— 事故 #1 就是把它当成了"自家旧实例"。
  if [ -n "$NONPREFIX_HOLDERS" ] && [ "$KEEP_RUNNING" != "1" ]; then
    err "拒绝把**目标前缀外**的 ebpdns 当成「自家旧实例」（2.1.38 隔离约束）："
    while IFS='|' read -r fp fpid fexe; do
      [ -n "$fp" ] || continue
      err "  端口 $fp 已被占用：pid=$fpid exe=${fexe:-unknown}（不在 ${PFX_REAL:-/} 内）"
    done <<<"$NONPREFIX_HOLDERS"
    err "判定规则：只有 realpath(/proc/<pid>/exe) 落在 ${PFX_REAL:-/} 内（或 unit 文件在前缀内）才可停止。"
    err "本次**未**发送任何信号、**未**调用 systemctl、**未**写任何文件。"
    err "修法：① 隔离实例请给专用配置 $CONF_FILE（端口别与生产重合）；或"
    err "      ② 显式指定端口：EBP_INSTALL_PORTS=\"<dns> <api>\" sudo -E ./install.sh start"
    return 1
  fi

  if [ -n "$FOREIGN_HOLDERS" ] && [ "$KEEP_RUNNING" != "1" ]; then
    err "端口被**其他进程**占用（不是 ebpdns），安装中止（未写任何文件）："
    while IFS='|' read -r fp fpid fexe; do
      [ -n "$fp" ] || continue
      err "  端口 $fp 已被占用：pid=$fpid exe=${fexe:-unknown}"
    done <<<"$FOREIGN_HOLDERS"
    err "修法：停止占用端口的进程后重跑。若它其实是旧版 ebpdns（但 exe 不叫 ebpdns），"
    err "      请手工停止；脚本只自动停止 exe 在前缀内的 ebpdns，或前缀内的 $SERVICE。"
    return 1
  fi

  if [ "$KEEP_RUNNING" = "1" ]; then
    if [ -n "$OLD_PIDS" ] || [ "$SERVICE_WAS_ACTIVE" = "1" ] || [ -n "$FOREIGN_HOLDERS" ] || [ -n "$NONPREFIX_HOLDERS" ]; then
      warn "--keep-running：检测到运行中的实例/端口占用（pid=${OLD_PID:-${OLD_PIDS:-unknown}}），按约定**不停止、不重启**。"
      while IFS='|' read -r fp fpid fexe; do
        [ -n "$fp" ] || continue
        warn "  端口 $fp 被 pid=$fpid exe=${fexe:-unknown} 占用（仅 WARN，不中止）"
      done <<<"$FOREIGN_HOLDERS"
      while IFS='|' read -r fp fpid fexe; do
        [ -n "$fp" ] || continue
        warn "  端口 $fp 被**前缀外的 ebpdns** pid=$fpid exe=${fexe:-unknown} 占用（仅 WARN，不中止、不停它）"
      done <<<"$NONPREFIX_HOLDERS"
      warn "  本次只更新文件；**新二进制将在下次重启后生效**。"
    fi
    return 0
  fi

  if [ "$SERVICE_WAS_ACTIVE" = "1" ] || [ -n "$OLD_PIDS" ]; then
    info "检测到旧实例在运行（pid=${OLD_PID:-${OLD_PIDS:-unknown}}），先停止再继续。"
  fi
  return 0
}

# 停旧实例：systemd 用 stop；无 systemd 用 SIGTERM → 等 5 s → SIGKILL。
# **2.1.38 修法④**：动手之前先把目标 pid/exe/unit 打印出来（可审计"到底动了谁"），
# 且 systemd 路径还要再过一遍 unit 归属校验（双保险：detect_running 已校验过一次）。
stop_own_instance() {
  local p
  if [ "$SERVICE_WAS_ACTIVE" = "1" ] && [ -z "$INSTALL_ROOT" ] && systemd_available; then
    if ! unit_scope_ok; then
      err "拒绝停止：$UNIT_SCOPE_ERR（unit=$SERVICE unit_path=$SERVICE_PATH）。"
      return 1
    fi
    log_target "unit=$SERVICE unit_path=$SERVICE_PATH pid=${OLD_PID:-unknown} exe=$(proc_exe "${OLD_PID:-0}")"
    log "停止运行中的服务：systemctl stop $SERVICE"
    if ! systemctl stop "$SERVICE" 2>/dev/null; then
      err "systemctl stop $SERVICE 失败。"
      return 1
    fi
    if wait_ports_free 15; then
      log "旧实例已停止（systemd stop，端口已释放）。"
      return 0
    fi
    err "systemctl stop 后 15 s 内端口仍未释放：$(ports_busy_detail)"
    err "请手工检查：systemctl status $SERVICE；ss -lntup"
    return 1
  fi
  [ -n "$OLD_PIDS" ] || return 0
  for p in $OLD_PIDS; do
    log_target "pid=$p exe=$(proc_exe "$p") 端口=$PORTS"
  done
  log "向旧实例发送 SIGTERM：pid=$OLD_PIDS"
  for p in $OLD_PIDS; do kill -TERM "$p" 2>/dev/null || true; done
  if wait_ports_free 5; then
    log "旧实例已退出（SIGTERM，等待 ≤5 s）。"
    return 0
  fi
  warn "SIGTERM 后 5 s 端口未释放，升级为 SIGKILL：pid=$OLD_PIDS"
  for p in $OLD_PIDS; do kill -KILL "$p" 2>/dev/null || true; done
  if wait_ports_free 5; then
    log "旧实例已退出（SIGKILL，等待 ≤5 s）。"
    return 0
  fi
  err "SIGKILL 后端口仍未释放：$(ports_busy_detail)"
  return 1
}

# ============================================================================
# 兼容旧行为的配置补救函数
# ============================================================================
inspect_existing_config() {
  local bin_dst="$1" conf="$2"
  warn "已存在 $conf，保留不覆盖（本地改动不会被冲掉）。"
  warn "  ① 用**已安装的二进制**复核这份配置："
  local out rc
  out="$("$bin_dst" check-config --config "$conf" 2>&1)" && rc=0 || rc=$?
  printf '%s\n' "$out" | sed 's/^/      /' >&2
  if [ "$rc" -ne 0 ]; then
    warn "      ⇒ check-config 退出码 $rc（配置**未通过**校验，见上面逐条 ERROR）"
  else
    warn "      ⇒ check-config 退出码 0（通过；WARN 只提示不阻断）"
  fi
  warn "  ② 与包内默认键集的差集（缺失键会让服务按内置默认值运行）："
  local mig
  mig="$("$bin_dst" migrate-config --config "$conf" --dry-run 2>&1)" && rc=0 || rc=$?
  printf '%s\n' "$mig" | grep -E '^MIGRATE-SUMMARY|^MIGRATE:' | sed 's/^/      /' >&2 || true
  case "$mig" in
    *"missing_keys: 0"*)
      warn "      ⇒ 该配置已含本版本全部顶层键，**无需迁移**。" ;;
    *)
      warn "      ⇒ 存在缺失键：可**只做加法**补齐（写前自动备份）："
      warn "           sudo $0 --migrate-config                      # 配置里已有 state_dir 时"
      warn "           sudo $0 --migrate-config --state-dir <专用目录> # 配置里**没有** state_dir 时必须给"
      warn "         或先用包内模板**整体覆盖**（同样先备份，会丢本地改动）："
      warn "           sudo $0 --adopt-new-defaults"
      warn "         也可只预览不改动：$bin_dst migrate-config --config $conf --dry-run" ;;
  esac
  warn "  ③ 语义与退出码见 README「安装与升级」/ PACKAGING 文档。"
}

apply_migrate_config() {
  local bin_dst="$1" conf="$2"
  local state_dir="${3:-}"
  log "--migrate-config：对 $conf 执行**只做加法**的键补齐（写前备份）……"
  if [ -n "$state_dir" ]; then
    log "  状态目录：显式 --state-dir $state_dir（**透传**给 migrate-config；不读配置里的值）"
  else
    local from_cfg
    from_cfg="$(cfg_state_dir "$conf")"
    if [ -n "$from_cfg" ]; then
      log "  状态目录：取配置里的 state_dir=$from_cfg（未给 --state-dir）"
    else
      warn "  状态目录：配置里**没有** state_dir，且本次**未给** --state-dir"
      warn "           ⇒ 二进制会以**退出码 3** 只做只读报告（**零写入**），"
      warn "             它**绝不会**默认落到生产路径 /var/lib/ebpdns/state。"
      warn "          要真落盘请加：sudo $0 --migrate-config --state-dir <专用目录>"
    fi
  fi
  local out rc
  local margs=(migrate-config --config "$conf")
  if [ -n "$state_dir" ]; then
    margs+=(--state-dir "$state_dir")
  fi
  out="$("$bin_dst" "${margs[@]}" 2>&1)" && rc=0 || rc=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  case "$rc" in
    0) log "--migrate-config 完成（退出码 0）" ;;
    2) err "--migrate-config 失败：配置不可迁移（退出码 2，文件未被改动）" ;;
    3) warn "--migrate-config **未落盘**（退出码 3）：该配置里**没有** \`state_dir\`，本次也没给 \`--state-dir\`\
  ⇒ 二进制只做了只读报告（**未改动任何文件**），因为它拒绝默认落到生产路径 \`/var/lib/ebpdns/state\`。\
  请显式给出状态目录后重跑：\`sudo $0 --migrate-config --state-dir <专用目录>\`\
  （或 \`$bin_dst migrate-config --config $conf --state-dir <专用目录>\`）" ;;
    4) warn "--migrate-config 已**写回**配置，但**提交点未更新**（退出码 4）：重锚 \`state/\` 失败，\
 最常见原因是服务正在运行（持有 \`state/.lock\`）。配置内容已是迁移后的内容；\
 停服后重跑 \`$bin_dst migrate-config --config $conf${state_dir:+ --state-dir $state_dir}\` 即可补齐提交点。" ;;
    *) err "--migrate-config 失败：IO/备份失败（退出码 $rc）" ;;
  esac
  return "$rc"
}

apply_adopt_new_defaults() {
  local conf="$1" tpl="$2"
  if [ ! -f "$tpl" ]; then
    err "--adopt-new-defaults：包内模板不存在（$tpl）—— 包不完整，已跳过。"
    return 1
  fi
  # **2.2.1（P2-10）**：模板与现有配置逐字节相同 ⇒ 没有必要备份/覆盖。
  if cmp -s "$tpl" "$conf"; then
    log "--adopt-new-defaults：模板与现有配置相同，跳过（不产生多余 .bak）"
    return 0
  fi
  local ts bak
  ts="$(date +%Y%m%d%H%M%S 2>/dev/null || echo 0)"
  bak="$conf.bak.$ts"
  log "--adopt-new-defaults：备份 $conf → $bak，然后用包内模板覆盖。"
  cp -p "$conf" "$bak" || { err "备份失败：未覆盖 $conf"; return 2; }
  install -m 0640 "$tpl" "$conf" || { err "覆盖失败：已保留备份 $bak"; return 2; }
  chown_service "$conf"
  log "--adopt-new-defaults 完成（旧配置在 $bak；本地改动**不会**被保留）"
  return 0
}

postinstall_check_config() {
  local strict=0
  [ "${STRICT_CONFIG:-0}" = "1" ] && strict=1
  [ -x "$BIN_DST" ] && [ -f "$CONF_FILE" ] || return 0
  local out rc
  out="$("$BIN_DST" check-config --config "$CONF_FILE" 2>&1)" && rc=0 || rc=$?
  if [ "$rc" -eq 0 ]; then
    case "$out" in
      *WARN:*)
        warn "安装后复核：$CONF_FILE 通过但有告警（来自**已安装**的二进制）："
        printf '%s\n' "$out" | sed 's/^/    /' >&2
        ;;
      *)
        log "安装后复核通过（已安装二进制 + 目标配置）：$(printf '%s' "$out" | tail -n1)"
        ;;
    esac
    return 0
  fi
  err "════════════════════════════════════════════════════════════════"
  err "⚠️  安装后复核未通过：$BIN_DST check-config --config $CONF_FILE → 退出码 $rc"
  err "     （这是服务**将要面对**的那一份二进制与配置，不是包内副本）"
  err "════════════════════════════════════════════════════════════════"
  printf '%s\n' "$out" | sed 's/^/    /' >&2
  err "修法：① 修正 $CONF_FILE 中的 ERROR；或"
  err "      ② sudo $0 --migrate-config        # 只做加法补齐缺失键（先备份）"
  err "      ③ sudo $0 --adopt-new-defaults    # 用包内模板覆盖（先备份）"
  if [ "$strict" = "1" ]; then
    err "STRICT_CONFIG=1：已在 enable/start **之前**中止（二进制与配置已就位）。"
    exit 2
  fi
  warn "继续（默认非阻断）：服务可能因该配置异常而启动失败，请留意 journalctl -u $SERVICE。"
  return 0
}

# ============================================================================
# systemd 可选：无 systemctl 时只装文件 + 打印手动启动命令
# ============================================================================
systemd_available() {
  case "$SYSTEMD_MODE" in
    off) return 1 ;;
    on) return 0 ;;
  esac
  command -v systemctl >/dev/null 2>&1 || return 1
  # 容器里常有 systemctl 二进制但没有 systemd（PID1 不是 systemd）。
  if command -v systemctl >/dev/null 2>&1; then
    local st
    st="$(systemctl is-system-running 2>/dev/null || true)"
    case "$st" in
      running|degraded|starting) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 1
}

# 无运行账号时，把 unit 的 User/Group 临时改成 root（并 WARN），避免"装完起不来"。
#
# **2.2.0 终审（P1，前缀隔离）**：`EBP_INSTALL_ROOT` 模式下列表里的绝对路径
# （ExecStart / WorkingDirectory / ReadWritePaths）也必须指向前缀，否则前缀 unit
# 一旦被 systemd 加载，启动的仍是**生产二进制 + 生产配置**。`StateDirectory=` /
# `ConfigurationDirectory=` 是 systemd 的全局目录语义（无法加前缀），前缀模式下注释掉。
prepare_unit() {
  local dst="$1" src="$2"
  local work="$src"
  local tmp=""
  if [ -n "$INSTALL_ROOT" ]; then
    tmp="$(mktemp 2>/dev/null || echo "$dst.tmp.$$")"
    local e_bin e_conf e_state
    e_bin="$(_sed_repl_escape "$BIN_DST")"
    e_conf="$(_sed_repl_escape "$CONF_DIR")"
    e_state="$(_sed_repl_escape "$STATE_DIR")"
    if ! sed -E \
      -e "s#/usr/local/bin/ebpdns#${e_bin}#g" \
      -e "s#/etc/ebpdns#${e_conf}#g" \
      -e "s#/var/lib/ebpdns#${e_state}#g" \
      -e 's/^(StateDirectory|ConfigurationDirectory)=/# [prefix install] \1=/' \
      "$src" >"$tmp"; then
      rm -f "$tmp"
      err "生成前缀 systemd unit 失败：$src"
      return 1
    fi
    work="$tmp"
  fi
  if have_user && have_group; then
    install -m 0644 "$work" "$dst"
    [ -z "$tmp" ] || rm -f "$tmp"
    return 0
  fi
  warn "运行账号 $RUN_USER:$RUN_GROUP 不存在：本次安装的 systemd unit 将临时使用 User=root/Group=root。"
  warn "  修复后重跑安装即可恢复 User=$RUN_USER（不会静默留下起不来的服务）。"
  sed -e 's/^User=.*/User=root/' -e 's/^Group=.*/Group=root/' "$work" >"$dst"
  chmod 0644 "$dst"
  [ -z "$tmp" ] || rm -f "$tmp"
}

manual_start_hint() {
  log "未检测到可用的 systemd：已只安装文件，可用下面的命令手动启动："
  log "  $BIN_DST --config $CONF_FILE --foreground"
  log "  后台示例：nohup $BIN_DST --config $CONF_FILE --foreground >/var/log/ebpdns.log 2>&1 &"
  log "  或自行编写 systemd/OpenRC/s6 服务（unit 模板：$SERVICE_SRC）"
}

# >>> 242B BEGIN P0-3-plan >>> #
# **2.1.42-B（P0-3）**：`--dry-run` 的卸载计划（**只打印，不写系统**）。
# 必须在 uninstall / purge / stop / disable / rm 任何分派之前调用。
print_uninstall_plan() {
  log "[dry-run] uninstall 目标前缀：${INSTALL_ROOT:-<系统级>}（realpath=${PFX_REAL:-/}）；unit=$SERVICE（$SERVICE_PATH）"
  if [ -n "$INSTALL_ROOT" ] && [ -f "$SERVICE_DIR/ebpdns.service" ] && [ "$SERVICE" != "ebpdns.service" ]; then
    log "[dry-run] 检测到旧布局遗留 unit：$SERVICE_DIR/ebpdns.service（真实执行时只会删文件，不对它执行 systemctl）"
  fi
  log "[dry-run] 将停止并禁用：$SERVICE（仅当前缀内 unit 可证明归属时）"
  log "[dry-run] 将删除：$SERVICE_PATH $BIN_DST $WEB_DST"
  if [ -n "$INSTALL_ROOT" ]; then
    log "[dry-run] 前缀安装：只清理前缀内带归属标记的 ebpdns-ula.service（含 *.wants 链接）与 $ULA_FILE；旧位置 $LEGACY_ULA_FILE 只提示、不读不删；不触碰宿主地址/systemd"
  else
    log "[dry-run] 将清理自动 ULA：ebpdns-ula.service（仅首行带归属标记且 root 属主；常规文件，nlink>1 的 root 备份也会 unlink）与 $ULA_FILE 记录的地址（须 root:root 0600 且与 unit 的地址+接口一致）；旧位置 $LEGACY_ULA_FILE 只提示、不读不删；不一致则保留地址并给手工指引；**不执行 systemctl stop**（旧 unit 的 ExecStop 会删地址）"
  fi
  if [ "$PURGE" = "1" ]; then
    log "[dry-run] --purge：将删除 $CONF_DIR 与 $STATE_DIR（不可恢复）"
  else
    log "[dry-run] 保留：$CONF_DIR 与 $STATE_DIR"
  fi
  log "[dry-run] 未执行任何 systemctl、未删除任何文件（文件树 md5 应保持不变）。"
}

# <<< 242B END P0-3-plan <<< #
# **2.2.5（P2-A6）**：卸载后清理**派生空父目录**（只 rmdir 空目录，绝不删用户文件）。
#
# 背景（2.2.4/R-5）：`uninstall --purge` 删掉 bin/web/config/state 后，`install -d` 建的
# `usr/local/share/ebpdns`、`etc/ebpdns`、`var/lib/ebpdns` 仍留空 —— 反复安装/卸载会
# 留下空骨架，也让"是否卸载干净"无法用目录判据验证。
#
# 边界：
# * 只处理**应用专属目录**（`share/ebpdns`、`/etc/ebpdns`、`/var/lib/ebpdns`），
#   不碰 `/usr/local/bin`、`/etc`、`/var/lib` 等系统目录；
# * 一律用 `rmdir`（目录非空即失败并停止向上），因此**不可能删到用户文件**；
# * 前缀模式下继续向上回收**空**的派生父目录，直到前缀根（同样只删空目录）。
prune_empty_app_dirs() {
  local d p
  for d in "$(dirname "$WEB_DST")" "$CONF_DIR" "$STATE_DIR" "$ULA_DIR"; do
    [ -d "$d" ] || continue
    rmdir "$d" 2>/dev/null || continue
    [ -n "$INSTALL_ROOT" ] || continue
    p="$(dirname "$d")"
    while [ "$p" != "$INSTALL_ROOT" ] && [ "$p" != "/" ] && [ -n "$p" ]; do
      rmdir "$p" 2>/dev/null || break
      p="$(dirname "$p")"
    done
  done
}

# ============================================================================
# **2.4.4（ULA）**：地址文本规范化 / 内核地址查询 / 归属判据
# ============================================================================
# 规范化 IPv6 地址文本：小写、每组去前导零、`::` 展开成 8 组、保留 `/前缀长度`。
#
# 为什么需要：内核 `ip -o addr` 总是输出**压缩**形式（组内前导零被删，如
# `fdd7:854a:0895::1/64` -> `fdd7:854a:895::1/64`），而 2.4.3 记录的是生成时的 4 位
# 十六进制组。字符串直接比较 ⇒ 把自己的地址误判成 external（重复安装/FORCE 不接管），
# uninstall 的 `grep -F` 也删不掉地址。这里只做**比较**用的规范形式（展开成 8 组）。
_ula_norm_addr() {
  local a="${1:-}"
  [ -n "$a" ] || {
    printf '\n'
    return 0
  }
  printf '%s\n' "$a" | awk '
    function strip(g) { sub(/^0+/, "", g); return (g == "" ? "0" : g) }
    function norm(s,   i, n, p, plen, L, R, nl, nr, lg, rg, out, pad, g) {
      s = tolower(s)
      p = index(s, "/")
      if (p > 0) {
        plen = substr(s, p + 1); s = substr(s, 1, p - 1)
        sub(/^0+/, "", plen); if (plen == "") plen = "0"
      } else plen = ""
      g = 0
      if (index(s, "::") > 0) {
        p = index(s, "::")
        L = substr(s, 1, p - 1); R = substr(s, p + 2)
        nl = (L == "") ? 0 : split(L, lg, ":")
        nr = (R == "") ? 0 : split(R, rg, ":")
        if (nl + nr > 8) return s
        pad = 8 - nl - nr
        for (i = 1; i <= nl; i++) out[++g] = strip(lg[i])
        for (i = 1; i <= pad; i++) out[++g] = "0"
        for (i = 1; i <= nr; i++) out[++g] = strip(rg[i])
      } else {
        n = split(s, lg, ":")
        if (n != 8) return s
        for (i = 1; i <= 8; i++) out[++g] = strip(lg[i])
      }
      s = out[1]
      for (i = 2; i <= 8; i++) s = s ":" out[i]
      return (plen == "" ? s : s "/" plen)
    }
    { print norm($0) }'
}

# 内核地址里"语义等于 $2"的那一条（输出内核原始文本）；没有 ⇒ 返回 1。
_ula_kernel_addr() {
  local iface="$1" want="$2" norm_want a
  [ -n "$iface" ] && [ -n "$want" ] || return 1
  norm_want="$(_ula_norm_addr "$want")"
  [ -n "$norm_want" ] || return 1
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    if [ "$(_ula_norm_addr "$a")" = "$norm_want" ]; then
      printf '%s\n' "$a"
      return 0
    fi
  done < <(ip -6 -o addr show dev "$iface" scope global 2>/dev/null |
    awk '$4 ~ /^f[cd][0-9a-fA-F]{2}:/ {print $4}')
  return 1
}

# **2.4.9（P3-05）**：同一接口上"地址部分相同、仅前缀长度不同"的内核条目（输出内核原始文本）。
# 用于 uninstall 的 not-found 分支：记录/unit 写 `/64`、内核被 root 手工改成 `/48` 时，
# 不能把地址当"不在接口上"就删记录；先按忽略 plen 的比较发现残留，WARN + 保留记录 + 手工指引。
_ula_kernel_addr_anyplen() {
  local iface="$1" want="$2" norm_want a bare
  [ -n "$iface" ] && [ -n "$want" ] || return 1
  norm_want="$(_ula_norm_addr "$want")"
  norm_want="${norm_want%%/*}"
  [ -n "$norm_want" ] || return 1
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    bare="$(_ula_norm_addr "$a")"
    bare="${bare%%/*}"
    if [ "$bare" = "$norm_want" ]; then
      printf '%s\n' "$a"
      return 0
    fi
  done < <(ip -6 -o addr show dev "$iface" scope global 2>/dev/null |
    awk '$4 ~ /^f[cd][0-9a-fA-F]{2}:/ {print $4}')
  return 1
}

# 接口上的 ULA（fd00::/8 + fc00::/8）—— 外部 ULA 判据用。
_ula_iface_addrs() {
  ip -6 -o addr show dev "${1:-}" scope global 2>/dev/null |
    awk '$4 ~ /^f[cd][0-9a-fA-F]{2}:/ {print $4}'
}

# **2.4.6（P3-06）**：安装器形态判据 —— 先规范化再比较，接受内核自己的压缩形式
# （`fd00::1/64` 与 `fd00:0:0::1/64` 等价）。生成逻辑 `fd%02x:%x:%x::1` 在 g2=g3=0 时
# 内核就显示 `fd00::1/64`；2.4.5 的兜底正则只认未压缩写法，会漏删自己的地址。
_ula_addr_is_installer_shape() {
  local n=""
  n="$(_ula_norm_addr "${1:-}")"
  [ -n "$n" ] || return 1
  printf '%s\n' "$n" |
    grep -Eq '^fd[0-9a-f]{2}:[0-9a-f]{1,4}:[0-9a-f]{1,4}:0:0:0:0:1(/[0-9]{1,3})?$'
}

# **2.4.5（ULA）**：unit 归属标记。本安装器写出的 ULA unit：归属标记必须在**首行**
# （容忍 CRLF），不能"任意行出现即认领"。
ULA_UNIT_MARKER='# Managed by ebpdns install.sh (auto ULA); safe to remove on uninstall.'

# **2.4.9（P2-01）**：ULA unit 文件名。生产默认固定 `ebpdns-ula.service`；`EBP_ULA_UNIT_NAME`
# 只作为**隔离测试缝**（真实 systemd 用例用唯一的临时 unit 名，绝不触碰生产 unit）。
# 名字必须显式以 `.service` 结尾且只含 systemd 合法字符 —— 拒绝 `/`、`..`、空白/控制字符，
# 防止把 `SERVICE_DIR` 拼到目录外；非法名字 ⇒ 调用方 fail-closed（不会回退到生产名）。
ULA_UNIT_NAME="${EBP_ULA_UNIT_NAME:-ebpdns-ula.service}"
# **2.5.0（P3-04）**：`EBP_ULA_UNIT_NAME` 是测试缝，绝不能成为"遮蔽系统 unit"的通道。
# 除形状（`.service`、无路径、无 `..`、合法字符）外，还必须拒绝：
#   ① 主服务 unit（`$SERVICE` / `ebpdns.service`）；
#   ② 任何已存在于 systemd unit 搜索路径、且**不是本安装器写过**（首行无归属标记）的 unit
#      —— 典型 Debian 的 `ssh.service` 只在 `/usr/lib/systemd/system`，2.4.9 只查 `/etc`
#      所以会漏；现在覆盖 /etc、/usr/lib、/lib、/run。
# 非法 ⇒ 返回 1；调用方一律 fail-closed（不回退到生产名）。
_ula_unit_name() {
  local n="${ULA_UNIT_NAME:-ebpdns-ula.service}" d p
  case "$n" in
    *.service) ;;
    *) return 1 ;;
  esac
  case "$n" in
    '' | .* | */* | *..* | *[!A-Za-z0-9_.@-]*) return 1 ;;
  esac
  if [ "$n" = "ebpdns.service" ] || [ "$n" = "${SERVICE:-ebpdns.service}" ]; then
    return 1
  fi
  # **2.5.0（P3-04）边界**：默认名 `ebpdns-ula.service` 允许"已存在但无归属标记"的文件 ——
  # 2.4.3/2.4.4 旧安装器产物的首行没有 marker，若在这里一律拒绝，默认升级就无法识别/重写它
  # （恰恰是 P2-01 要修的场景）。旧 unit 的真伪由调用方继续按"旧模板签名 + root 属主 +
  # 安装器形态地址当前在接口上"取证；无法证明就保留不动。
  # 只有**改名的测试缝**才拒绝"已存在且不是本安装器写过"的 systemd unit（防遮蔽 ssh 等）。
  if [ "$n" != "ebpdns-ula.service" ]; then
    for d in "$SERVICE_DIR" /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /run/systemd/system; do
      [ -n "$d" ] || continue
      p="$d/$n"
      if [ -e "$p" ] || [ -L "$p" ]; then
        _ula_unit_owned "$p" || return 1
      fi
    done
  fi
  printf '%s\n' "$n"
}

_ula_unit_owned() {
  local f="${1:-}" first=""
  if [ ! -f "$f" ]; then return 1; fi
  first="$(head -n 1 "$f" 2>/dev/null | tr -d '\r')"
  if [ "$first" = "$ULA_UNIT_MARKER" ]; then return 0; fi
  return 1
}

# ============================================================================
# **2.4.8**：ULA 记录的信任边界与原子读/写（单一来源 = 本段）
#
# 2.4.5/2.4.6/2.4.7 的历史问题：
#   * P2-01（2.4.5）：记录写在 `/etc/ebpdns`（属主 = 服务账号 ebpdns，0750），临时名可预测、
#     `mv -f` 会跟随指向目录的符号链接 ⇒ 服务账号可诱导 root 写/截断任意文件；
#   * P2-02（2.4.5）：可信性判断是 `stat → read` 两次路径访问，父目录可写 ⇒ TOCTOU；
#   * P2-01（2.4.7 复审）：2.4.7 把"2.4.4 遗留 0640"判据改成 `uid==989 && gid==990`，
#     这恰好是服务账号新建文件的默认属主 ⇒ 运行中的服务进程自己就能伪造
#     `/etc/ebpdns/ula.addr`（237 实测 `.bak` 文件即由该进程创建）⇒ 判据零成本可伪造。
#
# 2.4.8/2.4.9 的边界（**不再信任旧位置内容**；2.4.9 补齐卸载/ExecStop 与 fd 前置）：
#   1. 记录**位置**仍是 `/etc/ebpdns-ula/ula.addr`（root:root 0700 目录、记录 root:root
#      0600；前缀安装为 `$INSTALL_ROOT/etc/ebpdns-ula/`）；
#   2. 写入：唯一随机名 + `set -C`（O_EXCL 语义）+ umask 077 + 显式 0600 + root:root +
#      fsync + rename（`mv -T` 优先，绝不跟随目录符号链接；目标目录 root-only ⇒ 服务账号
#      无法预置临时名/替换目标）；
#   3. 读取：`open` 一次 → `fstat` **同一个 fd** → 从同一 fd 读内容，`lstat` 与 `fstat`
#      的 `dev:ino` 必须相等（符号链接/换文件/换目录一律拒绝）⇒ 无 TOCTOU 窗口；
#      该 fstat 依赖 `/proc/self/fd`（Linux）或 `/dev/fd`；**2.4.9（P3-01）起**两者皆无时
#      `_ula_fd_require` 在**任何**加/删地址、写/删记录、建/删 unit 之前 fail-closed
#      （父 shell 只 WARN 一次 + 手工/换环境指引），依赖表见 docs/PACKAGING.md；
#   4. 严格判据（新位置）：普通文件、单硬链接、uid=0、gid=0、mode=0600；**2.4.9（P3-04）**
#      还要求内容能解析成 `iface addr` —— 空/首行空/非法内容视为损坏态（安装期重建、
#      卸载期保留）；
#   5. **迁移/重建的唯一权威 = root-owned managed unit**（`$SERVICE_DIR/ebpdns-ula.service`）：
#      首行归属标记 + 普通文件 + root 属主 + 单链接 + 组/其他不可写；**2.4.9（P3-07）**
#      只解析 `^ExecStart=` 行（支持 `\` 续行），要求 `addr add <fdXX:…:1>` 与 `dev <iface>`
#      在同一条命令、无多候选歧义，且该地址**当前确实在接口上** ⇒ 才允许写新记录。
#      旧位置 `/etc/ebpdns/ula.addr` **只做存在性提示**（`_ula_legacy_hint`），内容/属主
#      **不参与任何授权**；无 managed unit ⇒ 不迁移 + 明确 WARN；
#   6. **失败可重试**（P2-02）：写新记录后必须回读校验（root:root 0600 单链接、内容一致）；
#      失败 ⇒ 删除**本轮**写入的新记录（不留半成品）、旧文件原样保留、WARN；下一次安装/升级
#      重新尝试。可重试判据 = 新记录缺失或属"明确伪造"；`nlink>1` 等保留类不覆盖；
#   7. 不可信新记录只在**明确伪造**（符号链接/非普通文件、非 root 属主、组或其他可写）时
#      删除；`nlink>1`（root 硬链接备份）、目录等只忽略、保留文件，也不据此删地址；
#      **2.4.9（P3-03）**：目录单独 WARN 并提示 `rmdir`（`rm -f` 对目录无效）；
#   8. 属性读取能力预检：GNU `stat -c` → BSD `stat -f` → `ls -ln` 兜底；三者皆无
#      ⇒ fail closed：跳过 ULA 记录管理（不写、不删、不改地址），只打 WARN。**2.4.9（P3-06）**
#      `ls` 兜底接受目录类型 `d`，目录权限可校验；
#   9. **卸载（2.4.9/P2-01）**：地址删除 = managed unit + 受管记录一致（地址+接口），
#      且**只由 uninstall 显式 `ip -6 addr del`**；unit 清理**永不 `systemctl stop`**
#      （保留路径只 disable + 删 unit + daemon-reload，旧 unit 的 ExecStop 不会执行），
#      安装器生成的 unit **不含 `ExecStop`**。记录/unit 地址与内核仅前缀长度不同
#      （P3-05）⇒ WARN + 保留记录 + 精确手工指令，不静默删记录。
# ============================================================================
ULA_STAT_MODE="" # gnu | bsd | ls | none

# 属性读取能力探测（只探一次；`$1` 必须是已存在的路径，默认 `$0`）。
_ula_stat_probe() {
  local f="${1:-$0}" out=""
  [ -n "$ULA_STAT_MODE" ] && return 0
  # 被探测路径可能尚未创建（例如首次安装时的记录目录）⇒ 退回脚本自身做能力探测。
  [ -e "$f" ] || f="$0"
  if out="$(stat -c '%u %a' -- "$f" 2>/dev/null)" && [[ "$out" =~ ^[0-9]+[[:space:]][0-7]+$ ]]; then
    ULA_STAT_MODE=gnu
  elif out="$(stat -f '%u %Lp' -- "$f" 2>/dev/null)" && [[ "$out" =~ ^[0-9]+[[:space:]][0-7]+$ ]]; then
    ULA_STAT_MODE=bsd
  elif ls -lndi -- "$f" >/dev/null 2>&1; then
    ULA_STAT_MODE=ls
  else
    ULA_STAT_MODE=none
  fi
  [ "$ULA_STAT_MODE" != "none" ]
}

# `ls -l` 权限串 → 三位八进制；setuid/setgid/sticky 一律拒绝（不当作可信记录）。
# **2.4.9（P3-06）**：`ls` 兜底也要能校验**目录**（`ls -l` 首字符 `d`）。2.4.8 只接受 `-`，
# 于是"只有 ls、没有可用 stat"时 `ula_record_dir_prepare` 在记录目录上永远失败且无 WARN。
# 类型判据由调用方（`-d`/`-f`/`-L`）负责；这里只解析权限位。
_ula_mode_to_octal() {
  local m="${1:-}" i d c out=""
  [ "${#m}" -ge 10 ] || return 1
  case "${m:0:1}" in - | d) ;; *) return 1 ;; esac
  for i in 1 4 7; do
    d=0
    c="${m:$i:1}"
    [ "$c" = "r" ] && d=$((d + 4))
    c="${m:$((i + 1)):1}"
    [ "$c" = "w" ] && d=$((d + 2))
    c="${m:$((i + 2)):1}"
    case "$c" in
      x) d=$((d + 1)) ;;
      s | S | t | T) return 1 ;;
    esac
    out="$out$d"
  done
  printf '%s\n' "$out"
}

# `ls -ln` 兜底：输出 "uid gid mode nlink 0:inode"（无 device ⇒ dev 固定 0）。
# `$2=1` 时 `-L` 跟随符号链接（用于 /proc/self/fd/<n> 的 fstat 等价物）。
_ula_meta_ls() {
  local f="$1" follow="${2:-0}" out="" ino m nlink uid gid mode
  if [ "$follow" = "1" ]; then
    out="$(ls -lndiL -- "$f" 2>/dev/null)" || return 1
  else
    out="$(ls -lndi -- "$f" 2>/dev/null)" || return 1
  fi
  [ -n "$out" ] || return 1
  # shellcheck disable=SC2086
  set -- $out
  ino="${1:-}" m="${2:-}" nlink="${3:-}" uid="${4:-}" gid="${5:-}"
  mode="$(_ula_mode_to_octal "$m")" || return 1
  case "$nlink" in '' | *[!0-9]*) return 1 ;; esac
  case "$uid" in '' | *[!0-9]*) return 1 ;; esac
  case "$gid" in '' | *[!0-9]*) return 1 ;; esac
  printf '%s %s %s %s 0:%s\n' "$uid" "$gid" "$mode" "$nlink" "$ino"
}

# 路径属性（lstat：**不**跟随符号链接）。输出 "uid gid mode nlink dev:ino"。
_ula_meta_path() {
  local f="${1:-}" out=""
  case "$ULA_STAT_MODE" in
    gnu) out="$(stat -c '%u %g %a %h %d:%i' -- "$f" 2>/dev/null)" || return 1 ;;
    bsd) out="$(stat -f '%u %g %Lp %l %d:%i' -- "$f" 2>/dev/null)" || return 1 ;;
    ls) out="$(_ula_meta_ls "$f" 0)" || return 1 ;;
    *) return 1 ;;
  esac
  [ -n "$out" ] || return 1
  printf '%s\n' "$out"
}

# fd 属性（fstat：内核按已打开 inode 解析，与路径无关）。结果写入**全局** `ULA_FD_META`
#（不再用命令替换：命令替换 = 子 shell，父 shell 的"只警告一次"标志会丢 —— P3-01）。
#
# **2.4.8（P3-01）**：`/proc/self/fd`（Linux）/`/dev/fd`（BSD/macOS）能力在**父 shell** 里
# 探测一次（`ula_record_dir_prepare` / `ula_migrate_legacy_record` / `uninstall_ula` 入口），
# 缺失时只 WARN 一次；读路径只查缓存结果并 fail-closed（不写、不删、不改地址）。
# `ULA_FD_DIRS` 是**测试缝**：指向不存在的目录即可覆盖"两者皆无"分支；它只能收窄能力，
# 不能放宽任何信任判据（`_ula_read_once` 仍要求 lstat/fstat 的 dev:ino 一致）。
ULA_FD_WARNED=0
# **2.5.0（P3-10）**：fail-closed 文案也只打一次。2.4.9 的 `_ula_fd_require` 在
# `ula_record_dir_prepare`/`ula_migrate_legacy_record`/`auto_configure_ula`/`uninstall_ula`
# 各调一次 ⇒ 缺 fd 时同一句话重复 3–4 次，与文档"只 WARN 一次"不符；标志放在父 shell。
ULA_FD_FAIL_WARNED=0
ULA_FD_CAP=""
ULA_FD_DIRS="${ULA_FD_DIRS:-/proc/self/fd /dev/fd}"
ULA_FD_META=""

# 能力探测（父 shell 调用；只 WARN 一次）。
_ula_fd_probe() {
  local d=""
  if [ -z "$ULA_FD_CAP" ]; then
    ULA_FD_CAP=0
    for d in $ULA_FD_DIRS; do
      if [ -d "$d" ]; then
        ULA_FD_CAP=1
        break
      fi
    done
  fi
  if [ "$ULA_FD_CAP" != "1" ] && [ "$ULA_FD_WARNED" != "1" ]; then
    ULA_FD_WARNED=1
    warn "ULA：缺少 /proc/self/fd 与 /dev/fd（无法对同一 fd 做 fstat）⇒ 记录读取 fail-closed（不写、不删、不改地址）。"
  fi
  return 0
}

# **2.4.9（P3-01）**：fd 能力是 ULA **全部写/删/建动作**的前置条件，不再只是"读失败"。
# 2.4.8 的 `_ula_fd_probe` 只 WARN，`auto_configure_ula` 仍在缺 fd 时加地址/写记录/建 unit，
# 与"不写/不删/不改地址"的声明相矛盾。现在凡"可能写记录/改地址/建删 unit"的入口都在
# **动作之前**调用本函数；缺 fd ⇒ 返回 1，调用方跳过整个 ULA 动作（fail-closed）。
# 只读探测/纯语法函数（`_ula_norm_addr`/`_ula_parse_record`/`_ula_unit_*`）不调用它。
_ula_fd_require() {
  _ula_fd_probe
  if [ "$ULA_FD_CAP" != "1" ]; then
    if [ "$ULA_FD_FAIL_WARNED" != "1" ]; then
      ULA_FD_FAIL_WARNED=1
      warn "ULA：fd 能力缺失 ⇒ 本次跳过 ULA 管理（fail-closed：不加/不删地址、不写/不删记录、不建/不删 unit）。请改在具备 /proc/self/fd 或 /dev/fd 的环境重跑，或手工配置 ULA。"
    fi
    return 1
  fi
  return 0
}

# 成功时把 "uid gid mode nlink dev:ino" 写入全局 ULA_FD_META（stdout 不再使用）。
_ula_meta_fd() {
  local fd="${1:-}" d="" p="" out=""
  ULA_FD_META=""
  [ -n "$fd" ] || return 1
  [ -n "$ULA_FD_CAP" ] || _ula_fd_probe
  [ "$ULA_FD_CAP" = "1" ] || return 1
  for d in $ULA_FD_DIRS; do
    if [ -e "$d/$fd" ]; then
      p="$d/$fd"
      break
    fi
  done
  [ -n "$p" ] || return 1
  case "$ULA_STAT_MODE" in
    gnu) out="$(stat -L -c '%u %g %a %h %d:%i' -- "$p" 2>/dev/null)" || return 1 ;;
    bsd) out="$(stat -L -f '%u %g %Lp %l %d:%i' -- "$p" 2>/dev/null)" || return 1 ;;
    ls) out="$(_ula_meta_ls "$p" 1)" || return 1 ;;
    *) return 1 ;;
  esac
  [ -n "$out" ] || return 1
  ULA_FD_META="$out"
  return 0
}

# open 一次 + fstat 同一 fd + 从同一 fd 读**完整内容**。
# 返回 1：缺失/打开失败/非普通文件/lstat 与 fstat 的 dev:ino 不一致（被换过/符号链接）。
#
# **2.5.0（P3-03）**：2.4.9 只 `read` 首行 ⇒ "首行合法 + 尾随垃圾/多行"仍算就绪，安装期不重建、
# 卸载期按首行删地址后 `rm` 整个文件。现在整份内容一起读出；`_ula_parse_record` 拒绝换行/
# 多余字段 ⇒ 多行/尾随垃圾一律按"可信但内容非法（损坏态）"处理（安装期重建、卸载期保留）。
_ula_read_once() {
  local f="${1:-}" pre="" post="" fd="" content=""
  [ -n "$f" ] || return 1
  [ -L "$f" ] && return 1
  [ -f "$f" ] || return 1
  _ula_stat_probe "$f" || return 1
  pre="$(_ula_meta_path "$f")" || return 1
  exec {fd}<"$f" 2>/dev/null || return 1
  _ula_meta_fd "$fd" || {
    exec {fd}<&- 2>/dev/null || true
    return 1
  }
  post="$ULA_FD_META"
  if [ "${pre##* }" != "${post##* }" ]; then
    exec {fd}<&- 2>/dev/null || true
    return 1
  fi
  # 从**同一个 fd** 读全部字节（不是只读首行）。
  content="$(command cat <&"$fd" 2>/dev/null)" || content=""
  exec {fd}<&- 2>/dev/null || true
  printf '%s\n%s\n' "$post" "$content"
}

# 严格判据（新位置）：普通文件、单链接、root:root 0600。成功时输出记录内容。
_ula_record_read_trusted() {
  local f="${1:-}" out="" meta="" line="" u="" g="" m="" n="" devino=""
  out="$(_ula_read_once "$f")" || return 1
  meta="${out%%$'\n'*}"
  line="${out#*$'\n'}"
  read -r u g m n devino <<<"$meta"
  case "$m" in [0-7][0-7][0-7]) ;; *) return 1 ;; esac
  [ "$u" = "0" ] || return 1
  [ "$g" = "0" ] || return 1
  [ "$n" = "1" ] || return 1
  [ $((8#$m)) -eq $((8#600)) ] || return 1
  printf '%s\n' "$line"
}

# **2.4.8（P2-01/P2-04）**：旧位置 `/etc/ebpdns/ula.addr` 只做**存在性提示**。
#
# 2.4.4 的写入把记录放在服务账号可写的 `/etc/ebpdns`（237 实测 0750 owner=989）；运行中的
# 服务进程本身就能创建 "989:990、0640、nlink=1" 的文件（同一进程创建过 config.json.bak.*）⇒
# 任何基于该文件内容/属主的判据都可被它零成本伪造（ADVERSARIAL-247 P2-01）。2.4.8 起：
#   * **不再读取其内容**（没有 `_ula_legacy_read`，没有 uid/gid 判据）；
#   * 不参与迁移授权、不参与地址删除；
#   * 文件原样保留（P2-04：删除会销毁唯一恢复线索），只提示运维如何重新生成/手工清理。
_ula_legacy_hint() {
  local f="${LEGACY_ULA_FILE:-}"
  [ -n "$f" ] || return 1
  if [ -e "$f" ] || [ -L "$f" ]; then
    warn "ULA：旧位置记录 $f 存在，但 2.4.8 起**不读取、不信任其内容**（服务账号可写该目录，内容可伪造）⇒ 不用于迁移/地址删除，原文件保留。"
    warn "     旧位置文件不会被自动接管。如需 root-only 记录/unit：接口上**没有外部 ULA** 时可用 'EBP_ULA=auto EBP_ULA_FORCE=1 ./install.sh start' 重新生成；接口已有外部 ULA 时安装器不接管（FORCE 也不会），请先手工移除该地址或用 EBP_ULA_IFACE=<其它接口> 指定新接口后重跑。"
    warn "     确认无用后可手工删除该旧文件。"
    return 0
  fi
  return 1
}

# 记录内容校验：恰好一行、两个字段（接口 + 安装器形态地址）。成功时输出规范化的一行。
# **2.5.0（P3-03）**：显式拒绝换行/回车（多行、尾随垃圾、CRLF），只接受单行 canonical
# `iface addr[/plen]`；多余空白/第三个字段同样拒绝。
_ula_parse_record() {
  local line="${1:-}" iface="" addr="" parsed=""
  [ -n "$line" ] || return 1
  case "$line" in *$'\n'* | *$'\r'*) return 1 ;; esac
  case "$line" in *[[:space:]]*) ;; *) return 1 ;; esac
  iface="${line%%[[:space:]]*}"
  addr="${line#*[[:space:]]}"
  addr="${addr#"${addr%%[![:space:]]*}"}"
  [ -n "$iface" ] && [ -n "$addr" ] || return 1
  case "$addr" in *[[:space:]]*) return 1 ;; esac
  case "$iface" in
    '' | *[!A-Za-z0-9_.:-]*) return 1 ;;
  esac
  # 记录内容只做**语法**校验（2 字段 + IPv6/前缀长度）；是否"安装器形态"由删除
  # 地址/接管记录处单独判定 —— root 手写的公网地址记录必须能被读出并**拒绝删除**
  # （U12），不能因为"不是安装器形态"就在读取阶段被当成垃圾删掉。
  case "$addr" in *:*) ;; *) return 1 ;; esac
  printf '%s\n' "$addr" | grep -Eq '^[0-9a-fA-F:]+(/[0-9]{1,3})?$' || return 1
  # 注意：这里**保留**记录里的地址文本（内核/unit 用它做 grep -F 交叉校验）；
  # 规范化只用于比较（`_ula_kernel_addr`/形态判据内部各自规范化）。
  printf '%s %s\n' "$iface" "$addr"
}

# managed unit 的 ExecStart 行（仅 `^ExecStart=`；支持 `\` 续行）。每行一条逻辑命令。
# **2.4.9（P3-07）**：2.4.8 用 `awk` 扫**全文件**第一个 `add`/`dev` —— 注释/Description 里
# 写一行 `# see add fd00::99 dev ens18` 就能伪造取证。现在只解析 ExecStart，且要求
# `addr add <地址>` 与 `dev <接口>` 出现在**同一条** ExecStart 命令里。
_ula_unit_execstart_cmds() {
  local f="${1:-}" raw="" cur="" have=0
  [ -r "$f" ] || return 1
  while IFS= read -r raw || [ -n "$raw" ]; do
    raw="${raw%$'\r'}"
    if [ "$have" = "1" ]; then
      cur="$cur $raw"
    else
      case "$raw" in
        ExecStart=*) cur="${raw#ExecStart=}"; have=1 ;;
        *) continue ;;
      esac
    fi
    case "$cur" in
      *\\) cur="${cur%\\}"; continue ;;
    esac
    printf '%s\n' "$cur"
    cur=""
    have=0
  done <"$f"
  if [ "$have" = "1" ]; then printf '%s\n' "$cur"; fi
  return 0
}

# 从 managed unit 的 ExecStart 取证 "iface addr"（仅解析；不要求地址当前存在）。
# 失败返回 1：无 ExecStart / 无 `addr add` / 无 `dev` / 同一条命令里多个不同候选 /
# 多条 ExecStart 给出不同候选（**多候选一律 fail-closed**，P3-07）。
_ula_unit_addr_dev() {
  local unit="${1:-}" cmd="" best="" cand="" i=0 add_i=-1 iface="" addr=""
  local -a t=()
  if [ -z "$unit" ]; then
    unit="$SERVICE_DIR/$(_ula_unit_name)" || return 1
  fi
  while IFS= read -r cmd; do
    [ -n "$cmd" ] || continue
    t=()
    # shellcheck disable=SC2206
    read -r -a t <<<"$cmd"
    [ "${#t[@]}" -gt 2 ] || continue
    add_i=-1
    for ((i = 0; i + 1 < ${#t[@]}; i++)); do
      if [ "${t[i]}" = "addr" ] && [ "${t[i + 1]}" = "add" ]; then
        [ "$add_i" -ge 0 ] && return 1 # 同一条命令里多个 addr add ⇒ 歧义
        add_i=$((i + 2))
      fi
    done
    [ "$add_i" -ge 0 ] && [ "$add_i" -lt "${#t[@]}" ] || continue
    addr="${t[add_i]}"
    iface=""
    for ((i = add_i + 1; i + 1 < ${#t[@]}; i++)); do
      if [ "${t[i]}" = "dev" ]; then
        [ -n "$iface" ] && [ "$iface" != "${t[i + 1]}" ] && return 1 # 多个不同 dev ⇒ 歧义
        iface="${t[i + 1]}"
        i=$((i + 1))
      fi
    done
    [ -n "$iface" ] || continue
    case "$iface" in
      '' | *[!A-Za-z0-9_.:-]*) return 1 ;;
    esac
    cand="$iface $addr"
    if [ -n "$best" ] && [ "$best" != "$cand" ]; then return 1; fi
    best="$cand"
  done < <(_ula_unit_execstart_cmds "$unit")
  [ -n "$best" ] || return 1
  printf '%s\n' "$best"
}

# 兼容旧调用点：只取地址 / 只取接口（内部共用同一严格解析）。
_ula_unit_addr() {
  _ula_unit_addr_dev "${1:-}" | awk '{print $2}'
}
_ula_unit_iface() {
  _ula_unit_addr_dev "${1:-}" | awk '{print $1}'
}

# **2.4.8（P2-01）**：managed unit 的信任判据 —— 它是迁移/重建的**唯一权威**。
# unit 位于 root 属主的 systemd 目录（生产 /etc/systemd/system；前缀安装为前缀内），
# 内容由安装器写；这里再钉死：首行归属标记 + 普通文件 + root 属主 + 单链接 + 组/其他不可写。
_ula_unit_trusted() {
  local f="${1:-}" meta="" u="" g="" m="" n="" devino=""
  [ -f "$f" ] || return 1
  _ula_unit_owned "$f" || return 1
  _ula_stat_probe "$f" 2>/dev/null || return 1
  meta="$(_ula_meta_path "$f")" || return 1
  read -r u g m n devino <<<"$meta"
  case "$m" in [0-7][0-7][0-7]) ;; *) return 1 ;; esac
  [ "$u" = "0" ] || return 1
  [ "$n" = "1" ] || return 1
  [ $((8#$m & 8#22)) -eq 0 ] || return 1
  return 0
}

# managed unit 里的 "iface addr"（仅解析；不要求地址当前存在）。失败返回 1。
_ula_unit_record() {
  local unit="${1:-}" rec="" ua="" ui="" parsed="" uname=""
  if [ -n "$unit" ]; then
    :
  else
    uname="$(_ula_unit_name)" || return 1
    unit="$SERVICE_DIR/$uname"
  fi
  _ula_unit_trusted "$unit" || return 1
  rec="$(_ula_unit_addr_dev "$unit")" || return 1
  ui="${rec%% *}"
  ua="${rec##* }"
  [ -n "$ua" ] && [ -n "$ui" ] || return 1
  _ula_addr_is_installer_shape "$ua" || return 1
  parsed="$(_ula_parse_record "$ui $ua")" || return 1
  printf '%s\n' "$parsed"
}

# 迁移取证：unit 记录 + **地址当前确实在本接口上**（P2-01：unit 内容 + 当前地址存在 +
# 安装器形态）。三者缺一 ⇒ 不迁移（fail-closed；下一次安装/升级重试）。
# **2.5.0（P3-02）**：存在性按"忽略 plen 的同一地址"判定；命中时返回**内核文本**
# （例如 unit 写 `/64`、内核是 `/48` ⇒ 记录写成 `/48`），不再把自家地址判成外部/失效。
_ula_unit_evidence() {
  local rec="" ui="" ua="" kaddr=""
  rec="$(_ula_unit_record)" || return 1
  ui="${rec%% *}"
  ua="${rec##* }"
  command -v ip >/dev/null 2>&1 || return 1
  kaddr="$(_ula_kernel_addr_anyplen "$ui" "$ua")" || return 1
  [ -n "$kaddr" ] || return 1
  printf '%s %s\n' "$ui" "$kaddr"
}

# 记录目录：root:root 0700（前缀安装为 $INSTALL_ROOT/etc/ebpdns-ula）。
# 已存在但属主/权限不安全 ⇒ 收紧为 0700 + root:root 后复核；无法收紧 ⇒ fail closed。
ula_record_dir_prepare() {
  local d="${ULA_DIR:-}" out="" u="" g="" m="" n="" devino=""
  [ -n "$d" ] || return 1
  # **2.4.9（P3-01）**：无 fd 能力 ⇒ 在 mkdir/chmod/写记录之前终止（不改任何文件/地址）。
  _ula_fd_require || return 1
  _ula_stat_probe "$d" 2>/dev/null || {
    warn "ULA：缺少 stat/ls，无法校验记录目录权限 ⇒ 跳过 ULA 记录管理（不写、不删、不改地址）。"
    return 1
  }
  if [ -L "$d" ]; then
    warn "ULA：$d 是符号链接，拒绝使用。"
    return 1
  fi
  if [ ! -e "$d" ]; then
    (umask 077; mkdir -p -- "$d" 2>/dev/null) || {
      warn "ULA：无法创建 root-only 记录目录 $d。"
      return 1
    }
  fi
  [ -d "$d" ] || {
    warn "ULA：$d 不是目录，拒绝使用。"
    return 1
  }
  chmod 0700 "$d" 2>/dev/null || true
  chown 0:0 "$d" 2>/dev/null || true
  out="$(_ula_meta_path "$d")" || return 1
  read -r u g m n devino <<<"$out"
  case "$m" in [0-7][0-7][0-7]) ;; *) return 1 ;; esac
  if [ "$u" != "0" ] || [ $((8#$m & 8#77)) -ne 0 ]; then
    warn "ULA：记录目录 $d 不安全（uid=$u mode=$m；要求 root:root 0700）⇒ 跳过 ULA 记录管理。"
    return 1
  fi
  return 0
}

# 原子写（记录 0600 root:root；unit 0644）。唯一随机名 + O_EXCL（noclobber）+ fsync +
# rename；`mv -T` 优先（不跟随目录符号链接），不支持时退回 `mv -f`。
ula_atomic_write() {
  local f="${1:-}" mode="${2:-}" body="${3:-}" dir="" tmp="" rnd="" n=0
  [ -n "$f" ] || return 1
  case "$mode" in 600 | 640 | 644) ;; *) return 1 ;; esac
  dir="$(dirname -- "$f")"
  [ -d "$dir" ] || return 1
  while [ "$n" -lt 32 ]; do
    rnd="$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    [ "${#rnd}" = "16" ] || {
      warn "ULA：无法生成随机临时名（od /dev/urandom）。"
      return 1
    }
    tmp="$dir/.ula.$rnd"
    if (set -C; umask 077; printf '%s\n' "$body" >"$tmp") 2>/dev/null; then
      break
    fi
    tmp=""
    n=$((n + 1))
  done
  [ -n "$tmp" ] || {
    warn "ULA：无法创建唯一临时文件（$dir）。"
    return 1
  }
  if [ ! -f "$tmp" ] || [ -L "$tmp" ]; then
    rm -f -- "$tmp" 2>/dev/null || true
    return 1
  fi
  chmod "$mode" "$tmp" 2>/dev/null || true
  if [ "$mode" = "600" ]; then
    chown 0:0 "$tmp" 2>/dev/null || true
  fi
  # fsync（尽力而为；GNU coreutils 支持 sync FILE / sync -f DIR）。
  sync -- "$tmp" 2>/dev/null || sync 2>/dev/null || true
  if [ -d "$f" ] && [ ! -L "$f" ]; then
    warn "ULA：目标 $f 是目录，拒绝覆盖。"
    rm -f -- "$tmp" 2>/dev/null || true
    return 1
  fi
  [ -L "$f" ] && rm -f -- "$f" 2>/dev/null
  if mv -T -- "$tmp" "$f" 2>/dev/null; then
    :
  elif mv -f -- "$tmp" "$f" 2>/dev/null; then
    :
  else
    rm -f -- "$tmp" 2>/dev/null || true
    return 1
  fi
  sync -f -- "$dir" 2>/dev/null || true
  return 0
}

ula_record_write() {
  ula_atomic_write "${ULA_FILE:-}" 600 "${1:-}"
}

# **2.4.5（ULA-13）/2.4.6**：unit 原子写（显式 0644，不受调用者 umask 影响）。
_ula_write_unit() {
  ula_atomic_write "${1:-}" 644 "${2:-}"
}

# **2.4.9（P2-01）**：ULA unit 的唯一模板。**没有 `ExecStop=`** —— 地址删除只允许由
# `uninstall_ula` 在"managed unit + 受管记录一致"的显式授权路径执行 `ip -6 addr del`；
# 2.4.8 的 `ExecStop=ip -6 addr del` 会在 `systemctl stop` 时绕过 AND 判据删地址（P2-01）。
# `Type=oneshot + RemainAfterExit=yes` 保持"启动即加地址、不需要常驻进程"的语义；
# 没有 ExecStop 时 stop/disable 只清状态，不碰地址。
_ula_unit_body() {
  local addr="${1:-}" iface="${2:-}" ipbin="${3:-}"
  cat <<EOF
$ULA_UNIT_MARKER
[Unit]
Description=ebpdns ULA IPv6 address
After=network.target
Before=ebpdns.service
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '$ipbin -6 addr add $addr dev $iface 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
}

# **2.4.8（P3-03）**：不可信记录里"明确伪造、可安全删除"的那一类 —— 符号链接、非普通文件
# （FIFO/套接字/设备；**目录除外**，只保留并 WARN）、非 root 属主、组或其他有写位。其余
# 不可信（如 root:root 0600 但 `nlink>1` 的硬链接备份、被 root 手工 `chmod 0640` 的记录）
# **只忽略、不删除**：删除会销毁唯一的恢复线索。
_ula_record_disposable() {
  local f="${1:-}" meta="" u="" g="" m="" n="" devino=""
  [ -e "$f" ] || [ -L "$f" ] || return 1
  [ -L "$f" ] && return 0
  [ -d "$f" ] && return 1
  [ -f "$f" ] || return 0
  _ula_stat_probe "$f" 2>/dev/null || return 1
  meta="$(_ula_meta_path "$f")" || return 1
  read -r u g m n devino <<<"$meta"
  case "$m" in [0-7][0-7][0-7]) ;; *) return 0 ;; esac
  [ "$u" = "0" ] || return 0
  [ $((8#$m & 8#22)) -ne 0 ] && return 0
  return 1
}

# 新位置不可信记录的**唯一**处置点（删/留只在这里决定，调用点不各写一套）。
# 返回 0 = 可以继续写入/重建（缺失或已删除）；1 = 已保留，**不得覆盖**
#（P2-02 可重试判据：只有"缺失/明确伪造"才可自动重试；nlink>1 等保留类只 WARN + 手工指引）。
_ula_record_clear_untrusted() {
  local f="${ULA_FILE:-}"
  [ -n "$f" ] || return 1
  [ -e "$f" ] || [ -L "$f" ] || return 0
  if _ula_record_disposable "$f"; then
    warn "ULA：$f 不可信且属明确伪造（非 root 属主/组或其他可写/符号链接或非普通文件）⇒ 删除并重新尝试。"
    rm -f -- "$f" 2>/dev/null || true
    return 0
  fi
  if [ -d "$f" ] && [ ! -L "$f" ]; then
    # **2.4.9（P3-03）**：2.4.8 把目录归入"保留"却提示 `rm -f` —— 对目录无效，运维按提示
    # 操作会一直失败。目录不是记录文件，不能承载内容；单独 WARN 并给出正确命令。
    warn "ULA：$f 是**目录**（不是记录文件）⇒ 保留目录、不覆盖；本轮不迁移/不重建。"
    warn "     确认无用后可手工 'rmdir $f'（仅空目录）或 'rm -rf $f'（确认目录内无有用内容）后重跑安装。"
    return 1
  fi
  warn "ULA：$f 不可信但需保留（nlink>1 的硬链接备份或 root 手工改过权限等）⇒ 保留文件、不覆盖；本轮不迁移/不重建。"
  warn "     可重试判据：仅当该路径缺失或属明确伪造时安装器才会自动重试。确认无用后可手工 'rm -f $f' 再重跑安装。"
  return 1
}

# **2.4.9（P3-04）**：记录"就绪" = 严格可信**且**能解析成 `iface addr`。2.4.8 只看
# `_ula_record_read_trusted` 的 rc（空/首行为空也算成功）⇒ 升级不重建、卸载丢记录。
# 这里把"可信但内容为空/非法"统一视为**损坏态**：安装期删除并重建，卸载期保留 + WARN。
_ula_record_ready() {
  local line=""
  line="$(_ula_record_read_trusted "${ULA_FILE:-}")" || return 1
  _ula_parse_record "$line"
}

# **2.4.8（P2-01/P2-02）**：迁移/重建的**唯一**实现 —— 唯一权威 = root-owned managed unit。
# 旧位置 `/etc/ebpdns/ula.addr` 只由 `_ula_legacy_hint` 提示，**从不读取内容**。
# 顺序：unit 取证（内容 + 当前地址存在 + 安装器形态）→ 写新记录（原子写）→ 回读校验
# （root:root 0600 普通文件、单链接、内容一致）；任一步失败 ⇒ **删除本轮新记录（不留半成品）**、
# 旧文件原样保留、WARN；返回 1 ⇒ 下一次安装/升级会重试。
# 所有输出走 stderr（`ula_managed_record_line` 的 stdout 只用于返回记录行）。
_ula_migrate_from_unit() {
  local rec="" unit="" uname="" line=""
  uname="$(_ula_unit_name)" || {
    warn "ULA：unit 名非法（EBP_ULA_UNIT_NAME）⇒ 不迁移。"
    return 1
  }
  unit="$SERVICE_DIR/$uname"
  if _ula_record_ready >/dev/null 2>&1; then
    return 0
  fi
  # 可信但内容为空/非法：本安装器产物的损坏态（root-only 目录）⇒ 删除后从 unit 重建。
  if line="$(_ula_record_read_trusted "$ULA_FILE")"; then
    warn "ULA：$ULA_FILE 内容为空或非法（应为 '接口 地址'）⇒ 视为损坏态，删除并重建。"
    rm -f -- "$ULA_FILE" 2>/dev/null || true
  fi
  rec="$(_ula_unit_evidence)" || {
    if [ -f "$unit" ] && _ula_unit_owned "$unit"; then
      if ! _ula_unit_trusted "$unit"; then
        warn "ULA：$unit 带归属标记但不可信（要求 root 属主、单链接、组/其他不可写）⇒ 不迁移。"
      else
        warn "ULA：managed unit 无法作为迁移证据（需要 ExecStart 里的安装器形态地址 fdXX:…:1，且该地址当前在接口上）⇒ 不迁移。"
        warn "     接口已有外部 ULA 时安装器**不接管**（EBP_ULA_FORCE=1 也不会接管）；请先手工移除外部地址，或用 EBP_ULA_IFACE=<其它接口> 后重跑。"
        warn "     仅当接口上没有外部 ULA、且该地址确由本机管理时，才可用 'EBP_ULA=auto EBP_ULA_FORCE=1 ./install.sh start' 重新生成。"
      fi
    fi
    return 1
  }
  if ! ula_record_dir_prepare; then
    warn "ULA：记录目录不可用 ⇒ 不迁移（旧文件保留）：$rec"
    return 1
  fi
  if ! ula_record_write "$rec"; then
    warn "ULA：写入 $ULA_FILE 失败 ⇒ 不迁移（旧文件保留）：$rec"
    return 1
  fi
  if [ "$(_ula_record_read_trusted "$ULA_FILE")" != "$rec" ]; then
    rm -f -- "$ULA_FILE" 2>/dev/null || true
    warn "ULA：迁移后回读校验失败（要求 root:root 0600 普通文件、单链接）⇒ 已删除本轮新记录、不改地址：$rec"
    warn "     下一次安装/升级会自动重试；若文件系统持续拒绝 chown，请检查挂载选项（NFS root-squash/FUSE）。"
    return 1
  fi
  warn "ULA：已从 managed unit 取证并迁移为 $ULA_FILE（root:root 0600）：$rec"
  return 0
}

# 安装期入口（每次安装/升级都调用 = P2-02 的重试点）。
# 返回 0 = 记录就绪；1 = 未就绪（WARN 已打；安装继续）。
ula_migrate_legacy_record() {
  local line="" parsed=""
  # **2.4.9（P3-01）**：无 fd ⇒ 在读/删记录、写记录、加地址之前 fail-closed。
  _ula_fd_require || return 1
  if parsed="$(_ula_record_ready)"; then
    _ula_legacy_hint || true
    return 0
  fi
  _ula_legacy_hint || true
  if [ -e "$ULA_FILE" ] || [ -L "$ULA_FILE" ]; then
    if line="$(_ula_record_read_trusted "$ULA_FILE")"; then
      # 可信但内容为空/非法 ⇒ 损坏态；删除后从 unit 重建（P3-04）。
      warn "ULA：$ULA_FILE 内容为空或非法（应为 '接口 地址'）⇒ 视为损坏态，删除并重建。"
      rm -f -- "$ULA_FILE" 2>/dev/null || true
    else
      _ula_record_clear_untrusted || return 1
    fi
  fi
  _ula_migrate_from_unit
}

# 读取"本安装器可管理"的记录。**2.4.8**：新位置是唯一运行期来源；旧位置只提示、不读取；
# 迁移/重建只从 managed unit 取证。输出 "iface addr"；返回 1 表示无可用记录。
ula_managed_record_line() {
  local line="" parsed="" retry=1
  # **2.4.9（P3-01）**：无 fd ⇒ 在读/删记录、写记录之前 fail-closed（调用方不加地址）。
  _ula_fd_require || return 1
  # 1) 新位置（唯一运行期来源，严格判据）
  if [ -e "$ULA_FILE" ] || [ -L "$ULA_FILE" ]; then
    if line="$(_ula_record_read_trusted "$ULA_FILE")"; then
      if parsed="$(_ula_parse_record "$line")"; then
        printf '%s\n' "$parsed"
        return 0
      fi
      # 判据通过但内容非法 = 本安装器产物的损坏态（root-only 目录，可由安装器重建）⇒ 删。
      warn "ULA：$ULA_FILE 内容为空或非法（应为 '接口 地址'）⇒ 忽略并删除该记录（安装器会重建）。"
      rm -f -- "$ULA_FILE" 2>/dev/null || true
    else
      # 不可信：明确伪造 ⇒ 删除后可重试；保留类（nlink>1 等）⇒ WARN 且**本轮不覆盖**。
      if ! _ula_record_clear_untrusted; then retry=0; fi
    fi
  fi
  # 2) 旧位置：只提示（内容不参与授权，原文件保留）。
  _ula_legacy_hint || true
  # 3) 唯一迁移权威：root-owned managed unit（内容 + 当前地址存在 + 安装器形态）。
  #    保留类记录（retry=0）不得被覆盖（P2-02 可重试判据）。
  if [ "$retry" = "1" ] && _ula_migrate_from_unit; then
    line="$(_ula_record_read_trusted "$ULA_FILE")" || line=""
    if [ -n "$line" ] && parsed="$(_ula_parse_record "$line")"; then
      printf '%s\n' "$parsed"
      return 0
    fi
  fi
  return 1
}

# **2.4.6（P3-04）**：删除所有 `*.wants/<unit>` 链接（`$ula_unit` 派生，不再硬编码）。
_unit_remove_wants() {
  local name="${1:-}" d=""
  [ -n "$name" ] || return 0
  for d in "$SERVICE_DIR"/*.wants; do
    [ -d "$d" ] || continue
    rm -f -- "$d/$name" 2>/dev/null || true
  done
  return 0
}

# **2.4.8（P2-03/P2-04）**：卸载时的 ULA 清理边界。
#
#   地址删除 = **managed unit + 受管 root-only 记录 一致**（unit：首行归属标记 + root 属主 +
#   单链接 + 组/其他不可写；记录：root:root 0600 普通文件单链接；两者地址 + 接口一致，
#   且地址为安装器形态 fdXX:…:1）。缺任一条 ⇒ **不删地址**，WARN + 手工 `ip -6 addr del` 指引。
#   记录判据失败但不属明确伪造（如 nlink>1）⇒ 保留记录文件；明确伪造 ⇒ 删除文件。
#   旧位置 `/etc/ebpdns/ula.addr` **永不读取、永不删除**（P2-04），只在存在时 WARN。
#   unit 只要**可证明归属**（归属标记 + root 属主 + 常规文件）就删（即使地址没删，也避免
#   下次启动把它再加回来；nlink>1 的 root 备份 unit 也 unlink，备份 inode 仍在）。
#   前缀安装仍是纯文件模式：只清前缀内 unit/记录，不触碰宿主地址与 systemd。
uninstall_ula() {
  local ula_file="$ULA_FILE" legacy_file="$LEGACY_ULA_FILE" iface="" rec="" unit="" unit_owned=0 unit_ok=0
  local unit_removable=0 rec_state="none" rec_remove=0 ula_unit="" line="" parsed="" ui="" ua="" kaddr=""
  local umeta="" uu="" ug="" um="" un="" udi="" anyplen="" addr_kept=0 uname=""
  # **2.4.9（P3-01）**：没有 fd 能力就无法安全读记录 ⇒ 整个 ULA 清理 fail-closed：
  # 不删地址、不删记录、不删 unit（uninstall 其余部分照常）。
  _ula_fd_require || return 0
  uname="$(_ula_unit_name)" || {
    warn "ULA：unit 名非法（EBP_ULA_UNIT_NAME）⇒ 跳过 ULA 清理（fail-closed）。"
    return 0
  }
  unit="$SERVICE_DIR/$uname"
  ula_unit="$uname"
  # 1) 新位置记录：唯一可参与地址删除决策的凭据（严格判据 + 安装器形态）
  if [ -e "$ula_file" ] || [ -L "$ula_file" ]; then
    if line="$(_ula_record_read_trusted "$ula_file")"; then
      if ! parsed="$(_ula_parse_record "$line")"; then
        # **2.4.9（P3-04）**：可信但内容为空/非法 = 损坏态；uninstall 没有重建来源，
        # 删除会丢掉唯一线索 ⇒ **保留记录** + WARN，且不据此删地址。
        warn "ULA：$ula_file 内容为空或非法（应为 '接口 地址'）⇒ 不据此删除地址，保留记录供核对（如需重建请在升级/重装时从 managed unit 取证）。"
        rec_state="invalid"
        rec_remove=0
      else
        IFS=' ' read -r iface rec <<<"$parsed"
        if _ula_addr_is_installer_shape "$rec"; then
          rec_state="trusted"
        else
          warn "ULA：$ula_file 记录 '$rec' 非安装器形态（fdXX:…:1）⇒ 不据此删除地址，保留记录文件供核对。"
          rec_state="foreign"
          iface=""
          rec=""
        fi
      fi
    else
      if _ula_record_clear_untrusted; then rec_state="removed"; else rec_state="kept"; fi
    fi
  fi
  # 2) 旧位置：只提示，绝不读取内容、绝不删除（P2-04）
  if [ -e "$legacy_file" ] || [ -L "$legacy_file" ]; then
    _ula_legacy_hint || true
  fi
  # 3) managed unit 可信性（地址交叉取证要求**严格**判据；删 unit 只要求"可证明归属"，
  #    以免卸载后残留 unit —— nlink>1 的 root 备份 unit 也能安全 unlink，备份 inode 仍在）。
  if _ula_unit_owned "$unit"; then
    unit_owned=1
    _ula_stat_probe "$unit" 2>/dev/null || true
    if umeta="$(_ula_meta_path "$unit")"; then
      read -r uu ug um un udi <<<"$umeta"
      case "$um" in
        [0-7][0-7][0-7]) if [ "$uu" = "0" ] && [ ! -L "$unit" ]; then unit_removable=1; fi ;;
      esac
    fi
    if _ula_unit_trusted "$unit"; then unit_ok=1; fi
  fi
  if [ "$unit_owned" = "1" ] && [ "$unit_ok" != "1" ]; then
    if [ "$unit_removable" = "1" ]; then
      warn "ULA：$unit 带归属标记且 root 属主，但不满足严格判据（单链接/组或其他不可写）⇒ 仍删除 unit（避免残留），不据此删地址。"
    else
      warn "ULA：$unit 带归属标记但无法证明归属（非 root 属主/符号链接/非常规文件）⇒ 保留，不据此删地址。"
    fi
  fi
  if [ "$unit_owned" != "1" ] && [ "$unit_ok" != "1" ] && [ "$rec_state" = "none" ]; then
    info "ULA：未发现本安装器管理的 ULA 记录/unit，跳过清理。"
    return 0
  fi
  # 4) 前缀安装 = 纯文件模式 —— 只清理前缀内文件，绝不触碰宿主网络/systemd。
  if [ -n "$INSTALL_ROOT" ]; then
    if [ "$unit_removable" = "1" ]; then
      rm -f -- "$unit"
      _unit_remove_wants "$ula_unit"
      info "ULA：已删除前缀内 unit $unit 与 *.wants 链接（未触碰宿主 systemd）。"
    fi
    if [ "$rec_state" = "trusted" ]; then
      # 前缀模式是纯文件模式：受管记录可以删（不涉及宿主地址）。
      rm -f -- "$ula_file" 2>/dev/null || true
    fi
    rmdir -- "$ULA_DIR" 2>/dev/null || true
    info "ULA：前缀安装不触碰宿主地址（记录 iface=${iface:-} addr=${rec:-}）。"
    return 0
  fi
  # 4b) 生产模式：没有可用于删地址的受管记录时，必须明确 WARN + 手工指引（P2-03）。
  case "$rec_state" in
    kept | foreign | none | removed | invalid)
      addr_kept=1
      warn "ULA：本次**未删除任何地址**（记录不可信/外来/缺失/损坏或已清理）。如接口上仍有本安装器的 ULA 残留，请手工核对后删除："
      warn "     ip -6 addr show; ip -6 addr del <addr>/<plen> dev <iface>"
      ;;
  esac
  # 5) 地址删除：仅 managed unit + 受管记录 一致（AND）。**2.4.9**：只有这一条路径会
  #    显式执行 `ip -6 addr del`；unit 的 ExecStop 永远不参与（见第 6 步）。
  if [ "$rec_state" = "trusted" ] && [ "$unit_ok" = "1" ]; then
    # **2.4.9**：解析失败（多候选/无 ExecStart）必须只导致"拒绝删除"，不能因 `set -e`
    # 让整个 uninstall 中止（unit 仍应被清理）。
    ua="$(_ula_unit_addr "$unit")" || ua=""
    ui="$(_ula_unit_iface "$unit")" || ui=""
    if [ "$(_ula_norm_addr "$ua")" != "$(_ula_norm_addr "$rec")" ] || [ "$ui" != "$iface" ]; then
      addr_kept=1
      warn "ULA：记录地址/接口与 managed unit 不一致，拒绝删除 '$rec'（接口 $iface）；记录文件保留。"
      warn "     如确认地址残留：ip -6 addr del $rec dev $iface"
    elif ! command -v ip >/dev/null 2>&1; then
      addr_kept=1
      warn "ULA：未找到 ip 命令 ⇒ 未删除地址 '$rec'（接口 $iface）；如残留请手工删除。"
    elif kaddr="$(_ula_kernel_addr "$iface" "$rec")" && [ -n "$kaddr" ]; then
      if ip -6 addr del "$kaddr" dev "$iface" 2>/dev/null; then
        info "ULA：已删除 $kaddr（接口 $iface）。"
        rec_remove=1
      else
        addr_kept=1
        warn "ULA：删除 $kaddr（接口 $iface）失败；请手工检查。记录文件保留。"
      fi
    else
      # **2.4.9（P3-05）/ 2.5.0（P3-02）**：记录/unit 与内核仅前缀长度不同（如 /64 vs /48）时，
      # 2.4.8 走"不在接口上（无需删除）"并删记录 ⇒ 地址残留且丢失唯一线索。2.4.9 只 WARN+保留；
      # 2.5.0 起安装/auto/卸载统一按"忽略 plen 的同一地址"语义：这里已由 unit+记录一致授权，
      # 直接按**内核文本**显式删除（不判外部、不把地址留成无主残留）。
      if anyplen="$(_ula_kernel_addr_anyplen "$iface" "$rec")" && [ -n "$anyplen" ]; then
        warn "ULA：记录地址 $rec 与接口 $iface 上的 $anyplen 仅前缀长度不同 ⇒ 视为同一地址，按内核文本删除（不判外部）。"
        if ip -6 addr del "$anyplen" dev "$iface" 2>/dev/null; then
          info "ULA：已删除 $anyplen（接口 $iface；内核 plen 与记录不同）。"
          rec_remove=1
        else
          addr_kept=1
          warn "ULA：删除 $anyplen（接口 $iface）失败；请手工检查。记录文件保留。"
        fi
      else
        info "ULA：记录地址 $rec 不在接口 $iface 上（无需删除）。"
        rec_remove=1
      fi
    fi
  elif [ "$rec_state" = "trusted" ]; then
    addr_kept=1
    warn "ULA：无受信 managed unit 与记录交叉取证 ⇒ 不自动删除地址 '$rec'（接口 $iface）；记录文件保留。"
    warn "     手工：ip -6 addr del $rec dev $iface    # 确认该地址确实是本安装器生成的"
  fi
  # 6) unit：可证明归属 ⇒ **disable + 删除（绝不 stop）**；无法证明归属 ⇒ 保留并 WARN。
  #    **2.4.9（P2-01）**：2.4.8 在此处执行 `systemctl stop`；已部署的旧 unit 含
  #    `ExecStop=ip -6 addr del ...`，于是所有"代码决定保留地址"的分支都被 ExecStop 反制
  #    （记录缺失/nlink>1/外来）。现在：
  #      * 正常受管路径：地址已在第 5 步**显式**删除（删除权只来自 unit+记录 AND）；
  #      * 保留路径：只 `disable`（不执行 ExecStop）+ 删 unit + daemon-reload；
  #      * 旧 unit 兼容：不调用 stop ⇒ ExecStop 不会运行；unit 文件删除后不再随启动恢复。
  #    这样"地址删除"只可能由第 5 步的显式授权发生，语义与 README/PACKAGING 一致。
  if [ "$unit_removable" = "1" ]; then
    if command -v systemctl >/dev/null 2>&1; then
      systemctl disable "$ula_unit" 2>/dev/null || true
    fi
    rm -f -- "$unit"
    _unit_remove_wants "$ula_unit"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload 2>/dev/null || true
    fi
    if [ "$addr_kept" = "1" ]; then
      warn "ULA：已 disable 并删除 $unit（**未执行 systemctl stop/ExecStop**）；地址未被本安装器删除，按上面的手工指引处理。"
      # **2.5.0（P3-11）**：把"保留地址"的**时效**说清楚 —— unit 文件已删，重启后不会再加回来。
      warn "     **地址只在本次开机内保留**：$unit 已删除，重启后不再自动恢复；如需持久化，请保留 unit（或手工写入 /etc/network/interfaces），或重装时用 EBP_ULA_FORCE=1 重新生成。"
    fi
  elif [ "$unit_owned" != "1" ] && { [ -e "$unit" ] || [ -L "$unit" ]; }; then
    info "ULA：$unit 不是本安装器管理（缺归属标记），保留不动。"
  fi
  # 7) 记录文件：只删"受管且地址已处理"；损坏态/外来/保留类一律不删（P2-03/P3-03/P3-04）。
  if [ "$rec_remove" = "1" ] && [ "$rec_state" = "trusted" ]; then
    rm -f -- "$ula_file" 2>/dev/null || true
  fi
  rmdir -- "$ULA_DIR" 2>/dev/null || true
  return 0
}


uninstall() {
  require_root
  init_paths
  log "卸载目标前缀：${INSTALL_ROOT:-<系统级>}；unit=$SERVICE（$SERVICE_PATH）"

  # **2.1.38 修法③/⑤**：事故 #2 —— 包自测的 PATH 里没有隔离 shim，`install.sh uninstall`
  # 于是直接 `systemctl stop/disable ebpdns.service`，停掉的却是**真 systemd unit**（生产 35 min）。
  # 现在的两道路障：
  #   ① 前缀内有**旧布局遗留**的 `ebpdns.service`（名字与系统级 unit 同名）⇒ 直接拒绝；
  #   ② 前缀模式下，unit 文件路径必须在前缀内，且 stop/disable 只对**前缀内确实存在**的
  #      那个 unit 文件执行 ⇒ `systemctl` 不可能被指向系统级 unit。
  if [ -n "$INSTALL_ROOT" ] && [ -f "$SERVICE_DIR/ebpdns.service" ] && [ "$SERVICE" != "ebpdns.service" ]; then
    if [ "$FORCE" = "1" ]; then
      warn "--force：删除旧布局遗留 unit 文件 $SERVICE_DIR/ebpdns.service（**只删文件**，不对它执行 systemctl）。"
      rm -f "$SERVICE_DIR/ebpdns.service"
    else
      err "拒绝卸载：$SERVICE_DIR/ebpdns.service 是**旧布局遗留**的 unit 文件名，"
      err "  而 \`systemctl stop/disable ebpdns.service\` 命中的是**系统级**（生产）unit。"
      err "  本次**未**调用 systemctl、**未**删除任何文件。"
      err "  修法：① 先删遗留文件：rm -f $SERVICE_DIR/ebpdns.service；或"
      err "        ② 确认它只是遗留文件后再加 --force（只会删文件，不会动系统级 unit）。"
      return 1
    fi
  fi

  if [ -n "$INSTALL_ROOT" ] && ! _in_prefix "$SERVICE_PATH"; then
    err "拒绝卸载：unit 路径 $SERVICE_PATH 不在前缀 ${PFX_REAL:-/} 内。"
    return 1
  fi

  local have_unit=0
  [ -f "$SERVICE_PATH" ] && have_unit=1
  if [ -z "$INSTALL_ROOT" ]; then
    have_unit=1  # 生产：/etc/systemd/system/ebpdns.service 就是本机的 unit
  fi
  if [ "$have_unit" != "1" ]; then
    info "前缀内没有 unit 文件（$SERVICE_PATH）：不执行任何 systemctl stop/disable（避免命中系统级 unit）。"
  elif command -v systemctl >/dev/null 2>&1; then
    local frag=""
    frag="$(systemctl show -p FragmentPath --value "$SERVICE" 2>/dev/null || true)"
    SERVICE_FRAG="$frag"
    if [ -n "$INSTALL_ROOT" ] && [ -n "$frag" ] && ! _in_prefix "$frag"; then
      if [ "$FORCE" = "1" ]; then
        warn "--force：FragmentPath=$frag 在前缀外，仍按**前缀内派生**的 unit 名 $SERVICE 执行"
        warn "          （派生名不可能等于系统级 ebpdns.service，故不会命中生产 unit）。"
      else
        err "拒绝卸载：systemd 报告的 FragmentPath=$frag，无法证明 $SERVICE 属于前缀 $PFX_REAL。"
        err "  本次**未**调用 systemctl、**未**删除任何文件。"
        err "  修法：确认前缀内 unit 文件（$SERVICE_PATH）后重跑；确认无误会可加 --force"
        err "        （仍只对派生名 $SERVICE 执行，绝不指向系统级 ebpdns.service）。"
        return 1
      fi
    elif [ -n "$INSTALL_ROOT" ] && [ -z "$frag" ]; then
      info "systemd 未报出 FragmentPath：按前缀内 unit 文件 $SERVICE_PATH 证明归属。"
    fi
    log_target "unit=$SERVICE unit_path=$SERVICE_PATH FragmentPath=${frag:-<unknown>}"
    log "停止并禁用服务：$SERVICE"
    systemctl stop "$SERVICE" 2>/dev/null || true
    systemctl disable "$SERVICE" 2>/dev/null || true
  else
    info "未找到 systemctl：跳过 stop/disable。"
  fi
  rm -f "$SERVICE_PATH"
  # **2.2.4（P2-G）**：前缀模式下 `systemctl --root=<前缀> enable` 会在
  # `$SERVICE_DIR/*.wants/` 下建 symlink（指向宿主绝对路径，前缀内是悬空链接）。
  # uninstall 一并清理它，避免前缀内留下指向已删除 unit 的残链。
  if [ -n "$INSTALL_ROOT" ]; then
    _unit_remove_wants "$SERVICE"
  fi
  # 前缀模式的 daemon-reload 也跳过：宿主 systemd 看不到前缀 unit，无需触碰。
  if [ -z "$INSTALL_ROOT" ] && command -v systemctl >/dev/null 2>&1 && [ "$have_unit" = "1" ]; then systemctl daemon-reload 2>/dev/null || true; fi
  uninstall_ula
  rm -f "$BIN_DST"
  rm -rf "$WEB_DST"
  if [ "$PURGE" = "1" ]; then
    warn "--purge：删除 $CONF_DIR 与 $STATE_DIR（不可恢复）。"
    rm -rf "$CONF_DIR" "$STATE_DIR"
  else
    log "已卸载二进制与服务（保留 $CONF_DIR 与 $STATE_DIR）。"
  fi
  # **2.2.5（P2-A6）**：回收派生空父目录（非空则不动；只删空目录）。
  prune_empty_app_dirs
  return 0
}


# ============================================================================
# **2.4.3（ULA）**：全新安装自动生成/持久化 ULA IPv6，并让 [::]:53 自动监听
#
# **2.4.4 加固 / 2.4.5 边界收紧**：
#   * 生成地址即**规范化**（`fd` + 三个 16 位组按 `%x` 输出），记录/unit 用内核文本
#     ⇒ 与本机 `ip -o` 输出逐字节一致（自管理判据不再因前导零失效）；
#   * 已存在记录按**规范化比较**（可自愈 2.4.3 的非规范记录），且外部 ULA 判据覆盖
#     `fc00::/7`；
#   * 不覆盖/不启用**用户手写**的 `ebpdns-ula.service`（缺归属标记 ⇒ 只加运行期地址）；
#   * 测试钩子 `EBP_ULA_FORCE_SYSTEMD=1` 允许在无 /run/systemd/system 的环境里验证
#     unit 生成（仅测试；生产默认仍要求真实 systemd）。
# ============================================================================
# ============================================================================
# **2.5.0（P2-01）**：默认升级（fresh=0 且无 EBP_ULA_FORCE）也必须校准已部署的 ULA unit。
#
# 2.4.9 的缺陷（ADVERSARIAL-249 P2-01）：`auto_configure_ula` 在 fresh!=1 && FORCE!=1 时
# 直接 return，**从不读取/重写已部署的旧 unit**；而 MIGRATION/README/Web 却声称"升级时安装器
# 会重写为无 ExecStop 版本"。237 只是因为部署脚本显式用了 `EBP_ULA_FORCE=1` 才没有 ExecStop。
#
# 2.5.0 语义：
#   * 只要 unit 存在且可证明是本安装器产物（首行归属标记；或 2.4.3/2.4.4 的旧模板签名：
#     `ip -6 addr add …` + `ip -6 addr del …`、root 属主、地址为安装器形态且当前在接口上），
#     就重写为 2.5.0 模板（**无 ExecStop**），保留地址与记录，WARN 告知；
#   * 不受 fresh/FORCE 限制，不需要 FORCE；FORCE 仅用于"无记录/外部地址"后的重新生成；
#   * 非本安装器 unit（无标记且无旧模板签名）一律保留不动；
#   * 记录/unit 与内核仅前缀长度不同 ⇒ 以**内核文本**校准记录与 unit（P3-02）。
#
# 只写 unit 文件（原子写）+ `systemctl daemon-reload`；**不 enable/start/stop**，不碰地址。
# ============================================================================
ula_refresh_unit_on_upgrade() {
  local uname="" unit="" rec="" iface="" addr="" kaddr="" owned=0 execstop=0 have_rec=0
  local meta="" u="" g="" m="" n="" devino="" ipbin="" ub="" have_file=0
  [ -n "$INSTALL_ROOT" ] && return 0
  case "${EBP_ULA:-auto}" in
    off | 0 | false | no) return 0 ;;
  esac
  # 缺 fd ⇒ fail-closed（不写 unit、不改记录；只 WARN 一次）。
  _ula_fd_require || return 0
  # 记录目录可能尚未创建（单独调用/测试）：与安装流程一致，先确保 root-only 目录；
  # 失败不阻断 unit 校准（记录写入会单独 WARN）。
  ula_record_dir_prepare >/dev/null 2>&1 || true
  uname="$(_ula_unit_name)" || {
    warn "ULA：unit 名非法（EBP_ULA_UNIT_NAME）⇒ 跳过升级期 unit 校准（fail-closed）。"
    return 0
  }
  unit="$SERVICE_DIR/$uname"
  if [ -e "$unit" ] || [ -L "$unit" ]; then have_file=1; fi
  if [ "$have_file" != "1" ]; then
    info "ULA：升级未发现已部署的 $uname（不重建；如需生成 unit：EBP_ULA_FORCE=1 ./install.sh start）。"
    return 0
  fi
  if [ -L "$unit" ] || [ ! -f "$unit" ]; then
    warn "ULA：$unit 不是普通文件（符号链接/目录等）⇒ 不校准、保留原状。"
    return 0
  fi
  # 地址来源：受管记录优先；无受管记录时退回 unit 的 ExecStart（迁移已在安装流程前段尝试）。
  if rec="$(_ula_record_ready)"; then
    have_rec=1
  else
    rec="$(_ula_unit_addr_dev "$unit" 2>/dev/null)" || {
      warn "ULA：$unit 存在但无法从 ExecStart 解析出 'iface addr' ⇒ 不校准、保留原 unit。"
      return 0
    }
  fi
  iface="${rec%% *}"
  addr="${rec##* }"
  [ -n "$iface" ] && [ -n "$addr" ] || return 0
  if ! _ula_addr_is_installer_shape "$addr"; then
    info "ULA：$unit 的地址 '$addr' 非安装器形态（fdXX:…:1）⇒ 非本安装器管理，保留不动。"
    return 0
  fi
  command -v ip >/dev/null 2>&1 || {
    warn "ULA：未找到 ip 命令 ⇒ 无法核对地址，跳过升级期 unit 校准。"
    return 0
  }
  if ! kaddr="$(_ula_kernel_addr_anyplen "$iface" "$addr")" || [ -z "$kaddr" ]; then
    warn "ULA：$unit 的地址 $addr 当前不在接口 $iface 上 ⇒ 不重写 unit（避免改变启动语义）。"
    return 0
  fi
  _ula_unit_owned "$unit" && owned=1
  grep -q '^ExecStop=' "$unit" 2>/dev/null && execstop=1
  if [ "$owned" = "1" ]; then
    if ! _ula_unit_trusted "$unit"; then
      warn "ULA：$unit 带归属标记但不可信（要求 root 属主、单链接、组/其他不可写）⇒ 不重写、保留原状。"
      return 0
    fi
  else
    # 旧版（2.4.3/2.4.4）unit 没有归属标记：必须有旧模板签名 + root 属主 + 组/其他不可写。
    _ula_stat_probe "$unit" 2>/dev/null || return 0
    meta="$(_ula_meta_path "$unit")" || return 0
    read -r u g m n devino <<<"$meta"
    case "$m" in [0-7][0-7][0-7]) ;; *) return 0 ;; esac
    if [ "$u" != "0" ] || [ $((8#$m & 8#22)) -ne 0 ]; then
      info "ULA：$unit 非 root 属主或组/其他可写 ⇒ 不重写、保留原状。"
      return 0
    fi
    if ! grep -q 'ip -6 addr add' "$unit" 2>/dev/null || ! grep -q 'ip -6 addr del' "$unit" 2>/dev/null; then
      info "ULA：$unit 不是本安装器管理（无归属标记且无旧版安装器签名）⇒ 保留不动。"
      return 0
    fi
  fi
  if [ "$owned" = "1" ] && [ "$execstop" = "0" ]; then
    # 已是 2.5.0 形态：不重写 unit；补齐缺失记录 / 仅当记录与内核 plen 不同（P3-02）时自愈。
    if [ "$have_rec" = "1" ]; then
      if [ "$kaddr" != "$addr" ]; then
        if ula_record_write "$iface $kaddr"; then
          warn "ULA：记录 $addr 与接口 $iface 上的 $kaddr 仅前缀长度不同 ⇒ 已按内核文本更新记录（同一地址，不判外部）。"
        else
          warn "ULA：记录 $addr 与内核 $kaddr 前缀长度不同，但记录更新失败（保留原记录）。"
        fi
      fi
      return 0
    fi
    # **2.5.0（P2-01 "无 managed 记录"）**：unit 已是 2.5.0 形态但记录缺失 ⇒ 从 unit 取证补写，
    # 让后续升级/卸载有 root-only 记录可交叉验证（不覆盖任何已有文件）。
    if [ ! -e "$ULA_FILE" ]; then
      if ula_record_write "$iface $kaddr"; then
        warn "ULA：受管 unit 存在但记录缺失 ⇒ 已从 ExecStart 取证补写 $ULA_FILE（root:root 0600）。"
      else
        warn "ULA：受管 unit 存在但记录缺失，补写 $ULA_FILE 失败（下次安装/升级重试）。"
      fi
    fi
    return 0
  fi
  ipbin="$(command -v ip)"
  ub="$(_ula_unit_body "$kaddr" "$iface" "$ipbin")"
  if ! _ula_write_unit "$unit" "$ub"; then
    warn "ULA：重写 $unit 失败（保留原 unit；地址/记录未动）。"
    return 0
  fi
  # 记录：只更新"就绪"或"缺失"的记录；nlink>1 等保留类**不覆盖**（P2-02 可重试判据）。
  if [ "$have_rec" = "1" ] || [ ! -e "$ULA_FILE" ]; then
    if ! ula_record_write "$iface $kaddr"; then
      warn "ULA：记录 $ULA_FILE 更新失败（保留原记录；地址/unit 已处理）。"
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  warn "ULA：已将已部署的 $uname 重写为 2.5.0 模板（**无 ExecStop**；地址/记录保留：$iface $kaddr）；未 stop/start、未改动地址。"
  return 0
}

auto_configure_ula() {
  local fresh="${1:-0}"
  if [ "$fresh" != "1" ] && [ "${EBP_ULA_FORCE:-0}" != "1" ]; then
    info "ULA：非全新安装，跳过自动生成（保留现有 listen/地址）。"
    # **2.5.0（P2-01）**：默认升级也必须把已部署的旧 unit 校准为 2.5.0 模板（无 ExecStop）。
    # 不需要 EBP_ULA_FORCE；FORCE 只用于"无记录/外部地址"场景的重新生成。
    ula_refresh_unit_on_upgrade || true
    return 0
  fi
  if [ -n "$INSTALL_ROOT" ]; then
    info "ULA：EBP_INSTALL_ROOT 前缀安装跳过主机网络/地址配置。"
    return 0
  fi
  local mode="${EBP_ULA:-auto}"
  case "$mode" in
    off | 0 | false | no)
      info "ULA：已通过 EBP_ULA=off 关闭。"
      return 0
      ;;
  esac
  if [ "${EBP_ULA_SYSTEMD:-1}" = "0" ]; then
    info "ULA：EBP_ULA_SYSTEMD=0，只添加运行期地址，不写 systemd。"
  else
    # **2.4.9**：unit 名（测试缝）非法时**在加地址/写记录之前** fail-closed，
    # 避免"地址已加、unit 名非法导致无持久化"的半成品。
    if ! _ula_unit_name >/dev/null; then
      warn "ULA：unit 名非法（EBP_ULA_UNIT_NAME）⇒ 跳过自动 ULA（不改地址、不写记录）。"
      return 0
    fi
  fi
  command -v ip >/dev/null 2>&1 || {
    warn "ULA：未找到 ip 命令，跳过自动 IPv6 地址。"
    return 0
  }
  if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" = "1" ]; then
    warn "ULA：IPv6 已禁用（disable_ipv6=1），跳过自动 ULA。"
    return 0
  fi
  local iface="${EBP_ULA_IFACE:-}"
  if [ -z "$iface" ]; then
    iface="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
  fi
  if [ -z "$iface" ]; then
    iface="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
  fi
  [ -n "$iface" ] || {
    warn "ULA：未找到默认路由接口，跳过（可设 EBP_ULA_IFACE）。"
    return 0
  }
  local addr="" managed=0 rec_iface="" rec_addr="" kaddr="" rec_line=""
  # **2.4.6/2.4.8**：没有 root-only 记录目录/属性工具 ⇒ fail closed（不改地址、不写记录）。
  if ! ula_record_dir_prepare; then
    warn "ULA：无安全的 root-only 记录目录 ⇒ 跳过自动 ULA（不改地址、不写记录）。"
    return 0
  fi
  # 新位置（严格 root:root 0600）→ 旧位置仅提示（不读内容）；缺失时只从 managed unit 取证。
  # 不可信记录不参与地址决策，且不因"不可信"删除地址（P3-03：nlink>1 等一律保留文件）。
  if rec_line="$(ula_managed_record_line)"; then
    IFS=' ' read -r rec_iface rec_addr <<<"$rec_line"
  fi
  # **2.4.8（P3-02）**：接管/写 unit 的形态门 —— 只接受安装器生成的 `fdXX:…:1`。root 手写的
  # 公网 IPv6 记录（或损坏记录）只被读出，**不接管、不写 unit、不删地址**。
  if [ -n "$rec_addr" ] && ! _ula_addr_is_installer_shape "$rec_addr"; then
    warn "ULA：记录地址 '$rec_addr' 非安装器形态（fdXX:…:1）⇒ 不接管、不写 unit、不改地址。"
    rec_iface=""
    rec_addr=""
  fi
  # 1) 记录地址仍在本接口上 ⇒ 自管理（规范化比较；用内核文本重写记录 = 自愈）。
  #    **2.5.0（P3-02）**：同一地址、仅前缀长度不同也算"本安装器管理"（不再判成外部 ULA）；
  #    此时用**内核文本**更新记录/unit（`addr="$kaddr"`），随后正常写记录/写 unit。
  if [ -n "$rec_iface" ] && [ -n "$rec_addr" ] && [ "$rec_iface" = "$iface" ]; then
    if kaddr="$(_ula_kernel_addr "$iface" "$rec_addr")" && [ -n "$kaddr" ]; then
      addr="$kaddr"
      managed=1
      info "ULA：接口 $iface 已有本安装器管理的 ULA $addr，复用（不重复添加）。"
    elif kaddr="$(_ula_kernel_addr_anyplen "$iface" "$rec_addr")" && [ -n "$kaddr" ]; then
      addr="$kaddr"
      managed=1
      warn "ULA：记录/unit 的 $rec_addr 与接口 $iface 上的 $kaddr 仅前缀长度不同 ⇒ 视为同一受管地址（不判外部），按内核文本更新记录/unit。"
    fi
  fi
  # 2) 记录缺失/失效：接口上已有别的 ULA ⇒ 外部地址，只复用，不接管。
  #    **2.4.9（P3-02）**：提示必须准确 —— `EBP_ULA_FORCE=1` **不会**接管外部地址，
  #    也不会为已有外部 ULA 的接口生成新地址/记录/unit。运维要先手工移除或换接口。
  if [ "$managed" != "1" ]; then
    local existing=""
    existing="$(_ula_iface_addrs "$iface")"
    existing="${existing%%$'\n'*}"
    if [ -n "$existing" ]; then
      info "ULA：接口 $iface 已有外部 ULA $existing，仅复用；不接管/不写记录/不建 unit。"
      info "ULA：外部地址**不会自动接管**（EBP_ULA_FORCE=1 也不会）：如需本安装器管理，请先手工移除该外部地址，或用 EBP_ULA_IFACE=<其它接口> 指定新接口后重跑。"
      info "ULA 监听：模板 listen.udp6/tcp6=[::]:53 已覆盖 ${existing%%/*}（无需改配置）。"
      return 0
    fi
    local hex="" g2="" g3="" prefix=""
    hex="$(od -An -N5 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    [ "${#hex}" = "10" ] || {
      warn "ULA：无法生成随机前缀，跳过。"
      return 0
    }
    # **2.4.4**：按整数取组并输出 ⇒ 规范形式（无前导零），与内核文本一致。
    # 第一组固定为 `fd` + 1 字节（必须保留 2 位十六进制：`fd08` 是 hextet 0xFD08，
    # 不能写成 `fd8`=0x0FD8 —— 那样首字节就不是 0xFD，不再是 ULA）。
    b1=$((16#${hex:0:2}))
    g2=$((16#${hex:2:4}))
    g3=$((16#${hex:6:4}))
    printf -v prefix 'fd%02x:%x:%x' "$b1" "$g2" "$g3"
    addr="${prefix}::1/64"
    if ip -6 addr add "$addr" dev "$iface" 2>/dev/null; then
      kaddr="$(_ula_kernel_addr "$iface" "$addr")"
      if [ -n "$kaddr" ]; then addr="$kaddr"; fi
      info "ULA：已生成并添加 $addr（接口 $iface）。"
      managed=1
    else
      warn "ULA：无法为 $iface 添加 $addr（可能已存在/无权限），跳过。"
      return 0
    fi
  fi
  local bare="${addr%%/*}"
  if [ "$managed" = "1" ]; then
    if ! ula_record_write "$iface $addr"; then
      warn "ULA：写入 $ULA_FILE（root:root 0600）失败；地址仅当前运行期有效。"
    fi
  fi
  if [ "$managed" = "1" ] && [ "${EBP_ULA_SYSTEMD:-1}" != "0" ] && [ "${SYSTEMD_MODE:-auto}" != "off" ] &&
    command -v systemctl >/dev/null 2>&1 &&
    { [ -d /run/systemd/system ] || [ "${EBP_ULA_FORCE_SYSTEMD:-0}" = "1" ]; }; then
    local unit="" ula_unit="" ipbin="" uname=""
    uname="$(_ula_unit_name)" || {
      warn "ULA：unit 名非法（EBP_ULA_UNIT_NAME）⇒ 不写 unit；地址仅当前运行期有效。"
      return 0
    }
    unit="$SERVICE_DIR/$uname"
    ula_unit="$uname"
    if [ -f "$unit" ] && ! _ula_unit_owned "$unit"; then
      warn "ULA：$unit 已存在且不是本安装器创建（首行缺归属标记）⇒ 不覆盖/不启用；地址仅当前运行期有效。"
    else
      ipbin="$(command -v ip)"
      local ub=""
      ub="$(_ula_unit_body "$addr" "$iface" "$ipbin")"
      if ! _ula_write_unit "$unit" "$ub"; then
        warn "ULA：写入 $unit 失败；地址仅当前运行期有效。"
      else
        systemctl daemon-reload 2>/dev/null || true
        if systemctl enable --now "$ula_unit" >/dev/null 2>&1; then
          info "ULA：已创建并启用 $ula_unit（重启后自动恢复；unit 不含 ExecStop，地址删除只由 uninstall 显式授权）。"
        else
          warn "ULA：$ula_unit 启用失败；地址仅当前运行期有效。"
        fi
      fi
    fi
  else
    info "ULA：未使用 systemd；地址仅当前运行期有效（可自行写入 /etc/network/interfaces 持久化）。"
  fi
  if [ -f "$CONF_FILE" ]; then
    info "ULA 监听：模板 listen.udp6/tcp6=[::]:53 已覆盖 $bare（无需改配置）。"
  fi
  if [ "$managed" = "1" ] && _ula_kernel_addr "$iface" "$addr" >/dev/null 2>&1; then
    info "ULA 地址已生效：$bare"
  fi
  return 0
}


# ============================================================================
# 参数解析（fail-closed；抽成独立函数以便脚本级单测）
# ============================================================================
ARGS_ACTION=""
DO_MIGRATE=0
DO_ADOPT=0

parse_args() {
  local a
  ARGS_ACTION=""
  DO_MIGRATE=0
  DO_ADOPT=0
  DRY_RUN=0
  PURGE=0
  FORCE=0
  RESTART=0
  KEEP_RUNNING=0
  MIGRATE_STATE_DIR=""
  local pos=()
  while [ "$#" -gt 0 ]; do
    a="$1"
    shift
    case "$a" in
      -h|--help) usage; exit 0 ;;
      --unit-name) init_paths; printf '%s\n' "$SERVICE"; exit 0 ;;
      --strict-config) STRICT_CONFIG=1 ;;
      --migrate-config) DO_MIGRATE=1 ;;
      --adopt-new-defaults) DO_ADOPT=1 ;;
      --dry-run) DRY_RUN=1 ;;
      --force) FORCE=1 ;;
      --restart) RESTART=1 ;;
      --keep-running) KEEP_RUNNING=1 ;;
      --purge) PURGE=1 ;;
      --uninstall) pos+=("uninstall") ;;
      --state-dir)
        if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
          err "--state-dir 需要一个目录参数（例：--state-dir /var/lib/ebpdns-state-isolated）。"
          err "用法见：./install.sh --help"
          exit 1
        fi
        MIGRATE_STATE_DIR="$1"
        shift
        ;;
      --state-dir=*)
        MIGRATE_STATE_DIR="${a#--state-dir=}"
        if [ -z "$MIGRATE_STATE_DIR" ]; then
          err "--state-dir= 后面的目录不能为空。用法见：./install.sh --help"
          exit 1
        fi
        ;;
      -*)
        err "未知开关：$a"
        err "用法见：./install.sh --help"
        exit 1
        ;;
      *) pos+=("$a") ;;
    esac
  done
  if [ "${#pos[@]}" -gt 1 ]; then
    err "多余的位置参数：${pos[*]:1}（只接受一个动作：install / start / uninstall）"
    err "用法见：./install.sh --help"
    exit 1
  fi
  ARGS_ACTION="${pos[0]:-install}"
  case "$ARGS_ACTION" in
    install|start|uninstall) ;;
    *)
      err "未知动作：$ARGS_ACTION（只支持 install / start / uninstall）"
      err "用法见：./install.sh --help"
      exit 1
      ;;
  esac
  if [ -n "${MIGRATE_STATE_DIR}" ] && [ "$DO_MIGRATE" != "1" ]; then
    warn "--state-dir $MIGRATE_STATE_DIR 只对 --migrate-config 生效；本次没有 --migrate-config，**已忽略（未生效）**。"
    MIGRATE_STATE_DIR=""
  fi
  if [ "$PURGE" = "1" ] && [ "$ARGS_ACTION" != "uninstall" ]; then
    err "--purge 只能与 uninstall 同用。用法见：./install.sh --help"
    exit 1
  fi
  if [ "$RESTART" = "1" ] && [ "$KEEP_RUNNING" = "1" ]; then
    err "--restart（先停后启）与 --keep-running（不动运行中的进程）互斥，不能同时给出。"
    err "用法见：./install.sh --help"
    exit 1
  fi
  if [ "$ARGS_ACTION" = "uninstall" ] && { [ "$RESTART" = "1" ] || [ "$KEEP_RUNNING" = "1" ]; }; then
    err "--restart / --keep-running 只能与 install 或 start 同用（uninstall 不接受）。"
    err "用法见：./install.sh --help"
    exit 1
  fi
  return 0
}

print_plan() {
  log "[dry-run] 目标前缀：${INSTALL_ROOT:-<系统级>}（realpath=${PFX_REAL:-/}）；unit=$SERVICE"
  log "[dry-run] 端口来源 = ${PORTS_SOURCE:-<未解析>}；端口 = ${PORTS:-<无>}"
  log "[dry-run] 将确保运行账号：$RUN_USER:$RUN_GROUP（已存在则跳过；缺 groupadd/useradd 时分级回退/优雅降级）"
  log "[dry-run] 将创建目录：$WEB_DST $CONF_DIR $STATE_DIR"
  log "[dry-run] 将安装：$BIN_DST（0755）、$WEB_DST（静态资源）"
  log "[dry-run] 将安装配置：$CONF_FILE（已存在则保留）"
  if [ -n "$INSTALL_ROOT" ]; then
    log "[dry-run] 前缀隔离：会把配置里的 cache_file / state_dir / rule_*_file 改写到 $INSTALL_ROOT 内（改前备份；改后 fail-closed 校验；生产安装不做此改写）"
  fi
  log "[dry-run] 将设置属主：$RUN_USER:$RUN_GROUP（不可用时退化为 root:root）"
  if [ "$KEEP_RUNNING" = "1" ]; then
    log "[dry-run] --keep-running：不会停止/重启运行中的进程（pid=${OLD_PID:-${OLD_PIDS:-none}}）；新二进制下次重启生效"
  elif [ -n "$OLD_PIDS" ] || [ "$SERVICE_WAS_ACTIVE" = "1" ]; then
    log "[dry-run] 将先停止旧实例（pid=${OLD_PID:-${OLD_PIDS:-unknown}}，exe=$(proc_exe "${OLD_PID:-${OLD_PIDS%% *}}")，unit=$SERVICE，unit_path=$SERVICE_PATH）并确认端口释放，然后继续安装"
  fi
  if [ -n "$INSTALL_ROOT" ]; then
    log "[dry-run] 前缀模式：将只写 unit 文件 $SERVICE_PATH 并打印离线 enable 命令；**不调用宿主 systemd**、不启动进程"
  elif systemd_available; then
    log "[dry-run] 将安装 unit：$SERVICE_PATH 并 enable${ARGS_ACTION:+（action=$ARGS_ACTION）}"
    if [ "$KEEP_RUNNING" = "1" ]; then
      log "[dry-run] --keep-running：不执行 systemctl start/restart"
    elif [ "$EFFECTIVE_START" = "1" ]; then
      log "[dry-run] 将 systemctl restart $SERVICE（先停后启）"
    fi
  else
    log "[dry-run] 未检测到 systemd：将只装文件并打印手动启动命令"
  fi
  log "[dry-run] 未改动任何系统文件。"
  return 0
}

main() {
  # **2.1.38**：`--unit-name` 是**只读查询**（不 require_root、不写任何东西、不改任何状态）。
  local a
  for a in "$@"; do
    case "$a" in
      --unit-name) init_paths; printf '%s\n' "$SERVICE"; exit 0 ;;
    esac
  done
  require_root
  init_paths
  parse_args "$@"
  local action="$ARGS_ACTION"
  local REMEDY_RC=0
  export REMEDY_RC
  EFFECTIVE_START=0
  if [ "$action" = "start" ] || [ "$RESTART" = "1" ]; then
    EFFECTIVE_START=1
  fi
  if [ "$DO_MIGRATE" = "1" ] && [ "$DO_ADOPT" = "1" ]; then
    warn "--migrate-config 与 --adopt-new-defaults 同时给出：以**只做加法**的 --migrate-config 为准。"
    DO_ADOPT=0
  fi
# >>> 242B BEGIN P0-3-dispatch >>> #
  # **2.1.42-B（P0-3）**：DRY_RUN 判定**前置到所有破坏性分派之前**。
  # 旧顺序把 uninstall 放在 :1328 的 DRY_RUN 判断之前 ⇒ `uninstall --dry-run`
  # 仍会 stop/disable、删 bin/web，`--purge` 还会删 /etc/ebpdns 与 state。
  if [ "$DRY_RUN" = "1" ] && [ "$action" = "uninstall" ]; then
    print_uninstall_plan
    exit 0
  fi
  if [ "$action" = "uninstall" ]; then uninstall || exit $?; exit 0; fi
# <<< 242B END P0-3-dispatch <<< #
  preflight_layout
  preflight_config
  preflight_binary_runnable

  # **2.1.32**：先识别「本服务已在运行」还是「别的进程占端口」，再决定是否停旧实例。
  # **2.1.38**：端口来源改为 `configured_ports`（目标前缀配置 / 显式覆盖），**不再**把包内
  # 路径传进来；检测里带路径约束 ⇒ 前缀外的 ebpdns 一律 rc=1 且不发信号。
  # 只读；任何拒绝都发生在**写操作之前**（`--dry-run` 也走同一条拒绝路径）。
  detect_running || exit 1
  if [ "$KEEP_RUNNING" != "1" ] && { [ "$SERVICE_WAS_ACTIVE" = "1" ] || [ -n "$OLD_PIDS" ]; }; then
    if [ "$EFFECTIVE_START" != "1" ]; then
      err "检测到本服务已在运行（pid=${OLD_PID:-${OLD_PIDS:-unknown}}）：install（未带 start / --restart）不会停止运行中的实例。"
      err "  升级请用：sudo $0 start（默认先停后启）或 sudo $0 --restart start"
      err "  只想更新文件、不动进程：sudo $0 --keep-running start"
      exit 1
    fi
  fi
  if [ "$DRY_RUN" = "1" ]; then print_plan; exit 0; fi
  if [ "$KEEP_RUNNING" != "1" ] && [ "$EFFECTIVE_START" = "1" ] &&
    { [ "$SERVICE_WAS_ACTIVE" = "1" ] || [ -n "$OLD_PIDS" ]; }; then
    stop_own_instance || exit 1
  fi
  check_ports || exit 1

  # 1) 专用降权用户/组（幂等 + 分级回退，绝不中止）。
  ensure_service_account || true

  # 2) 目录（含 BIN_DST 的父目录；临时前缀 EBP_INSTALL_ROOT 下也成立）。
  install -d -m 0755 "$(dirname "$BIN_DST")" "$WEB_DST" "$CONF_DIR" "$STATE_DIR"
  # **2.4.6（P2-01）**：root-only 记录目录（0700 root:root），先建目录再谈记录。
  ula_record_dir_prepare || true

  # 3) 二进制 + 前端静态资源。
  log "安装二进制 -> $BIN_DST"
  if ! install_binary "$(dirname "$0")/bin/ebpdns" "$BIN_DST"; then
    err "安装二进制失败：$BIN_DST"
    exit 1
  fi
  chown_service "$BIN_DST"
  if [ -d "$(dirname "$0")/web" ]; then
    log "安装前端静态资源 -> $WEB_DST"
    cp -a "$(dirname "$0")/web/." "$WEB_DST/"
  fi

  # 4) 配置（不覆盖已有配置）。
  local tpl_cfg CONF_WAS_NEW=0
  tpl_cfg="$(dirname "$0")/etc/ebpdns/config.json"
  if [ ! -f "$CONF_FILE" ]; then
    if [ -f "$tpl_cfg" ]; then
      log "安装默认配置 -> $CONF_FILE"
      install -m 0640 "$tpl_cfg" "$CONF_FILE"
      chown_service "$CONF_FILE"
      CONF_WAS_NEW=1
    fi
    if [ "$DO_MIGRATE" = "1" ] || [ "$DO_ADOPT" = "1" ]; then
      warn "本次是**全新安装**（$CONF_FILE 不存在）：迁移/覆盖旗标无事可做（已装包内默认配置）。"
    fi
  else
    if [ "$DO_MIGRATE" = "1" ]; then
      apply_migrate_config "$BIN_DST" "$CONF_FILE" "$MIGRATE_STATE_DIR" || REMEDY_RC=$?
      inspect_existing_config "$BIN_DST" "$CONF_FILE"
    elif [ "$DO_ADOPT" = "1" ]; then
      apply_adopt_new_defaults "$CONF_FILE" "$tpl_cfg" || REMEDY_RC=$?
      inspect_existing_config "$BIN_DST" "$CONF_FILE"
    else
      inspect_existing_config "$BIN_DST" "$CONF_FILE"
    fi
  fi

  # 4b) **2.2.0 终审（P1）**：前缀安装的配置路径隔离（不改生产安装的配置）。
  #     必须在 `postinstall_check_config` 之前：随后的 check-config 也会读这些路径。
  _rewrite_prefix_config "$CONF_FILE" || exit 1
  # **2.4.8（P2-01/P2-02）**：每次安装/升级都尝试迁移/重建 ULA 记录（唯一权威 = managed
  # unit；失败不留半成品、下一次重试）。纯文件操作，不碰网络。
  ula_migrate_legacy_record || true
  auto_configure_ula "$CONF_WAS_NEW" || true

  # 5) 状态目录属主。
  chown_r_service "$STATE_DIR"
  chmod 0750 "$STATE_DIR"

  # 5b) 配置目录属主。
  chown_service "$CONF_DIR"
  chmod 0750 "$CONF_DIR"
  [ -f "$CONF_FILE" ] && chown_service "$CONF_FILE"

  # 6) 文件能力。
  if command -v setcap >/dev/null 2>&1; then
    setcap 'cap_net_bind_service=+ep' "$BIN_DST" || \
      warn "setcap 失败（可改用 systemd 的 AmbientCapabilities）。"
  else
    warn "未找到 setcap，跳过文件能力设置（systemd 单元已含 AmbientCapabilities）。"
  fi

  # 6.5) 安装后、enable/start 之前复核配置。
  postinstall_check_config

  # 7) systemd（可选）。
  # **2.2.4（P2-G）**：`EBP_INSTALL_ROOT` 前缀模式下 unit 文件写在**前缀内**，
  # 宿主 systemd 看不到它 —— 旧实现仍调用 `systemctl daemon-reload/enable`，
  # `enable` 必然失败 ⇒ 安装 rc=1（2.2.3 复审 R-1）。现在前缀模式改为**纯文件模式**：
  # 只写 unit 文件，**不调用任何宿主 systemd**（daemon-reload/enable/start/stop 全跳过），
  # 安装 rc=0；并打印离线 enable / 手工加载两种启用方式。
  if [ -n "$INSTALL_ROOT" ]; then
    log "前缀安装（EBP_INSTALL_ROOT=$INSTALL_ROOT）：只写入 unit 文件，不调用宿主 systemd。"
    install -d -m 0755 "$SERVICE_DIR"
    prepare_unit "$SERVICE_PATH" "$SERVICE_SRC"
    log "  已写入：$SERVICE_PATH"
    # **2.2.5（P2-A7）**：前缀内启用 symlink 由安装器**自己**用**相对路径**创建
    # （`../<unit>`），因此链接在**前缀内可解析、不悬空**；不再让用户跑
    # `systemctl --root=<前缀> enable`（那会生成指向宿主绝对路径 `/etc/systemd/system/…`
    # 的悬空链接 —— 2.2.4/R-6）。uninstall 会清理该 symlink。
    install -d -m 0755 "$SERVICE_DIR/multi-user.target.wants"
    ln -sfn "../$SERVICE" "$SERVICE_DIR/multi-user.target.wants/$SERVICE"
    log "  已创建启用 symlink（相对路径，不悬空）：$SERVICE_DIR/multi-user.target.wants/$SERVICE -> ../$SERVICE"
    log "  启用方式（任选其一；② 会触碰宿主 /etc/systemd/system，需自行确认）："
    log "    ① 离线启用已完成（前缀内 symlink 就绪）；只读核对：systemctl --root='$INSTALL_ROOT' is-enabled '$SERVICE'"
    log "    ② 手工加载：install -m 0644 '$SERVICE_PATH' /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now '$SERVICE'"
    log "  前缀安装不会启动进程。直接运行：'$BIN_DST --config $CONF_FILE --foreground'"
  elif systemd_available; then
    log "安装 systemd 单元……"
    install -d -m 0755 "$SERVICE_DIR"
    prepare_unit "$SERVICE_PATH" "$SERVICE_SRC"
    systemctl daemon-reload
    systemctl enable "$SERVICE"
    if [ "$KEEP_RUNNING" = "1" ]; then
      log "--keep-running：不 start/restart $SERVICE（只更新文件；新二进制将在下次重启后生效）"
    elif [ "$EFFECTIVE_START" = "1" ]; then
      log "启动 $SERVICE"
      systemctl restart "$SERVICE" || warn "服务启动失败，请用 'journalctl -u $SERVICE' 排查。"
      local nr active
      nr="$(systemctl show -p NRestarts --value "$SERVICE" 2>/dev/null || true)"
      active="$(systemctl is-active "$SERVICE" 2>/dev/null || true)"
      [ -n "$active" ] && log "启动后状态：active=$active${nr:+，NRestarts=$nr}"
    else
      log "已 enable，未启动。可执行：systemctl start $SERVICE"
    fi
  elif [ "$KEEP_RUNNING" = "1" ]; then
    info "--keep-running：未检测到 systemd；只更新文件，**不启动**新实例（需手工在下次重启时启动）。"
  else
    if [ -d "$SERVICE_DIR" ]; then
      prepare_unit "$SERVICE_PATH" "$SERVICE_SRC" 2>/dev/null || true
    fi
    manual_start_hint
  fi

  log "安装完成。版本：$("$BIN_DST" --version 2>/dev/null || echo unknown)"
  # **2.2.7（P0 按用户要求保留默认值，仅告警）**：随包默认配置为
  # `api.host="0.0.0.0"` + `api.token=""` ⇒ 全新安装即**无认证控制面**。
  # 本安装器刻意**不**改默认值（用户明确要求保持出厂默认），但必须在安装输出中提示风险。
  if [ -f "$CONF_FILE" ]; then
    local _api_host _api_token
    # **2.2.8（P3-06）**：结构化读取顶层 api.host / api.token（压缩/重排/诱饵安全）。
    {
      IFS= read -r _api_host || _api_host=""
      IFS= read -r _api_token || _api_token=""
    } < <(_api_bind_from_config "$CONF_FILE")
    if [ "$_api_host" = "0.0.0.0" ] && [ -z "$_api_token" ]; then
      warn "**安全告警**：默认配置把 API 控制面绑定在 0.0.0.0 且 api.token 为空 —— 能访问 TCP/8353 的主机可无认证读配置/改规则/重启服务。"
      warn "  生产/联网环境请二选一：① 在 $CONF_FILE 的 api.token 写入强随机 token（重启生效）；② 把 api.host 改为 127.0.0.1 并经反向代理/SSH 隧道访问。"
    fi
  fi
  if [ "$SERVICE_ACCOUNT_OK" = "0" ]; then
    warn "本次安装**未能创建专用运行账号**：服务当前以 root 运行（unit/chown 已降级），请尽快补建账号后重跑。"
  fi
  if [ "${REMEDY_RC:-0}" != "0" ]; then
    case "${REMEDY_RC}" in
      3) err "补救操作**未落盘**（--migrate-config 退出码 3）：配置里没有 \`state_dir\` 且本次未给 \`--state-dir\`\
  ⇒ 二进制拒绝默认落到生产路径 \`/var/lib/ebpdns/state\`，因此**未改动任何文件**。\
  安装本身已完成；请显式给出状态目录后重跑：\`$BIN_DST migrate-config --config $CONF_FILE --state-dir <专用目录>\`" ;;
      4) warn "补救操作**已写回配置、但提交点未更新**（--migrate-config 退出码 4）：\
 配置内容已是迁移后的内容，重锚 \`state/\` 失败（最常见原因：服务正在运行、持有 \`state/.lock\`）。\
 安装本身已完成；停服后重跑 \`$BIN_DST migrate-config --config $CONF_FILE\` 即可补齐提交点。" ;;
      *) err "补救操作失败（--migrate-config / --adopt-new-defaults 退出码 $REMEDY_RC）：\
 安装本身已完成，但配置**未被**按旗标处理，请据上方错误处理后重试。" ;;
    esac
    return "$REMEDY_RC"
  fi
  return 0
}

# **2.5.0（P3-12）**：只有**直接执行**才进入 main。
# 2.4.9 的测试夹具用 `sed '/^main "\$@"$/d'` 去掉末行再 source —— 一旦末行形式变化就失配，
# 以 root source 时会**真的执行安装**。现在由脚本自身判定：
#   * `bash install.sh …` / `./install.sh …`：BASH_SOURCE[0] == $0 ⇒ 执行 main；
#   * `. install.sh`（测试 source）：BASH_SOURCE[0] != $0 ⇒ 只加载函数，不执行 main；
#   * `bash -s` / 管道执行：BASH_SOURCE[0] 为空 ⇒ 执行 main（保持 `curl | bash` 可用）。
if [ "${BASH_SOURCE[0]:-}" = "$0" ] || [ -z "${BASH_SOURCE[0]:-}" ]; then
  main "$@"
fi
