# ebpdns 打包 / 安装 / 升级说明

**适用范围：ebpdns 2.5.6**（版本单一来源 = 根 `Cargo.toml` 的 `[workspace.package] version`）。

本文件是 `packaging/`（`install.sh` / `systemd/` / `etc/`）与 `scripts/make_packages_221r2.sh`
的**行为契约**：产物形态、安装/升级/卸载语义、**安装器隔离判据（§3.3）**、包内清单自校验、
六道打包门、**14 项门禁**、构建配方与可复现口径。

---

## 1. 产物形态

| 形态 | 谁生成 | 内容 |
|---|---|---|
| 源码树 | 开发者 | `crates/` + `web/` + `packaging/` + `scripts/`（根 `install.sh` 与 `packaging/install.sh` **逐字节相同**，源码包自包含） |
| prod 包（`ebpdns-2.5.6-prod.tar.gz`） | `scripts/make_packages_221r2.sh` | 白名单 **29 个文件**（含 `_md5_package.txt`；清单行数 = 文件数减一，不列自身）：`bin/ebpdns`、`web/{app_bg.wasm,app.js,index.html,style.css,echarts.min.js,favicon.svg}`、`etc/ebpdns/config.json`、`systemd/ebpdns.service`、`install.sh`、`LICENSE`、`NOTICE`、`PATCH-INFO.txt`、`PATCH-256.patch`、`tools/deploy-bin.sh`、`docs/*.md`（12 个）；根目录名 `ebpdns-2.5.6/` |
| src 包（`ebpdns-2.5.6-src.tar.gz`） | 同上 | 完整源码树（排除 `target/`、`web/target/`、`web/dist/`、`dist-packages/`），根目录名 `ebpdns-2.5.6/` |

prod 包的目录结构**就是** `install.sh` 的输入契约：

```text
ebpdns-2.5.6/
├── bin/ebpdns                 # 已嵌入前端的 release 二进制
├── web/                       # 前端静态资源（额外留档；二进制内也已嵌入）
├── etc/ebpdns/config.json     # 默认配置
├── systemd/ebpdns.service
├── install.sh
├── tools/deploy-bin.sh       # 原子部署（预检/备份/回滚；2.5.2）
├── LICENSE
├── NOTICE
├── docs/                      # 随包文档（12 个 .md）
├── BUILD_INFO.txt             # 构建元信息（版本/字节/md5/模板键数/协议）
└── _md5_package.txt
```

**解包必须保留权限**：用 `tar -xzf`（Linux）或解包后 `chmod +x bin/ebpdns install.sh`（Windows）。
安装器对包内二进制缺执行位会自愈（临时 0755 副本），但 `install.sh` 本身没有执行位时只能手工 `bash install.sh`。

**补丁的自排除口径（2.5.0/P3-09；2.5.6 加严）**：`PATCH-256.patch` 记录 **2.5.5 → 2.5.6** 的差异，
但**不包含**自身（自引用无法稳定哈希）、不包含出包后生成的 `_md5_package.txt`，也不包含
`packaging/prev/` 的两项**构建输入**（上一版源码包 `ebpdns-<prev>-src.tar.gz`，`<prev>` = 2.5.5：
**101,828,432 B** ≈ 97.1 MiB；`patch256_rebuild.py.xz`：由本版源码树生成）。`git apply` **只改文本文件**，不会删除
2.5.5 的 prev 两项二进制；正确步骤是 apply → 删除 `packaging/prev/` 下两项 → 放入上述两项 →
用 `scripts/_manifest.py` 重新生成 `_md5_package.txt`。完成这些步骤后，与
`ebpdns-2.5.6-src.tar.gz` 的**全部差异**恰为这四项（补丁自身、清单、prev 两文件）。逐字节权威 =
`ebpdns-2.5.6-src.tar.gz`，或 `packaging/prev/patches/patch256_rebuild.py`（离线重建，按同一
prev/清单口径比对）。2.5.6 的 publish 门禁按此口径做“apply + 删除旧 prev + materialize prev +
重生成清单后全树 0 差异”（见 `perf/publish256.sh`）。

---

### 1b. 部署硬化（2.5.2）

2.5.2 起随包提供 `tools/deploy-bin.sh`，用于**只替换运行中的二进制**（不重装配置、不碰 ULA）：

```bash
sudo ./tools/deploy-bin.sh \
  --artifact ./bin/ebpdns \
  --expect-version 2.5.6 \
  --expect-sha256 "$(sha256sum ./bin/ebpdns | awk '{print $1}')" \
  --unit ./systemd/ebpdns.service \
  --backup-dir /root/ebpdns-backup-$(date +%Y%m%d-%H%M%S)
```

预检（任一不通过就退出，生产一个字节都不动）：源文件存在且是普通文件、非空、体积达到
`--min-size`、可选 SHA256/MD5 逐字节匹配、`ELF64` 且 `e_machine` 与 `uname -m` 一致、
`--version` 等于 `--expect-version`、`--help` 退出码为 0。

安装前把当前 bin（以及给了 `--unit` 时的 unit）备份到 `--backup-dir`。安装时写
**目标同目录**临时文件 → `fsync` → 校验哈希 → `rename` 原子替换；随后
`systemctl daemon-reload`（给了 unit 时）、`systemctl restart`，并轮询 `/api/health`
直到 HTTP 200。任一步失败 → 用备份原子恢复 bin/unit → 重新 `daemon-reload`/`restart`/
health gate，打印 `ROLLBACK=1` 并以退出码 9 结束。

`--check-only` 只做预检；`--prefix DIR --no-service` 是隔离自测模式。
`scripts/t-deploy-bin.sh` 做故障注入回归（空文件/截断/错误架构/错误版本/校验和不符/
安装后失败回滚），全部在临时前缀内执行，不接触生产 unit 与安装路径。

## 2. 出厂默认的已知取舍

随包模板 `packaging/etc/ebpdns/config.json` 与 `default_config()` **逐键一致**（门禁
`default_config_matches_packaging_template` / `new_install_config_matches_default_and_template`）。
既有安装不会被覆盖；只有 `--adopt-new-defaults` 才用模板覆盖（先备份 `config.json.bak.<ts>`）。

| 键 | 默认 | 取舍 |
|---|---|---|
| `cache_size` | `131072` | 内存上界偏大（每条约 117 kB 常驻；小内存机请按 `容量 × 117 kB` 下调） |
| `ttl_min` | `5` | 对上游 <5 s 记录做 TTL 抬升（在意 TTL 契约设 0） |
| `speed_test` / `speed_interval_ms` | `true` / `5000` | 默认带背景测速流量 |
| `serve_stale` / `stale_ttl` | `true` / `3600` | 最长 1 小时提供陈旧数据（负缓存不走 serve-stale） |
| `rule_sub_interval` | `3600` | 每小时订阅轮询；内容未变不清缓存/索引 |
| `cache_persist` / `cache_save_interval` | `true` / `60` | v2 快照 + WAL：非优雅退出丢失窗口 ≤ 1 s（WAL 每 1 s `fdatasync`），不是整个周期 |

**快照年龄与 TTL**：v2 恢复只承接未过期条目，重启后命中率恢复取决于 `snapshot_age_s` 与 TTL 的关系，
而不是 `cache_save_interval`。快照按时间重写，节拍 = `min(1800 s, TTL/2)`（`TTL = max(ttl, ttl_max)`）；
`/api/status.cache.persist.snapshot_age_s` 供运维预判。经验判据：`snapshot_age_s ≤ TTL/2` 时重启后 5 s
命中率与重启前基本一致；长期接近/超过 TTL ⇒ 查 ERROR 日志与磁盘。

2.1.43 起已移除 XDP/eBPF 内核缓存，旧键按未知键忽略。

---

## 3. `install.sh` 开关与退出码

```bash
sudo ./install.sh                      # 安装 + enable，不自动启动
sudo ./install.sh start                # 安装 + enable + 启动（旧实例先停后启）
sudo ./install.sh --dry-run start      # 只打印动作，不改系统
sudo ./install.sh --restart start      # 显式先停后启
sudo ./install.sh --keep-running start # 只更新文件，不动运行中的进程
sudo ./install.sh uninstall            # 卸载（保留 /etc/ebpdns 与 state_dir）
sudo ./install.sh --uninstall --purge  # 连配置与 state_dir 一起删除
sudo ./install.sh --help               # 全部开关与退出码
sudo ./install.sh --unit-name          # 只读打印本前缀派生的 unit 名（不写任何文件）
```

| 开关 | 语义 |
|---|---|
| `--strict-config` | 配置预检/装后复核报 ERROR 时中止（退出码 2） |
| `--migrate-config` | 已有配置**只做加法**补齐缺失键；写前备份 `config.json.bak.<ts>`；与 `--adopt-new-defaults` 同给时以加法为准 |
| `--state-dir <DIR>` | 仅对 `--migrate-config` 生效：显式透传；缺省只用配置里的 `state_dir`；两者都没有 ⇒ rc=3 且零写入 |
| `--adopt-new-defaults` | 备份后用包内模板覆盖（会丢本地改动） |
| `--restart` | 显式「先停后启」；`start` 的默认行为已如此 |
| `--keep-running` | 只更新文件，不停止/不重启（pid 不变；端口占用只 WARN；下次重启生效） |
| `--dry-run` | 只打印计划（账号/目录/文件/停止或启动）并做只读预检；**任何拒绝都发生在打印计划之前**（见 §3.3） |
| `--force` | **2.1.38**：只放开两处具名例外（uninstall 删旧布局遗留 unit 文件；uninstall 时 FragmentPath 在前缀外仍按**派生** unit 名执行）。**进程归属判定不可覆盖** |
| `--purge` | 仅与 uninstall 同用：删除 `/etc/ebpdns` 与 `state_dir` |
| `--unit-name` | **2.1.38**：只读打印派生 unit 名后退出（默认前缀 ⇒ `ebpdns.service`） |
| `-h`, `--help` | 打印用法后退出，不写任何文件 |
| `start` | 安装后启动；检测到**前缀内**自家旧实例 ⇒ 打印 INFO + 目标 pid/exe、先停后启、rc=0；无 systemd 时只打印手动启动命令 |
| `uninstall` | 停服务、disable、删 unit/二进制/静态资源；默认保留配置与 state_dir；**unit 路径必须在前缀内**，否则 rc=1 且不调用 systemctl |

**退出码**：

| 码 | 含义 |
|---|---|
| `0` | 安装完成（含配置 WARN 非严格、无 systemd、账号降级、旧实例成功先停后启、`--keep-running` 跳过重启） |
| `1` | 前置失败：非 root / 缺 `bin/ebpdns` / 用法错误（`--state-dir` 缺值、多余位置参数、`--restart` 与 `--keep-running` 同给）/ 端口被别的进程占用 / **端口被前缀外的 ebpdns 占用（拒绝误停）** / 旧实例停止失败 / **uninstall 的 unit 路径不在前缀内或为旧布局遗留** / GLIBC 不满足 / 系统命令失败 |
| `2` | 布局预检失败；或 `--strict-config` 下配置预检/装后复核失败 |
| `3` | `--migrate-config` 未落盘（无 `state_dir` 且未给 `--state-dir`）⇒ 只读报告、零写入 |
| `4` | 配置已写回、但提交点未重锚（最常见：服务在运行、持有 `state/.lock`） |

**执行顺序**：布局预检 → 装前配置预检 → 二进制可运行性预检（GLIBC）→ 运行实例检测（含**前缀归属**判定，
拒绝即 rc=1 且零写入）→（start/restart 且**前缀内**自家旧实例 ⇒ 先打印目标并 stop/SIGTERM，等端口释放）→
端口占用预检 →（`--dry-run` 到此打印计划并退出）→
建用户/组（幂等 + 分级回退）→ 建目录 → 装二进制/前端 → 装/检查配置 → 属主 → `setcap` →
装后配置复核 → systemd（可用则 unit + daemon-reload + enable + 可选 start；不可用则只装文件 + 打印命令）。

### 3.0 ULA（私有 IPv6）自动配置（2.4.3 起；2.4.4 加固；2.4.5 授权边界收紧；2.4.6 记录目录隔离；2.4.8 信任边界收口；2.4.9 卸载/ExecStop 语义修复；2.5.0 默认升级重写/plen 统一）

**2.5.0 修复（ADVERSARIAL-249 P2-01 / P3-01～P3-12）**：

- **默认升级也校准 unit（P2-01）**：`auto_configure_ula` 在 `fresh=0` 且无 `EBP_ULA_FORCE`
  时调用 `ula_refresh_unit_on_upgrade` —— 读取已部署 managed unit/记录；本安装器产物
  （首行归属标记，或 2.4.3/2.4.4 旧模板签名 `ip -6 addr add`+`ip -6 addr del`、root 属主、
  安装器形态地址当前在接口上）⇒ **自动重写为 2.5.0 模板（无 `ExecStop`）**，保留地址/记录
  并 WARN；只 `daemon-reload`，不 stop/start/enable，**不需要 FORCE**。FORCE 仅用于
  “无记录/无 unit/外部地址”场景的重新生成（外部地址仍不接管）。非本安装器 unit 保留不动。
- **真实 systemd 硬门（P3-01/P3-07/P3-12）**：`t-install-ula-systemd.sh` 增加 S4（默认升级
  重写）、S5/H2（`nlink>1` 记录）、S6/H3（`nlink>1` unit）；`check_all` 第 13 步把该用例
  SKIP 视为 **NOTRUN=FAIL**（不再计 PASS）。测试直接 `source install.sh`（`BASH_SOURCE`
  守卫 main，不再 `sed`），只用唯一临时 unit 名 + dummy link，trap 清理并断言无
  `*.wants` 残留，不触碰生产 unit。
- **plen 统一（P3-02）**：安装/auto/卸载统一按“忽略 plen 的同一地址”比较；同址不同 plen
  不判外部。安装/auto 用内核文本更新记录/unit；卸载在 unit+记录一致授权下按内核文本显式
  删除（不再留无主残留）。
- **记录完整性（P3-03）**：`_ula_read_once` 从同一 fd 读完整内容；只接受单行 canonical
  `iface addr[/plen]`；多行/尾随垃圾/CRLF 按损坏态处理（安装期重建、卸载期保留）。
- **unit 名测试缝（P3-04）**：`EBP_ULA_UNIT_NAME` 拒绝空/路径/`..`/主服务 unit
  （`$SERVICE`、`ebpdns.service`）以及 `/etc`、`/usr/lib`、`/lib`、`/run` 下已存在且非本
  安装器写过的 systemd unit（如 `ssh.service`）；非法 fail-closed。
- **WARN 一次（P3-10）**：`_ula_fd_require` 的 fail-closed 文案纳入 `ULA_FD_FAIL_WARNED`
  （父 shell），全流程只出现一次。
- **保留路径时效（P3-11）**：卸载保留路径 WARN 明确“地址只在本次开机内保留；unit 已删除，
  重启后不再恢复；持久化请保留 unit / 手写 `/etc/network/interfaces` / `EBP_ULA_FORCE=1`
  重新生成”。
- 回归：`scripts/t-install-ula.sh`（fake systemd；P34–P50 + H0）+ 真实 systemd
  `scripts/t-install-ula-systemd.sh`（S0–S8）；两者都由 `check_all` 第 13 项执行，且真实
  systemd SKIP 不再算 PASS。历史断言数：2.4.4 = 78、2.4.5 = 107、2.4.6 = 136、2.4.7 = 163、
  2.4.8 = 223、2.4.9 = 288、2.5.0 = 328（真实 systemd 2.4.9 = 22、2.5.0 = 47）。

**2.4.9 修复（ADVERSARIAL-248 P2-01 / P3-01～P3-09）**：

- **unit 无 `ExecStop`（P2-01）**：安装器生成的 `ebpdns-ula.service` 只有
  `ExecStart=/bin/sh -c 'ip -6 addr add …'`；**没有 `ExecStop`**。地址删除只允许由
  `uninstall_ula` 在「managed unit + 受管 root-only 记录一致（地址+接口、安装器形态）」时
  显式执行 `ip -6 addr del`。卸载的 unit 清理**永不 `systemctl stop`**：保留路径
  （无记录/`nlink>1`/外来/不可信）只 `disable` + 删 unit + `daemon-reload` + WARN；
  已部署的含 `ExecStop` 旧 unit 走同一路径 ⇒ ExecStop 不会执行。正常受管路径先显式删地址，
  再 disable/删除 unit。真实 systemd 回归见
  `scripts/t-install-ula-systemd.sh`（dummy link + 唯一临时 unit 名，2.5.0 = 47 断言）。
- **fd 能力前置（P3-01）**：`/proc/self/fd` 与 `/dev/fd` 皆无时，`_ula_fd_require` 在**任何**
  加/删地址、写/删记录、建/删 unit 之前返回失败；`auto_configure_ula` / 迁移 / 卸载全部
  fail-closed（只 WARN + 手工或换环境指引），不再出现“WARN 后紧接已生成并添加”。
- **FORCE 语义（P3-02）**：接口已有**外部** ULA 时只复用；明确提示“外部地址不自动接管，
  `EBP_ULA_FORCE=1` 也不会”，并给“手工移除 / `EBP_ULA_IFACE` 指定新接口”两条路径。
- **记录/unit 解析与边界**：
  - 记录路径为**目录** ⇒ 单独 WARN，提示 `rmdir`（空目录）/确认后的 `rm -rf`（P3-03）；
  - **空/首行空**或内容非法的可信记录不再算“就绪”：安装/升级期删除并重建，卸载期保留
    （P3-04）；
  - 卸载 not-found 分支先做“忽略前缀长度”的比较；同址不同 plen ⇒ WARN + 保留记录 +
    精确 `ip -6 addr del <kaddr>` 指引（P3-05）；
  - `ls -ln` 兜底接受目录类型 `d`，只有 `ls` 时记录目录可校验（P3-06）；
  - unit 取证只解析 `^ExecStart=`（支持 `\` 续行），`addr add` 与 `dev` 必须同命令；
    多候选/多 ExecStart 不一致 ⇒ fail-closed（P3-07）；
  - `uninstall --dry-run` 文案与实现一致：unit 清理要求“首行归属标记 + root 属主”，
    `nlink>1` 的 root 备份也会 unlink（P3-08）。
- 回归：`scripts/t-install-ula.sh`（fake systemd；覆盖 P34–P44）+ 真实 systemd
  `scripts/t-install-ula-systemd.sh`（S1–S3，22 断言）；两者都由 `check_all` 第 13 项执行。
  历史断言数：2.4.4 = 78、2.4.5 = 107、2.4.6 = 136、2.4.7 = 163、2.4.8 = 223、2.4.9 = 288。

**2.4.8 信任边界（ADVERSARIAL-247 P2-01～P2-04 / P3-01～P3-03）**：

- **旧位置记录不再被信任（P2-01/P2-04）**：`/etc/ebpdns/ula.addr` 的**内容与属主不参与任何
  授权**（2.4.7 的"服务账号 uid/gid + 0640 + 单链接"判据已删除：`/etc/ebpdns` 目录 owner
  就是服务账号，运行中的服务进程自己能创建该形态的文件 ⇒ 零成本可伪造）。旧文件只由
  `_ula_legacy_hint` 做**存在性提示**，**永不读取内容、永不删除**（P2-04）。
- **迁移/重建的唯一权威 = root-owned managed unit（P2-01）**：`$SERVICE_DIR/ebpdns-ula.service`
  须满足「首行归属标记 + 普通文件 + root 属主 + 单链接 + 组/其他不可写」，`ExecStart` 能解析出
  `addr add <fdXX:…:1>` 与 `dev <iface>`，且该地址**当前在接口上**；四者缺一 ⇒ 不迁移 +
  明确 WARN（提示 `EBP_ULA=auto EBP_ULA_FORCE=1` 重新生成）。**无 managed unit ⇒ 不迁移**。
- **失败可重试（P2-02）**：写新记录后回读校验（root:root 0600、普通文件、单链接、内容一致）；
  失败 ⇒ **删除本轮写入的新记录**（不留半成品）、旧文件原样保留、WARN；每次安装/升级都重试。
  可重试判据 = 新记录缺失或属"明确伪造"；`nlink>1` 等保留类**不覆盖**并给手工指引。
- **卸载（P2-03）**：地址删除 = **managed unit + 受管 root-only 记录一致**（地址与接口都一致，
  地址为安装器形态）。记录不可信/`nlink>1`/外来 ⇒ **保留地址** + WARN + 手工
  `ip -6 addr del` 指引；**可证明归属的 managed unit 仍删除**（root 属主 + 归属标记；
  `nlink>1` 的 root 备份 unit 也 unlink，不残留 unit）。无 managed unit 的运行时-only
  安装不再自动删地址（WARN + 手工指引）。
- **形态门（P3-02）**：迁移/接管/卸载统一要求 `fdXX:…:1`；root 手写的公网 IPv6 记录只被读出，
  不接管、不写 unit、不删地址。
- **WARN 一次（P3-01）**：`/proc/self/fd` / `/dev/fd` 能力在**父 shell** 探测一次
  （`_ula_fd_probe`），`_ula_meta_fd` 用全局 `ULA_FD_META` 返回（不再经命令替换子 shell），
  两者皆无时只打一次 WARN 并 fail-closed。
- **删除语义（P3-03）**：不可信新记录只在**明确伪造**时删除 —— 符号链接、FIFO/套接字/设备
  （`unlink` 安全）、非 root 属主、组/其他可写；**目录只保留并 WARN**；`nlink>1` 等只忽略、
  不删除。
- 回归：`scripts/t-install-ula.sh` **223 断言**（2.4.4 = 78、2.4.5 = 107、
  2.4.6 = 136、2.4.7 = 163 的历史用例 + 2.4.8 新增：真实 uid/gid（`989:990`）root/非 root
  矩阵、legacy 内容不参与授权、无 unit/有 unit、unit 属主/形态/地址存在性、nlink、回读失败 +
  回滚 + 重试、无 fd 目录 WARN 次数、卸载手工指引、旧文件保留）。

**2.4.7 迁移闭环（历史；ADVERSARIAL-246 P2-01 / P3-01～P3-03 / P3-07）**：

> 以下是 2.4.7 当时的口径，**已被 2.4.8 取代**：旧位置记录不再被读取/信任、迁移只从
> managed unit 取证、失败会回滚新记录。保留此段仅作历史对照。

- **2.4.4 遗留记录判据**：普通文件 + **单硬链接** + `0640` + 属主/属组 == **服务账号真实
  uid/gid**（`id -u/-g $RUN_USER` 动态获取；前缀安装/测试回退 `$PASSWD_FILE`/`$GROUP_FILE`）。
  **允许 uid != gid**：2.4.6 用 `uid == gid` 判据，在 Debian `useradd --system` 常见布局
  `989:990` 下被判不可信、静默不迁移（P2-01）。服务账号解析不到时退化为"非 root 属主 +
  0640 + 单链接"，并在 WARN 中注明 `uid/gid 未知`。
- **迁移顺序**：读旧记录 → 写新记录（原子写）→ **回读校验**（root:root 0600、普通文件、
  单硬链接、内容一致）→ **通过后才删旧记录**。任一步失败 ⇒ WARN + **保留旧记录**、不改
  地址（P3-02：2.4.6 先删旧记录、不回读校验）。
- **旧路径不再是运行期来源**：`ula_managed_record_line` 只返回新位置内容；迁移受阻时返回
  "无记录"（WARN），**不**把 `/etc/ebpdns/ula.addr` 当运行期来源。
- **不可信新记录的删除语义**（P3-03）：`/etc/ebpdns-ula/ula.addr` 仅在**明确伪造**（符号
  链接/非普通文件、非 root 属主、组或其他有写位）时删除；`nlink>1`（root 硬链接备份、
  `cp -l` 快照）等"判据失败但不属伪造"的记录**只忽略、保留文件**，也**不**据此删除接口
  地址。`uninstall` 同口径。
- **fstat 依赖**（P3-07）：读取用 `open` 一次 + 同 fd `fstat`，实现依赖 `/proc/self/fd`
  （Linux）或 `/dev/fd`（BSD/macOS）；两者皆无 ⇒ 明确 WARN + fail-closed（不写、不删、
  不改地址）。依赖表见 §3.1。
- 回归：`scripts/t-install-ula.sh` **163 断言**（2.4.4 = 78、2.4.5 = 107、2.4.6 = 136）；
  新增 P15/P15b/P15c（真实 uid:gid、账号未知兜底、非服务账号属主负向）、P17（回读校验失败
  保留旧记录）、P18（`nlink=2` 保留且不删地址）、P19（缺 `/proc/self/fd`）、P20（旧路径非
  运行期来源）。

**2.4.6 信任边界（对抗审查 P2-01/P2-02/P3-01～P3-07）**：

- **记录位置**：`/etc/ebpdns-ula/ula.addr`（目录 **root:root 0700**，记录 **root:root
  0600**）。前缀安装为 `$INSTALL_ROOT/etc/ebpdns-ula/`。`/etc/ebpdns` 仍是服务账号可写的
  配置目录，但**不再是**记录目录。
- **写**：唯一随机名 + `set -C`（O_EXCL，拒绝已存在路径/悬空符号链接）+ umask 077 +
  显式 0600 + root:root + fsync + rename（`mv -T` 优先，不支持时退回 `mv -f`；目标目录
  root-only ⇒ 服务账号无法预置临时名或替换目标）。
- **读**：`open` 一次 → `fstat` **同一 fd** → 从同一 fd 读取；`lstat` 与 `fstat` 的
  `dev:ino` 必须相等。严格判据 = 普通文件、单硬链接、`uid=0`、`gid=0`、`mode=0600`。
- **旧记录迁移**（2.4.7 修正，见上）：`/etc/ebpdns/ula.addr` 只在升级时读一次：root 属主
  且组/其他不可写 ⇒ 可信迁移；2.4.4 形态（**服务账号 uid/gid + 0640 + 普通文件 + 单链接**）
  ⇒ 迁移 + WARN；其它不可信 ⇒ 不参与地址决策，仅当本安装器 managed unit 引用同一安装器
  形态地址时从 unit 取证重建。**不误删地址**。（2.4.6 原文写作 `uid==gid`，在真实
  `989:990` 布局下静默失效 —— ADVERSARIAL-246 P2-01。）
- **属性工具预检**：GNU `stat -c` → BSD `stat -f` → `ls -ln`；三者皆无 ⇒ **fail-closed**
  （跳过 ULA 记录管理、不写、不删、不改地址）并 WARN。地址/临时名生成仍依赖 `od`。
- **归属清理**：`systemctl stop/disable/enable` 与 `*.wants` 清理全部使用派生的
  `$ula_unit`；前缀卸载同时删 `*.wants` 残链（不留 dangling symlink）。
- 回归：`scripts/t-install-ula.sh` **136 断言**（2.4.4 = 78、2.4.5 = 107）。


**2.4.5 授权边界收紧（对抗审查 ULA-08～ULA-17）**：

- `ula.addr` 由 root **原子写为 0600**（不再 `chown` 给服务账号）；卸载与自管理判据先校验
  「root 属主 + 组/其他不可写 + 非符号链接」，不可信 ⇒ WARN、忽略其地址、删除伪造记录。
- 存在本安装器管理的 unit 时，地址删除要求 unit **同时**引用同一地址与 `dev <iface>`
  （AND）；形态兜底只在没有 managed unit 时生效（运行期-only 安装仍可清地址）。
- unit 归属标记要求**首行精确匹配**；ULA 检测正则收紧为 `^f[cd][0-9a-f]{2}:`，安装器形态
  首组固定 `fdXX`；记录/unit 原子写（unit 0644、记录 0600，不受 umask 影响）；
  前缀长度 `/064` 规范化。
- 回归：`scripts/t-install-ula.sh` **107 断言**（2.4.4 = 78；新增 P1–P9 共 29 条对抗断言）。

**2.4.4 加固（对抗审查 ULA-01/02/03/04/05/06/07）**：

- 地址生成即**规范形式**（`fd` + 1 字节按 `%02x`、两个 16 位组按 `%x`），记录/unit 使用
  内核文本 ⇒ 与本机 `ip -o addr` 逐字节一致；比较用规范化展开（兼容 2.4.3 非规范旧记录，
  并自愈写回）。
- `uninstall` 对 unit 与 `ula.addr` **分别**判归属：只删带
  `# Managed by ebpdns install.sh` 标记的 unit；地址只接受安装器生成形态
  （`fd<2 hex>:<g>:<g>::1[/len]`），且存在 managed unit 时要求 unit **同时**引用同一地址
  与 `dev <iface>`（2.4.5 起；记录还须 root:root 0600 且组/其他不可写）
  —— 拒绝仅凭服务用户可写的记录删除任意全局 IPv6。
- 前缀安装（`EBP_INSTALL_ROOT`）的 `uninstall` 是**纯文件模式**：不调用宿主 systemd、
  不删除宿主地址。ULA unit 路径统一走 `$SERVICE_DIR`。
- `auto` 不覆盖缺归属标记的 `ebpdns-ula.service`（改为运行期地址 + WARN）；
  external 判据覆盖 `fc00::/7`；uninstall 清理 `multi-user.target.wants/` 残链。
- 回归：`scripts/t-install-ula.sh`（并入 `check_all` 第 13 项；不碰真机网络/systemd，
  `ip`/`systemctl`/`chown`/`getent`/`od` 全 shim，`CONF_DIR`/`SERVICE_DIR` 指到临时目录）。


`install.sh`（源码树根与 `packaging/` 下**同一份**）在**全新安装**、有 systemd 且未设
`EBP_INSTALL_ROOT` 时：在默认路由接口生成一个 ULA（`fd..::1/64`）→ 写
`/etc/ebpdns-ula/ula.addr`（目录 root:root 0700、记录 root:root 0600，2.4.6 起；原子写）
→ 创建并 `enable --now` `ebpdns-ula.service`（`Type=oneshot`、`RemainAfterExit=yes`、
`Before=ebpdns.service`；**2.4.9 起无 `ExecStop`**）。
模板 `listen.udp6/tcp6="[::]:53"` 已覆盖该地址，**不改配置**。

| 变量 | 取值 | 语义 |
|---|---|---|
| `EBP_ULA` | `auto`（默认）/ `off` | `off` 完全关闭（不加地址、不建 unit） |
| `EBP_ULA_IFACE` | `<iface>` | 指定接口（默认取默认路由接口，先 v4 再 v6） |
| `EBP_ULA_SYSTEMD` | `0` | 只加运行期地址，不写 unit（测试 / 无 systemd 场景） |
| `EBP_ULA_FORCE` | `1` | 非全新安装也强制执行（升级后补 ULA；**不接管**接口上已有外部 ULA） |

> **测试缝**：`EBP_ULA_UNIT_NAME` 只供 `scripts/t-install-ula-systemd.sh` 在 `/run/systemd/system`
> 下创建**唯一临时 unit**（默认 `ebpdns-ula.service`；必须以 `.service` 结尾且只含
> `[A-Za-z0-9_.@-]`，含 `/`/`..`/空白等非法字符 ⇒ fail-closed，不回退到生产名）。
> 生产不要设置该变量。

**归属判据**：接口上已有**外部** ULA ⇒ 只复用、不接管（不写 `ula.addr`、不建 unit）；
`EBP_ULA_FORCE=1` **也不会**接管外部地址 —— 需先手工移除或 `EBP_ULA_IFACE` 指定新接口。
`uninstall` 只清理由本安装器管理的 unit（**首行** `# Managed by ebpdns install.sh`）与
`ula.addr` 记录的地址（记录须位于 root:root 0700 目录、为 root:root 0600，且与 unit 的
地址+接口一致），用户手写 unit 一律不碰；**unit 清理只 disable/删除，不 `systemctl stop`**
（避免旧 unit 的 `ExecStop` 绕过授权删地址）。前缀安装（`EBP_INSTALL_ROOT`）跳过主机网络
改动，其卸载同时清理前缀内 `*.wants` 残链。

### 3.1 安装前置条件与降级行为

| 前置 | 缺失时的行为 |
|---|---|
| **root** | 必须；非 root 直接 rc=1（演练用 `EBP_INSTALL_ROOT` 前缀到临时目录） |
| **`passwd` 包** | 可选。`groupadd→addgroup→直接追加 /etc/group`、`useradd→adduser→直接追加 /etc/passwd`；全失败只 WARN，`chown` 退化 `root:root`，unit 退化 `User=root` |
| **systemd** | 可选。`systemctl` 不存在或系统非 running/degraded/starting ⇒ 只装文件 + 打印手动启动命令，rc=0 |
| **`ip`/`ss`/`lsof`** | 端口检查依次退化 `ss` → `lsof` → `/proc/net/*`；都没有则 WARN 跳过，不硬失败 |
| **glibc** | 装前用临时副本执行 `--version`；失败打印加载器错误与缺失符号，rc=1。最低要求 **glibc ≥ 2.34**（§7）；不提供 musl 静态构建 |
| **`stat`/`ls`/`od`** | 可选。ULA 记录可信性校验按 GNU `stat -c` → BSD `stat -f` → `ls -ln` 回退（2.4.9 起 `ls` 也能校验**目录**）；三者皆无 ⇒ ULA 记录管理 fail-closed（WARN、不写/不删记录、不改地址），安装/服务本身不受影响；`od` 缺失则跳过地址/临时名生成 |
| **`/proc/self/fd`（或 `/dev/fd`）** | **2.4.9 起为 ULA 管理的硬前置**。记录读取要求对**已打开的 fd** 做 `fstat`（无 TOCTOU 窗口），实现用 `/proc/self/fd/<n>`（Linux）或 `/dev/fd/<n>`（BSD/macOS）；两者皆无 ⇒ `_ula_fd_require` 在**任何加/删地址、写/删记录、建/删 unit 之前** fail-closed（父 shell 只 WARN 一次 + 手工/换环境指引），安装与服务本身不受影响（2.4.8/P3-01 只做“读失败”，2.4.9 收口到全部动作） |
| **端口冲突** | 来源见 §3.3：被前缀内的自家旧实例占用 ⇒ start 先停后启或 `--keep-running` WARN；被**别的进程**或**前缀外的 ebpdns** 占用 ⇒ 报 pid/exe/端口并 rc=1，在任何写操作之前中止 |
| **解包权限** | 见 §1；安装器对二进制缺执行位自愈 |

### 3.2 部署约束：单机单实例

**部署约束：单机单实例**（`state_dir` 独占锁；第二实例会被拒；隔离实例必须显式 `--state-dir`）。

- 一台机器只跑一个实例；同一 `state_dir` 上的第二实例启动被 `flock` 拒（退出码 2）。
- 服务运行中执行 `--migrate-config` 会拿不到 `state/` 锁 ⇒ rc=4（配置已写回、提交点未更新），不是笼统的 1。
- 审查/联调/A-B 实例必须显式给专用 `--state-dir`，不得沿用默认生产路径。
- 运行时观测：`/api/status.state_persist.lock_held` / `lock_note`。

### 3.3 安装器隔离判据（2.1.38 两条生产事故 + 2.2.0 前缀数据路径）

两次真实事故（时间线见交付报告）：

- **22:38:42**：`install.sh` 的端口预检读**包内**默认配置 `$(dirname "$0")/etc/ebpdns/config.json`
  （`53` / `8353`），**不跟随** `EBP_INSTALL_ROOT` ⇒ 隔离前缀安装把**生产实例**当成"自家旧实例" `SIGTERM`。
- **23:06:19**：包自测的 PATH 里没有隔离 shim ⇒ `install.sh uninstall` 直接 `stop` + `disable`
  **真 systemd unit**（生产中断 35 min）。

七条修法（每条都有机器判据，回归脚本 `scripts/t-install-isolation.sh`）：

| # | 修法 | 判据（可复核） |
|---:|---|---|
| ① | **端口来源**：只从**目标前缀**配置 `$EBP_INSTALL_ROOT/etc/ebpdns/config.json` 取；显式 `EBP_INSTALL_PORTS` 优先；**不再**无条件读包内默认配置 | 日志恒打印 `端口来源 = …`。目标配置存在时包内模板**永不参与**判定（S6：模板 `53/8353` + 前缀 `1985x` ⇒ rc=0；若读模板则必 rc≠0） |
| ② | **"自家实例"加路径约束**：`realpath(/proc/<pid>/exe)` 必须落在目标前缀内（或 unit 文件在前缀内）才可停 | 前缀外的 `ebpdns` 占端口 ⇒ **rc=1** 且打印 `pid=` / `exe=` / `端口=`，**不发送任何信号**（S1/S5/S5b） |
| ③ | **unit 名与前缀绑定**：非默认前缀派生 `ebpdns-<hash8>.service`（`--unit-name` 可查）；`uninstall` 先校验 unit 路径在前缀内 | `systemctl` 只被指向派生名；旧布局遗留 `etc/systemd/system/ebpdns.service` ⇒ rc=1、零 stop/disable（S4a/S4b/S4c） |
| ④ | **默认安全**：`--dry-run` 与前缀模式默认**不执行**破坏性动作；破坏性动作先打印目标 `pid/exe/unit`；无法证明归属时拒绝（`--force` 只放开两处具名例外） | `--dry-run` 下拒绝分支**不会**打印"将先停止旧实例"（S5）；`[target]` 行给出 pid/exe/unit |
| ⑤ | **回归**：fake systemctl + 前缀，五类场景常跑（并入 `check_all` 第 13 项） | `T_INSTALL_ISOLATION=PASS`；fake shim 调用日志证明**真 systemd 0 次**，生产 `MainPID`/`NRestarts`/`ActiveState`/unit 文件 md5 前后相等 |
| ⑥ | **配置数据路径前缀化**（2.2.0 终审）：前缀安装后把 `cache_file` / `state_dir` / `rule_*_file` 改写到 `$EBP_INSTALL_ROOT` 内；改前备份、改后 fail-closed 校验；前缀 unit 的 `ExecStart`/`WorkingDirectory`/`ReadWritePaths` 同样改写到前缀（`StateDirectory=`/`ConfigurationDirectory=` 注释掉）。生产安装（`EBP_INSTALL_ROOT` 为空）**不改一个字节** | 前缀实例启动后 `/proc/<pid>/fd` 与 `/api/status.cache.persist.file` 全在前缀内；生产 `/var/lib/ebpdns` **文件清单**与 mtime 不变；若配置里仍有前缀外数据路径 ⇒ **rc=1 零写入** |
| ⑦ | **状态目录权限**：unit 显式 `StateDirectoryMode=0750`（与 `ConfigurationDirectoryMode=0750`、`install.sh` 的 `chmod 0750` 一致）。缺省时 systemd 按 0755 创建/校正 `/var/lib/ebpdns`，缓存快照/WAL（0644）可被本机任意用户读取 | 重启后 `stat -c %a /var/lib/ebpdns` = **750**、`systemctl show -p StateDirectoryMode` = **0750**；缓存文件不再可被非 ebpdns 用户读取 |
| ⑧ | **前缀 = 纯文件模式**（2.2.4/P2-G；**2.2.5/P2-A6/A7 补强**）：`EBP_INSTALL_ROOT` 非空时只写前缀内 unit，**不调用宿主 systemd**（不 daemon-reload/enable/start/stop，也不 `is-active` 探测），安装 **rc=0**；安装器在前缀内**自行创建相对路径 symlink**（`…/multi-user.target.wants/<unit> -> ../<unit>`，前缀内可解析、**不悬空**），不再依赖 `systemctl --root=<前缀> enable`（后者会生成指向宿主绝对路径的悬空链接）；`uninstall` 删除该 symlink，`--purge` 后还会**回收派生空父目录**（只 `rmdir` 空目录，不删用户文件） | `scripts/t-install-isolation.sh` S7：前缀安装 rc=0、fake systemctl 调用 **0** 次、零写动作；`scripts/t-install-prefix-real.sh`（**真 systemd**）：**22/22 PASS** —— rc=0、前缀 unit 的 ExecStart/WorkingDirectory/ReadWritePaths 全前缀化、宿主 `ebpdns.service` md5/MainPID/NRestarts/ActiveState 不变、派生 unit 未被宿主加载、前缀端口未被安装器启动、**相对 symlink 不悬空且 `systemctl --root … is-enabled` 可见**、`uninstall --purge --force` 后应用目录清空（无空父目录残留）且宿主不变 |

> **2.2.0 终审实测（2026-11-17）**：修复前 `EBP_INSTALL_ROOT=/tmp/inst220` 安装后配置仍是
> `cache_file=/var/lib/ebpdns/...`、`state_dir=/var/lib/ebpdns/state`，前缀实例一启动即报
> `state/ 目录已被另一个实例独占（/var/lib/ebpdns/state/.lock；持有者 pid=<生产>）`；
> 修复后同流程 rc=0，配置两路径均以 `/tmp/inst220/` 开头，隔离实例在 `:16353`/`:29353`
> 正常服务 A / NXDOMAIN / TCP，生产 `active` 不变、生产 `/var/lib/ebpdns` 目录 mtime 不变。
> `EBP_INSTALL_PORTS` 只影响**端口预检**，不改写配置里的 `listen`/`api`（隔离实例如需换端口，
> 请在安装后编辑前缀配置再启动）。

端口来源的三种情形（优先级从高到低）：

1. `EBP_INSTALL_PORTS="<dns> <api>"`（显式覆盖，部署代理/回归测试用）；
2. `$EBP_INSTALL_ROOT/etc/ebpdns/config.json`（**目标**配置，正常路径）；
3. 目标前缀尚无配置 ⇒ 本次会安装的**包内模板**（日志明写来源）。这一分支下 ② 仍然生效，
   所以"端口取自模板"**不可能**导致停掉前缀外的进程 —— 那是事故 #1 的另一半根因。

破坏性动作的审计行（`install.sh` 与 `uninstall` 都有）：

```text
[target] pid=245358 exe=/usr/local/bin/ebpdns 端口=53 8353
[target] unit=ebpdns-1a2b3c4d.service unit_path=/tmp/iso/etc/systemd/system/ebpdns-1a2b3c4d.service FragmentPath=…
```

---

## 4. 两道配置预检

| 阶段 | 函数 | 用哪份二进制 | 校验哪份配置 | 何时 |
|---|---|---|---|---|
| 装前 | `preflight_config()` | 包内 `bin/ebpdns`（不可执行时用临时 0755 副本） | 包内 `etc/ebpdns/config.json` | 任何写操作之前 |
| 装后 | `postinstall_check_config()` | 已安装的 `/usr/local/bin/ebpdns` | 目标 `/etc/ebpdns/config.json` | `systemctl enable` 之前 |

两道预检缺一不可：装前校验"包内那份"，装后复核"服务将要面对的那份"。

---

## 4b. **2.2.0 缓存持久化 v2 与回滚（必读）**

- 缓存文件格式升级为 **v2**：二进制快照（`<cache_file>` + `<cache_file>.manifest`）+ WAL
  （`<cache_file>.wal.<seq>`）。条目带**绝对 `expires_at`**（停机时长计入 TTL）。
- **升级是自动的**：首次启动若检测到旧（v1 JSON）缓存，会**丢弃并按 WARN 计数**
  （`/api/status.cache.restore_drops.legacy`），不做在线转换 —— 旧条目不会复活，
  但也不会让进程启动失败。
- **降级回 2.1.x 前必须先删除 `*.wal.*`（以及 v2 manifest）**：
  ```bash
  sudo systemctl stop ebpdns
  sudo rm -f /var/lib/ebpdns/ebpdns-cache.json.wal.* /var/lib/ebpdns/ebpdns-cache.json.manifest
  # 可选：连快照一起删（旧版本不认识 v2 快照，会当作"坏文件"丢弃并 WARN）
  sudo rm -f /var/lib/ebpdns/ebpdns-cache.json
  sudo cp -a /root/backup-220-<ts>/ebpdns /usr/local/bin/ebpdns
  sudo systemctl start ebpdns
  ```
  2.1.x 不认识 v2 的 WAL 段；留着它们只会产生"无法解析"的告警，**不会**损坏配置或规则。

## 5. 配置迁移：`check-config` / `migrate-config`

### 5.1 `check-config`

```bash
ebpdns check-config --config /etc/ebpdns/config.json
```

读配置 → `migrate_cfg` 迁移到当前 schema → 全键类型/范围/枚举校验 + 未知键告警。
退出码：`0` 无错误（告警不致命）；`2` 有错误（配置不可用）。

### 5.2 `migrate-config`（只做加法）

```bash
ebpdns migrate-config --config /etc/ebpdns/config.json --dry-run
ebpdns migrate-config --config /etc/ebpdns/config.json --state-dir /var/lib/ebpdns/state
ebpdns migrate-config --config /etc/ebpdns/config.json --export-legacy
```

补 `default_config()` 有而文件里缺的**顶层键**（绝不改/删用户已给出的值）→ schema 迁移 →
备份 `config.json.bak.<ts>` → 原子写回 → 打印逐键差异。

| 退出码 | 含义 |
|---|---|
| `0` | 完成（含无缺失键的 no-op 与 `--dry-run`） |
| `1` | 文件系统/备份/写回失败 |
| `2` | 不是合法 JSON 对象 / 迁移后仍有错误（不改文件）；`--export-legacy` 真源不可解析同样 rc=2 |
| `3` | 未落盘：既无 `--state-dir`、配置里也无 `state_dir` ⇒ 只读报告、零写入 |
| `4` | 配置已写回、提交点未更新（服务运行持有 `state/.lock`） |

`--export-legacy`：把 `state/rules.json` **逐字节**导出回 `config.json.rules` 并把 `config_version`
降为 2，供旧二进制读取；先备份、原子替换；真源不存在/不可解析 ⇒ 不改任何文件。

### 5.3 控制台写路径与只读桶

`PUT /api/config` 只接受 `CFG_WRITABLE`；只读键不改内存/磁盘，响应分
`ignored_keys`（未知）/ `readonly_keys` + `readonly_detail`（只读及原因）/ `written_keys`（实际写入）。
路径类（`rule_local_file` / `rule_sub_file` / `cache_file` / `state_dir`）与进程级（`state_persist`）永远只读。

**规则契约：`/api/config.rules` 在任何情况下都恒为数组，由真源派生（无规则时为 `[]`，不是 `null`）。**

---

## 6. 打包流程与六道门

```bash
cd <源码树>
bash scripts/make_packages_221r2.sh
```

顺序**硬编码不可调换**：固定路径重编 wasm → embed-frontend 二进制 → 门禁（EMBEDDED==DIST + dist 新鲜度）
→ **权限规范化（第 4b/5b 步）** → 出 prod/src 两包（包内清单在包内容定稿后现算）→ 包内自证
→ **解包后权限自证（第 6a 步，`t-pkg-modes.sh`）**。

**唯一一套清单：包内 `_md5_package.txt`**：

- prod / src 包根各带一份：**路径相对包根**、按路径排序、`md5sum -c` 兼容；
- 由 `scripts/_manifest.py` 在**包内容定稿后**现算，**不列清单自身**；
- 源码树内**不再保留**任何 md5 清单文件（树是源码，清单是包产物）。

**包内清单自校验**：`_md5_package.txt` 相对包根，`md5sum -c` 全 OK（树内不再保留 md5 清单）。

**prod 包完整性判据**（`scripts/_pack_verify.py` 四条硬断言；白名单 **29 个文件**，多一个或少一个都失败）：
① 包内文件集合 == `ALLOWED`；② `bin/ebpdns` 内嵌前端 == `web/app_bg.wasm`（`EMBEDDED==DIST`）；
③ 包内 `_md5_package.txt` 逐行与包内字节相符（且不列自身）；④ 两包顶层目录名 == 当前版本，包内无旧清单/字节码/构建产物。
`_doc_counts.py --require-pkgs` 对照真实包产物断言 prod 文件数；缺包产物即红。

**六道门**（任一道不满足 ⇒ 打包 `exit 1`）：

| # | 门 | 判据 |
|---:|---|---|
| 1 | 版本一致性 | 七处同版本，且与 `CARGO_PKG_VERSION` 一致 |
| 2 | 源码包字节码 | 包内 `*.pyc` / `*.pyo` / `__pycache__` == 0 |
| 3 | 清单一致性 | 包内 `_md5_package.txt` 逐行与包内字节相符且不列自身；prod 文件集合 == 白名单；唯一顶层目录 |
| 4 | 文档契约 | 四条文件各含两条契约；PACKAGING 另含包内清单自校验；逐字比对 |
| 5 | 计数一致性 | 接口键集/包内文件数 == 动态实测；未登记计数数字即红 |
| 6 | 离线重建等价 | 上一版源码包 + 补丁 == 本树（`CHANGED=ADDED=REMOVED=0`，排除包内清单），不跑构建 |

> 第 7 道接口键集、第 11 道配置键集由 `check_all` 覆盖，不在打包链内跑（需要隔离实例）。

---

### 6b. 门禁单入口（14 项；脚本自测会解析本代码块）

```bash
OFFLINE=1 RELEASE=1 JOBS=1 bash scripts/check_all.sh                 # 全跑（含 cargo test 全量）
SKIP_TEST=1 OFFLINE=1 RELEASE=1 JOBS=1 bash scripts/check_all.sh     # 只跑快门禁（不含 cargo test）
```

> 本节的开关集合必须与 `scripts/check_all.sh` 头部注释逐字一致（`SKIP_TEST` / `RELEASE` /
> `OFFLINE` / `JOBS`），由 `scripts/check_all_selftest.sh` 第 5 项机器判定。

---

## 7. 构建配方与可复现口径

四条不可协商：

1. **RUSTFLAGS 单一来源** = `scripts/_repro_flags.sh <tree> [--wasm]`，输出三条 remap：
   `<tree>=/build/ebpdns`、`<cargo registry>=/cargo/registry`、`$HOME/.rustup=/rust`；
   `make build` / `make wasm` / 打包脚本 / 跨路径脚本都调它，任何地方不得手写。
2. **`SOURCE_DATE_EPOCH = BUILD_EPOCH`**：`rust-embed` 把 dist 文件的 `last_modified`/`created`
   编进二进制；不设它则同源码两轮构建字节不同。
3. **固定构建路径 `/build/ebpdns`**：交付链把源码（排除 `target/`、`web/dist/`、`dist-packages/`、`.git`）
   复制到固定路径再编 wasm 与二进制，产物拷回源码树；`EBP_BUILD_ROOT` 可覆盖。
4. **`[profile.release]` 一行不可改**：`opt-level=3` / `lto="thin"` / `codegen-units=1` / `debug=false`。

**实测结论**：

| 判据 | 结果 |
|---|---|
| wasm 逐字节 | 交付链第 1 步带 `--wasm` remap 重编；`app_bg.wasm` 与 dist 逐字节一致（`EMBEDDED==DIST` YES） |
| bin 跨路径 | `X_PATH_BIN_IDENTICAL=YES`（两棵异路径树 → 固定路径构建，逐字节相同） |
| 同路径重复构建 | `SAME_PATH_RB_IDENTICAL=YES` |
| 构建机路径残留 | `strings -a` 的 `/root/` 与 `/root/.rustup` 命中均为 0（归一为 `/cargo/registry`、`/rust`） |

```bash
bash scripts/_repro_crosspath.sh     # 异路径/同路径双构建 + 路径残留计数 + 行为面比对
bash scripts/make_packages_221r2.sh  # 交付链
```

**二进制可复现口径（2.4.7/P3-04 定稿，取代此前的模糊表述）**：

- **源码逐字节可复现**：同一份源码 + 同一 `BUILD_EPOCH` + 固定构建路径 ⇒ 两次全量 remap
  构建的 `src` / `prod` 包**逐字节相同**（`DIST_IDENTICAL=1`）；离线重建（上一版源码包 +
  随包补丁）与本树逐文件字节一致（`REBUILD_EQUIV=PASS`）。
- **二进制不是跨版本 bit-reproducible**：`bin/ebpdns` 内含 crate 版本号
  （`[workspace.package] version`）与 rust-embed 内嵌前端产物的元数据；**只改版本号**也会
  改变 crate disambiguator / 符号哈希与代码布局 ⇒ `.text` 大小与字节会变。2.4.5→2.4.6 实测
  `.text` +64 B、`cmp -l` 差异 838 万字节，与此一致。
- **对照实验（2.4.7，`perf/exp247_p304.sh`）**：同一源码、同一 `BUILD_EPOCH`、同一固定构建
  路径，**只把版本号 2.4.7 改成 2.4.8** 重建 ⇒ `bin` 22,026,768 → 22,026,864 B（+96 B），
  `.text` **大小相同**（8,869,148 B）但**字节不同**（md5 `25c91e44…` → `19bdd8fc…`），
  `.data`/`.bss` 的 VMA 整体偏移 8 B ⇒ **版本号本身就是二进制差异的充分来源**，与代码逻辑
  无关。
- 因此"源码逐字节一致 ⇒ 二进制逐字节一致"**不成立**，本文件不再做此声明。准确口径是：
  **源码按字节可复现；二进制在同源码 + 同版本 + 同 `BUILD_EPOCH` + 同固定路径下
  bit-reproducible，跨版本不保证**。任何"数据面未变"的结论只能由源码级 diff 得出
  （2.4.6 起 `crates/` 0 文件变更），不能用二进制比较代替。

**最低 glibc**：`objdump -T bin/ebpdns | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1` ⇒ `GLIBC_2.34`；
依赖 `libgcc_s.so.1` / `libm.so.6` / `libc.so.6`。静态 musl 构建未提供（登记为后续项）。

---

## 8. 门禁单入口：14 项 `check_all`

```bash
OFFLINE=1 RELEASE=1 JOBS=1 bash scripts/check_all.sh   # 或 make check-all
```

| # | 项 | 判据 |
|---:|---|---|
| 1 | 版本 + 文档一致 | 七处同版本 + 两条契约各四处 |
| 2 | 文档计数 | 接口键集/包内文件数 == 动态实测（`_doc_counts.py`） |
| 3 | 离线重建等价 | 上一版源码包 + 补丁 == 本树（`_rebuild_equiv.sh`） |
| 4 | fmt | `cargo fmt --all --check` |
| 5 | clippy | `cargo clippy --workspace --all-targets --offline -- -D warnings` |
| 6 | test | `cargo test --workspace --no-fail-fast` |
| 7 | web_dist_freshness | dist 不早于 `web/src`；每个 `cfg-*` id 都在 wasm 里 |
| 8 | web fmt | `web/` 独立 workspace `cargo fmt --all --check` |
| 9 | web clippy | wasm32 `--all-targets -- -D warnings` |
| 10 | 接口键集 | `_interface_keys.py` == 隔离实例逐键 |
| 11 | 配置键集 | `_config_keys.py`：模板 + `default_config` + 运行期注入 == 实测 |
| 12 | 安装矩阵 | `t-install-matrix.sh` 1–9；10 视容器能力 SKIP |
| 13 | install start 语义 + **安装器隔离 + ULA** | `t-install-running.sh`（旧实例先停后启 / keep / dry / foreign）**+** `t-install-isolation.sh`（§3.3 六条修法的 S1–S7；fake systemctl 证明真 systemd 0 次）**+** `t-install-ula.sh`（§3.0 的 ULA 归属/规范化/前缀隔离/卸载矩阵）**+** `t-install-ula-systemd.sh`（**真实 systemd**：dummy link + 唯一临时 unit 名，验证 unit 无 ExecStop、保留路径不 stop、正常路径显式删地址、ExecStop 对照；22 断言） |
| 14 | 包权限规范化 | `t-pkg-modes.sh`：**解包后**无 world-writable、`*.sh`/`*.py` 0755、数据 0644、目录 0755、`install.sh`/`bin/ebpdns` 0755（修 2.1.42 的 154×0666） |

> SKIP 不等于绿：缺二进制/包产物/root 时打印 SKIP；交付前必须在具备夹具的环境重跑。
> 门禁自测：`bash scripts/check_all_selftest.sh`（含"改错必须变红"的负向对照）。

---

## 9. 容器矩阵现状

| 行 | 场景 | 状态 |
|---:|---|---|
| 1 | 全新机：有 systemd + 有 passwd 工具 | 脚本覆盖（临时前缀 + PATH shim） |
| 2 | 无 passwd 工具（PATH 遮蔽 groupadd/useradd/addgroup/adduser） | 覆盖：/etc 数据库回退，不可写 ⇒ WARN + rc=0 |
| 3 | 无 systemd | 覆盖：只装文件 + 手动启动提示 |
| 4 | 缺 `ip`/`ss`/`lsof` | 覆盖：`/proc/net` 回退 |
| 5 | 端口被别的进程占用 | 覆盖：rc≠0 且不写文件 |
| 6 | glibc 不足 | 覆盖：预检中止并报 GLIBC 原因 |
| 7 | 重复安装 ×2 | 覆盖：配置/state 不破坏 |
| 8 | `--uninstall` 后重装 | 覆盖：保留配置与 state |
| 9 | `--dry-run` | 覆盖：零文件变更 |
| 10 | 真容器 `debian:13-slim` | **未真实执行**：打包环境无 docker/podman，脚本如实 SKIP；有引擎时要求在容器内跑 `--version` + `check-config` + `install.sh start`（无 systemd） |

> 行 10 的 SKIP 是**环境能力缺失**，不是通过；发布前如需容器证据，请在具备 docker/podman 的机器上重跑
> `scripts/t-install-matrix.sh --only 10` 并保留日志。

---

**部署约束：单机单实例**（`state_dir` 独占锁；第二实例会被拒；隔离实例必须显式 `--state-dir`）。

**规则契约：`/api/config.rules` 在任何情况下都恒为数组，由真源派生（无规则时为 `[]`，不是 `null`）。**
