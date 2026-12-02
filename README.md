# ebpdns

**版本 v2.5.6**

> **安全告警（P0，按用户要求保留出厂默认，仅告警）**
> 随包默认配置为 `api.host = "0.0.0.0"` 且 `api.token = ""` —— 全新安装后，
> 任何能访问 TCP/**8353** 的主机都可以**无认证**读取配置、修改上游/规则、调用
> `/api/restart`、`/api/reset`。生产或联网环境必须二选一：
> ① 在 `config.json` 的 `api.token` 写入强随机 token；② 把 `api.host` 改为
> `127.0.0.1` 并经反向代理/SSH 隧道访问。安装器会在上述默认组合下打印同样的告警，
> 但**不会**修改默认值（2.3.5 明确不做 P0 修复）。

ebpdns 是一个**单机、用户态**的本地递归 DNS 解析器 + Web 控制台：

- DNS 数据面全部在用户态完成（tokio 异步、UDP/TCP 双栈），DNS 报文编解码为自研实现，不依赖 hickory；
- 控制面是 HTTP REST + Leptos/WASM 单页控制台（五个页面：流水线 / 查询 / 配置 / 遥测 / 关于）；
- **不含内核态缓存**（历史版本已移除；旧配置里残留的未知顶层键按通用规则 WARN 并忽略，不改写配置）；
- 部署模型是**单机单实例**：一个 `state_dir` 只允许一个进程持有，第二实例启动即被拒。

本文只描述**当前实现真实具备**的能力与口径。所有键数、指标数、类型数均由
`scripts/_version_consistency.py` / `_doc_counts.py` / `_interface_keys.py` / `_config_keys.py`
对**实测值**做硬断言；包内清单由 `scripts/_pack_verify.py` 在出包时逐行校验。
文档不再写"历史版本当时是多少"。

### 2.5.6（2.5.5 对抗审查修复：文档事实 / 补丁口径 / 路由测试 / 回滚脚本）

2.5.5 的独立对抗审查（`perf/ADVERSARIAL-256-REPORT.md`）发现 5 个 P3（P1/P2=0），
2.5.6 全部处置（P0 未动）：

- **P3-01（文档事实）**：`PATCH-INFO`/`PACKAGING` 把 `packaging/prev/` 的上一版源码包写成
  “95 MB”；实测 2.5.4 src 为 **98,834,999 B**，2.5.5 src 为 **101,828,432 B**（≈97.1 MiB）。
  2.5.6 文档改为精确字节数，并由本地包审计断言。
- **P3-02（补丁口径）**：原文“这四项是 apply 后的全部合法差异”不准确 —— `git apply`
  只改文本文件，2.5.5 的 prev 两项二进制仍在，须先删除再 materialize；措辞改为
  “apply + 删除旧 prev + materialize + 重生成清单后，全部差异恰为四项”。
- **P3-03（测试强度）**：`perf255_shard_route_is_seeded_per_engine` 只调用私有
  `shard_index`，没有走 `cache_put`/`cache_get` 真实路径；回归测试改为对真实缓存写入
  断言（条目必须落在 `shard_index` 选中的分片），并保留两引擎种子不同的断言。
- **P3-04（代码注释）**：`ShardedRuleCache` 注释写“2.5.4 之前用固定密钥
  `DefaultHasher`”，实际 2.5.4 本版仍在用（正是 2.5.5 的 P3-05 要修的）；改为
  “2.5.4（含更早版本）”。
- **P3-05（交付脚本）**：2.5.5 的 `rollback255.sh` 头注释误写“from 2.5.5 to 2.5.5”；
  2.5.6 起回滚脚本按“2.5.6 → 2.5.5”生成，并在回滚前断言备份版本/哈希。

**性能口径**：2.5.6 不改数据面缓存/计数行为；A/R1/T1 保留，P0 未动。

### 2.5.5（2.5.4 对抗审查修复：补丁口径 / 真实字段测试 / 分片路由 / 依赖面）

2.5.4 的独立对抗审查（`perf/ADVERSARIAL-255-REPORT.md`）发现 6 个 P3（P1/P2=0），
2.5.5 全部处置（P0 未动）：

- **P3-01（文档归属）**：`docs/PACKAGING.md` 的“补丁自排除口径（2.5.4/P3-09）”恢复为
  **2.5.0/P3-09**：P3-09 是 2.5.0 的审查项，2.5.4 的版本机械替换把历史归属又写错了一次
  （与 2.5.3 的 P3-04 同类，2.5.4 只修了 `1b` 一处）。
- **P3-02（补丁口径/门禁）**：`PATCH-INFO`/`PACKAGING` 声称 apply 后“仅 PATCH 与清单两项
  合法差异”，实际 `packaging/prev/` 还有 2 项删除 + 2 项新增（2.5.4 的 publish 用
  `diff -x prev` 掩盖了它）；本版把 prev 两项列为合法差异，门禁改为 apply 后 materialize
  prev 再比对**全树 0 差异**。
- **P3-03（依赖面）**：`ebpdns-cache` 声明但从未使用的 `lru` 依赖删除（`pub use lru::LruCache`
  解析到本 crate 的 `crate::lru`）；`lru` 仅由 `ebpdns-rules` 使用，仍
  `default-features=false`（std `RandomState`）。
- **P3-04（测试强度）**：规则结论缓存 hasher 测试改为对**真实字段**
  `CacheShard.map: LruCache<..., lru::DefaultHasher>` 做**编译期**断言 —— 2.5.4 只断言
  `lru::DefaultHasher` 别名，改真实容器的 `S` 时测试仍绿（P3-03 同类缺口）。
- **P3-05（分片路由）**：`ShardedRuleCache` 的分片路由从固定密钥 `DefaultHasher::new()`
  改为**每引擎一个** std `RandomState`：同一 qname 进程内仍恒同片（真 LRU），跨进程不可
  预测，外部流量无法定向打到同一分片锁/定向淘汰同一分片。
- **P3-06（自审口径）**：本地包审计把 README 断言锚定到具体小节（2.5.4 的
  “README 2.5.3 section counts 6 P3”实际匹配到的是 2.5.4 小节的全文字串）；PATCH/prev
  完整性、未使用依赖纳入独立判据。

**性能口径**：2.5.5 不改数据面缓存/计数的行为；分片路由仍是 SipHash（初始化成本同级），
未重做 A/B，不声明相对 2.5.1 的百分比。A/R1/T1 保留，P0 未动。

### 2.5.4（2.5.3 对抗审查修复：lru 默认 hasher / 写代数契约 / 测试与文档）

2.5.3 的独立对抗审查（`perf/ADVERSARIAL-254-REPORT.md`）发现 1 个 P2 + 6 个 P3，
2.5.4 全部修复（P0 未动）：

- **P2-01（未彻底关闭 → 关闭）**：2.5.3 只回退了直接依赖的 `foldhash`；外部 crate
  `lru 0.12` 的默认 `hashbrown` feature 仍以 `foldhash::fast::RandomState` 作
  `LruCache` 默认 hasher，而规则结论缓存（`RuleEngine`）的键是**外部 qname**。
  ⇒ 关闭 `lru` 的默认 `hashbrown` feature（`lru::DefaultHasher = std RandomState`），
  `Cargo.lock` 移除 `foldhash` 与 `hashbrown 0.15.5`；补“真实容器”测试。
- **P3-01**：`count_wire_bytes` 的“前后各 bump”只把读者窗口平移、不能阻止撕裂（多写
  线程 + 无锁下无法实现“跨字段同代”）⇒ 撤销该前置 bump，明确 `seq` 契约：只检测
  **完成**的写入点；`bytes_in`/`bytes_out` 是独立诊断计数，硬等式由派生量保证。
- **P3-02**：A3 注释按代码写全：命中路径 3 → 2（早退）/ 4 → 3（入队）；
  `schedule_prefetch` 入队时读 2 次 cfg，本版未改。
- **P3-03**：hasher 防回归测试改为对 `S3FifoCache` / `ServerTelemetry` / `OrderedMap`
  的**真实字段**与 `lru::DefaultHasher` 做类型断言（原测试只断言临时 new 的 HashMap）。
- **P3-04**：`docs/PACKAGING.md` 恢复部署工具的历史归属（2.5.2 引入），不再被版本
  机械替换改写。
- **P3-05**：README/PATCH-INFO 的 P2/P3 计数与性能口径修正；2.5.4 不声明 A/B 数字。
- **P3-06**：`perf/dist-253/README.txt` 的来源/prev/回滚版本与“运行时与 2.5.0 相同”
  描述整段错误 ⇒ 重写生成器；dist-254 的来源=2.5.3、prev=2.5.3、回滚=2.5.3。

**性能口径**：2.5.3 只做 soak（不劣化），未重做 A/B；2.5.4 关闭 `lru` 的 hashbrown
feature 会让规则结论缓存的 qname 哈希回到 SipHash（与 P2-01 同源的确定成本）。
A/R1/T1 保留，P0 未动。

### 2.5.3（对抗审查修复：H1 hasher 回退 SipHash；A/R1/T1 保留）

2.5.2 的独立对抗审查（`perf/ADVERSARIAL-253-REPORT.md`）发现 1 个 P2 + 4 个 P3
（P3-01/02/03/04，其中 P3-04 为自审口径），2.5.3 全部处置（P0 未动）：

- **P2-01（回退 H1）**：`foldhash::fast` **不是**抗 HashDoS 的 hasher（上游自述
  “minimally DoS-resistant”；种子来自 ASLR/时钟/栈指针而非 OS CSPRNG），而缓存键
  （qname）与遥测键（域名/客户端 IP）全部由外部报文控制。2.5.2 源码/文档中
  “保留 HashDoS 抵抗”的结论**无法证明** ⇒ 按任务授权把 H1 **整体回退 SipHash**
  （std `RandomState`）。代价 = H1 的边际（cycles/query −1.2% / −1.8%）。
- **P3-01**：2.5.2 `dns.rs` 新增测试段的中文注释/断言被有损编码替换为 `?`（源码
  完整性）⇒ 恢复原文，并新增“源码不得出现连续问号/U+FFFD”的单测护栏。
- **P3-02**：`count_wire_bytes` 两次原子自增之间没有写代数推进 ⇒ 读者可能接受
  “一半更新”的快照；改为前后各推进一次（“一次落账”收益保留）。
- **P3-03**：A3 注释“3 次读锁 → 1 次”与实际（3 → 2，`schedule_prefetch` 内部仍读
  一次）不符 ⇒ 订正注释，并补齐 `first_answer_into` 与 `Display` 的逐字节对拍测试。
- **保留未改**：A1（日志字段零分配）、A2（IPv4/客户端 IP 文本零 fmt）、A3（配置
  读锁合并）、R1（空索引 fast-path + `normalize_cow` 借用）、T1（`count_query`
  直落原子 + `count_wire_bytes` 一次落账）。

**性能口径**：H1 的 cycles/query −1.2% / −1.8% 是 2.5.2 的实测边际；2.5.3 **未重做
A/B**，不声明相对 2.5.1 的百分比（门禁/包/部署/10 分钟 soak 见
`perf/FIX-2.5.3-REPORT.md`）。

### 2.5.2（查询热路径优化；运行时 = 2.5.0 + 3 类窄优化）

> **2.5.3 注**：本节 H1（foldhash）已在 2.5.3 回退 SipHash（对抗审查 P2-01）。

2.5.2 在 2.5.1 的部署硬化之上，只做**有剖析依据**的查询热路径优化（P0 未动）：

- **H1 缓存哈希**：`ebpdns-cache` 热路径的 `HashMap/HashSet`（S3FIFO 的 `hot` / policy
  `freq`+`sizes`、wire 表、内层 `OrderedMap`）改用 `foldhash::fast::RandomState`
  （**每实例随机种子**，非 `FixedState`；`CacheKey` 的 `Hash`/`Eq` 逐字不变）。
- **R1 规则 fast-path**：空规则索引直接 `NoRule`（不再每查询分配 + 抢结论缓存分片锁）；
  `Name::normalize` 改“能借就借”，数据面已小写 qname 不再每查询分配 `String`。
- **T1 遥测降本**：TopN / 上游频次表改快速 hasher；`count_query` 直接落原子；
  `bytes_in`/`bytes_out` 一次落账（少两次字符串匹配 + 写代数自增）。
- 另含 2.5.1-dev 已实现、本轮 A/B 验证的 **A1/A2/A3**（热路径日志字段零分配、
  IPv4 文本零 fmt、缓存命中路径配置读锁 1 次）。

**A/B（237 隔离实例 15353，stub 上游、8k 热名、同缓存状态）**：15k offered 下
**cycles/query -11.1%**、instructions/query -18.8%（qps 受客户端/loopback 限制持平，
lost=0）；10k offered 下 **cycles/query -8.3%**；100,051 条规则（生产同形）配置下
**cycles/query -6.8%**、instructions/query -14.4%。p99 桶不变（≤1ms）。逐项数字与
保留/回退理由见 `perf/FIX-2.5.2-REPORT.md`。

### 2.5.1（部署硬化；实验优化全部撤回，运行时与 2.5.0 相同）

2.5.1 是对失败实验分支的**纠偏发布**：2.5.1-dev 的 5 项运行时优化**全部撤回、未发布**，
`crates/**` 与 2.5.0 **逐字节相同**，本版**不声称任何性能提升**。保留的改动只有部署硬化、
版本号、文档与清理。

**撤回项与理由**（历史 A/B 见 `perf/FIX-2.5.1-REPORT.md`）：

- `production.rs` 传输失败快转（`rcode=None` 立即补发全部剩余候选）：**P2** —— 把"何时发"
  改成"立即全发"会放大查询；300 qps 冷缓存 A/B 无 qps 收益。
- `resolve.rs` `fetch` move 闭包（上游配置移入 `FnOnce`）：**P2** —— 单飞 leader/follower
  的所有权与取消语义存在风险，收益不可测。
- `prefetch.rs` BTreeMap + 单调序号：**P3** —— 序号回绕/驱逐边界需要长期验证，收益不可测。
- `lib.rs` IP 探测去重（`ip|mode` 在途集合 + RAII）：**P3** —— 新增共享锁状态；
  历史 A/B 中无可测收益。
- `answer.rs` cfg 读锁合并：**P3** —— 语义等价但属微优化；无 ≥2% 收益，按"无收益则回退"处理。

**部署硬化**：新增 `tools/deploy-bin.sh`（预检 + 原子安装 + 备份 + 失败自动回滚 +
health gate）与 `scripts/t-deploy-bin.sh`（空文件/截断/错误架构/错误版本/校验和不符必须
被拒绝且目标不变；安装后失败必须回滚）。用法与判据见 `docs/PACKAGING.md` §1b。
2.5.1-dev 曾因上传截断把 `/usr/local/bin/ebpdns` 写成 0 字节（939 次重启）；本工具在
**写生产之前**拒绝空文件/截断/错误架构/错误版本，失败时自动回滚到备份 bin。

**基准事实**：2.5.0 与 2.5.1 同机冷缓存 A/B（30 s warm + 180 s @300 qps，两轮交替）见
`perf/FIX-2.5.1-REPORT.md`；实验分支相对 2.5.0 的 qps 为 297.61 vs 297.69/298.07，
p99 为 280.89 vs 127.29/244.28 ms（p99 噪声大，但**无 qps 收益**）⇒ 按"无收益则回退"
全部撤回，不伪造性能提升。

### 2.5.0 修复（ADVERSARIAL-249：P2×1 / P3×12 闭环；P0 按用户要求保留）

- **P2-01（默认升级不重写旧 ExecStop unit，文档却称会重写）**：`auto_configure_ula` 在
  `fresh=0` 且无 `EBP_ULA_FORCE` 时不再"直接 return"，而是调用 `ula_refresh_unit_on_upgrade`：
  读取已部署的 managed unit/记录，**凡是本安装器产物**（首行归属标记，或 2.4.3/2.4.4 旧模板
  签名 `ip -6 addr add` + `ip -6 addr del`，root 属主、安装器形态地址当前在接口上）就**自动重写**
  为 2.5.0 模板（**无 `ExecStop`**），保留地址/记录并 WARN；`systemctl daemon-reload`，不
  stop/start/enable。**不需要 `EBP_ULA_FORCE`**。FORCE 仅用于"无记录/无 unit/外部地址"场景的
  重新生成（外部地址仍不接管）。非本安装器 unit 一律保留不动。
- **P3-01（真实 systemd 回归只覆盖 H1）**：`t-install-ula-systemd.sh` 增加 S4（默认升级重写
  旧 ExecStop unit）、S5/H2（旧 unit + `nlink>1` 记录）、S6/H3（`nlink>1` unit + 可信记录），
  并并入 `check_all` 第 13 步硬门；真实 systemd 用例 SKIP 不再计 PASS。
- **P3-02（安装/auto 仍按精确 plen 判外部）**：安装/auto/卸载统一按"忽略 plen 的同一地址"
  比较；同址不同 plen **不判外部**，安装/auto 用**内核文本**更新记录与 unit（自愈），卸载在
  unit+记录一致授权下按内核文本显式删除。
- **P3-03（记录只读首行）**：`_ula_read_once` 从同一 fd 读**完整内容**；`_ula_parse_record`
  只接受单行 canonical `iface addr[/plen]`，多行/尾随垃圾/CRLF 一律按损坏态处理
  （安装期重建、卸载期保留，不再"首行合法即就绪"）。
- **P3-04（`EBP_ULA_UNIT_NAME` 可遮蔽系统 unit）**：拒绝空/路径/`..`/主服务 unit
  （`ebpdns.service`、`$SERVICE`）以及任何已存在于 `/etc`、`/usr/lib`、`/lib`、`/run`
  的 systemd unit 搜索路径、且不是本安装器写过的 unit（典型 `ssh.service`）；非法一律
  fail-closed。
- **P3-05（清理引用不彻底）**：删除 2.4.6/2.4.7 旧包/旧证据（2.4.9 清理时已删除）的
  报告/脚本引用；删除 ≤2.4.8 旧报告/旧包/旧构建；随包 README 不再引用已删除路径；
  新增 `perf/HISTORICAL-INDEX.md` 说明"已删除产物 → 保留的 2.4.9 回滚/2.5.0 对应物"。
- **P3-06（清理脚本 `/tmp` 通配过宽）**：清理脚本不再 `find /tmp -name 'ebpdns-*'`；
  只删本会话自建前缀（`/tmp/ebpdns-250-*`、`/tmp/t250-*`），并要求 `-user root -mmin +30`，
  先 dry-run `-print` 再删。
- **P3-07（`check_all` 把真实 systemd SKIP 当 PASS）**：`SYSD_SKIP` 从通过条件移除；
  SKIP = NOTRUN ⇒ 第 13 步 FAIL（交付机必须 root + systemd + dummy）。
- **P3-08（交付/清理数字与侧车不一致）**：2.5.0 报告中的字节数/百分比全部取自实测日志；
  删除 237 `/build/fix249/.../web/target`（1.5 GB）等残留并留存 `du` 证据；`dist-250`
  不声明不存在的侧车文件。
- **P3-09（PATCH 自排除）**：`PATCH-INFO.txt`/`README.txt` 明确：`git apply PATCH-251.patch`
  得到的是"2.5.0 源码树 − PATCH-251.patch − `_md5_package.txt`"；**逐字节权威**是
  上一版源码包或 `patch250_rebuild.py`（它包含 PATCH 自身并删除旧的
  `PATCH-249.patch`），并给出 apply 后的差异白名单。
- **P3-10（缺 fd WARN 重复 3 次）**：`_ula_fd_require` 的 fail-closed 文案纳入
  `ULA_FD_FAIL_WARNED`（父 shell）⇒ 全流程只 WARN 一次，与文档一致。
- **P3-11（保留路径地址只到重启）**：卸载保留路径 WARN 明确"地址只在本次开机内保留；
  unit 已删除，重启后不再恢复；如需持久化请保留 unit 或手写 `/etc/network/interfaces`，
  或重装时 `EBP_ULA_FORCE=1` 重新生成"。
- **P3-12（测试夹具 `sed` 脆弱 + 真实 systemd 测试）**：`install.sh` 末尾改用
  `BASH_SOURCE` 守卫 `main`，测试直接 `source`（不再 `sed` 删末行，末行变化也不会以 root
  误跑安装）；真实 systemd 测试只用唯一临时 unit 名/dummy link，`trap` 清理并断言无
  `*.wants` 残留，不触碰生产 unit。
- **回归**：`t-install-ula` 断言数 288 → **328**（新增 H0、P44f/g、P45–P50：多行记录、
  默认升级重写、无标记旧 unit、无记录迁移、外来 unit、无 unit、plen 自愈、fd WARN 一次）；
  真实 systemd 22 → **47**（S4–S6、S0、S7/S8）。
- P0（模板 `api.host="0.0.0.0"` + `api.token=""`）**未动**。

### 2.4.9 修复（ADVERSARIAL-248：P2×1 / P3×9 闭环；P0 按用户要求保留）

- **P2-01（卸载“保留地址”被 unit 的 `ExecStop` 反制）**：安装器生成的 `ebpdns-ula.service`
  **删除 `ExecStop`**。`uninstall_ula` 在“保留地址”路径（记录缺失/`nlink>1`/外来/不可信）
  **不再 `systemctl stop`**，改为 `disable`（不执行 ExecStop）+ 删 unit + `daemon-reload` + WARN；
  正常受管路径才先显式 `ip -6 addr del`。已部署的含 `ExecStop` 旧 unit 同样只 disable、不 stop，
  ExecStop 不会被执行。新增 `scripts/t-install-ula-systemd.sh`：在 dummy link + 唯一临时 unit 名上
  用**真实 systemd** 验证“保留地址不被删、正常路径显式删地址、直接 stop 旧 unit 确实会删地址”
  （22 断言；不触碰生产 unit）。
- **P3-01（缺 fd 仍加地址/写记录/建 unit）**：`/proc/self/fd` 与 `/dev/fd` 皆无时，在
  **任何**加/删地址、写/删记录、建/删 unit 之前 fail-closed（只 WARN + 手工/换环境指引）。
- **P3-02（FORCE 对既有外部 ULA 的提示不实）**：接口已有外部 ULA 时明确“**不自动接管，
  `EBP_ULA_FORCE=1` 也不会**；请手工移除或 `EBP_ULA_IFACE=<新接口>`”，不再承诺 FORCE 可生成。
- **P3-03（目录记录提示 `rm -f`）**：记录路径为目录时单独 WARN，提示 `rmdir`（空目录）或
  确认后的 `rm -rf`；不再给对目录无效的 `rm -f`。
- **P3-04（空/首行空记录被当就绪）**：记录“就绪”= 严格可信**且**能解析；空/非法可信记录
  安装/升级期视为损坏态并重建，卸载期**保留**（不再丢唯一恢复线索）。
- **P3-05（仅前缀长度不同时删记录留地址）**：uninstall 的 not-found 分支按“忽略 plen”复核；
  仍有同址不同 plen ⇒ WARN + 保留记录 + 精确 `ip -6 addr del <kaddr>` 指引。
- **P3-06（`ls` 兜底无法校验目录）**：`ls -ln` 权限串解析接受 `d` 类型；只有 `ls` 时记录
  目录校验可用（新增 P40 覆盖）。
- **P3-07（unit 解析取全文件首个 `add`/`dev`）**：只解析 `^ExecStart=`（支持 `\` 续行），
  要求 `addr add` 与 `dev` 在同一命令；多候选/多 ExecStart 不一致 ⇒ fail-closed。注释、
  `Description`、`ExecStop` 里的 `add`/`dev` 不再参与取证。
- **P3-08（dry-run 文案与实现相反）**：`uninstall --dry-run` 改为“首行归属标记 + root 属主
  （常规文件；`nlink>1` 的 root 备份也会 unlink）”，不再称“单链接”。
- **P3-09（清理/报告引用不存在的历史包路径）**：删除旧脚本/旧包/旧构建/旧证据
  （2.4.7 及更早的包与 237 残留、`perf/clean247.sh` 一类旧脚本等）；保留 2.4.8 回滚 + 2.4.9；
  `FIX-2.4.8-REPORT` / `ADVERSARIAL-248-FINAL` 加清理附注，新报告不引用不存在路径。
- **清理**：旧 unit 模板里的 `ExecStop` 分支、卸载里的 `systemctl stop` 分支、
  `t-install-ula` 对 “stop” 的预期全部删除；`_ula_unit_body` 成为 unit 唯一模板。
- **回归**：`scripts/t-install-ula.sh` **288 断言**（含 P34–P44：ExecStop 不触发、旧 unit 兼容、
  FORCE 外部语义、目录 rmdir、空记录重建、plen 不一致、`ls` 目录、ExecStart-only 取证、
  fd 全动作 fail-closed、dry-run 文案）+ 真实 systemd 22 断言。
- P0（模板 `api.host="0.0.0.0"` + `api.token=""`）**未动**。

### 2.4.8 修复（ADVERSARIAL-247：P2×4 / P3×7 闭环；P0 按用户要求保留）

- **P2-01（legacy 迁移信任边界）**：**不再信任 `/etc/ebpdns/ula.addr` 的内容**。2.4.7 把
  2.4.4 遗留记录判据改成 `uid==989 && gid==990`，而这正是服务账号新建文件的默认属主
  （`/etc/ebpdns` 目录 owner=ebpdns，运行中的服务进程本身就能创建该文件）⇒ 零成本可伪造。
  2.4.8 起旧位置记录**只做存在性提示**（`_ula_legacy_hint`），内容/属主不参与任何授权；
  迁移/重建的**唯一权威 = root-owned managed unit**（首行归属标记 + root 属主 + 单链接 +
  组/其他不可写；`ExecStart` 里的安装器形态地址 + `dev <iface>`；且该地址**当前在接口上**）。
  无 managed unit ⇒ 不迁移 + 明确 WARN（提示 `EBP_ULA=auto EBP_ULA_FORCE=1` 重新生成）。
- **P2-02（回读失败永久静默短路）**：迁移失败时**删除本轮写入的新记录**（不留半成品）、
  旧文件原样保留并 WARN；每次安装/升级都重新尝试（`ula_migrate_legacy_record`）。明确可
  重试判据：新记录缺失或属"明确伪造"（可安全删除）；`nlink>1` 等保留类不覆盖并给手工指引。
- **P2-03（卸载残留地址）**：地址删除收紧为「**managed unit + 受管 root-only 记录 一致**」
  （地址与接口都一致）。`nlink>1`/外来/不可信记录 ⇒ 保留地址 + WARN + 手工
  `ip -6 addr del` 指引；**可证明归属的 unit 仍会删除**（即使 `nlink>1` 也不残留 unit）。
  无 managed unit 的运行时-only 安装不再自动删地址（无法交叉取证），WARN + 手工指引。
- **P2-04（卸载删除不可信旧记录）**：旧位置 `/etc/ebpdns/ula.addr` **永不读取、永不删除**
  （只在存在时 WARN + 提示），不再出现"WARN 说保留、实际删掉"。
- **P3-01（"WARN 一次"被子 shell 吞掉）**：fd 能力探测移到**父 shell**（`_ula_fd_probe`），
  `_ula_meta_fd` 结果走全局变量而不是命令替换 ⇒ 缺失 `/proc/self/fd`+`/dev/fd` 时只 WARN 一次。
- **P3-02（legacy 迁移缺形态门）**：迁移/接管/卸载统一要求安装器形态 `fdXX:…:1`；root 手写
  的公网 IPv6 记录只被读出，**不接管、不写 unit、不删地址**。
- **P3-03（"非普通文件 ⇒ 删除"文档与实现不符）**：`_ula_record_disposable` 明确覆盖符号链接、
  FIFO/套接字/设备（`rm -f` 安全）；**目录只保留并 WARN**；文档与实现同口径。
- **P3-04（`PACKAGING §1` 根目录名仍写 2.4.6）**：改为 `ebpdns-2.4.8/`，并与产物实测联动。
- **P3-05/P3-06（测试证据/有效性缺口）**：`t-install-ula.sh` 改为**根 install.sh 与
  packaging/install.sh 各跑一次、各自独立日志**；补真实 uid/gid（`989:990`）root/非 root
  矩阵、无 unit/有 unit、nlink、回读失败+重试、形态门、无 fd 目录 WARN 次数等断言。
- **P3-07（清理残留）**：删除 237 旧包/旧 `/tmp` 残留与本地旧 dist/work；见部署报告。
- 清理：删除 `_ula_legacy_read`/`_ula_service_ids`（旧记录读取/信任 helper）、
  `_ula_legacy_migrate`（重复迁移分支）、`_ula_record_untrusted_note`（重复删除语义）。
- P0（模板 `api.host="0.0.0.0"` + `api.token=""`）**未动**。

### 2.4.7 修复（ADVERSARIAL-246：P2×1 / P3×8 闭环；P0 按用户要求保留）

- **P2-01（2.4.4 遗留 0640 记录在 `uid != gid` 下静默不迁移）**：判据改为「普通文件 +
  **单硬链接** + `0640` + 属主/属组 == **服务账号真实 uid/gid**」（`id -u/-g ebpdns` 动态
  获取；前缀安装回退前缀 passwd/group），**不再要求 `uid == gid`**。真实布局
  （237：`989:990`）现在会**迁移 + WARN**；账号解析不到时退化为"非 root 属主 + 0640 +
  单链接"并在 WARN 注明 `uid/gid 未知`。2.4.6 此前在该布局下既不迁移也不打日志。
- **P3-02（迁移先删旧记录、不回读校验、失败静默）**：迁移顺序改为「写新记录 → **回读
  校验**（root:root 0600、普通文件、单硬链接、内容一致）→ 通过后才删旧记录」。任一步
  失败 ⇒ WARN + **保留旧记录**、不改地址；旧路径迁移后**不再是运行期来源**。
- **P3-03（`nlink=2` 的 root 硬链接备份被判不可信并被删除）**：新记录只在**明确伪造**
  （符号链接/非普通文件、非 root 属主、组或其他有写位）时删除；`nlink>1`（`cp -l` 备份/
  快照）等"判据失败但不属伪造"的记录**只忽略、保留文件**，也不据此删地址；`uninstall`
  同口径。
- **P3-07（`/proc/self/fd` 依赖未声明）**：`open`+`fstat` 读法依赖 `/proc/self/fd` 或
  `/dev/fd`；两者皆无 ⇒ 明确 WARN + fail-closed，并写入 `docs/PACKAGING.md §3.1` 依赖表。
- **P3-04（`.text` 非逐字节等价的口径）**：`docs/PACKAGING.md §7` 改为准确表述 ——
  **源码按字节可复现；二进制同源码/同版本/同 `BUILD_EPOCH`/同固定路径下 bit-reproducible，
  跨版本不保证**（版本号改变 crate disambiguator 与布局）。删除"源码一致 ⇒ 二进制一致"的
  不实声明。
- **P3-01（测试用人工 `uid==gid` 掩盖 P2-01）**：`t-install-ula.sh` 改用**真实服务账号**
  uid/gid（`id ebpdns`），并补 0640/0600 矩阵、账号未知兜底、非服务账号属主负向对照；
  **P3-08** 头注释编号 U17/U18 → P15/P16 与实际用例对齐。
- **P3-05 / P3-06**：clean-ula 包由确定性脚本从 prod 包生成（不声称 dist1 与 dist2 全包
  逐字节一致；该口径写在交付目录的 `README.txt`，2.4.9 起的清理已删除该旧包，
  见 `perf/HISTORICAL-INDEX.md`）；`docs/MIGRATION-2.2.0.md` 历史表标注
  **≤2.4.5** 的旧记录路径（2.4.6 起 `/etc/ebpdns-ula/`）。
- 清理：删除无调用方的兼容 helper（`_ula_record_trusted`、`_ula_write_record`）、重复的
  旧记录迁移分支；`install.sh` 的 ULA 段收敛为「一次迁移 + 一个可信读 + 一处删除语义」。
- P0（模板 `api.host="0.0.0.0"` + `api.token=""`）**未动**。

### 2.4.6 修复（2.4.5 对抗审查 P2×2 / P3×7：ULA 记录移入 root-only 目录；P0 按用户要求保留）

- **P2-01（记录在服务账号可写目录 + 可预测临时名 + `mv` 跟随符号链接）**：`ula.addr` 从
  `/etc/ebpdns/ula.addr`（属主 = 服务账号 `ebpdns`，0750）迁到 **`/etc/ebpdns-ula/`**
  （**root:root 0700**），记录写为 **root:root 0600**。写入改为**唯一随机名 +
  `set -C`（O_EXCL，拒绝已存在路径/悬空符号链接）+ umask 077 + 显式 0600 + fsync +
  rename（`mv -T` 优先，不跟随目录符号链接）**。服务账号对记录目录无写权限 ⇒ 无法预置
  临时名、无法替换目标、无法诱导 root 跟随符号链接。
- **P2-02（`stat → read` TOCTOU）**：可信性校验改为 **`open` 一次 → `fstat` 同一 fd →
  从同一 fd 读内容**，并要求 `lstat` 与 `fstat` 的 `dev:ino` 相等（换文件/符号链接一律
  拒绝）。不再存在"校验的是 A、读的是 B"的窗口。
- **P3-01（2.4.4 遗留 0640 记录被删 → 自己的 ULA 被误判 external）**：升级时**自动迁移**
  旧记录（`ula_migrate_legacy_record`）：root 属主且组/其他不可写 ⇒ 可信迁移；2.4.4 形态
  （属主=属组、0640、普通文件、单链接）⇒ 迁移但 WARN（**2.4.7 修正**：判据改为服务账号真实
  uid/gid，允许 `uid != gid`）；其它不可信记录不参与地址决策，仅当本安装器 managed unit
  引用同一安装器形态地址时从 unit 取证重建。运行期-only 安装不再失管、不误删地址。
- **P3-02/P3-03（文档与实现、`stat` 依赖）**：统一口径为「记录必须在 root:root 0700
  目录、root:root 0600；存在 managed unit 时必须与其地址+接口交叉一致」；属性读取按
  **GNU `stat -c` → BSD `stat -f` → `ls -ln`** 预检/回退，三者皆无则 **fail-closed**
  （跳过 ULA 记录管理、不删地址）并 WARN。
- **P3-04（wants/派生名）**：`uninstall` 的 `*.wants` 清理与 `systemctl enable/stop/disable`
  全部使用派生的 `$ula_unit`；前缀卸载同时删 `*.wants` 残链（不再留 dangling symlink）。
- **P3-05（测试真实性）**：`scripts/t-install-ula.sh` **107 → 136 断言**：真实非 root 0640、
  root 0640/0644/0666、符号链接、2.4.4 0640 迁移、unit 取证、缺 `stat`、前缀残链、压缩形态
  `fd00::1/64`、原子写不跟随符号链接；`chown` shim 在 root 下调用真实 `chown`，属主检查
  真正生效。
- **P3-06（压缩形态）**：形态判据先规范化再比较，接受内核自己的 `fd00::1/64` 写法。
- **P3-07（PATCH-INFO）**：补齐末句括号；`PATCH-INFO.txt` 按 2.4.6 重写。
- **不变**：模板 81 键、`api.host="0.0.0.0"` + `api.token=""`（P0 保留）、API/上游/协议/TLS
  契约、`/api/status` 36 键 / `/api/config` 83 键 / 上游 34（enabled 29）。

### 2.4.5 修复（2.4.4 对抗审查：ULA 卸载授权 / 记录可信性收紧；P0 按用户要求保留）

- **ULA-08（P2）卸载地址授权改为 AND**：2.4.4 的实现是「managed unit 引用同一地址 **或**
  记录长得像安装器形态」；unit 与记录失配时仍会删地址，与 README/PACKAGING 的声明相反。
  2.4.5：存在 managed unit 时**必须**同时满足 unit 引用同一地址与 `dev <iface>`，形态兜底
  只在**没有** managed unit 时使用。
- **ULA-09（P2）`ula.addr` 可信性**：2.4.4 记录仍属服务账号（0640）且被 root 无条件信任
  ⇒ 被降权进程可伪造 iface/地址诱导 root 删 ULA。2.4.5：记录由 root **原子写为 0600**；
  卸载/自管理先校验「root 属主 + 组/其他不可写 + 非符号链接」，不可信 ⇒ WARN、忽略地址、
  删除伪造记录（拒绝 FORCE 安装洗白）。
- **P3 收口**：ULA 检测正则收紧为 `fc00–fdff` 首 hextet（`fd8:`/`fc0:` 不再误判）；
  安装器形态首组固定 `fdXX`；unit 归属标记要求**首行精确匹配**；记录与 unit 交叉校验
  iface；记录/unit 改为临时文件 + 固定权限 + rename（不受 umask 影响）；`/064` 前缀长度
  规范化；`--dry-run` 卸载计划区分前缀模式；systemctl 使用从 unit 路径派生的名字。
- **回归**：`scripts/t-install-ula.sh` 由 78 → **107 断言**（新增 P1–P9 共 29 条对抗断言：
  unit/iface 失配、记录 0666/非 root、`fd8:`/`fc0:`、标记非首行、umask、`/064`、FORCE 洗白）。
- **不变**：模板 81 键、`api.host="0.0.0.0"` + `api.token=""`（P0 保留）、API/上游/协议/TLS
  契约、`/api/status` 36 键 / `/api/config` 83 键 / 上游 34（enabled 29）。

### 2.4.4 修复（2.4.3 对抗审查：ULA 安装器 P2/P3 收口；P0 按用户要求保留）

- **P3-03 复核通过**（非 UTF-8 备份名隔离）：动态对照 2.4.2 = `chmod EPERM` 后
  `failed=1/quarantined=0`、备份原地 0644；2.4.3 = `quarantined=1`、副本移入 0700
  `.backup-quarantine/` 且保留原始 `0xff` 字节。
- **ULA-01（P2）地址记录规范化**：2.4.3 记录/unit 写入生成时的 4 位十六进制组
  （如 `fdd7:854a:0895::1/64`），内核 `ip -o` 输出压缩形式（`fdd7:854a:895::1/64`）⇒
  字符串比较失效：重复安装/`EBP_ULA_FORCE=1` 把**自己的地址**误判成外部 ULA（不接管），
  `uninstall` 的 `grep -F` 删不掉地址。2.4.4 生成即规范形式、记录/unit 用内核文本、
  比较走规范化展开；2.4.3 的非规范旧记录会被识别为自管理并**自愈**写回。
- **ULA-03（P2）前缀隔离**：2.4.3 `uninstall` 在 `EBP_INSTALL_ROOT` 前缀模式下仍会按
  `ula.addr` 删除**宿主**全局 IPv6。2.4.4 前缀模式 = 纯文件模式（不碰宿主地址/systemd）。
- **ULA-04（P2）删除边界**：`ula.addr` 属主是服务用户（0640），2.4.3 root 卸载直接信任其
  `iface addr` 并 `ip addr del` ⇒ 被降权进程可诱导 root 删除**任意全局 IPv6**（含公网地址）。
  2.4.4 只接受安装器生成形态，且存在 managed unit 时要求 unit 内引用同一地址。
  （2.4.5 补正：2.4.4 实际实现是 OR；2.4.5 改为 AND 并增加记录可信性校验，见上节 ULA-08/09。）
- **ULA-02/05（P3）按产物判归属**：2.4.3 用一个 `owned` 判据同时决定 unit 与地址 ⇒
  `ula.addr` 存在时会删**用户手写** unit；`auto` 也会覆盖同名用户 unit。2.4.4 分别判归属：
  不删、不覆盖缺归属标记的 unit。
- **ULA-06/07（P3）**：external 判据覆盖 `fc00::/7`；ULA unit 改用 `$SERVICE_DIR`
  （不再硬编码 `/etc/systemd/system`，测试/前缀隔离安全）；uninstall 清理
  `multi-user.target.wants/` 残链；`ula.addr` 非规范记录自愈。
- **回归**：新增 `scripts/t-install-ula.sh`（78 断言：auto/external/force/prefix/uninstall/
  ownership/canonical/损坏记录），并入 `check_all` 第 13 项。
- **不变**：模板 81 键、`api.host="0.0.0.0"` + `api.token=""`（P0 保留）、API/上游/协议/TLS
  契约、`/api/status` 36 键 / `/api/config` 83 键 / 上游 34（enabled 29）。

### 2.4.3 修复（2.4.2 收尾：P3-03 + ULA 安装器随源码包交付；P0 按用户要求保留）

- **P3-03（非 UTF-8 备份名在 chmod EPERM 时无法隔离）**：`quarantine_startup_backup` 仍用
  `to_str()` 取备份文件名，非 UTF-8 时返回 `InvalidInput`（"旧备份路径没有合法文件名"）⇒
  root-owned 的宽权限备份（可能含 `api.token`）**既不收窄也不隔离**，原地保持
  world-readable。2.4.2 的 P2-01 只把"识别 / 去重 / 收窄"三段改成按字节，**隔离这一段没闭环**。
  现在隔离副本名按 `OsStr` **原始字节**派生：UTF-8 名继续走原 `quarantine_file_name`
  （与 2.4.2 逐字节一致），非 UTF-8 名按字节截断 + FNV（与 `bounded_os_name` 同族，保留
  非法字节、不替换成 U+FFFD）⇒ EPERM 时能真正移入 0700 的 `.backup-quarantine/`。
- **ULA 安装器进入源码树**：源码树根 `install.sh` 与 `packaging/install.sh` 是**同一份**带
  **自动 ULA** 的安装器（与 2.4.2 交付的精简 ULA 包内那份一致，仅版本号不同）。源码包因此
  **自包含**：解出 src 包即可 `bash scripts/make_packages_221r2.sh` 出 prod 包，不再需要外挂
  安装器；prod 包内的 `install.sh` 也自动带上 ULA 行为（见 §2.2）。
- **测试**：新增 2 个回归（非 UTF-8 备份名 + chmod EPERM 必须隔离；隔离副本名派生：UTF-8
  与 2.4.2 逐字节一致、非 UTF-8 保留原始字节且有界）。
- **已知风险/设计取舍（2.4.3）**：同 2.4.2；另加"ULA 只由安装器管理"——
  `ebpdns-ula.service` 仅在首行是 `# Managed by ebpdns install.sh` 时才被卸载清理，
  用户手写 unit 一律不碰；接口上已有的外部 ULA 只复用不接管；升级安装默认**不动**地址。

### 2.4.2 修复（2.4.1 对抗审查：P2×1 / P3×2；P0 按用户要求保留）

- **P2-01（非 UTF-8 配置**文件名**：旧 `.bak.*` 不收窄 + 去重失效）**：`add_harden_target` 与
  `find_identical_startup_backup` 都要求文件名 `to_str()`，非 UTF-8 时前者直接 return、后者返回
  `None` ⇒ ① 含 token 且权限宽于 0640 的旧备份**永远不被收窄**（2.4.1 实测 0644 保持 0644，
  UTF-8 对照组被收窄到 0640）；② 每次 changed 启动都新建一份 `.bak.*`（去重失效，可无界增长）。
  现在识别器/去重/清理全部按**原始字节**（`OsStr`）匹配；UTF-8 名的有界派生规则与 2.4.1
  逐字节一致（长名备份的识别与收窄行为不变）。
- **P3-01（`Commit::part` 用有损路径查找）**：公开查找 API 仍按 `parts[].path`（有损）比较，
  非 UTF-8 part 永远查不到（当前无生产调用方，属 API 陷阱）。现在按 `pathbuf()`（无损）比较。
- **P3-02（空 `path_hex` 被当成合法空路径）**：`path_hex_decode("")` 返回 `Some("")` ⇒ 坏
  `commit.json` 把 part 指向空路径，而不是回退到 `path`。空串现在视为无效。
- **测试**：新增 5 个回归（非 UTF-8 名成为清理目标且产品备份名可识别、非 UTF-8 名去重命中、
  `Commit::part` 无损查找、空/非法 `path_hex` 回退）。
- **已知风险/设计取舍（2.4.2）**：同 2.4.1（`.backup-quarantine/` 只增不减、配置 > 64 MiB 失去
  去重、root-owned 隔离副本无法被非 root 收窄到 0600、真实 FUSE/NFS 未跨内核覆盖）。

### 2.4.1 修复（2.4.0 对抗审查：P2×2 / P3×2；P0 按用户要求保留）

- **P2-01（非 UTF-8 配置目录：运行期注入的 `rule_local_file` / `rule_sub_file` 被 `display()` 破坏）**：
  `migrate_cfg` 用 `dir.join(name).display().to_string()` 注入，目录含非 UTF-8 字节时值里出现
  U+FFFD ⇒ 指向不存在的目录（`GET /api/config` 回显错误路径；`rules_local.json` 镜像写入失败；
  订阅明细的 `rule_sub_file` 读写落到错路径）。现在非 UTF-8 目录注入**相对文件名**
  （消费侧 F30 按 config.json 同目录解析，原始字节保真），UTF-8 目录仍注入绝对路径。
- **P2-02（相对 `--config`：注入值被消费侧二次拼接）**：`--config sub/config.json` 时 2.4.0 注入
  `sub/rules_local.json`（相对），消费侧再按 config.json 所在目录解析 ⇒ 实际
  `sub/sub/rules_local.json`（镜像/订阅明细写到错误的嵌套目录）。现在注入前先**绝对化**目录。
- **P3-01（`migrate-config --state-dir` 非 UTF-8 被写成 U+FFFD）**：`state_dir` 要写进 UTF-8 JSON，
  非 UTF-8 的 `--state-dir` 无法无损表示。现在**拒绝**（rc=2、未改动任何文件），不再静默写坏配置。
- **P3-02（非 UTF-8 配置**文件名**：state 提交点 part 路径有损）**：`commit.json` 的
  `parts[].path` 用 `to_string_lossy()`，非 UTF-8 的 `config.json` 路径被写成 U+FFFD ⇒ 重启
  `load()` 报“part 在盘上不存在”（撕裂检测对该 part 失效）。新增 `path_hex`（**只在路径非
  UTF-8 时出现**，UTF-8 路径的 `commit.json` 逐字节不变）；读写/历史副本/回退全部按原始字节。
  旧二进制忽略该未知字段（行为与 2.4.0 相同，不会更差）。
- **P2-04（非 UTF-8 长配置名：state 暂存文件 `ENAMETOOLONG` ⇒ 提交失败）**：2.4.0 的暂存名是
  `<有损文件名>.<rev>.tmp`，非 UTF-8 长名经 U+FFFD 展开后 > `NAME_MAX` ⇒ 整个世代提交失败
  （`POST /api/rules` 返回 500、规则/订阅不落盘）。现在暂存名固定为 ASCII
  `.ebpdns-part-<rev>-<路径哈希>.tmp`（≤ NAME_MAX，同目录/同世代唯一）。
- **测试**：新增 5 个回归（相对 `--config` 注入绝对路径、非 UTF-8 目录注入相对名、
  非 UTF-8 `--state-dir` 拒绝、非 UTF-8 part 路径 `path_hex` 往返 + 重启仍 `Committed`、
  非 UTF-8 长名有界暂存名提交成功）。
- **已知风险/设计取舍（2.4.1）**：同 2.4.0（非 UTF-8 **文件名**的 `.bak.*` 仍不由 hardening
  匹配；`.backup-quarantine/` 只增不减、>64 MiB 失去去重、root-owned 副本无法被非 root
  收窄到 0600）。

### 2.4.0 修复（2.3.9 对抗审查：P2×1 / P3×3；P0 按用户要求保留）

- **P2-01（非 UTF-8 路径的备份/迁移名被 `display()` 破坏）**：2.3.9 起启动备份、`migrate-config`
  的写前备份与临时文件都用 `Path::display()` 拼新名字 —— 路径里的非 UTF-8 字节被替换成
  U+FFFD ⇒ 目标**不再是原目录**。实测：配置放在 `/tmp/.../b\xff/config.json` 且需要启动迁移时，
  `create_unique_startup_backup` 以 ENOENT 失败 ⇒ **`exit(2)`，服务起不来**；错误提示给出的
  恢复指引 `migrate-config` 也因同样原因 rc=1。现在所有派生名按 `OsString` 追加后缀
  （目录/文件名的**原始字节**全程保留），启动备份与 `migrate-config` 均能完成。
- **P3-01（非 UTF-8 长名仍 `ENAMETOOLONG`）**：2.3.9 的 `bounded_cfg_path` 对非 UTF-8 名字
  原样返回，长名（例如 246 B）派生出的备份名经 `display()` 展开后 > `NAME_MAX`。现在增加
  **按字节**的有界派生（截断 + FNV-1a 稳定哈希），文件名 ≤ 255 B，创建得出来也写得回去。
- **P3-02（不达标隔离目录只判不修）**：2.3.9 的崩溃残留修复分支只检查 `.backup-quarantine/`
  是否 0700，从不尝试收窄；服务自己拥有的 0755 目录会永远被判 insecure，残留只能就地收窄、
  每次启动都打印"请 root chmod"。现在扫描前先按 fd 收窄到 0700（与
  `quarantine_startup_backup` 同口径）；收窄失败（root-owned/只读）仍按 P3-01 口径就地收窄、
  不删原路径。
- **P3-03（dry-run 提示与实现不一致）**：`migrate-config --dry-run` 打印的
  `{config}.bak.<ts>` 仍用原长名（>255），现在打印有界派生名。
- **测试**：新增 4 个回归（非 UTF-8 目录的启动/迁移路径、非 UTF-8 长名的有界派生、
  0755 隔离目录先收窄再完成 move），并收紧原"不达标目录拒绝修复"用例（模拟 root-owned
  目录、收窄失败）。
- **已知风险/设计取舍（2.4.0）**：
  1. 非 UTF-8 **配置文件名**的 `.bak.*` 仍不由 hardening 匹配（`add_harden_target` 按
     UTF-8 名字比较，会 WARN 并跳过）；备份以窄权限创建，不构成新的暴露面。
  2. 其余同 2.3.9（`.backup-quarantine/` 只增不减、>64 MiB 失去去重、root-owned 副本
     无法被非 root 收窄到 0600）。

### 2.3.9 修复（2.3.8 对抗审查：P2×1 / P3×6；P0 按用户要求保留）

- **P2-01（`migrate-config` 长配置名仍 `ENAMETOOLONG`）**：2.3.8 的 P3-05 只修了**启动备份**
  路径，`migrate-config` 的 `{config}.bak.<ts>` 与 `{config}.tmp.<pid>` 仍按原名拼接 ⇒
  配置名 ≥ ~245 B 时备份失败（`File name too long`，rc=1，0 个备份；实测 245 B 名）；
  而启动备份失败时给出的恢复指引正是"改用 `migrate-config`"。现在两处都与启动备份共用
  **有界派生名**（233 B + 稳定哈希）⇒ 迁移可完成、备份名仍被 hardening 识别（`.bak.<ts>`
  形态），错误提示补充长名说明。
- **P3-01（P2-01 修复路径绕过 P3-03 的隔离目录不变式）**：2.3.8 完成"被打断的 move"时
  直接删原路径并保留隔离目录内副本，但**不校验**目录是否仍为 0700/非符号链接，也**不做**
  副本 0600 收窄 ⇒ 隔离目录被放宽后日志仍声称"0700 保护"，副本永久 0644。现在：目录不
  达标 ⇒ **不删**原路径，改为就地收窄两个链接 + `quarantine_insecure` 计数；达标 ⇒ 完成
  move 后尽力把副本收到 0600（root-owned 只 WARN，仍由目录 0700 兜底）。
- **P3-02（离线重建门的 sidecar 误选）**：`_rebuild_equiv.sh` 用 `*-src.tar.*` 选上一版
  源码包，同目录的 `.tar.gz.md5` / `.tar.gz.sha256` 在 `sort -V` 下排在 `.tar.gz` 之后 =
  "版本最高"（实测选中 `.sha256` ⇒ 门禁假红 rc=2）。现在只认 `*-src.tar.gz` /
  `*-src.tar.xz`。
- **P3-03（install.sh 横幅无门禁）**：`# ebpdns vX 安装脚本` 是"七处"中 install.sh 的
  第二种形态，但任何门禁都不查它（升版只改包名时横幅带旧版本号而全绿）。现在
  `_version_consistency.py` 断言横幅 == workspace 版本。
- **P3-04（门禁 PASS 行早于硬门）**：`_version_consistency.py` 在 DOC/PATCH_NAME 检查
  **之前**就打印 `VERSION_CONSISTENCY=PASS` ⇒ 一个因补丁名陈旧而 rc=1 的运行仍留下 PASS
  行，日志/报告摘录会把它当证据。现在所有硬门通过后才打印 PASS。
- **P3-05（`migrate-config` 备份把整份配置再读进内存）**：2.3.8 的
  `write_migrate_config_backup` 用 `fs::read`，peak RSS ≈ 配置大小 × 2~3（调用前已读成
  String/Value）；改回**流式** `io::copy`（2.3.7 的 `fs::copy` 口径），失败清理/权限口径不变。
- **P3-06（隔离目录按备份重复扫描）**：2.3.8 每遇到一份 `nlink>1` 备份就 `read_dir` 整个
  `.backup-quarantine/`（只增不减 ⇒ O(备份数 × 目录项数)）；现在每个配置目录只建一次
  `(dev,ino)` 索引。
- **测试**：新增 4 个回归用例（P2-01 长名迁移、P3-01 不达标目录拒绝修复、P3-05 16 MiB
  流式、P3-06 三份残留共用一次索引），并加强 P2-01 原有修复用例（断言隔离副本 0600）；
  P3-02/03/04 用真实脚本做负向/正向实测。
- **已知风险/设计取舍（2.3.9）**：
  1. `.backup-quarantine/` 只增不减（保留回滚点），需手工清理；
  2. 配置 > 64 MiB 仍会失去去重；迁移写前备份失败仍 **fail-closed**；
  3. root-owned 隔离副本无法被非 root 服务收窄到 0600（依赖目录 0700 兜底）；
  4. 备份名有界派生阈值 233 B；`label` 超过 2 位十进制（schema ≥ 10）时最坏名会重新触顶
     （当前 `label` 恒为 1 位数字，属远期风险）。

### 2.3.8 修复（2.3.7 对抗审查：P2×1 / P3×9；P0 按用户要求保留）

- **P2-01（回退路径的崩溃窗口未闭合）**：`renameat2(RENAME_NOREPLACE)` 不可用时（NFS/FUSE/老内核）
  仍走 `hard_link`+`unlink`；两步之间崩溃会留下 `nlink=2` 的原备份（外加隔离目录内一份），
  而 hardening 按"硬链接不 chmod"**永久**跳过它 ⇒ 含 `api.token` 的 0644 备份永不收窄
  （实测：构造该残留后连续 3 次启动均为 `skipped_hardlink=1`、0644 不变）。现在启动时用
  **dev+ino** 证明"另一个链接就在 `.backup-quarantine/` 里" ⇒ 完成被打断的 move（删除原路径）；
  删不掉（目录不可写）则**就地收窄**（两个链接都属于本服务，`fchmod` 不伤第三方）；
  真正的用户硬链接（链接不在隔离目录）仍跳过。
- **P3-01（离线重建取错上一版）**：`_rebuild_equiv.sh` 原按 glob 首项取 `packaging/prev/*-src.tar.*`
  ⇒ 目录里同时归档两版时用**最旧**的一版当基线（2.3.7 之前只因"刚好只有一版"没暴露）。
  现在按 `sort -V` 取**版本最高**并打印所选基线与候选数。
- **P3-02（隔离目录创建竞态）**：`.backup-quarantine/` 的 `DirBuilder::create` 把 `EEXIST`
  当致命错误 ⇒ 并发启动/运维预建时隔离偶发失效。现在 `EEXIST` = 重新校验类型后复用。
- **P3-03（隔离目录权限不达标仍移入）**：目录最终权限无 0700（组/其他仍有权）时**不再移入**，
  改为 `quarantine_insecure` 计数 + WARN（不制造"已隔离"的错觉）。
- **P3-04（migrate-config 备份覆盖/写穿）**：写前备份由 `fs::copy` 改为 `O_EXCL|O_NOFOLLOW`
  独占创建（同秒重复执行**不覆盖**既有回滚点；符号链接目标不写穿），创建即窄权限。
- **P3-05（超长配置名备份 ENAMETOOLONG）**：备份名里的配置名按 233 B **有界派生**（截断 +
  稳定哈希），识别器**同时**接受原名字与派生名 ⇒ 超长名也能建备份、也一定认得回来
  （2.3.7 及更早创建的长名备份保持兼容）。
- **P3-06（补丁名文档无门禁）**：`_version_consistency.py` 新增断言 —— `docs/PACKAGING.md`
  与 `PATCH-INFO.txt` 必须出现 `PATCH-<版本>.patch` 且不得出现其它版本补丁名
  （2.3.7 的 P3-06 只把补丁名派生/断言放进了打包脚本）。
- **P3-07（文档口径）**：README 2.3.5 段仍写"`find_identical` 收窄失败**拒绝启动**"；
  2.3.6 起已改为 **WARN 并继续启动**（P2-04 可用性策略），按现行行为更正。
- **P3-08（非 UTF-8 配置名静默跳过）**：hardening 对非 UTF-8 文件名原来静默 `return`；
  现在打 WARN 并给出"手工 `chmod 0640`/删除"的指引。
- **P3-09（备份名生成↔识别一致性无判据）**：`label` 上限与创建侧对齐（10 位十进制 = `u32`
  上限），并新增单测遍历 label/ts/seq，断言"产品创建的名字必被识别、用户形态必被拒绝"。
- **测试**：新增 9 个回归用例（P2-01×2、P3-02×2、P3-03、P3-04、P3-05、P3-08、P3-09）。
- **已知风险/设计取舍（2.3.8）**：
  1. `.backup-quarantine/` 只增不减（保留回滚点），需手工清理；
  2. 配置 > 64 MiB 仍会失去去重（2.3.7 起登记，实测与文档一致）；
  3. 配置文件名 > 233 B 时备份名带 `-<16 hex>` 后缀（识别器兼容"原名字/派生名"两种）。

### 2.3.7 修复（2.3.6 对抗审查；P0 按用户要求保留）

- **P1-01（大配置启动备份去重失效）**：2.3.6 把备份侧的 4 MiB 读取上限也套在“当前配置”上，
  配置 > 4 MiB（内联规则/大数组）时 `find_identical` 恒不命中，只要 `changed=true`
  （`state_persist=false`、只读配置目录、CLI 覆盖…）**每次启动都新增一份完整备份**。
  现在读配置用 64 MiB 防御性上限、读候选备份按“当前配置长度自适应”：
  内容相同的备份不再重复创建。**4 MiB 不再是任何合法配置的门槛。**
- **P2-01（大备份永不收窄）**：2.3.6 对 > 4 MiB 的旧备份直接跳过 chmod ⇒ 含 `api.token`
  的 0644 大备份永久 world-readable。`fchmod` 不读内容，2.3.7 不再按大小跳过。
- **P2-02（隔离移动的崩溃窗口）**：2.3.6 用 `hard_link`+`unlink` 模拟 move；两步之间崩溃
  会留下 `nlink=2` 的原备份，之后 hardening 按“硬链接不 chmod”永久跳过它。2.3.7 改用
  Linux `renameat2(RENAME_NOREPLACE)`（原子、目标存在即 `EEXIST`），旧实现仅作 FS 不支持时的回退。
- **P2-03（硬链接配置去重失效）**：当前配置是硬链接（`nlink>1`，配置管理常见）时，
  2.3.6 的 `nlink==1` 判据让去重失效；现在该判据只用于**备份**，不用于配置。
- **P3-01（用户备份被误当产品备份）**：`migrate-config` 只写 `.bak.<ts>`；2.3.6 的匹配器
  还接受 `.bak.<ts>-<seq>`，会把 `config.json.bak.20240101-1` 这类用户自建备份收窄/隔离。
  现在第二种形态只认纯 `<ts>`。
- **P3-02/P3-03/P3-04（TOCTOU 与占位垃圾）**：隔离文件 0600、隔离目录 0700、新建备份的
  chmod 全部改为 **fd 级 `fchmod` + `O_NOFOLLOW`**（不再 close 后按路径 chmod）；
  `O_EXCL` 占位 + `rename` 的回退路径失败时清除占位文件。
- **P3-05（文档口径）**：hardening 实际只在**启动**与**state 回退后的重读**时执行；
  `/api/reload` 不创建备份、也不跑 hardening。2.3.6 文档写成“启动/热重载”，已改正。
- **P3-06（交付链硬编码补丁名）**：`make_packages_221r2.sh` / `_pack_verify.py` 不再写死
  `PATCH-236.patch`，按 `Cargo.toml` 版本派生（`2.3.7` → `PATCH-237.patch`），升版不再漏改。
- **P3-07（2.3.6 动态证据缺口）**：2.3.6 证据 B 用例注释称 `changed=true`，但它删除的是
  **不存在**的顶层 `trusted_proxies`（真实键是 `api.trusted_proxies`）⇒ 动态未覆盖
  `find_identical` 的 FIFO 路径（仅单测覆盖）。2.3.7 的动态用例已修正并重跑。
- **打包/离线重建**：`packaging/prev/` 为 2.3.6 源码包 + `patch237_rebuild.py.xz`；
  包内补丁 `PATCH-237.patch`；tar 权限（目录 0755 / 文件 0644 / `bin/ebpdns` 0755）与 LF 不变。
- **P3-08（README 计数过期）**：README 仍写“prod 包 26 个文件”，实际自 2.3.6 起为
  **28**（新增 `PATCH-INFO.txt` + 版本补丁）；按实测更正为 28（`docs/PACKAGING.md` 早已是 28）。
- **已知风险/设计取舍（2.3.7）**：
  1. 配置 > 64 MiB（防御性上限）时仍会失去去重；现实配置远低于该值。
  2. 迁移写前备份失败仍 **fail-closed**（不允许“持久化了迁移却没有可回滚备份”）；只读配置
     目录 + `changed=true` 需先修权限。
  3. root-owned 宽备份 + 不可写目录：保留原状 + WARN（可用性优先），需 root 手工收窄/删除。
  4. `.backup-quarantine/` 只增不减（保留回滚点），需手工清理。

### 2.3.6 修复（2.3.5 报告 P2-01/P3-01 + p2p3 报告 P2×5/P3×10；P0 按用户要求保留）

- **P2-01（旧启动备份清理不完整）**：启动（含 state 回退后的重读）**无条件**扫描并收窄
  **全部严格匹配的产品旧备份**
  （`config.json.bak.v<label>-<ts>[-<seq>]` 与 `migrate-config` 的 `config.json.bak.<ts>`）；
  不再依赖 `changed`，也不再只处理 `find_identical` 选中的单份；同内容多份全部处理，
  旧 label（v3/v4…）全覆盖。
- **P2-03（`.bak.*` 前缀过宽）**：只匹配上述严格产品命名；`.bak.evil`、`.bak.v4-abc`、
  `.bakx`、`config.json.other` 等一律不改不动。
- **P2-04（root-owned 旧备份 + 不可写目录 ⇒ exit 2 重启循环）**：chmod `EPERM` 时尽力移入
  配置目录下 `0700` 的 `.backup-quarantine/`；隔离创建也失败则**保留原状 + WARN + 计数**，
  服务继续启动（清理永不影响启动）。
- **P2-05（FIFO/符号链接让启动挂起）**：只读普通文件（`O_NONBLOCK` + `fstat` + 4 MiB 上限）；
  FIFO/设备/目录/符号链接/硬链接（`nlink>1`）跳过并 WARN，绝不 `fs::read` 非普通文件。
- **P3-01（目录 fsync 可用性）**：收窄后 fsync 父目录；不支持（`EINVAL`/`ENOSYS`/`ENOTSUP`）
  与其它错误（`EACCES`/`EROFS`…）只 WARN 并计数；删除错误的 errno **45**（Linux 上 45 是
  `EL2NSYNC`，不是 `ENOTSUP`）。
- **P3-02/P3-03/P3-05/P3-06/P3-07/P3-09**：隔离 rename **不覆盖**（`hard_link`/`O_EXCL` 占位）、
  超长名截断+稳定哈希、硬链接不 chmod（fd 级 `fchmod`）、配置目录 `flock` 串行化、
  配置缺失/符号链接也扫描、隔离目录 0700/文件 0600、只读文件系统降级 WARN。
- **打包（p2p3 P2-01/P2-02）**：tar 成员权限归一（目录 `0755`、文件 `0644`、`bin/ebpdns`
  `0755`）；`main.rs`/`PATCH-236.patch`/工作树统一 **LF**；`PATCH-236.patch` 可用
  `git apply` / GNU patch **字节级还原**官方 2.3.5 源码。
- **离线重建**：`packaging/prev/` 为 2.3.5 源码包 + `patch236_rebuild.py.xz`，
  离线重建等价门 **PASS**（不 SKIP）。

### 2.3.5 修复（P3×2；P0 按用户要求保留）

- **P3-01（启动备份的权限/持久化）**：备份文件**创建即窄权限**
  （`OpenOptionsExt::mode`；目标 `(源权限 & 0640) | 0600`，绝不宽于 `0640`）⇒ 不再有
  "默认 0644 建文件、写完再 chmod" 的可读窗口；`set_permissions` 失败 **fail-closed**
  （删除半成品并返回 `Err`，不再 `let _` 忽略）；写完 `sync_all` 后对**父目录 `fsync`**；
  `find_identical` 命中时校验备份不宽于源并就地收窄（**这是 2.3.5 的口径**；2.3.6 起
  收窄失败只 WARN 并继续启动 —— 见 2.3.6 P2-04 的可用性策略）。备份含 `api.token`。
- **P3-02（CLI 端口覆盖的类型归一不算 changed）**：`apply_cli_overrides` 改为按
  **JSON 值 + 类型**比较：配置端口是字符串 `"8353"` 时 `--api-port 8353` 仍算 changed
  （先备份、再由 state 首次提交写盘）；值+类型都相同则不备份。
- **离线重建**：`packaging/prev/` 换为上一版源码包（2.3.4）+ `patch235_rebuild.py.xz`
  （2.3.4→2.3.5），离线重建等价门 **PASS**；2.3.3 源码包归档。

### 2.3.4 修复（P3×4；P0 按用户要求保留）

- **P3-01（启动期越界夹取无备份 / 日志与实测相反）**：`clamp_out_of_range_config` 移入
  `migrate_cfg`，夹取结果计入 `changed` ⇒ **先备份原文件、再由 state 首次提交写回**；显式
  CLI 覆盖（`--dns-udp-port` / `--api-port` / `--api-host`）只在取值确实变化时计入
  `changed` 并参与同一套写前备份。WARN 文案改为"磁盘尚未被本步改动；写盘前已按 changed
  备份"（不再声称"磁盘保持原样"）。
- **P3-02（源码包缺离线重建补丁）**：`packaging/prev/patches/` 增加
  `patch233_rebuild.py.xz`（2.3.2→2.3.3）与 `patch234_rebuild.py.xz`（2.3.3→2.3.4）；
  `make_packages` 的离线重建等价门 **PASS（不再 SKIP）**，负向对照（拿掉补丁）仍变红。
- **P3-03（v4 归一日志仍写 v3→v4）**：`normalize_v4_shape` 的步骤字符串去掉 `v3→v4:` 前缀，
  与 `check-config` 的 `MIGRATE: 补 …` 一致；`from=4` 的 v4 残留归一不再被误报成 schema 迁移。
- **P3-04（同秒备份互相覆盖）**：启动备份改为 `O_EXCL` 独占创建 + 同秒冲突序号重试
  （`config.json.bak.v4-<ts>`、`…-<ts>-1`…）；同秒两份**不同内容**各留一份、都可回滚，
  逐字节相同仍只留一份。

### 2.3.3 修复（P3×3；P0 按用户要求保留）

- **P3-01（`docs/INTERFACE.md` 未随 2.3.2 更新）**：接口文档补齐三处语义 ——
  ① 主机名自动兼容**仅限本地名**，公网 FQDN 解析到私网**只 WARN、连接层拒绝**；
  ② `nat64_prefixes` **拒绝重叠**（含始终生效的 WKP）且运行期取**最长前缀匹配**；
  ③ `api.trusted_proxies` 的 IPv4-mapped 前缀 **`N < 96` 显式拒绝**。
  三处与 README / `check-config` / 启动行为同源，接口文档不再与实现矛盾。
- **P3-02（`.localhost` 未计入本地名）**：`is_local_upstream_hostname` 增加 RFC 6761 的
  `.localhost` 后缀（保留无点单标签 / `localhost` / `.local` / `.lan` / `.internal` /
  `.home.arpa`）。`foo.localhost` / `dns.localhost` 现在与 `localhost` 同判：缺
  `allow_private_ip` 键且解析到私网 ⇒ **仅内存 overlay** 自动兼容（不写盘）；公网 FQDN
  仍**只 WARN、不 overlay**。新增单测覆盖大小写、末尾根点与非后缀形态。
- **P3-03（迁移归一/备份只覆盖 `config_version < 4`）**：迁移与版本**解耦** ——
  * **每次启动**检测旧 `host:port`（IPv4 / `[v6]` / hostname）并**幂等**归一为
    `host` + `port`；`api.trusted_proxies` 子键与默认顶层键的补齐也纳入同一变更检测；
  * 任何启动期配置改写（`host:port` 归一、v4 默认键/子键补齐、v3→v4）在 **state 首次
    提交之前**生成 `config.json.bak.v{from|v4}-<ts>`（schema 迁移用来源版本，其余用 `v4`）；
  * **一次**：同一份待迁移内容已存在逐字节相同的备份 ⇒ 跳过（`state_persist=false`
    等重启场景不会重复刷备份）；备份失败仍 **fail-closed**（拒绝启动）；
  * 无实际变更 ⇒ **不产生备份**（判据是"本次启动是否改写了内存配置"，不是版本号）。

### 2.3.2 修复（P2×1 / P3×4；P0 按用户要求保留）

- **P2-01（overlay 端口键与连接层缺省端口分叉）**：新增 `default_upstream_port(proto)`
  （`doh`/`doh3`=443、`dot`/`doq`=853、`udp`/`tcp`=53）作为**唯一来源**，兼容扫描、
  内存 overlay、显式键集合与 `cfg_to_resolver` 全部共用。修复 2.3.1：缺 `port` 的私网
  DoH/DoH3 上游启动 WARN 称"已建立内存 overlay 自动兼容"，实际 overlay 键 `(host,53)` 与
  连接层 `(host,443)` 不命中 ⇒ 查询静默 SERVFAIL。显式 `port` 行为不变。
- **P3-01（v3→v4 启动迁移文案与行为矛盾）**：统一为"**启动会持久化迁移并备份**"。
  启动检测到 `config_version < 4` 时，在打开 `state/` 与任何写者之前先把原文件复制为
  `config.json.bak.v{from}-<ts>`（v3 即 `config.json.bak.v3-<ts>`）；随后 state 的首次提交
  （`writer=subscribe:refresh`）把迁移结果持久化到 `config.json`。备份失败 ⇒ **拒绝启动**
  （不允许"持久化迁移却无备份"）。WARN/README 同步改写。
- **P3-02（`api.trusted_proxies` 的 mapped 前缀 <96）**：`TrustedProxy` 与写路径校验共用
  `normalize_trusted_proxy`：`::ffff:a.b.c.d/N` 仅 `N>=96` 归一为 IPv4 `/(N-96)`，
  `N=1..95` **显式拒绝**（API 400 / `check-config` rc=2 / 启动 exit 2）；`contains` 只用
  **归一后的前缀**计算掩码 ⇒ debug 不再移位溢出、release 不再掩码回绕。
- **P3-03（恢复主机名私网自动兼容重开 DNS rebinding 授权窗口）**：自动兼容**仅限本地名**
  （无点单标签、`localhost`、`.local` / `.lan` / `.internal` / `.home.arpa`；**2.3.3 起再加
  RFC 6761 的 `.localhost` 后缀**）。普通公网 FQDN
  （如 `rebind.example`）解析到私网 ⇒ **只 WARN、不进入 overlay**，连接层继续拒绝；显式
  `allow_private_ip=false` 仍拒绝，显式 `true` 仍允许。
- **P3-04（NAT64 前缀重叠）**：`nat64_prefixes` 拒绝**重叠**前缀（含与始终生效的
  `64:ff9b::/96` 重叠；同一前缀重复仍幂等去重）；`Nat64Table::find` 同时改为**最长前缀
  匹配**作为运行期兜底。重叠 ⇒ `check-config` rc=2 / 启动 exit 2 / `PUT /api/config` 400。

### 2.3.1 修复（P2×1 / P3×6；P0 按用户要求保留）

- **P2-01（启动/热重载的兼容扫描早于 NAT64 前缀下发）**：启动与 `on_reload` 一律
  **先 `apply_nat64_prefixes`（失败 fail-closed）→ 再扫兼容/建内存 overlay**；`check-config`
  同序。修复 2.3.0 的漏判：自定义 `nat64_prefixes`（如 `2a00:64::/96`）内的私网内嵌字面量
  （`2a00:64::a00:1` → 10.0.0.1）此前在扫描时被当成公网 ⇒ 不进 overlay、无 WARN，随后连接层
  拒绝 ⇒ 静默 SERVFAIL。回归覆盖"自定义前缀 + 缺键私网内嵌 literal ⇒ overlay + WARN"与
  "显式 false 只 WARN、不兼容"。
- **P3-01（主机名解析到私网 → 恢复升级兼容）**：缺 `allow_private_ip` 键且主机名解析到
  私网/保留地址的上游，**恢复为仅内存 overlay 自动兼容**（同 2.2.9；不写盘、不覆盖显式
  `false`、订阅刷新/rebase 不持久化），并保留 WARN 与 `compat_private_upstreams` 计数；
  2.2.9 旧配置升级后不再静默 SERVFAIL。**2.3.2 起收紧为仅本地名**（`.local`/`.lan`/
  `.internal`/`.home.arpa`/无点单标签），公网 FQDN 解析到私网只 WARN（见上）。
- **P3-02（XFF / 受信反代）**：多个 `X-Forwarded-For` header **先合并再取最右侧非受信地址**
  （旧实现只读第一条 ⇒ 客户端伪造的第一条可决定来源）；支持 `ip:port` / `[v6]:port`；
  `TrustedProxy` 对 **IPv4-mapped**（`::ffff:127.0.0.1`）归一后再匹配；**拒绝 `0.0.0.0/0`
  与 `::/0`**（API 400 / `check-config` rc=2 / 启动 exit 2）。**2.3.2 起** mapped 前缀
  `/1..95` 也显式拒绝（无法换算成 IPv4 前缀，旧实现会掩码回绕）。
- **P3-03（`nat64_prefixes`）**：**最多 16 条**自定义前缀（不含始终生效的 WKP）；支持 RFC 6052
  的 `/32 /40 /48 /56 /64 /96`（内嵌位置各不相同；已实现并测试 `/64`、`/96`）；解析结果预编译为
  "前缀 + 首 16 位索引"，每个 IP 判定先索引定位候选（不再对整表线性扫描）；
  `GET /api/config.nat64_prefixes` 返回**完整生效集合**（`64:ff9b::/96` 恒在最前，随后自定义项），
  原样 PUT 回去幂等。**2.3.2 起拒绝重叠前缀**（见上）。
- **P3-04（升级配置缺 `api.trusted_proxies`）**：schema `v3→v4` 迁移补
  `api.trusted_proxies: []`（新装/升级形状一致；行为不变）。
- **P3-05（overlay 以 id 为键）**：改为以**连接层真实目标 `host + port`** 为稳定键 —— 无 id
  （缺省 id = host）与重复 id 的上游都能自动兼容；显式键按 `host+port` 收敛，不再因重复 id
  误伤另一条。
- **P3-06（旧 `host:port` 只 WARN）**：schema `v3→v4` 迁移在**启动时自动归一**
  `host`/`addr` 的内嵌端口为 `host` + `port`（IPv4 / `[v6]` / hostname），并 WARN 一次；
  连接层不再把它当 hostname 解析失败。**2.3.2 起启动会持久化这次迁移并在写盘前备份**
  （`config.json.bak.v3-<ts>`，见 P3-01）。
- **键数**：模板 **81 键** / `/api/config` **83 键**（81 + 2 个运行期路径键）；
  `api.host="0.0.0.0"` / `token=""`（P0）**不变**；`config_version` = **4**。
- **迁移（2.2.9/2.3.0 → 2.3.1）**：磁盘上已被 2.2.9 写成 `true` 的 `allow_private_ip` 保持
  true（不自动回退，避免突然断掉既有内网上游）；2.3.0 的只读 overlay 语义保留（显式 false
  尊重、订阅刷新 / `PUT` 不写盘）。

---

## 1. 功能清单（只列实现里真有的）

**上游与解析**

- **四种上游协议**：UDP、TCP、DoH（HTTP/1.1 + **HTTP/2 多路复用**）、DoH3（自研最小 HTTP/3 + QPACK）。
  **2.2.0 起 DoT / DoQ 上游已移除**：`tls://` / `dot://` / `quic://` / `doq://` 与 `proto=dot|doq`
  在**库层解析 / `check-config` / 启动 / API** 四个入口一律拒绝，绝不静默降级成 UDP
  （迁移见 [`docs/MIGRATION-2.2.0.md`](docs/MIGRATION-2.2.0.md)）。
- 解析编排：CNAME 链与深度门禁、bailiwick 锚定、NXDOMAIN/NODATA quorum 表决（分母是**有效票**）、
  规则代际（`rule_gen`）写回门禁、双栈 fallback、候选 IP 测速择优、预取、熔断、单飞（single-flight）、
  逐上游 p90 对冲、自适应超时、RFC 8020 父域推断、serve-stale、连接池预热。
- 上游选路：按 `eff_lat / max(1, weight)` 排序；`upstream_max_inflight` 单上游在途闸门（先于连接池生效）。
- EDNS：OPT/ECS、128 B Padding、出站 bufsize 钳制、0x20 大小写熵（按上游自适应降级）。
- 重绑定防护：上游应答里的私有/保留地址 A/AAAA 答案丢弃且**不写缓存**，并计入
  `counters.cache_skipped_private_total`（数据面）——与 `counters.rebind_blocked`（控制面）严格分开。

**缓存**

- **唯一策略**：`s3fifo`（S3-FIFO，SOSP'23；S/M/G 三 FIFO + 2-bit 频率 + 8 分片 + 每分片 TTL 堆）。
  **2.2.0 起 `lru` / `tinylfu` / `partitioned` 全部移除**：`check-config` rc=2、启动 exit 2、
  `PUT /api/config` 400，并提示 `ebpdns migrate-config`。策略不可热切换（没有第二种策略），
  容量/字节预算/负配额可热重载。
- TTL 钳制（`ttl`/`ttl_min`/`ttl_max`）、负缓存上限（`neg_ttl_max`）、serve-stale（`stale_ttl`）。
- 持久化 v2：**二进制快照 + WAL**（`EBPCSNP2` / `EBPCWAL2`，记录级 CRC32C），丢失窗口 ≤ 1 s（WAL 每 1 s
  `fdatasync`）；`persist_ttl` 三段语义；快照按时间重写，节拍 `min(1800 s, TTL/2)`；保留 v1 回滚路径。

**规则**

- 动作：`block` / `allow` / `group` / `forceIp`；匹配：精确、`*.` 通配、中缀通配、`re:` 正则。
- 本地规则（`rules_local.json`）+ 订阅规则（`rules_sub.json`）；订阅支持 hosts / dnsmasq / SmartDNS /
  Surge / Clash / Adblock 文本；订阅只接受 `https://`，带 SSRF 校验、逐跳重定向复检、16 MB 上限。
- 订阅每小时刷新（`rule_sub_interval=3600`，可调）；内容未变不清缓存、不重建索引。
- `block` fail-closed；规则真源三态解析，真源存在但读不懂 ⇒ 请求 500，绝不静默空规则集。

**管理面与可观测**

- HTTP REST：**21 条路径 / 27 个方法+路径组合**；token 鉴权（仅 `Authorization: Bearer` / `X-Api-Key`，
  **`?token=` 已停用 → 401**）、写操作 CSRF/同源校验、读端点 Origin 校验、CSP 等安全响应头。
- 控制面限制：JSON body ≤ **2 MiB**（`Content-Length` 与 chunked/流式同口径；超限 **413 JSON**，
  外层 16 MiB 仅兜底）；限速（1 s 窗口）`/api/query` 50/s、`/api/reprobe` 5/s、写方法 30/s，
  超限 **429 + `Retry-After: 1`**。
- 五个控制台页面；前端**单一 2 s 调度器**、按路由取数、标签页隐藏暂停、失败退避 2→30 s。
- `/metrics` **68 个 HELP family**（hot；冷态 66，两个上游延迟 family 懒加载；含进程 RSS/虚拟内存/线程/fd、`state_missing_parts` 与 14 个 `ebpdns_doh_h2_*`）；
  `/api/status.counters` **43 键**；`/api/status` **36 键**；`/api/config` **83 键**；
  `/api/cache/stats` **35 键**；`/api/rules` **6 键**；`/api/pipeline` **7 字段**。
- 500 条实时事件环（`seq` 游标增量拉取）；客户端可见 SERVFAIL 5 档归因
  （`encode_failed` / `no_upstream` / `panic` / `upstream_no_answer` / `upstream_timeout`）。

**持久化与部署**

- 统一持久化事务：配置 + 规则真源 + 订阅明细走 `state/` 的 `commit.json` + `history/`；
  任何持久化写者都不得绕过；`*.tmp` 一律忽略；`if-revision` 乐观并发，冲突 409。
- 缓存 v2 与 `state_store` **完全独立**（缓存不推进 `state_persist.revision`）。
- prod 包 28 个文件（见 `docs/PACKAGING.md`）；`install.sh` 支持安装 / 启动 / 卸载 / 迁移 / 干净机降级。

---

## 2. 快速安装

### 2.1 前置条件

| 项 | 要求 / 缺失时的行为 |
|---|---|
| 架构与 libc | Linux x86_64，**glibc ≥ 2.34**（交付 bin 最高符号 `GLIBC_2.34`）。安装前用临时副本执行 `--version` 预检，失败即 rc=1 并打印缺失符号；**不提供 musl 静态构建**。 |
| root | 必须。非 root 直接 rc=1（演练用 `EBP_INSTALL_ROOT` 前缀到临时目录）。 |
| systemd | **可选**。`systemctl` 不存在或系统非 running/degraded/starting ⇒ 只装文件并打印手动启动命令，rc=0。 |
| `passwd` 包（`groupadd`/`useradd`） | **可选**。按 `groupadd→addgroup→直接追加 /etc/group`、`useradd→adduser→直接追加 /etc/passwd` 分级回退；全失败只 WARN：`chown` 退化 `root:root`，unit 退化 `User=root`。 |
| 端口 | `dns_port`（默认 53）与 `api.port`（默认 8353）必须空闲。被**别的进程**占用 ⇒ rc=1 且在任何写操作之前退出；被**自家旧实例**占用时 `start` 默认先停后启（rc=0）。 |
| 解包权限 | 用保留权限的方式解包（Linux `tar -xzf`）。包内二进制缺执行位时安装器会自愈（临时 0755 副本）。 |
| 磁盘 | 二进制 + 前端约 30 MB；缓存文件按 `cache_size` 估算（每条约 117 kB 常驻，出厂 131072 条约 15 GB 投影，小内存机请下调）。 |

### 2.2 安装动作与开关

```bash
tar -xzf ebpdns-2.5.6-prod.tar.gz
cd ebpdns-2.5.6
sudo ./install.sh                     # 安装 + enable，不自动启动
sudo ./install.sh start               # 安装 + enable + 启动（旧实例先停后启）
sudo ./install.sh --dry-run start     # 只打印动作，不改系统
sudo ./install.sh uninstall           # 卸载，保留 /etc/ebpdns 与 state_dir
sudo ./install.sh --uninstall --purge # 连配置与 state_dir 一起删除
sudo ./install.sh --help              # 全部开关与退出码
```

| 开关 | 语义 |
|---|---|
| `--strict-config` | 配置预检/装后复核报 ERROR 时中止（退出码 2） |
| `--migrate-config` | 已有配置**只做加法**补齐缺失键；写前备份 `config.json.bak.<ts>` |
| `--state-dir <DIR>` | 仅对 `--migrate-config` 生效：显式透传给 `migrate-config`；缺省只用配置里的 `state_dir`，两者都没有 ⇒ rc=3 且零写入 |
| `--adopt-new-defaults` | 备份后用包内模板覆盖配置（会丢本地改动） |
| `--restart` | 显式先停后启（`start` 的默认行为已如此） |
| `--keep-running` | 只更新文件，不停止/不重启进程（pid 不变，下次重启生效） |
| `--dry-run` | 只打印计划（账号/目录/文件/停止或启动），仍做只读预检 |
| `--purge` | 仅与 uninstall 同用：删除 `/etc/ebpdns` 与 `state_dir` |
| `-h`, `--help` | 打印用法后退出，不写任何文件 |

**ULA（私有 IPv6）自动配置（2.4.3 起；2.4.4 加固；2.4.6 记录隔离；2.4.8 信任边界收口；2.4.9 卸载语义/ExecStop 修复；2.5.0 默认升级重写/plen 统一）**：`install.sh` 在**全新安装**（本次新建配置文件）、
有 systemd 且未设 `EBP_INSTALL_ROOT` 时，会在默认路由接口上生成一个 ULA 前缀（`fd..::1/64`）、
写入 **`/etc/ebpdns-ula/ula.addr`**（目录 root:root 0700、记录 root:root 0600；2.4.6 起；升级时只从 managed unit 取证重建，失败删除本轮新记录、下次重试并 WARN —— 2.4.8），
并创建 + 启用 `ebpdns-ula.service`（`Type=oneshot` +
`RemainAfterExit=yes` + `Before=ebpdns.service`；**2.4.9 起 unit 不含 `ExecStop`**，地址删除只由 uninstall 显式授权）⇒ **重启后地址仍在**。模板的
`listen.udp6/tcp6="[::]:53"` 已经在 `[::]:53` 上监听，**无需改配置**；接口上已有**外部** ULA
（不是本安装器写的）时只打印复用信息，**不接管**、不写记录、不建 unit；`EBP_ULA_FORCE=1`
**也不会**接管外部 ULA —— 需先手工移除该地址，或用 `EBP_ULA_IFACE=<其它接口>` 指定新接口。
**2.5.0 起默认升级（`fresh=0`、无 `EBP_ULA_FORCE`）也会校准已部署的 ULA unit**：本安装器
产物的旧 unit（含 `ExecStop`）会被自动重写为无 `ExecStop` 模板，地址/记录保留并 WARN；
非本安装器 unit 保留不动。同址不同 plen 视为同一地址（安装/auto 用内核文本更新记录/unit，
卸载在 unit+记录一致授权下显式删除）。
缺少 `/proc/self/fd` 与 `/dev/fd` 时 ULA 管理整体 fail-closed（不加/不删地址、不写/不删记录、
不建/不删 unit），且**只 WARN 一次**（2.5.0 收口）。

| 环境变量 | 语义 |
|---|---|
| `EBP_ULA=auto`（默认）/ `off` | `off` 完全关闭自动 ULA（不加地址、不建 unit） |
| `EBP_ULA_IFACE=<iface>` | 指定接口（默认取默认路由接口：先 v4 再 v6） |
| `EBP_ULA_SYSTEMD=0` | 只加运行期地址，不写 systemd unit（测试/容器） |
| `EBP_ULA_FORCE=1` | 仅用于"无记录/无 unit/外部地址"场景的重新生成（升级期**不需要**它来移除旧 `ExecStop`：默认升级会自动重写；外部地址仍不接管） |

`install.sh uninstall` 只在 **managed unit + root-only 记录一致**时删除记录里的地址（记录须
root:root 0600 且位于 root:root 0700 目录；unit 须首行 `# Managed by ebpdns install.sh`、
root 属主、单链接、地址+接口与记录一致）；不一致/不可信 ⇒ **保留地址**并打印手工
`ip -6 addr del` 指引。**2.4.9 起 unit 清理永不 `systemctl stop`**：保留路径只 `disable` +
删 unit + `daemon-reload`（已部署的旧 unit 即使仍带 `ExecStop` 也不会被触发）；
正常受管路径先显式 `ip -6 addr del`，再 disable/删除 unit。**保留路径的地址只在本次开机内
有效**：unit 文件已删除，重启后不再自动恢复；如需持久化，请保留 unit 或手工写入
`/etc/network/interfaces`，或重装时用 `EBP_ULA_FORCE=1` 重新生成（2.5.0/P3-11）。
旧 `/etc/ebpdns/ula.addr`
**不再被读取**（2.4.8 起；只做存在性提示、原文件保留），因此服务账号即使伪造该文件也无法
影响迁移或地址删除。空/首行空的可信记录在安装/升级期视为损坏态并重建，卸载期保留；
多行/尾随垃圾记录同口径（2.5.0/P3-03）。

**退出码**：`0` 成功（含账号降级、无 systemd、旧实例先停后启、`--keep-running` 跳过重启）；
`1` 前置失败（非 root / 缺 `bin/ebpdns` / 用法错误 / 端口被别的进程占用 / 旧实例停不掉 /
GLIBC 不满足 / 系统命令失败）；`2` 布局预检失败或 strict 配置检查失败；
`3` `--migrate-config` 未落盘（无 `state_dir` 且未给 `--state-dir`）；
`4` 配置已写回但提交点未重锚（最常见：服务在运行、持有 `state/.lock`）。

---

## 3. 配置要点

### 3.1 键数是动态的

| 口径 | 数量 | 说明 |
|---|---:|---|
| 随包模板 `packaging/etc/ebpdns/config.json` | 81 | 与 `default_config()` 逐键一致；含 `rules` 镜像键 |
| 运行期 `migrate_cfg()` 注入 | 2 | `rule_local_file` / `rule_sub_file`（按 `config.json` 同目录推导，**只读**） |
| `GET /api/config` | **83** | 模板 81 + 运行期 2；`rules` 恒为数组 |
| 磁盘 `config.json` | 通常 82 | v2→v3 迁移把 `rules` 从文件删除（真源在 `state/rules.json`），运行期再补回内存 |
| 可写键 | 73 | `CFG_WRITABLE` 的非别名额（= 83 − 10 只读；另有 5 个受支持别名，见下且**不计入**键集） |
| 只读键 | 10 | `config_version` / `listen` / `api` / `web_root` / `rule_local_file` / `rule_sub_file` / `cache_file` / `dns_port` / `state_dir` / `state_persist` |

`/api/config.rules` 是**镜像键**：真源是 `state/rules.json`，读取时派生，写入时整体替换（逐条校验，非法即 400 且零副作用）。

**受支持别名（可写、不回显）**：`cb_fails`（= `circuit_fails`）、`cb_open_s`（= `circuit_open_s`）、
`warmup_enabled` / `warmup_queries` / `warmup_timeout_ms`（= `warmup.*` 的扁平形式）。

**未知顶层键（通用规则）**：历史版本移除的键与拼写错误的键一样，启动/`check-config` 只 WARN
并忽略，**不逐一点名、不改写配置文件**；`config_version` 保持 4。

### 3.2 归属速查

| 键 | 归属 | 语义 |
|---|---|---|
| `rules` | 可写 | 规则镜像数组；恒为数组，真源派生 |
| `rule_local_file` | 只读 | 本地规则文件路径，由服务端推导；开放写入等于允许任意路径读写 |
| `rule_sub_file` | 只读 | 订阅规则文件路径，同上 |
| `listen` / `api` / `web_root` | 只读 | 监听/控制台/静态资源段；改后需重启 |
| `cache_file` / `state_dir` | 只读 | 路径类；改后需重启，并同步 systemd `ReadWritePaths=` |
| `dns_port` | 只读 | 旧键，等价 `listen.*`，需要重建 socket |
| `state_persist` | 只读 | 进程级启动参数；进程内改不生效 |

完整 **83 键**表（API 口径 = 81 个随包模板键 + `rule_local_file` / `rule_sub_file` 两个运行期注入的只读路径键）见 [`docs/INTERFACE.md`](docs/INTERFACE.md) §4.1。

> **直接编辑 `config.json` 后重启的安全姿势（2.2.0 终审实测）**：已存在 `state/commit.json`
> 的实例会把"与提交点不一致的 config part"判为**撕裂**，启动时可能**回滚到上一代**
> （2026-11-17 生产实测：直接改文件后重启被回滚，值变回旧值）。正确做法二选一：
> ① 用 `PUT /api/config`（推荐，提交点与磁盘一起更新）；② 停服后编辑文件，先运行
> `ebpdns migrate-config --config /etc/ebpdns/config.json`（把外部改写**重锚**到当前提交点），
> 再 `systemctl start`。只读段（`listen` / `api` / `cache_file` / `state_dir` / `web_root` /
> `config_version` / `state_persist`）只能走 ②。

### 3.3 配置键全表（机器门禁解析）

> 本表由 `crates/ebpdns-cache/tests/doc_consistency_tests.rs::readme_config_table_defaults_match_packaging_template`
> 逐行解析（默认值 == 随包模板）；下方两张可达性表由 `crates/ebpdns-resolver/tests/a15_key_coverage.rs::readme_key_tables_match_code`
> 解析。改默认值/归属必须同步本表，否则 `cargo test` 直接红。

**配置键全表（含历史键的最终口径；`check-config` 覆盖的键见「`ebpdns check-config`」一节）**：

| 键 | 类型 | 默认 | 口径 / 生效方式 |
|---|---|---|---|
| `cache_size` | 整数 | `131072` | 缓存条目上限（≥16）。**热切换不清空**：仅容量变化走增量 resize（增长一条不丢、收缩按当前策略淘汰）。 |
| `cache_policy` | 枚举 | `s3fifo` | **唯一合法值 `s3fifo`**（S3-FIFO，SOSP'23：S/M/G 三 FIFO + 2-bit 频率 + 8 分片 + 每分片 TTL 堆；抗扫描且小容量更省 miss）。**2.2.0 起 `lru` / `tinylfu` / `partitioned` 全部移除**：`check-config` rc=2、启动 exit 2、`PUT /api/config` 400，并提示 `ebpdns migrate-config`（它会把该键就地改写为 `s3fifo`）。 |
| `cache_bytes` | 整数（字节） | `268435456` | **2.1.49-p3**：字节预算（0 = 关闭；仅 `s3fifo` 生效）。超预算时按条目估算大小淘汰，防大 TXT/长 CNAME 链打爆内存。 |
| `max_entry_bytes` | 整数（字节） | `65536` | **2.1.49-p3**：单条大小上限（0 = 关闭；仅 `s3fifo` 生效）。超限条目不缓存（计入 `cache.summary.rejected_large`）。 |
| `cache_save_interval` | 整数（秒） | `60` | 周期落盘间隔（`0` = 只在优雅退出时落盘）。见 README「出厂默认的已知取舍」与 `docs/PACKAGING.md` §1c 的落盘边界。 |
| `ttl` / `ttl_min` / `ttl_max` | 整数（秒） | `600` / `5` / `600` | 答案 TTL 与钳制区间（2.1.50 起 300 → 600：上游 TTL 常为 300-600，旧的 300 会白丢一半新鲜度）。 |
| `neg_ttl_max` | 整数（秒） | `300` | 负缓存 TTL 硬上限（`0` = 关闭上限；2.2.0 A/B 后 120 → 300，与 2.1.50 推荐一致：120 档 qps −1.8%、命中 −0.6pp）。 |
| `serve_stale` / `stale_ttl` | 布尔 / 整数 | `true` / `3600` | RFC 8767 serve-stale（**负缓存不走 serve-stale**；2.1.50 起兜底窗口 7 天 → 1 小时）。 |
| `cache_persist` / `persist_ttl` | 布尔 / 整数 | `true` / `864000` | 缓存落盘与持久化窗口（出厂默认 864000 = 本地保存 10 天）；写盘为崩溃安全的四步写（`write→fsync(file)→rename→fsync(dir)`）。**`persist_ttl=0` = 严格遵守文件里的绝对到期时间**（停机时长计入 TTL，已过期丢弃）；`>0`（出厂 864000）是**显式 opt-in** 的"统一恢复 TTL"，但装配层会收敛为 `min(persist_ttl, max(ttl, ttl_max))`，避免复活条目 10 天不刷新（见 `docs/CONFIG-RECOMMENDED.md`）。 |
| `prefetch` | 布尔 | `true` | 命中后异步预取（固定只用 1 个上游）。 |
| `speed_test` / `ip_speed_check` | 布尔 | `true` | 候选 IP 测速择优（EWMA + 加权随机）。 |
| `ip_speed_probe` | 字符串 | `both` | `udp53` / `tcp443` / `both`（`both` = 两种都探，取更优者）。 |
| `fallback` | 布尔 | `true` | `true` = 首选 N 个并发、失败后依次尝试后备上游；`false` = **只**并发首选的那 N 个，全失败即 SERVFAIL（不启用后备上游）。 |
| `max_parallel_upstreams` | 整数 | `4` | 并发上游数**上限** N（按延迟取最快 N 个；自适应并发先发 1 个，超 `hedge_after_ms` 未回再补齐到 N）。2.2.0 A/B：3 档 qps −1.6%。 |
| **`upstream_max_inflight`** | 整数 | `32` | 单上游在途闸门（见上表与「高并发与排队治理」）。 |
| `timeout_ms` | 整数（ms） | `1500` | 单次上游查询超时（也是**自适应超时的上限**：`adaptive_timeout_max_ms` 后端无此键，恒取本值）。 |
| `nxdomain_quorum` | 整数 | `2` | 负结论表决所需有效票数（`negative_single_vote_accepted` 计数用于量化单票暴露面）。**2.2.5（P2-A2）**：所有有效票都是负票、票源数 ≥ q 但 NXDOMAIN/NODATA 种类分歧（任一种都未单独达标）时，按可得票数**降级为 NODATA**（不登记 RFC 8020，计 `negative_mixed_degraded`）；票源 < q 时仍 fail-closed SERVFAIL。仅 2 个上游且对端 NX/NODATA 不一致时不再永久 SERVFAIL。 |
| `udp_workers` | 整数 | `0` | 每地址 UDP socket / 收包循环数（`0`=自动、`1`=旧行为）。**重启级**键（`rebind` 不改既有地址的 worker 数）。 |
| `single_flight` | 布尔 | `true` | 同 `CacheKey` 并发 miss 合并为一次上游扇出（`false` 逐位退回旧行为）。 |
| `warmup.enabled` / `warmup.queries` / `warmup.timeout_ms` | 布尔 / 整数 / 整数 | `true` / `2` / `3000` | 上游连接池预热（扁平别名 `warmup_enabled` / `warmup_queries` / `warmup_timeout_ms`）。 |
| `config_version` | 整数 | `4` | 配置 schema 版本（迁移由 `migrate-cfg` 维护）。**2.3.1 起为 4**：`v3→v4` 补 `api.trusted_proxies=[]` 子键并把旧 `host:port` 归一为 `host`+`port`；**2.3.3 起这两项与版本解耦**（每次启动幂等检测，v4 残留形态同样修好）。`v2→v3`（2.1.22 起）把规则唯一真源移到 `state/rules.json` 并删除 `config.json.rules` 镜像键。 |
| `state_dir` | 字符串 | `/var/lib/ebpdns/state` | **2.1.22 新增**：统一持久化事务的 `state/` 目录（`commit.json` + `history/` + 规则真源 `rules.json`）。路径类**只读**键；自定义路径需同步改 systemd unit 的 `ReadWritePaths=`（默认值已覆盖 `/var/lib/ebpdns`）。 |
| `state_persist` | 布尔 | `true` | **2.1.22 新增**：统一持久化事务开关（`config` / `rules` / `subscriptions` 同一提交点）。进程级启动参数 ⇒ 改了要重启；置 `false` 逐位退回 2.1.21 的各写者原子写。现场见 `/api/status.state_persist`。 |
| `tls_min_version` | 枚举 | `1.2` | **2.2.0 新增**：出站加密上游（DoH / DoH3）的 TLS 版本下限，只接受 `1.2` / `1.3`。DoH3（QUIC）**恒 1.3**（配 `1.2` 时自动按 1.3 处理）。 |
| `tls_ca_file` | 字符串（路径） | `""` | **2.2.0 新增**：自定义 CA（PEM，可含多张证书；空 = 只用系统根）。**fail-closed**：不可读 / 不是 PEM / 不含 `CERTIFICATE` ⇒ `check-config` rc=2、启动 exit 2、`PUT /api/config` 400。 |
| `tls_use_system_roots` | 布尔 | `true` | **2.2.0 新增**：是否加载系统 CA bundle（可与 `tls_ca_file` **并存**）。置 `false` 时必须给出 `tls_ca_file`，否则没有任何信任根（拒绝启动）。**证书链 + 主机名/SAN + 有效期始终严格校验，没有"跳过校验"开关**。 |
| `rule_local_file` | 路径 | `<config.json 同目录>/rules_local.json` | **只读（运行期注入）**：`migrate_cfg()` 按配置同目录推导，**不在**随包模板/`default_config()` 里；开放写入等于允许任意路径读写 ⇒ 归 `CFG_READONLY`。要改请编辑配置文件后先 `migrate-config` 重锚再重启（见 §3.2 注）。 |
| `rule_sub_file` | 路径 | `<config.json 同目录>/rules_sub.json` | **只读（运行期注入）**：订阅明细真源路径，同 `rule_local_file` 归 `CFG_READONLY`；`state_persist.parts` 含它。 |
| `rules` | 数组 | `[]` | **可写（镜像键）**：2.1.22 / schema v3 起不落盘（规则真源 = `state/rules.json`），但 `default_config()` 仍有该键 ⇒ `GET /api/config` 回显；`/api/config.rules` 恒为数组。**2.1.31 核准：它正是 `/api/config` 比落盘 `config.json` 多的那 1 个键。** |

#### 配置键可达性分类（**2.1.21 / DEF-220-02 / A-15：双向机器门禁**）

> 判据：`CFG_WRITABLE`（后端可写白名单）里的每个键，必须**要么**在控制台有写路径，
> **要么**出现在下面的「仅 API / 配置文件可改」表里。两侧由
> `crates/ebpdns-resolver/tests/a15_key_coverage.rs` **双向**断言，
> 改一边不改另一边即红（表格本身也被解析，因此"文档漂移"同样会红）。

#### 界面可改（有控件）

| 键 | 控件 | 取值区间（后端 `CONFIG_RANGES`） |
|---|---|---|
| `cache_size` | 数字 | 16 – 4194304 |
| `cache_save_interval` | 数字（**2.1.21 新增控件**） | 0 – 86400 |
| `ttl` / `ttl_min` / `ttl_max` | 数字 | 0 – 604800 |
| `neg_ttl_max` | 数字（**2.1.21 新增控件**） | 0 – 86400 |
| `stale_ttl` / `persist_ttl` | 数字 | 0 – 604800 / 0 – 31536000 |
| `prefetch_trigger` | 数字（**2.1.21 新增控件**） | 0 – 604800 |
| `prefetch_target` | 数字（**2.1.21 新增控件**） | 0 – 604800 |
| `prefetch_interval` | 数字（**2.1.21 新增控件**） | 1 – 86400 |
| `prefetch_max` | 数字（**2.1.21 新增控件**；**2.1.49-p2 起**每轮补扫预算 = `max(prefetch_max/4, 64)`，与命中待办队列解耦） | 1 – 1000000 |
| `speed_interval_ms` / `speed_timeout_ms` / `ip_speed_cache_ttl` | 数字 | 100 – 600000 / 1 – 60000 / 0 – 86400 |
| `max_parallel_upstreams` / `upstream_max_inflight` | 数字 | 1 – 64 / 0 – 4096 |
| `timeout_ms` | 数字 | 1 – 60000 |
| `nxdomain_quorum` | 数字（**2.1.21 新增控件**） | 1 – 64 |
| `udp_workers` | 数字 | 0 – 64 |
| `rfc8020_max_labels` | 数字 | 1 – 127 |
| `warmup_queries` / `warmup_timeout_ms` | 数字 | 1 – 8 / 1 – 60000 |
| `edns_udp_size` | 数字 | 512 – 65535 |
| `edns_client_max_size` | 数字（**2.1.21 新增控件**） | 512 – 65535 |
| `health_check_interval` | 数字 | 0 – 86400 |
| `health_probe_timeout_ms` | 数字 | 1 – 60000 |
| `rule_sub_interval` | 数字 | 0 – 604800 |
| `circuit_fails` | 数字 | 1 – 1000 |
| `probe_timeout_ms` | 数字（**2.1.21 新增控件**） | 0 – 60000 |
| `hedge_after_ms` | 数字（**2.1.21 新增控件**） | 1 – 60000 |
| `adaptive_timeout_min_ms` | 数字（**2.1.21 新增控件**） | 1 – 60000 |
| `adaptive_timeout_k` | 数字（**2.1.21 新增控件**，浮点键 0.1–1000，默认 8.0） | — |
| `circuit_open_s` | 数字（浮点键，前端自带区间 1–86400） | — |
| `circuit_open_max_s` | 数字（**2.1.21 新增控件**，浮点键 1–604800） | — |
| `rating_sr_floor` / `hedge_slowest_factor` | 数字（浮点键） | — |
| `log_level` / `log_format` / `ip_speed_probe` / `bootstrap_dns` / `health_probe_domain` | 枚举 / 文本 | — |
| `prefetch` / `serve_stale` / `cache_persist` / `speed_test` / `fallback` / `ipv4_first` / `ipv6` / `prefer_ipv4` / `padding` / `rebind_protection` / `edns` / `dnssec_0x20` / `ip_speed_check` / `single_flight` / `rfc8020_infer` / `warmup` | 开关 / 对象 | — |
| `upstreams` / `rules` / `rule_subscriptions` | 列表编辑器 | — |

#### 仅 API / 配置文件可改

> 这些键在 `CFG_WRITABLE` 内（可直接 `PUT /api/config`，或编辑
> `/etc/ebpdns/config.json` 后重启），但控制台**没有控件** —— 原因是它们
> **没有可 clamp 的数值区间**（枚举 / 字符串 / 布尔 / 对象 / 数组），或语义上
> 属于"部署形态"而非"运行调参"。**2.1.21 起没有任何"有区间却无控件"的键**
> （那正是 DEF-220-02 的缺陷形态）。

| 键 | 类型 | 默认 | 为什么不做控件 |
|---|---|---|---|
| `cache_bytes` / `max_entry_bytes` | 整数（字节） | `268435456` / `65536` | **2.1.49-p3（S3-FIFO）**：字节预算 / 单条上限（0 = 关闭）。数值有区间但**控制台暂无控件**（先走 API / 配置文件）；超限条目拒绝缓存，预算超限按条目大小淘汰 |
| `negative_pct` | 整数（%） | `20` | **2.1.49-p5**：负缓存配额（0 = 不限制）。控制台暂无控件；超配额时优先淘汰 NXDOMAIN/NODATA 条目，避免负缓存挤空正缓存 |
| `cache_policy` | 枚举 | `s3fifo` | **2.2.0 起控制台不再提供控件**：服务端固定为 S3-FIFO（唯一合法值），只读展示在配置页「只读 / 服务端管理项」；`PUT /api/config` 仍只接受 `s3fifo`，其它值 400（旧配置由 `migrate-config` 归一）。 |
| `edns_client_subnet` | 字符串 | `""` | ECS 地址（`1.2.3.0/24`）；空 = 不外发 |
| `dnssec_cache_variants` | 布尔 | `true` | **阶段 3-14**：DNSSEC（EDNS `DO`）是否参与缓存键。`true` = 带 DO 的查询与不带 DO 的查询是**两条独立条目**（上游对 DNSSEC 感知的查询可能返回 `RRSIG`，共用条目会把 DNSSEC 记录串给普通客户端）；`false` = 退回旧行为（两者共用一条）。键编码：旧键 `[domain, qtype]`，DO 键追加 `"DO"` 元素，旧缓存文件照旧恢复为 `dnssec=false` |
| `ecs_cache_variants` | 布尔 | `false` | **阶段 3-14**：ECS 是否参与缓存键。**当前 ECS 不外发**：`edns_client_subnet` 只落配置，上游查询恒不带 ECS option（见 `crates/ebpdns-resolver/src/production.rs::spawn_one` 的 `build_query(..., ecs=None, ...)`）⇒ 置 `true` 只打一条 **WARN**（"ECS 未外发，键不按 ECS 分裂"），**不**按客户端子网分裂缓存（避免无意义碎片）。将来若真的外发 ECS，必须同时实现按规范化 subnet 的键变体 |
| `nat64_prefixes` | 字符串数组 | `["64:ff9b::/96"]` | **2.3.0 新增 / 2.3.1（P3-03）扩展 / 2.3.2（P3-04）收紧**：NAT64 前缀列表（RFC 6052 的 `/32 /40 /48 /56 /64 /96`，主机位必须为 0，**最多 16 条**自定义项）。`64:ff9b::/96`（WKP）**始终生效且不占名额**；`GET /api/config` 返回**完整生效集合**（WKP 在前 + 自定义项），原样 PUT 回去幂等。连接层按前缀提取内嵌 IPv4 后复用 v4 判据（公网放行 / 私网拒绝），关闭"自定义 NAT64 前缀绕过 SSRF"的残余。**2.3.2 起拒绝重叠前缀**（含与 WKP 重叠；同前缀重复仍幂等去重），`Nat64Table::find` 取最长前缀匹配。非法项（长度不在六种之内 / 主机位非零 / 重叠 / 超 16 条）⇒ `check-config` rc=2 / 启动 exit 2 / `PUT /api/config` 400。控制台无控件（数组），走 API / 配置文件 |
| `cb_fails` / `cb_open_s` | 整数 / 浮点 | `3` / `30` | `circuit_fails` / `circuit_open_s` 的**受支持历史别名**（v1.9.162 控制台用的是 `cb_*`）。控制台控件只挂在**权威名**上 ⇒ 这两个别名只能走 API / 配置文件（`validate_write` 对两套名字都校验）。**2.1.21 第 2 轮（DEF-221-07）**：它们此前被错列在「界面可改」表里，而门禁只查"控件 ⊆ 表"单向 ⇒ 漏过；现在门禁双向，本表才改对。 |
| `warmup_enabled` | 布尔 | `true` | `warmup.enabled` 的**扁平别名**（`apply_cfg` 真的读）。控制台控件挂在对象键 `warmup` 上 ⇒ 扁平别名只能走 API / 配置文件。 |
| `adaptive_parallel` | 布尔 | `true` | 自适应并发总开关（细调旋钮 `hedge_after_ms` 已有控件） |
| `adaptive_timeout` | 布尔 | `true` | 自适应超时总开关（细调旋钮 `adaptive_timeout_min_ms` 已有控件） |
| `dns_port` | 整数 | — | **只读**（旧键，等价 `listen`，改需重建 socket） |
| `config_version` | 整数 | `4` | **只读**（`migrate-cfg` 管理） |
| `state_dir` | 路径 | `/var/lib/ebpdns/state` | **只读（2.1.22 新增）**：统一持久化事务的 `state/` 目录（`commit.json` + `history/` + 规则真源 `rules.json`）。路径类键不开放写入；**自定义路径还要同步改 systemd unit 的 `ReadWritePaths=`**（默认值已覆盖 `/var/lib/ebpdns`，见 `packaging/systemd/ebpdns.service`）。 |
| `state_persist` | 布尔 | `true` | **只读（2.1.22 新增）**：统一持久化事务开关。进程级启动参数（`AppState` 的 store 句柄在启动时装配）⇒ 改了要重启；置 `false` 逐位退回 2.1.21 的"各写者各自原子写"。现场见 `/api/status.state_persist`。 |
| `listen` / `api` / `web_root` / `cache_file` / `rule_local_file` / `rule_sub_file` | 段 / 路径 | — | **只读**（只读段或服务端推导路径，见 `CFG_READONLY`） |
> **上表的默认值口径（2.1.19 起）**：一律以**根 `Cargo.toml` 所在源码树的
> `crates/ebpdns/src/main.rs::default_config()` 与 `packaging/etc/ebpdns/config.json`
> 为准**（两者逐键一致，有门禁）。2.1.18 及以前本表曾有 9 处过期值，已逐项对齐
> 实际出厂默认；2.2.0 起不再保留任何"旧策略可选"的表述。


---

## 4. 支持的类型（qtype 三分派）

判定单一来源 = `ebpdns_proto::constants`：`SUPPORTED_QTYPES`（受理）/ `qtype_must_reject`（拒绝）/
`qtype_passthrough`（其余透传）。数据面对每个查询走且只走一支。

### 4.1 受理并缓存（20 型）

`A NS CNAME SOA PTR MX TXT AAAA SRV`、`NAPTR`、`DS`、`SSHFP`、`DNSKEY`、`TLSA`、`CDS`、`CDNSKEY`、
`SVCB`、`HTTPS`、`URI`、`CAA`。这些类型会被真正解析、重新编码并写入缓存（非法 RDATA 丢弃该 RR，fail-closed）。

### 4.2 透传、不缓存（其余合法类型）

既不在受理名单、也不在拒绝名单的类型（含实验/私有类型、`MAILA(254)`/`MAILB(253)` 这类元查询）：

- 按请求原始 `u16` 组包发上游，响应只改 12 字节头 + 回显客户端 question 原始字节；
  **不解析、不重编码 RDATA、不读缓存、不写缓存、不做负缓存、不 serve-stale**；
- 规则仍**先判决**（未知类型不得绕过 block/allow/group/forceIp）；
- 计数：成功 = `miss` + `upstream_queries` + `passthrough_qtype_total`（不计 `error`）；
  失败另加 `error` + `servfail_total`（归因 `upstream_timeout` 等）。

### 4.3 一律拒绝（`NOTIMP`，12 类）

`TYPE0`、`NULL(10)`、`OPT(41)`、`RRSIG(46)`、`NSEC(47)`、`NSEC3(50)`、`NSEC3PARAM(51)`、
`TKEY(249)`、`TSIG(250)`、`IXFR(251)`、`AXFR(252)`、`ANY(255)`。
`opcode≠0` 与非 `IN` class 同样回 `NOTIMP`；所有拒绝路径**绝不**把查询降级成 A。

---

## 5. 缓存策略与持久化 v2

### 5.1 内存

- `cache_policy`：**只有 `s3fifo`**（2.2.0 起 `lru` / `tinylfu` / `partitioned` 全部移除；旧值被拒绝并提示 `ebpdns migrate-config`）；
- S3-FIFO：小队列 10%（新对象）→ 主队列 90%（复用对象），被淘汰键进 ghost；命中只递增 2-bit 频率；
  另支持 `cache_bytes`（字节预算）与 `max_entry_bytes`（单条上限），淘汰时**优先回收已过期条目**；
- 兼容字段：`restore_drops.window_unpersisted` 保留但恒 0（tinylfu 时代口径，策略已移除）；
- `hot_replicas` 是**内部只读热点副本**（命中加速层，best-effort、容量 = 缓存容量/64 且钳制
  到 [64,4096]），**不是**可配置的 "hot top-K" 缓存策略；没有对应配置键，也不参与淘汰决策。
- `cache_size` 出厂 **131072** 条；`counters.cache_direct` 是 `counters.hit` 的兼容投影（同源恒等，不单独门禁）。

### 5.2 落盘文件（都在 `cache_file` 同目录）

| 文件 | 作用 |
|---|---|
| `<cache_file>` | v2 **manifest**（原子指针）：快照名/字节数/CRC、WAL 段列表、durable seq、flags |
| `<base>.snap.<seq>` | 二进制快照：`EBPCSNP2` 头（64 B）+ 记录级 CRC32C + `EBPCEOF2` 尾（40 B） |
| `<base>.wal.<base_seq>` | WAL 段：`EBPCWAL2` 头（32 B）+ `PUT/EVICT/CLEAR/COMMIT` 记录（9 B 记录头 + CRC32C） |
| `<base>.v1.bak` | v1 迁移时保留的原 JSON，**永不自动删除**（回滚点） |
| `<base>.corrupt.<unix_ms>` | manifest/快照损坏时的现场保留 |
| `<base>.lock` | `flock(LOCK_EX\|LOCK_NB)` 单写者锁（第二实例只读） |

### 5.3 语义与判据

- **丢失窗口**：WAL 每 `WAL_FSYNC_MS=1000` 一次 `fdatasync` ⇒ 非优雅退出最多丢 ≤ 1 s；
  `cache_save_interval=0` 保持旧语义：不写 WAL，只在优雅退出时写全量二进制快照。
- **WAL 总序**：`seq` 分配与事件入队在同一临界区；恢复按 `seq` **有序合并/去重**，
  `seq` 回退不再判损坏 ⇒ 不再静默丢条目。
- **退出终态**：优雅退出先 drain 尾批 → 写终态快照并 fsync → 最后写 manifest（`FLAG_CLEAN_SHUTDOWN`）；
  快照失败则保留旧 manifest + 全量 WAL（可恢复，不静默）。
- **`persist_ttl` 三段**：`0` = 严格绝对到期（停机时长计入 TTL）；有限 `>0` = `now + pt` 统一复活；
  大有限值 = 事实上的"无限"。`now+pt` 溢出时 `expires_at` 饱和为 `i64::MAX` 毫秒（不是 `null`）。
- **`snapshot_age_s` 与 TTL**：快照按时间重写，节拍 = `min(1800 s, TTL/2)`（`TTL = max(ttl, ttl_max)`，
  下限 5 s）；`/api/status.cache.persist.snapshot_age_s` 是当前快照年龄。经验判据：`snapshot_age_s ≤ TTL/2`
  时重启后 5 s 内命中率与重启前基本一致（实测差 ≤ 5 pp）；长期接近/超过 TTL ⇒ 快照节拍未生效。
- **崩溃安全原语**：`tmp → fsync(file) → rename → fsync(dir)` 四步，任何一步失败都不 rename；
  2.1.36 起全树只有一份实现（`crates/ebpdns-fs`），各调用点仅声明 tmp 命名与清理策略。

### 5.4 回滚

```bash
# ① 数据回滚（保留 warm cache）
systemctl stop ebpdns
cd /var/lib/ebpdns
cp -p ebpdns-cache.json.v1.bak ebpdns-cache.json
rm -f ebpdns-cache.json.snap.* ebpdns-cache.json.wal.* ebpdns-cache.json.manifest.tmp
systemctl start ebpdns

# ② 紧急回滚（同一个二进制强制走 v1 读写路径）
systemctl stop ebpdns
EBPDNS_CACHE_FORMAT=v1 systemctl start ebpdns
```

`EBPDNS_CACHE_FORMAT=v1` 读不出 v2 manifest 时起动**空缓存**（不报错、不崩）；要保留 warm cache 必须先恢复 `.v1.bak`。

---

## 6. 可观测性

### 6.1 端点

| 端点 | 用途 |
|---|---|
| `GET /api/health` | 存活（免鉴权），`{status,running,uptime_s}` |
| `GET /api/status` | 36 键主状态 + `counters`（43 键）+ `cache`（27 键）+ `cache.persist`（15 键）+ `state_persist`（18 键；含 `missing_parts`） |
| `GET /api/config` | 83 键配置（token 脱敏） |
| `GET /api/rules` | 6 键三本账（`total` / `total_local` / `total_subscription` / `total_all`） |
| `GET /api/pipeline` | 7 字段流水线 |
| `GET /api/cache/stats` | **35 键**（S3-FIFO 唯一策略；含 `evict_expired/capacity/negative`、**`evict_bytes`（真实字节）**、`removed_delete*/removed_clear*`、`ghost_hits`、`policy_keys`、`shard_*`、`rrset_*`、`persist`）+ `policy_doc`（1 键：`lru_shards`，历史诊断名） |
| `GET /metrics` | Prometheus 文本（**68 family** 热态 / 66 冷态，两个上游延迟 family 懒加载） |
| `GET /api/logs` | 事件环增量（`since` / `limit`） |
| `GET /api/upstreams` / `GET /api/snapshot` | 上游明细 / 遥测快照（缓存条目只回前 500 条） |

完整字段字典与写端点见 [`docs/INTERFACE.md`](docs/INTERFACE.md)。

### 6.2 指标分组（68 family）

- **查询/缓存**：`queries_total`、`cache_hits_total`、`cache_misses_total`、`cache_entries`、`cache_capacity`、
  `cache_direct_total`、`cache_negative_hits_total`、`negative_cache_hits_total`、`negcache_hit_ratio`、
  `negative_single_vote_accepted_total`、`cache_skipped_private_total`、
  `policy_filtered_total`；
- **错误/SERVFAIL**：`errors_total`、`servfail_total`、`servfail_reasons_total`、`no_response_total`、`udp_dropped_total`；
- **上游**：`upstream_dispatch_total`、`upstream_wire_requests_total`、`upstream_requests_total`、
  `upstream_requests_total_by_id`、`upstream_early_return_total`、`upstream_hedge_total`、
  `upstream_success_rate`、`upstream_dns_success_rate`、`upstream_latency_ms`、`upstream_latency_ms_quantile`、
  `upstream_inflight_limit`、`upstream_inflight_acquired_total`、`upstream_inflight_queued_total`、
  `upstream_inflight_rejected_total`、`upstream_inflight_queued_gave_up_total`；
- **规则/RFC8020**：`rule_hits_total`、`rfc8020_hits_total`、`rfc8020_registrations_total`；
- **DoH h2**（前缀 `ebpdns_`，14 个）：`doh_h2_conns_open`、`doh_h2_streams_active`、`doh_h2_streams_total`、
  `doh_h2_goaway_total`、`doh_h2_goaway_{peer,io,protocol}_total`、`doh_h2_goaway_local_idle_total`、
  `doh_h2_goaway_idle_total`、`doh_h2_goaway_inflight_total`、`doh_h2_conns_closed_total`、
  `doh_h2_conns_idle_reclaimed_total`、`doh_h2_conn_life_ms_avg`、`doh_h2_fallback_h1_total`；
- **进程**：`process_{resident_memory_bytes,virtual_memory_bytes,threads,open_fds}`、`state_missing_parts`；
- **运行时**：`uptime_seconds`、`bytes_in_total`、`bytes_out_total`、`control_queries_total`、`control_hits_total`、
  `passthrough_qtype_total`、`client_rcode_total`、`prefetch_all_open`、`prefetch_degraded_total`、
  `stale_served_total`、`query_latency_ms`。

### 6.3 硬等式（同代快照）

- `total == Σ client_rcode`；`hit_rate == hit / (hit + miss)`（2.1.40 起分母不含本地策略应答）；
- `total == hit + miss + policy_filtered_total + rule`（`rule` = 本地规则直答数）
  （**2.1.42 澄清**：`rule_hits` 是正交维度，block/forceIp 已改计 `rule`、**不再**落 `miss`；
  仍不得把 `sum(rule_hits)` 再加进等式 —— 它含 allow/group 等**仍会发上游**的命中）；
- `client_rcode["2"] == servfail_total == Σ servfail_reasons`；
- `cache_direct == hit`（用户态缓存直答）；
- `avg_latency_ms == query_latency_ms_sum / _count`（同一窗口、同一抓取时刻；窗口 400 条，不是生命周期均值）。

**事件与历史**：事件环 500 条；真实流量的 `hit`/`miss` 事件按 **10%** 采样入环（`seq` 仍连续推进），
计数器与 TopN **全量**统计；`sys` 事件全量入环；遥测历史环 120 点（`/api/snapshot.history` 回尾部 60 点）。

---

## 7. 运维

### 7.1 升级

1. 备份 `/etc/ebpdns/config.json`、`/var/lib/ebpdns/state/`、缓存文件与其 `.snap.*` / `.wal.*` / `.v1.bak`；
2. 解包新 prod 包，`sudo ./install.sh start`（检测到旧实例会先停后启；不想中断用 `--keep-running`）；
3. 确认 `/api/status.version`、`--version`、systemd `Description`、包目录名四处一致。

> **2.3.2 升级迁移（内网/私网上游）**：2.2.9 在启动/热重载时会把「缺 `allow_private_ip` 键 +
> 私网」的上游在**内存**补成 `true`，并可能被订阅刷新写盘。2.3.0 起改为**只读内存 overlay**
> （`host + port` 为稳定键，**不进入可持久化 cfg**）：
> * 显式 `allow_private_ip=false` **被尊重**（连接层拒绝该上游，只 WARN，不改 true、不写盘）；
> * 私网**字面量**与**本地名**（无点单标签 / `.local` / `.lan` / `.internal` / `.home.arpa`）
>   解析到私网走同一内存 overlay；普通**公网 FQDN** 解析到私网 **只 WARN、不 overlay**
>   （2.3.2 收紧 DNS rebinding 授权窗口）；每次启动保留 WARN 与 `compat_private_upstreams` 计数；
> * 需要自动兼容的公网域内网上游请显式写 `"allow_private_ip": true`；不确定时写
>   `"allow_private_ip": false` 关闭自动兼容，或改用固定内网地址；
> * 磁盘上已被 2.2.9 写成 `true` 的条目**保持 true**（不会自动回退）；要恢复拒绝请显式改回
>   `false` 后重启（并用 `migrate-config` 重锚提交点，见 §3.2）。
> 确认内网上游请显式补 `"allow_private_ip": true` 以消除启动 WARN；主机名解析失败启动只 WARN，
> 写路径默认仍 fail-closed 400（可用每上游 `allow_unresolved=true` 显式放宽）。
>
> **2.3.2 / 2.3.3 配置迁移（schema v4）**：启动时补 `api.trusted_proxies=[]`，并把旧 PUT
> 遗留的 `host:port` / `addr:port` 归一为 `host`/`addr` + `port`（WARN 一次）。**2.3.3 起
> 迁移与 `config_version` 解耦**：每次启动都幂等检测，已是 v4 但残留旧形态同样会被
> 归一/补齐。**启动会持久化迁移**：state 的首次提交（`writer=subscribe:refresh`）把迁移
> 结果写回 `config.json`；写盘前按变更生成 `config.json.bak.v{from|v4}-<ts>[-<n>]`（schema 迁移
> 用来源版本，其余 v4 变更用 `v4`；同一份内容只备份一次；同秒多份变更追加序号、互不覆盖；
> 备份失败 ⇒ 拒绝启动）。**2.3.4 起越界整数夹取与显式 CLI 覆盖也纳入同一 `changed` 判据**（**2.3.5 起端口"字符串→数字"的类型归一同样算 changed**）：
> 同样是"先备份、再由 state 首次提交写回"。也可用
> `ebpdns migrate-config` 主动完成（它的备份名是 `config.json.bak.<ts>`），或用 `--dry-run`
> 只看将迁移的内容。

> **2.2.0 起缓存策略只有 `s3fifo`**：`lru` / `tinylfu` / `partitioned` 等旧值在
> 启动、`check-config`、`PUT /api/config` 三处一律被拒绝并提示 `ebpdns migrate-config`
> （绝不静默换引擎）；`cache_partitions` 键已删除，旧配置里残留按未知键忽略。

### 7.2 回滚

- **二进制回滚**：保留上一版 `bin/ebpdns` 直接替换后重启；配置 schema 用
  `ebpdns migrate-config --export-legacy` 逐字节导出 `state/rules.json` 回 `config.json` 并降 `config_version`；
- **缓存回滚**：见 §5.4；
- **配置回滚**：安装器的 `config.json.bak.<ts>`，或 `state/history/` 的上一世代。

### 7.3 在线重载与订阅

- `POST /api/reload`：**优先从磁盘重读 `config.json`**，失败回退内存；返回 `{ok,changed[],source}`。
  `changed` 含顶层键差异；规则指纹变化时追加合成项 `rules_file`。
  路径类与进程级键（`listen` / `api` / `web_root` / `state_dir` / `state_persist` / `udp_workers` /
  `cache_persist` / `cache_save_interval` / `persist_ttl`）不会因 reload 生效，需重启
  （后三者决定缓存落盘 actor 的启动参数，控制台已标注「重启后生效」）。
  **改这些键（以及任何直接编辑 `config.json`）后，重启前必须先 `migrate-config` 重锚
  `state/commit.json`**，否则已启用 `state_persist` 的实例可能把外部改写判为撕裂并回滚到
  上一代（见 §3.2 注）；用 `PUT /api/config` 则无需额外步骤。
- 订阅刷新：每 `rule_sub_interval` 秒（默认 3600）拉取；内容未变不动缓存/索引。
  `rule_subscriptions[].count` 是**活源**：由每次刷新写回，`/api/rules.subscriptions[].count` 与它同源；
  `total_subscription` = 各 `count` 之和；`total_all == /api/pipeline.rules`。
- `POST /api/restart` 需要 `{"confirm":true}`，重复请求 409；进程以退出码 3 退出交由 systemd 拉起。
- `POST /api/reset`：清空缓存与计数（需 `{"confirm":true}` 的语义与 restart 一致）。

### 7.4 备份

最小备份集：`/etc/ebpdns/config.json`、`/etc/ebpdns/rules_local.json`、`/etc/ebpdns/rules_sub.json`、
`/var/lib/ebpdns/state/`（`commit.json` + `history/` + `rules.json`）、缓存文件及 `*.snap.*` / `*.wal.*`。
`*.tmp` 与 `*.corrupt.*` 不需要备份（前者读方忽略，后者是损坏现场）。

---

## 8. 能力边界与已知限制

**未实现（不要按"应该有"来排障）**

| 能力 | 现状 |
|---|---|
| DNSSEC 验证 | 只解析/透传 DNSSEC 记录类型；**不做链式验证**，`RRSIG/NSEC/NSEC3/NSEC3PARAM` 查询一律 `NOTIMP` |
| 加密入口 | 只做**加密上游客户端**（DoH / DoH3）；**不监听** DoH/DoH3 服务端端口；DoT/DoQ 上游已移除 |
| 权威解析 | 纯递归/转发，无 zone、无 AXFR/IXFR |
| ipset / nftset | 不写内核集合 |
| OpenTelemetry | 只有 Prometheus 文本端点，无 OTLP 导出 |
| RRL / 响应速率限制 | 无 |
| SQLite / 外部数据库 | 无；持久化只有 JSON/二进制文件与 `state/` 事务 |
| 多实例 / HA | 明确禁止；`state_dir` 独占锁，第二实例被拒 |
| 多平台 | 只交付 Linux x86_64 glibc；无 musl、无 Windows/macOS |
| 容器矩阵 | 验收脚本有第 10 行（`debian:13-slim`），但打包环境无 docker/podman ⇒ **未真实执行**，如实记 SKIP |

**边界澄清**

- `SO_REUSEPORT` **仅用于单实例内部的 UDP 多 worker 分流**（`udp_workers>0`），不是多实例共享端口；
  端口占用预检在 bind 之前显式执行，避免 REUSEPORT 让重复实例静默通过。
- DoH 出站优先 **HTTP/2 多路复用**（ALPN `h2`，每键 ≤4 连接、流级并发），服务端只支持
  HTTP/1.1 时自动回退；`/api/upstreams[].doh_transport` 可见实际形态（`h2` / `http/1.1` / `idle`，空闲时保留 last-known）。
- `/api/profile` 是能力边界占位端点：`POST` + JSON ⇒ `200 {"ok":true,"note":"profiling not available"}`；
  `GET` ⇒ 405；缺 `Content-Type` / 非 JSON ⇒ 415 / 400（刻意保持的方法矩阵）。
- `/api/snapshot` 的缓存条目只回前 500 条（页面不需要全量）。
- `avg_latency_ms` 是最近 400 条的算术平均（不是 EWMA、不是生命周期均值）；低流量下必须同时看
  `query_latency_ms_count`。

---

## 9. 开发与验证

### 9.1 一条命令跑完 14 项

```bash
OFFLINE=1 RELEASE=1 JOBS=1 bash scripts/check_all.sh
```

14 项顺序（前一步失败不中断后续）：

1. 版本 + 文档一致（七处同版本 + 两条契约各四处）
2. 文档计数（接口键集/包内文件数 == 动态实测）
3. 离线重建等价（上一版源码包 + 补丁 == 本树）
4. `cargo fmt --all --check`
5. `cargo clippy --workspace --all-targets --offline -- -D warnings`
6. `cargo test --workspace --no-fail-fast`
7. `web_dist_freshness`（dist 不早于 `web/src`；每个 `cfg-*` id 都在 wasm 里）
8. `web/` 独立 workspace `cargo fmt --all --check`
9. `web/` wasm32 clippy（`-D warnings`）
10. 接口键集（`_interface_keys.py` == 隔离实例实测）
11. 配置键集（`_config_keys.py`：模板 + `default_config` + 运行期注入 == 实测）
12. 干净机安装矩阵（1–9；10 视容器能力 SKIP）
13. `install.sh start` 运行语义（旧实例先停后启 / keep / dry / foreign）
14. 包权限规范化（`t-pkg-modes.sh`：无 world-writable、`*.sh`/`*.py` 0755、数据 0644、目录 0755、`install.sh`/`bin/ebpdns` 0755）

### 9.2 构建配方（交付字节的唯一口径）

- RUSTFLAGS 单一来源 = `scripts/_repro_flags.sh <tree> [--wasm]`，输出三条 remap：
  `<tree>=/build/ebpdns`、`<cargo registry>=/cargo/registry`、`$HOME/.rustup=/rust`；
- `SOURCE_DATE_EPOCH = BUILD_EPOCH`：`rust-embed` 会把 dist 文件的 `last_modified`/`created`
  编进二进制，不设它则同一份源码两轮构建字节不同；
- 交付链把源码树复制到**固定路径 `/build/ebpdns`** 再构建（`EBP_BUILD_ROOT` 可覆盖），
  wasm 必须在固定路径下重编；
- `[profile.release]` 一行不可改（`opt-level=3` / `lto="thin"` / `codegen-units=1` / `debug=false`）。

验证命令：

```bash
bash scripts/_repro_crosspath.sh     # 异路径/同路径双构建 + 路径残留计数 + 行为面比对
bash scripts/make_packages_221r2.sh  # 交付链：重编 wasm → 二进制 → 包内清单 → prod/src 两包
```

**可复现口径（实测）**：设置 `SOURCE_DATE_EPOCH` + 固定构建路径后，**wasm 逐字节相同**、
**bin 跨路径逐字节相同**（`X_PATH_BIN_IDENTICAL=YES`）、同路径重复构建逐字节相同；
二进制内不残留 `/root/...` 构建机路径（工具链路径归一为 `/rust/...`）。

---

## 10. 文档索引

**版本单一来源** = 根 `Cargo.toml` 的 `[workspace.package] version`（当前 **2.2.5**）：
后端 `VERSION` 取 `env!("CARGO_PKG_VERSION")`，前端页脚/关于页取 `web/build.rs` 注入的
`EBPDNS_VERSION`；`Makefile` 的 `PKG`、`packaging/install.sh`、systemd `Description`、
包目录名必须与之同步（七处版本门禁）。

- [`docs/INTERFACE.md`](docs/INTERFACE.md)：端点/字段字典、配置键表、错误码、前端刷新模型、键集门禁；
- [`CONVENTIONS.md`](CONVENTIONS.md)：开发约定、统一事务 §16/§17、缓存 v2 §18、文档一致性 §19；
- [`docs/PACKAGING.md`](docs/PACKAGING.md)：产物形态、安装/卸载、包内清单自校验、六道打包门、14 项门禁；
- [`docs/CLIPPY.md`](docs/CLIPPY.md)：clippy 判据与允许清单的实际状态；
- [`docs/PROPOSAL-cache-incremental.md`](docs/PROPOSAL-cache-incremental.md) /
  [`docs/PROPOSAL-domain_hits.md`](docs/PROPOSAL-domain_hits.md)：两份提案（均标注实现状态）；
- [`CONTRIBUTING.md`](CONTRIBUTING.md)：提交流程。

---

**部署约束：单机单实例**（`state_dir` 独占锁；第二实例会被拒；隔离实例必须显式 `--state-dir`）。

**规则契约：`/api/config.rules` 在任何情况下都恒为数组，由真源派生（无规则时为 `[]`，不是 `null`）。**
