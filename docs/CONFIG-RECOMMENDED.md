# ebpdns 推荐配置

> 适用范围：LAN / 企业递归解析器（单机或双机）。本文件的数值与
> `packaging/etc/ebpdns/config.json`（= `default_config()`，两者有逐键门禁）**一致**；
> 新装即生效；完整键表见 README.md，字段契约见 docs/INTERFACE.md。
>
> **能力边界**缓存只有 **S3-FIFO**（`lru`/`tinylfu`/`partitioned` 不提供并拒绝）；
> 上游只有 **UDP / TCP / DoH / DoH3**（DoT/DoQ 移除，四入口拒绝）；DoH 出站优先
> **HTTP/2 多路复用**并回退 HTTP/1.1；出站 TLS 受 `tls_min_version` / `tls_ca_file` /
> `tls_use_system_roots` 三键约束且**始终严格校验**。不做 DNSSEC 验证 / RFC 5011 / RPZ /
> SPKI pin / hot top-K。
>
> **安全边界（与配置数值无关，但部署必读）默认升级**
> （`fresh=0`、无 `EBP_ULA_FORCE`）也会把已部署的本安装器 ULA unit（含早期 `ExecStop`）重写为
> 无 `ExecStop` 模板并 `daemon-reload`，地址/记录保留 + WARN；非本安装器 unit 保留不动。
> 同址不同 plen 视为同一地址（安装/auto 用内核文本更新记录/unit，卸载按内核文本显式删除）；
> 记录必须是单行 canonical `iface addr[/plen]`；`EBP_ULA_UNIT_NAME` 拒绝主 unit/系统 unit 名；
> 缺 fd 的 fail-closed WARN 只打一次；卸载保留路径的地址**只保留到本次开机重启**。
> 详见 `docs/PACKAGING.md §3.0`。
>
> **安全边界（与配置数值无关，但部署必读）**ULA unit 不再含
> `ExecStop`，地址删除只由 `uninstall` 在「managed unit + 受管记录一致」时显式执行；
> 卸载 unit 清理只 `disable`/删除，**不 `systemctl stop`**（已部署的早期 unit 即使带
> `ExecStop` 也不会被触发）。缺 `/proc/self/fd` 与 `/dev/fd` 时 ULA 管理整体 fail-closed
> （不加/不删地址、不写/不删记录、不建/不删 unit）；接口已有外部 ULA 时 `EBP_ULA_FORCE=1`
> 也不接管，需手工移除或用 `EBP_ULA_IFACE` 指定新接口；空/非法可信记录安装期重建、
> 卸载期保留。详见 `docs/PACKAGING.md §3.0`。
>
> **安全边界（与配置数值无关，但部署必读）**ULA 记录仍在
> `/etc/ebpdns-ula/ula.addr`（目录 root:root 0700、记录 root:root 0600），服务账号不能写；
> **早期 `/etc/ebpdns/ula.addr` 不再被读取/信任**（当前的"服务账号 uid/gid + 0640"判据可被
> 运行中的服务进程零成本伪造），只做存在性提示、原文件保留。迁移/重建的唯一权威 =
> root-owned managed unit（地址还须当前在接口上）；无 managed unit ⇒ 不迁移 + WARN（提示
> `EBP_ULA=auto EBP_ULA_FORCE=1` 重新生成）。迁移失败会回滚本轮新记录，下次安装重试。
> 卸载时地址删除须「managed unit + 受管记录一致」，否则保留地址并给手工指引
> （详见 `docs/PACKAGING.md §3.0`）。（模板 `api.host="0.0.0.0"` + `api.token=""`）
> 按用户要求**保留**，生产必须自行设置强 token 或把监听收窄到内网/回环。

## 一、结论（最关心的 16 项）

| 需求 | 配置键 | 值 |
|---|---|---|
| 缓存容量 131072 条 | `cache_size` | **131072**|
| 唯一缓存策略 | `cache_policy` | **s3fifo**|
| 字节预算 / 单条上限 / 负配额 | `cache_bytes` / `max_entry_bytes` / `negative_pct` | **268435456**65536**20**|
| 开启持久化 | `cache_persist` | **true**（`persist_ttl=864000`，落盘窗口 10 天） |
| 开启 IPv6 | `ipv6` | **true**|
| 过期缓存兜底 | `serve_stale` | **true**（`stale_ttl=3600` = 1 小时） |
| 开启域名预取 | `prefetch` | **true**|
| 启用测速择优 | `speed_test` | **true**|
| 解析失败降级 | `fallback` | **true**|
| 加密查询填充 | `padding` | **true**|
| 响应 IP 合法性校验 | `rebind_protection` | **true**|
| EDNS0 总开关 | `edns` | **true**|
| DNS 0x20 投毒防护 | `dnssec_0x20` | **true**|
| 候选 IP 测速 | `ip_speed_check` | **true**（`ip_speed_probe=both`） |
| 在途查询合并 | `single_flight` | **true**|
| 出站 TLS | `tls_min_version` / `tls_ca_file` / `tls_use_system_roots` | **1.2**""**true**|

## 二、完整推荐值

### 缓存

| 键 | 值 | 说明 |
|---|---|---|
| `cache_size` | **131072**| 条目上限；生产实测占用 <2%，容量充足 |
| `cache_policy` | **s3fifo**| **唯一合法值**（S/M/G 三 FIFO + 2-bit 频率 + 8 分片 + 每分片 TTL 堆） |
| `cache_bytes` / `max_entry_bytes` | **268435456**65536**| 字节预算 256 MiB / 单条 64 KiB；超限不缓存或淘汰 |
| `negative_pct` | **20**| 负缓存配额（%）；超配额优先淘汰 NXDOMAIN/NODATA，防挤空正缓存 |
| `ttl` / `ttl_min` / `ttl_max` | **600 / 5 / 600**| `ttl` 是缺省与续期上限；`ttl_min=5` 尊重上游短 TTL；`ttl_max=600` 也是对外宣称 TTL 的封顶 |
| `neg_ttl_max` | **300**| 负缓存 TTL 硬上限（`0` = 关闭上限）；A/B：120 档 qps −1.8%、命中 −0.6pp |
| `serve_stale` / `stale_ttl` | **true / 3600**| 上游全挂时用 1 小时内早期答案兜底（负缓存不参与） |
| `cache_persist` / `persist_ttl` / `cache_save_interval` | **true / 864000 / 60**| v2 快照+WAL；`persist_ttl` 是"最多保存 10 天"，装配层收敛为 `min(persist_ttl, max(ttl, ttl_max))`。**三项均为重启级参数**（控制台已标注） |
| `prefetch` / `prefetch_trigger` / `prefetch_target` | **true / 400 / 600**| 命中后异步续期；`trigger=400 < ttl_max=600`，命中条目在到期前 200 s 入队 |
| `prefetch_max` / `prefetch_interval` | **4096 / 60**| 每轮补扫预算 4096（≈85 qps 后台刷新，只在上游侧可见），每 60 秒一轮 |

### 解析与协议

| 键 | 值 | 说明 |
|---|---|---|
| `ipv6` / `prefer_ipv4` / `ipv4_first` | **true / false / true**| 双栈；不因有 A 就屏蔽 AAAA；AAAA NODATA 时预热 A |
| `edns` / `edns_udp_size` / `edns_client_max_size` | **true / 1232 / 1232**| EDNS0 + 安全 MTU |
| `edns_client_subnet` | **""**| 不外发 ECS（`ecs_cache_variants` 保持 false） |
| `padding` | **true**| 仅加密上游（DoH/DoH3）按 RFC 8467 填充；明文 UDP/TCP 不填充 |
| `dnssec_0x20` / `dnssec_cache_variants` | **true / true**| 0x20 大小写熵；DO 位参与缓存键 |
| `rebind_protection` | **true**| 丢弃私网/保留地址应答 |
| `rfc8020_infer` / `rfc8020_max_labels` | **true / 8**| 父域 NXDOMAIN 推断，减少无效上游查询 |
| `nxdomain_quorum` | **2**| 至少 2 票确认才采信 NXDOMAIN（可信内网上游可降为 1，见 §五） |

### 并发与上游

| 键 | 值 | 说明 |
|---|---|---|
| `single_flight` | **true**| 同 CacheKey 并发 miss 合并为一次上游扇出 |
| `max_parallel_upstreams` | **4**| 首个候选先发，超时/对冲后补齐到 4（A/B：3 档 qps −1.6%） |
| `upstream_max_inflight` | **32**| 单上游在途闸门 |
| `timeout_ms` | **1500**| 单次上游硬超时（也是自适应超时上限） |
| `adaptive_parallel` / `hedge_after_ms` / `hedge_slowest_factor` | **true / 300 / 1.0**| 有 p90 样本时按 max×factor 对冲；无样本时 300 ms 兜底 |
| `adaptive_timeout` / `_k` / `_min_ms` | **true / 8.0 / 1500**| 下限 = 硬超时 ⇒ 默认不收紧 |
| `circuit_fails` / `circuit_open_s` / `circuit_open_max_s` | **3 / 30 / 120**| 熔断与指数退避 |
| `health_check_interval` / `health_probe_domain` / `health_probe_timeout_ms` | **60 / www.baidu.com / 2000**| 健康探针；实际探针超时 = `min(本值, timeout_ms)`（显式 `probe_timeout_ms` 优先） |
| `probe_timeout_ms` | **0**| 0 = 自动（`min(2000, 1500)=1500` ms） |
| `warmup` | **{enabled:true, queries:2, timeout_ms:3000}**| 启动/重载后为每个启用上游异步预热（2 条足以建连） |
| `speed_test` / `ip_speed_check` / `ip_speed_probe` / `speed_interval_ms` / `speed_timeout_ms` / `ip_speed_cache_ttl` | **true / true / both / 5000 / 300 / 60**| 候选 IP 测速（UDP53 与 TCP443，EWMA） |
| `bootstrap_dns` | **["223.5.5.5:53"]**| DoH/DoH3 主机名引导解析（不依赖系统解析器） |
| `tls_min_version` / `tls_ca_file` / `tls_use_system_roots` | **1.2 / "" / true**| 严格链 + 主机名/SAN + 有效期；非法 CA fail-closed |

> **出厂上游清单（随包模板）34 条**= 7 条 DoH3 + 27 条 DoH
> （29 `enabled` / 5 `disabled`）；按品牌分组（`domestic` 10 / `global` 24）、组内 DoH3 优先，
> 顺序与 237 `/api/config` 完全一致。清单真源 = `packaging/etc/ebpdns/config.json`
> = `default_config()`（逐键门禁）。5 条 disabled 为实测不可用或仅作备用：
> `dnspod-doh` / `google-doh3` / `quad9-doh3` / `adguard-doh` / `dnssb-doh`。

### 运维

| 键 | 值 |
|---|---|
| `state_persist` | true（启动参数，进程内改不生效，需重启） |
| `rule_sub_interval` | 3600 |
| `log_level` / `log_format` | info / plain（重启后生效） |
| `udp_workers` | 0（按 CPU 自动；重启级） |
| `rating_sr_floor` | 0.5 |
| `api` / `listen` / `cache_file` / `state_dir` / `web_root` | 保持安装默认（只读段） |

## 三、能力边界

- **缓存策略**：仅 S3-FIFO；`lru` / `tinylfu` / `partitioned` 均被配置校验拒绝。
- **上游协议**：UDP / TCP / DoH / DoH3；不提供 DoT / DoQ。
- **DoH 传输**：优先 HTTP/2 多路复用，回退 HTTP/1.1。
- **出站 TLS**：`tls_min_version` / `tls_ca_file` / `tls_use_system_roots` 三键可控，始终严格校验证书链与主机名。
- **不提供**：DNSSEC 验证、RFC 5011、RPZ、SPKI pin、hot top-K。

## 四、应用到已有实例

```bash
# 1) 只提交要改的键（PUT 是合并语义；token 见 /etc/ebpdns/config.json）
curl -s -X PUT http://127.0.0.1:8353/api/config \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ttl_max":600,"neg_ttl_max":300,"max_parallel_upstreams":4}'
# 2) 让解析器重新应用（规则/上游集合变化时也需要）
curl -s -X POST http://127.0.0.1:8353/api/reload \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"confirm":true}'
# 3) 校验
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8353/api/config | python3 -m json.tool | head
```

> 重启级键（`cache_persist` / `cache_save_interval` / `persist_ttl` / `udp_workers` /
> `state_persist` / `listen` / `api` / `web_root` / `state_dir`）PUT 成功后**写入配置文件**，
> 但要 `systemctl restart ebpdns` 才改变运行期行为。
>
> **直接编辑 `/etc/ebpdns/config.json` 时**已存在 `state/commit.json` 的实例会把它判为
> "与提交点不一致的 part"，启动时可能**回滚到上一代**。停服编辑后先运行
> `ebpdns migrate-config --config /etc/ebpdns/config.json`（重锚提交点）再启动；
> 或者直接用 `PUT /api/config`（推荐）。只读段（listen/api/路径类）只能走前者。

## 五、取舍与风险

- **`nxdomain_quorum=2`**更安全（防单票投毒/误报），可信单上游内网可降 1；降 1 会放大
  RFC 8020 的误判面。
- **`serve_stale=true` + `stale_ttl=3600`**上游全挂时返回最长 1 小时早期答案，客户端会看到
  超过原 TTL 的应答；不能接受请置 false/调小。
- **`prefetch_trigger=400` / `prefetch_target=ttl_max=600`**命中且剩余 TTL ≤400 s 时入队续期，
  后台 QPS ≈ `(prefetch_max + prefetch_max/4)/prefetch_interval = 5120/60 ≈ 85`（仅上游侧）；
  容量按 `(prefetch_max+prefetch_max/4)/interval×ttl ≈ 5120/60×600 ≈ 51200` 个常驻域名估算。
- **`ttl_min=5`**只抬升极短 TTL；不要设为 300 这类大值 —— 会向下游提供超过上游原 TTL 的
  数据（`check-config` 会 WARN）。
- **DoS 面**`cache_bytes`/`max_entry_bytes` 限制大 TXT/长链；`prefetch_max` 限制随机子域放大。

## 六、调参依据

推荐值已写入 `packaging/etc/ebpdns/config.json`，并通过逐键门禁与 `default_config()` 保持一致。
调参时优先观察 `/api/status.counters` 与 `/api/snapshot`，不要仅凭单次延迟数字改动配置：

- `max_parallel_upstreams=4`、`hedge_after_ms=300`：在并发扇出与连接开销之间取平衡；
- `neg_ttl_max=300`、`prefetch_trigger=400`：兼顾负缓存收益与续期窗口；
- `prefetch_max=4096`、`prefetch_interval=60`：补扫预算与条目保鲜；
- `tls_min_version=1.2`：部分公共上游仅支持 TLS 1.2，强制 1.3 会抬高 SERVFAIL；
- `nxdomain_quorum=2`：保持两票确认，单票虽降低延迟但削弱 NXDOMAIN 可信度。

任何改动都应先 `ebpdns check-config`，再 `PUT /api/config` + `POST /api/reload`，
并用 `/api/status` 与 `/metrics` 观察至少一个采样窗口。

## 七、回滚

```bash
sudo cp /etc/ebpdns/config.json.bak.<ts> /etc/ebpdns/config.json   # 安装器/迁移备份
sudo systemctl restart ebpdns
# 二进制回滚：用部署前备份的 ebpdns 二进制替换即可
```
