# S3-FIFO 缓存基准方法

ebpdns 当前只提供 **S3-FIFO**一种缓存策略。本文给出可复现的基准方法，用于验证容量、
TTL 与工作集对命中率的影响；不再列举不提供的策略或跨版本对照。

## 1. 负载模型

| 参数 | 值 |
|---|---|
| 查询速率 | 800 qps |
| 名字池 | 5 000 个唯一名字（`n*.bench.test`） |
| 分布 | Zipf，α = 1.0（热点明显） |
| 预热 | 30 s（大容量档 20 s） |
| 测量 | 60 s，冷启动，独立实例 |
| 判定 | `/api/status.counters` 的 hit / miss 增量 |

## 2. 判读口径

- 命中率 = `hit / (hit + miss)`，只统计数据面真实查询；本地规则直答不计入。
- 当 `cache.used / cache.capacity` 远低于 100% 时，命中率主要由工作集与 TTL 决定，
  缓存淘汰策略几乎不影响结果。
- 当容量接近饱和且命中率下滑时，优先增大 `cache_bytes` 或检查是否存在扫描流量；
  当前实现下策略本身不可调。

## 3. 如何复现

源码包 `tools/bench/` 下提供脚本：

```bash
python3 tools/bench/fake_upstream.py 15453 &
sudo SIZE=1024 POOL=5000 RATE=800 bash tools/bench/bench_driver.sh
sudo SIZE=131072 POOL=5000 RATE=800 OUT=/root/bench-large.txt bash tools/bench/bench_driver.sh
```

脚本使用独立端口（DNS 127.0.0.1:15353、API 127.0.0.1:18360），不会影响生产实例。

## 4. 配置边界

`cache_policy` 唯一合法值为 `s3fifo`。写入其它值会被 `check-config` / `PUT /api/config`
拒绝（rc=2 / HTTP 400）；已有配置文件中的非当前取值在启动与热重载时 WARN 回退 `s3fifo`。
