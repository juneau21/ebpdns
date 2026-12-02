#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Version-consistency hard gate (2.1.22, step 0/6 of the pack script).

**Seven** locations must carry **the same** version, and it must equal the workspace version in
the root `Cargo.toml` (`[workspace.package] version` = the single source of truth):

  1. root `Cargo.toml`                        `[workspace.package] version`
  2. `web/Cargo.toml`                         `[package] version`
  3. `packaging/systemd/ebpdns.service`       `Description=... (Rust vX)`
  4. `Makefile`                               `PKG := ebpdns-X`
  5. `packaging/install.sh`                   user-facing `ebpdns-X-prod.tar.gz` / `cd ebpdns-X`
  6. `docs/PACKAGING.md`                      `**适用范围：ebpdns X**` + example paths
  7. `README.md`                              first `**版本 vX`

Why this exists (2.1.22 measured): the 2.1.21 -> 2.1.22 bump only touched the three
`Cargo.toml` spots, leaving `(Rust v2.1.21)` in the shipped systemd unit and
`PKG := ebpdns-2.1.21` in the Makefile. `Makefile:8` itself says these places must be kept in
sync -> "keep it in sync by hand" is not a control. Non-zero exit => the pack script fails.


Usage: python3 scripts/_version_consistency.py <tree-root>
"""
import io
import os
import re
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "."


def read(rel):
    p = os.path.join(root, rel)
    with io.open(p, encoding="utf-8") as fh:
        return fh.read()


def workspace_version():
    text = read("Cargo.toml")
    inside = False
    for line in text.splitlines():
        t = line.strip()
        if t.startswith("["):
            inside = t == "[workspace.package]"
            continue
        if inside:
            m = re.match(r'^version\s*=\s*"([^"]+)"', t)
            if m:
                return m.group(1)
    return None


def package_version(rel):
    text = read(rel)
    inside = False
    for line in text.splitlines():
        t = line.strip()
        if t.startswith("["):
            inside = t == "[package]"
            continue
        if inside:
            m = re.match(r'^version\s*=\s*"([^"]+)"', t)
            if m:
                return m.group(1)
    return None


V = workspace_version()
fails = []
notes = []


def ok(name, detail):
    print("  PASS  %-34s %s" % (name, detail))


def bad(name, detail):
    print("  FAIL  %-34s %s" % (name, detail))
    fails.append(name)


if not V:
    print("  FAIL  cannot parse [workspace.package] version from Cargo.toml")
    sys.exit(1)
print("  workspace version = %s" % V)
ok("Cargo.toml(workspace)", V)

wv = package_version("web/Cargo.toml")
(ok if wv == V else bad)("web/Cargo.toml", "version=%r want %r" % (wv, V))

svc = read("packaging/systemd/ebpdns.service")
m = re.search(r"^Description=.*?\(Rust v([0-9][^)]*)\)", svc, re.M)
got = m.group(1) if m else None
(ok if got == V else bad)("systemd Description", "(Rust v%s) want (Rust v%s)" % (got, V))

mk = read("Makefile")
m = re.search(r"^PKG\s*:=\s*ebpdns-([0-9][0-9.]*)", mk, re.M)
got = m.group(1) if m else None
(ok if got == V else bad)("Makefile PKG", "ebpdns-%s want ebpdns-%s" % (got, V))

# 只认**面向用户的包名/路径**三种形态（历史叙述不算，例如 README 里
# `-C metadata=ebpdns-2.1.19-repro` 的构建元数据串、或本文件引用缺陷原文的
# `PKG := ebpdns-2.1.21`）。判据窄而客观：装包指令指向错版本才是缺陷。
PKG_PATS = (
    re.compile(r"ebpdns-(\d+\.\d+\.\d+)-(?:prod|src)\.tar\.gz"),
    re.compile(r"cd ebpdns-(\d+\.\d+\.\d+)(?:[ \t]|$)"),
    re.compile(r"^[ \t]*ebpdns-(\d+\.\d+\.\d+)/", re.M),
)
for rel in ("packaging/install.sh", "docs/PACKAGING.md", "README.md"):
    text = read(rel)
    hits = sorted({m for pat in PKG_PATS for m in pat.findall(text)})
    (ok if hits == [V] else bad)("%s package names" % rel, "found=%s want=[%r]" % (hits, V))

# **2.3.9（P3-03）**：`packaging/install.sh` 的**横幅**（`# ebpdns vX 安装脚本`）此前不受
# 任何门禁覆盖 —— 升版只改包名、不改横幅时，交付的安装脚本会带旧版本号而全绿。它是
# "七处"的第 5 处（install.sh）的第二种形态，不新增"处"数。
_ib = read("packaging/install.sh")
_m = re.search(r"^# ebpdns v([0-9][0-9.]*) ", _ib, re.M)
got = _m.group(1) if _m else None
(ok if got == V else bad)("install.sh banner", "v%s want v%s" % (got, V))

md = read("docs/PACKAGING.md")
m = re.search(r"适用范围：ebpdns\s+([0-9][0-9.]*)", md)
got = m.group(1) if m else None
(ok if got == V else bad)("docs/PACKAGING.md scope", "ebpdns %s want ebpdns %s" % (got, V))

rm = read("README.md")
m = re.search(r"\*\*版本 v([0-9][0-9.]*)", rm)
got = m.group(1) if m else None
(ok if got == V else bad)("README.md version line", "v%s want v%s" % (got, V))

# The tree's own history must not smuggle a *stale* release literal into the shipped unit or
# Makefile (historical narrative comments elsewhere are legitimate and are not scanned).
for rel, pat in (("packaging/systemd/ebpdns.service", r"Rust v([0-9][0-9.]*)"),):
    stale = [x for x in re.findall(pat, read(rel)) if x != V]
    (ok if not stale else bad)("%s stale versions" % rel, "stale=%s" % stale)

# ---------------------------------------------------------------------------------------------
# **2.1.24：文档一致门禁** —— "单机单实例"约束的措辞必须在**四处**逐字出现
# ---------------------------------------------------------------------------------------------
# 背景（2.1.23 交付报告 ⑥/⑪ 的**唯一** FAIL，即 P0-3d）：权威规范 `CONVENTIONS §16.8`
# 已经把"单机单实例 / `state_dir` 独占"写清楚了，但 **README（部署段）、
# `docs/INTERFACE.md`、`docs/PACKAGING.md` 三处一句都没复述** ⇒ 真正部署的人看不到，
# 而这条约束**已经**被违反过（隔离实例写进了生产 `state_dir`，把审查夹具的世代写进生产
# `history/`；见 DEF-222-03 实测）。"写在规范里"不等于"部署的人会看到"。
#
# 判据是**客观字符串**（不是关键词集合，避免"看起来写了"）：
#   去掉 Markdown 的 `**` 与反引号后，四处都必须逐字包含 DOC_MARKER。
# 允许写作者加粗/加行内代码（上面那步归一化会去掉它们），但**不允许**改词序/换标点。
# 打包脚本第 0 步（`make_packages_221r2.sh`）就是靠本文件的退出码当硬门。
DOC_MARKER = (
    "部署约束：单机单实例（state_dir 独占锁；第二实例会被拒；隔离实例必须显式 --state-dir）。"
)
DOC_FILES = ("README.md", "docs/INTERFACE.md", "docs/PACKAGING.md", "CONVENTIONS.md")

# ---------------------------------------------------------------------------------------------
# **2.1.25：第二条文档契约** —— `GET /api/config.rules` 的**恒为数组**措辞必须在同四处逐字出现
# ---------------------------------------------------------------------------------------------
# 背景（2.1.24 交付报告 ⑬ 的登记项）：`docs/INTERFACE.md:477-486` 仍在写 2.1.21 的口径
# （"`/api/config.rules` = 回显 `config.json.rules`"、"本轮不改接口形状"），
# 而实现（`ebpdns-server/src/api.rs::get_config` → `rules_admin::config_rules_view`）与
# `CONVENTIONS.md` §16.10（DEF-222-14）早已是"**任何情况下恒为数组、由真源派生**"。
# 两处口径相反，而两处都"看起来像权威文档" —— 排障时读到哪份纯看运气。
#
# 与第一条 marker 同型：**去掉 Markdown 的 `**` 与反引号**后，四处都必须逐字包含。
# 只有把措辞钉进机器门禁，"文档 ↔ 实现"才不会再一次各写各的。
RULES_MARKER = (
    "规则契约：/api/config.rules 在任何情况下都恒为数组，由真源派生（无规则时为 []，不是 null）。"
)


def plain(text):
    """归一化：去掉 Markdown 的强调符与行内代码符（只影响**排版**，不改字词）。"""
    return text.replace("`", "").replace("*", "")


doc_fails = []
for rel in DOC_FILES:
    try:
        body = plain(read(rel))
    except OSError as e:  # 文件缺失也算失败（"四处"是硬数目）
        print("  FAIL  %-34s unreadable: %s" % ("doc constraint " + rel, e))
        doc_fails.append(rel)
        continue
    if DOC_MARKER in body:
        print("  PASS  %-34s marker present" % ("doc constraint " + rel))
    else:
        print("  FAIL  %-34s missing marker: %s" % ("doc constraint " + rel, DOC_MARKER))
        doc_fails.append(rel)

# 第二条：`/api/config.rules` 恒为数组（2.1.25）。
rules_fails = []
for rel in DOC_FILES:
    try:
        body = plain(read(rel))
    except OSError as e:
        print("  FAIL  %-34s unreadable: %s" % ("rules contract " + rel, e))
        rules_fails.append(rel)
        continue
    if RULES_MARKER in body:
        print("  PASS  %-34s rules contract present" % ("rules contract " + rel))
    else:
        print("  FAIL  %-34s missing rules contract: %s" % ("rules contract " + rel, RULES_MARKER))
        rules_fails.append(rel)

# ---------------------------------------------------------------------------------------------
# **2.3.8（P3-06）：随包补丁名必须与版本一起派生**（`2.3.7` -> `PATCH-237.patch`）
# ---------------------------------------------------------------------------------------------
# 2.3.7 的 P3-06 把补丁名从"硬编码"改成按 `Cargo.toml` 版本派生，但只落在**交付链**
# （`make_packages_221r2.sh` / `_pack_verify.py`）。`docs/PACKAGING.md` 与 `PATCH-INFO.txt`
# 里的补丁名仍是**手改**：升版漏改不会有任何门禁发现（`_doc_counts.py` 只查数字），
# 于是会出现"文档写 PATCH-237、包内是 PATCH-238"。这里把两处也钉成硬断言：
#   ① 必须出现 `PATCH-<本版>.patch`；
#   ② 不得出现其它 `PATCH-<数字>.patch`（陈旧名 = 漏改）。
PATCH_NAME = "PATCH-%s.patch" % V.replace(".", "")
patch_fails = []
for rel in ("docs/PACKAGING.md", "PATCH-INFO.txt"):
    try:
        body = read(rel)
    except OSError as e:
        print("  FAIL  %-34s unreadable: %s" % ("patch name " + rel, e))
        patch_fails.append(rel)
        continue
    hits = sorted(set(re.findall(r"PATCH-\d+\.patch", body)))
    stale = [h for h in hits if h != PATCH_NAME]
    if PATCH_NAME in hits and not stale:
        print("  PASS  %-34s %s" % ("patch name " + rel, PATCH_NAME))
    else:
        print(
            "  FAIL  %-34s want=%s found=%s stale=%s"
            % ("patch name " + rel, PATCH_NAME, hits, stale)
        )
        patch_fails.append(rel)

# ---------------------------------------------------------------------------------------------
# **2.1.26：第三条文档契约（单文件）** —— 包内清单自校验必须在 `docs/PACKAGING.md` 逐字出现
# ---------------------------------------------------------------------------------------------
# 背景（2.1.25 交付报告 §13① 的登记项）：树内/包内清单曾按不同作用域各存一份，
# "在哪个包里跑哪条 md5sum -c" 没有任何文档判据，于是每个审阅者都会独立地把它当缺陷重报。
#
# 2.1.49 起的口径：**只有包内 `_md5_package.txt` 一套清单**（路径相对包根，不列自身），
# 源码树内不再保留任何 md5 清单。这条判据保证：只要有人把 PACKAGING 里那段自校验说明
# 改掉/删掉，`make check-all` 与打包第 0 步**立刻红**。
# 只作用于一个文件（另外三份文档与打包清单无关），因此不塞进 DOC_FILES 的四处合同。
MANIFEST_DOC_MARKER = (
    "包内清单自校验：_md5_package.txt 相对包根，md5sum -c 全 OK（树内不再保留 md5 清单）。"
)
manifest_doc_fails = []
try:
    body = plain(read("docs/PACKAGING.md"))
    if MANIFEST_DOC_MARKER in body:
        print("  PASS  %-34s package-manifest contract present" % "docs/PACKAGING.md")
    else:
        print(
            "  FAIL  %-34s missing package-manifest contract: %s"
            % ("docs/PACKAGING.md", MANIFEST_DOC_MARKER)
        )
        manifest_doc_fails.append("docs/PACKAGING.md")
except OSError as e:
    print("  FAIL  %-34s unreadable: %s" % ("manifest docs/PACKAGING.md", e))
    manifest_doc_fails.append("docs/PACKAGING.md")

# ---------------------------------------------------------------------------------------------
# **2.1.28（A3）：提案文件与版本无关** —— `docs/PROPOSAL-*.md` 只写"仅提案、本版不实现"
# ---------------------------------------------------------------------------------------------
# 背景（2.1.27 交付实测）：`docs/PROPOSAL-domain_hits.md:1` 停在"仅提案，2.1.26 不实现"，
# `docs/PROPOSAL-cache-incremental.md:1` 写"仅提案，2.1.27 不实现" —— 两份提案各自把
# **一次性的版本号**写进标题，于是每次升版它们要么过期、要么被改得与"本版是否实现"矛盾。
# 提案是"供裁决的设计文档"，**与版本无关**；版本承诺只应出现在交付报告里。
#
# 判据（客观、可机检）：
#   ① 每份 `docs/PROPOSAL-*.md` 必须含**无版本**的状态措辞 `仅提案，本版不实现`；
#   ② **不得**出现"<版本号> 不实现 / 实现 / 采纳 / 落地"这类**版本锁定承诺**
#      （历史叙述如"2.1.25 B8 已量化"不受影响：它后面不是这些动词）。
# 本项**不是**七处版本门禁的一部分（提案不参与版本号一致），但它是同一脚本里的独立硬门。
PROPOSAL_MARKER = "仅提案，本版不实现"
PROPOSAL_FORBID = re.compile(r"(?<![\d.])2\.1\.\d+\s*(?:不实现|实现|采纳|落地)")
proposal_fails = []
proposal_files = []
_prop_dir = os.path.join(root, "docs")
if os.path.isdir(_prop_dir):
    proposal_files = sorted(
        "docs/" + n for n in os.listdir(_prop_dir) if n.startswith("PROPOSAL-") and n.endswith(".md")
    )
if not proposal_files:
    print("  FAIL  %-34s 找不到任何 docs/PROPOSAL-*.md（提案文件必须存在且无版本承诺）" % "proposal scope")
    proposal_fails.append("docs/PROPOSAL-*.md")
for _rel in proposal_files:
    body = plain(read(_rel))
    locked = PROPOSAL_FORBID.findall(body)
    if PROPOSAL_MARKER not in body or locked:
        print(
            "  FAIL  %-34s marker=%s version-locked=%s"
            % ("proposal scope " + _rel, PROPOSAL_MARKER in body, locked[:4])
        )
        proposal_fails.append(_rel)
    else:
        print("  PASS  %-34s 仅提案、本版不实现（无版本锁定承诺）" % ("proposal scope " + _rel))

if notes:
    print("\n".join(notes))
if fails:
    print("VERSION_CONSISTENCY=FAIL (%d): %s" % (len(fails), fails))
    sys.exit(1)
if doc_fails or rules_fails or manifest_doc_fails or proposal_fails or patch_fails:
    if doc_fails:
        print("DOC_CONSTRAINTS=FAIL (%d): %s" % (len(doc_fails), doc_fails))
    if rules_fails:
        print("RULES_CONTRACT=FAIL (%d): %s" % (len(rules_fails), rules_fails))
    if manifest_doc_fails:
        print("MANIFEST_SCOPE_DOC=FAIL (%d): %s" % (len(manifest_doc_fails), manifest_doc_fails))
    if proposal_fails:
        print("PROPOSAL_SCOPE=FAIL (%d): %s" % (len(proposal_fails), proposal_fails))
    if patch_fails:
        print("PATCH_NAME=FAIL (%d): %s" % (len(patch_fails), patch_fails))
    sys.exit(1)
# **2.3.9（P3-04）**：所有硬门通过后才打印 PASS 行。2.3.8 在 PATCH_NAME/DOC 检查**之前**
# 就打印 `VERSION_CONSISTENCY=PASS` —— 一个因补丁名陈旧而 rc=1 的运行仍会留下 PASS 行，
# 日志/报告摘录会把它当成"门禁通过"的证据（实测见 ADVERSARIAL-238B 报告 P3-04）。
print("VERSION_CONSISTENCY=PASS (7 locations, all == %s)" % V)
print("DOC_CONSTRAINTS=PASS (%d files, 2 markers each)" % len(DOC_FILES))
print("RULES_CONTRACT=PASS (%d files)" % len(DOC_FILES))
print("MANIFEST_SCOPE_DOC=PASS (1 file)")
print("PATCH_NAME=PASS (%s)" % PATCH_NAME)
print("PROPOSAL_SCOPE=PASS (%d files, version-independent)" % len(proposal_files))

