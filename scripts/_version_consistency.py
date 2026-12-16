#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""版本一致性硬门：七处版本必须等于根 Cargo.toml 的 workspace 版本，
并校验四处文档契约。用法：python3 scripts/_version_consistency.py <tree-root>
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

# 只认**面向用户的包名/路径**三种形态（既有叙述不算，例如 README 里
# `-C metadata=ebpdns-2.5.8-repro` 的构建元数据串、或本文件引用缺陷原文的
# `PKG := ebpdns-2.5.8`）。判据窄而客观：装包指令指向错版本才是缺陷。
PKG_PATS = (
    re.compile(r"ebpdns-(\d+\.\d+\.\d+)-(?:prod|src)\.tar\.gz"),
    re.compile(r"cd ebpdns-(\d+\.\d+\.\d+)(?:[ \t]|$)"),
    re.compile(r"^[ \t]*ebpdns-(\d+\.\d+\.\d+)/", re.M),
)
for rel in ("packaging/install.sh", "docs/PACKAGING.md", "README.md"):
    text = read(rel)
    hits = sorted({m for pat in PKG_PATS for m in pat.findall(text)})
    (ok if hits == [V] else bad)("%s package names" % rel, "found=%s want=[%r]" % (hits, V))

# `packaging/install.sh` 的**横幅**（`# ebpdns vX 安装脚本`）同样纳入
# 门禁覆盖：升版只改包名、不改横幅时，交付的安装脚本会带其他实现号而全绿。它是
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

#
# 判据是**客观字符串**（不是关键词集合，避免"看起来写了"）：
# 去掉 Markdown 的 `**` 与反引号后，四处都必须逐字包含 DOC_MARKER。
# 允许写作者加粗/加行内代码（上面那步归一化会去掉它们），但**不允许**改词序/换标点。
# 打包脚本第 0 步（`make_packages.sh`）就是靠本文件的退出码当硬门。
DOC_MARKER = (
    "部署约束：单机单实例（state_dir 独占锁；第二实例会被拒；隔离实例必须显式 --state-dir）。"
)
DOC_FILES = ("README.md", "docs/INTERFACE.md", "docs/PACKAGING.md", "CONVENTIONS.md")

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

# 第二条：`/api/config.rules` 恒为数组。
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

MANIFEST_DOC_MARKER = (
    "包内清单自校验：_md5_package.txt 相对包根，md5sum -c 全 OK（源码工作副本随 src 包携带同一份清单）。"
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

if notes:
    print("\n".join(notes))
if fails:
    print("VERSION_CONSISTENCY=FAIL (%d): %s" % (len(fails), fails))
    sys.exit(1)
if doc_fails or rules_fails or manifest_doc_fails:
    if doc_fails:
        print("DOC_CONSTRAINTS=FAIL (%d): %s" % (len(doc_fails), doc_fails))
    if rules_fails:
        print("RULES_CONTRACT=FAIL (%d): %s" % (len(rules_fails), rules_fails))
    if manifest_doc_fails:
        print("MANIFEST_SCOPE_DOC=FAIL (%d): %s" % (len(manifest_doc_fails), manifest_doc_fails))
    sys.exit(1)
print("VERSION_CONSISTENCY=PASS (7 locations, all == %s)" % V)
print("DOC_CONSTRAINTS=PASS (%d files, 2 markers each)" % len(DOC_FILES))
print("RULES_CONTRACT=PASS (%d files)" % len(DOC_FILES))
print("MANIFEST_SCOPE_DOC=PASS (1 file)")

