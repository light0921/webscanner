#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
POC 索引生成器
批量解析 GitHub POC 仓库（eeeeeeeeee-code/POC + gobysec/GobyVuls），
提取关键字段生成可搜索的 JSON 索引。

Usage:
    python tools/poc_indexer.py
"""

import json
import os
import re
import subprocess
import sys
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

# ─── 配置 ───────────────────────────────────────────────
REPOS = {
    "eeeeeeeeee-code/POC": {
        "url": "https://github.com/eeeeeeeeee-code/POC.git",
        "md_root": "wpoc",
        "source_name": "eeeeeeeeee-code/POC",
        "fetch_mode": "git",
    },
    "gobysec/GobyVuls": {
        "api_tree": "https://api.github.com/repos/gobysec/GobyVuls/git/trees/master?recursive=1",
        "raw_base": "https://raw.githubusercontent.com/gobysec/GobyVuls/master/",
        "source_name": "gobysec/GobyVuls",
        "fetch_mode": "api",
    },
}

BASE_DIR = Path(__file__).parent.parent.resolve()
DATA_DIR = BASE_DIR / "data"
CLONE_DIR = DATA_DIR / "poc_repos"
OUTPUT_FILE = DATA_DIR / "poc_index.json"

# 漏洞类型关键词映射
VULN_TYPE_PATTERNS = [
    (r"远程代码执行|RCE|代码执行|code\s*execution|命令执行|command\s*execution", "RCE"),
    (r"SQL注入|SQL\s*injection", "SQL注入"),
    (r"文件上传|file\s*upload|任意上传", "文件上传"),
    (r"文件读取|file\s*read|任意读取|arbitrary\s*read", "文件读取"),
    (r"文件下载|file\s*download", "文件下载"),
    (r"反序列化|deserialization", "反序列化"),
    (r"XXE|XML外部实体|XML\s*External", "XXE"),
    (r"SSRF|服务端请求伪造|Server-Side", "SSRF"),
    (r"XSS|跨站脚本|cross.?site\s*script", "XSS"),
    (r"权限绕过|bypass|authentication\s*bypass|permission\s*bypass", "权限绕过"),
    (r"信息泄露|information\s*disclosure|信息泄漏", "信息泄露"),
    (r"默认口令|默认密码|弱口令|weak\s*password|default\s*(password|cred)", "默认口令"),
    (r"路径遍历|directory\s*traversal|path\s*traversal", "路径遍历"),
    (r"身份验证绕过|未授权访问|unauthorized", "未授权访问"),
]

# HTTP 方法/路径特征，用于判断是否有可执行 Payload
PAYLOAD_HINTS = re.compile(
    r"(GET|POST|PUT|DELETE|PATCH)\s+[\-/]|curl\s+|wget\s+|python\s+-c|bash\s+-c|<?xml|payload|poc|exp",
    re.IGNORECASE,
)


# ─── 工具函数 ───────────────────────────────────────────

def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def clone_or_pull(repo_url: str, dest: Path) -> bool:
    """Clone 或 pull 更新仓库。"""
    if dest.exists() and (dest / ".git").exists():
        print(f"  [更新] {dest.name}")
        try:
            subprocess.run(
                ["git", "-C", str(dest), "pull", "--depth=1"],
                capture_output=True,
                text=True,
                check=True,
                timeout=60,
            )
            return True
        except subprocess.TimeoutExpired:
            print(f"  [!] {dest.name} pull 超时，使用本地缓存")
            return True
        except subprocess.CalledProcessError as e:
            print(f"  [!] {dest.name} pull 失败: {e.stderr.strip()}")
            return True  # 继续使用本地缓存
    else:
        print(f"  [克隆] {dest.name}")
        try:
            subprocess.run(
                ["git", "clone", "--depth=1", repo_url, str(dest)],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            return True
        except subprocess.TimeoutExpired:
            print(f"  [!] {dest.name} clone 超时")
            return False
        except subprocess.CalledProcessError as e:
            print(f"  [!] {dest.name} clone 失败: {e.stderr.strip()}")
            return False


def extract_cve(text: str) -> list[str]:
    """提取 CVE 编号。"""
    return list(set(re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE)))


def extract_cnvd(text: str) -> list[str]:
    """提取 CNVD/CVD 编号。"""
    return list(set(re.findall(r"CNVD-\d{4}-\d+", text, re.IGNORECASE)))


def extract_fofa(text: str) -> str | None:
    """提取 FOFA 语法。"""
    # 匹配 fofa 或 FOFA 后面的引号内容或行内容
    patterns = [
        r"[Ff][Oo][Ff][Aa].{0,20}[`'\"]([^`'\"\n]+)[`'\"]",
        r"[Ff][Oo][Ff][Aa].{0,20}=\s*([\S].{10,200}?)(?:\n|$)",
        r"[Ff][Oo][Ff][Aa]\s*[:：]\s*([\S].{10,200}?)(?:\n|$)",
    ]
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            fofa = m.group(1).strip()
            if len(fofa) > 5:
                return fofa
    return None


def extract_cvss(text: str) -> float | None:
    """提取 CVSS 评分。"""
    m = re.search(r"CVSS[\s:：]*([\d.]+)", text, re.IGNORECASE)
    if m:
        try:
            score = float(m.group(1))
            if 0 <= score <= 10:
                return score
        except ValueError:
            pass
    return None


def extract_affected_assets(text: str) -> int | None:
    """提取受影响资产数量。"""
    m = re.search(r"受影响资产[\s:：]*(\d+)", text)
    if m:
        return int(m.group(1))
    m = re.search(r"(\d+)\s*个?\s*资产", text)
    if m:
        return int(m.group(1))
    return None


def extract_versions(text: str) -> list[str]:
    """提取影响版本信息。"""
    versions = []
    for pat in [
        r"影响版本[\s:：]*(.{5,100}?)(?:\n|$)",
        r"漏洞版本[\s:：]*(.{5,100}?)(?:\n|$)",
        r"受影响版本[\s:：]*(.{5,100}?)(?:\n|$)",
    ]:
        m = re.search(pat, text)
        if m:
            ver = m.group(1).strip()
            if ver:
                versions.append(ver)
    return versions


def infer_vuln_type(text: str, title: str) -> str | None:
    """推断漏洞类型。"""
    combined = f"{title}\n{text}"
    for pattern, vtype in VULN_TYPE_PATTERNS:
        if re.search(pattern, combined, re.IGNORECASE):
            return vtype
    return None


def has_executable_payload(text: str) -> bool:
    """判断文档中是否包含可执行的 Payload（HTTP 请求、curl、XML 等）。"""
    # 统计代码块数量
    code_blocks = re.findall(r"```[\s\S]*?```", text)
    if not code_blocks:
        return False
    for block in code_blocks:
        if PAYLOAD_HINTS.search(block):
            return True
    return False


def parse_md_text(content: str, rel_path: str, source_name: str) -> dict[str, Any] | None:
    """解析 Markdown 文本内容，提取结构化信息。"""
    if len(content) < 50:
        return None

    # 标题：优先用第一个 # 标题，否则用文件名
    title_match = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
    if title_match:
        title = title_match.group(1).strip()
    else:
        title = Path(rel_path).stem.replace("_", " ").replace("-", " ")

    # 从相对路径推断厂商和产品
    path_parts = rel_path.split("/")

    # 对 eeeeeeeeee-code/POC，跳过 wpoc 层
    if source_name == "eeeeeeeeee-code/POC" and len(path_parts) > 1 and path_parts[0] == "wpoc":
        path_parts = path_parts[1:]

    vendor = path_parts[0] if path_parts else None
    # product：如果下一层还是目录，取目录名；如果是文件，从文件名提取产品名
    if len(path_parts) > 1:
        next_part = path_parts[1]
        if not next_part.endswith(".md"):
            product = next_part
        else:
            # 从文件名尝试提取产品名（去掉漏洞类型后缀）
            stem = Path(next_part).stem
            product = re.sub(r"(存在|前台|后台|远程|任意|未授权|命令执行|代码执行|RCE|SQL注入|文件上传|文件读取|文件下载|信息泄露|反序列化|SSRF|XSS|XXE|权限绕过|默认口令|弱口令|CVE-\d{4}-\d+).*", "", stem, flags=re.IGNORECASE).strip() or None
    else:
        product = None

    # 清理 URL 编码残留
    if vendor:
        vendor = re.sub(r"%[0-9A-Fa-f]{2}", " ", vendor)
    if product:
        product = re.sub(r"%[0-9A-Fa-f]{2}", " ", product)

    entry = {
        "name": title,
        "file": rel_path,
        "source": source_name,
        "vendor": vendor,
        "product": product,
        "cve": extract_cve(content) or None,
        "cnvd": extract_cnvd(content) or None,
        "fofa": extract_fofa(content),
        "cvss": extract_cvss(content),
        "affected_assets": extract_affected_assets(content),
        "versions": extract_versions(content) or None,
        "vuln_type": infer_vuln_type(content, title),
        "has_payload": has_executable_payload(content),
        "file_size": len(content),
    }
    # 质量评分：CVE + Payload + FOFA
    entry["quality_score"] = (
        (1 if entry["cve"] else 0)
        + (1 if entry["has_payload"] else 0)
        + (1 if entry["fofa"] else 0)
    )
    return entry


def fetch_gobyvuls_via_api(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """通过 GitHub API 获取 GobyVuls 仓库的文件树并下载 .md 内容。"""
    entries: list[dict[str, Any]] = []
    try:
        req = urllib.request.Request(
            cfg["api_tree"],
            headers={"User-Agent": "POC-Indexer/1.0"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            tree_data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"  [!] API 获取文件树失败: {e}")
        return entries

    md_files = [item for item in tree_data.get("tree", []) if item.get("path", "").endswith(".md")]
    print(f"  发现 {len(md_files)} 个 .md 文件")

    for item in md_files:
        path = item["path"]
        raw_url = cfg["raw_base"] + path
        try:
            req = urllib.request.Request(
                raw_url,
                headers={"User-Agent": "POC-Indexer/1.0"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                content = resp.read().decode("utf-8", errors="ignore")
            entry = parse_md_text(content, path, cfg["source_name"])
            if entry:
                entries.append(entry)
        except Exception:
            pass

    return entries


def build_index() -> dict[str, Any]:
    """构建完整索引。"""
    ensure_dir(DATA_DIR)
    ensure_dir(CLONE_DIR)

    all_entries: list[dict[str, Any]] = []
    stats = {"total_files": 0, "parsed": 0, "skipped": 0, "errors": 0}

    for repo_key, cfg in REPOS.items():
        print(f"\n[仓库] {repo_key}")

        if cfg.get("fetch_mode") == "api":
            # API 模式（GobyVuls）
            entries = fetch_gobyvuls_via_api(cfg)
            stats["total_files"] += len(entries)
            stats["parsed"] += len(entries)
            all_entries.extend(entries)
        else:
            # Git 模式
            repo_path = CLONE_DIR / repo_key.replace("/", "__")

            if not clone_or_pull(cfg["url"], repo_path):
                print(f"  [跳过] 无法获取 {repo_key}")
                continue

            md_root = repo_path / cfg["md_root"]
            if not md_root.exists():
                print(f"  [!] md_root 不存在: {md_root}")
                continue

            md_files = list(md_root.rglob("*.md"))
            print(f"  发现 {len(md_files)} 个 .md 文件")

            for md_file in md_files:
                stats["total_files"] += 1
                try:
                    content = md_file.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    stats["errors"] += 1
                    continue

                rel_path = md_file.relative_to(repo_path).as_posix()
                entry = parse_md_text(content, rel_path, cfg["source_name"])
                if entry:
                    all_entries.append(entry)
                    stats["parsed"] += 1
                else:
                    stats["skipped"] += 1

    # 统计
    type_counter: dict[str, int] = {}
    vendor_counter: dict[str, int] = {}
    for e in all_entries:
        vt = e.get("vuln_type")
        if vt:
            type_counter[vt] = type_counter.get(vt, 0) + 1
        vnd = e.get("vendor")
        if vnd:
            vendor_counter[vnd] = vendor_counter.get(vnd, 0) + 1

    index = {
        "meta": {
            "generated_at": datetime.now().isoformat(),
            "total_entries": len(all_entries),
            "sources": list(REPOS.keys()),
            "stats": stats,
        },
        "statistics": {
            "by_type": type_counter,
            "top_vendors": dict(
                sorted(vendor_counter.items(), key=lambda x: x[1], reverse=True)[:30]
            ),
        },
        "entries": all_entries,
    }
    return index


def save_index(index: dict[str, Any]) -> None:
    """保存索引到 JSON 文件。"""
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False, indent=2)
    print(f"\n[完成] 索引已保存: {OUTPUT_FILE}")
    print(f"  共 {index['meta']['total_entries']} 条 POC 记录")
    print(f"  来源: {', '.join(index['meta']['sources'])}")


def print_summary(index: dict[str, Any]) -> None:
    """打印摘要。"""
    stats = index["statistics"]
    print("\n=== 漏洞类型分布 ===")
    for vtype, count in sorted(stats["by_type"].items(), key=lambda x: x[1], reverse=True):
        print(f"  {vtype}: {count}")
    print("\n=== TOP 15 厂商 ===")
    for vendor, count in list(sorted(stats["top_vendors"].items(), key=lambda x: x[1], reverse=True))[:15]:
        print(f"  {vendor}: {count}")


# ─── 主入口 ─────────────────────────────────────────────

def main() -> int:
    print("=" * 50)
    print("POC 索引生成器")
    print("=" * 50)

    index = build_index()
    save_index(index)
    print_summary(index)

    print("\n使用方式:")
    print(f"  索引文件: {OUTPUT_FILE}")
    print(f"  仓库缓存: {CLONE_DIR}")
    print("  示例查询:")
    print("    python -c \"import json; d=json.load(open('data/poc_index.json')); [print(e['name']) for e in d['entries'] if e.get('vuln_type')=='RCE'][:10]\"")
    return 0


if __name__ == "__main__":
    sys.exit(main())
