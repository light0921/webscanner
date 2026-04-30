#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
POC 索引查询工具
基于 poc_index.json 提供便捷的漏洞检索功能。

Usage:
    python tools/poc_query.py --type RCE
    python tools/poc_query.py --vendor 用友OA
    python tools/poc_query.py --keyword "SQL注入"
    python tools/poc_query.py --cve CVE-2024-39911
    python tools/poc_query.py --fofa "body=\"xxx\""
    python tools/poc_query.py --has-payload
    python tools/poc_query.py --list-vendors
    python tools/poc_query.py --list-types
    python tools/poc_query.py --min-size 500
    python tools/poc_query.py --sort quality
    python tools/poc_query.py --gen-poc --limit 1
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

INDEX_FILE = Path(__file__).parent.parent / "data" / "poc_index.json"
POC_OUTPUT_DIR = Path(__file__).parent.parent / "modules" / "poc"


def load_index():
    if not INDEX_FILE.exists():
        print(f"[!] 索引文件不存在: {INDEX_FILE}")
        print("请先运行: python tools/poc_indexer.py")
        sys.exit(1)
    with open(INDEX_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def print_entry(e: dict, idx: int) -> None:
    tags = []
    if e.get("vuln_type"):
        tags.append(e["vuln_type"])
    if e.get("has_payload"):
        tags.append("含Payload")
    if e.get("cve"):
        tags.append(e["cve"][0])
    qs = e.get("quality_score", 0)
    if qs > 0:
        tags.append(f"质量分:{qs}")
    tag_str = f" [{', '.join(tags)}]" if tags else ""

    print(f"\n[{idx}] {e['name']}{tag_str}")
    print(f"    来源: {e['source']}")
    if e.get("vendor"):
        print(f"    厂商: {e['vendor']}")
    if e.get("product"):
        print(f"    产品: {e['product']}")
    if e.get("fofa"):
        print(f"    FOFA: {e['fofa']}")
    if e.get("cvss"):
        print(f"    CVSS: {e['cvss']}")
    if e.get("versions"):
        print(f"    版本: {', '.join(e['versions'][:2])}")
    print(f"    文件: {e['file']}")


def to_snake_case(text: str) -> str:
    """将中文/英文混合文本转为合法的 Python 变量名（纯 ASCII）。"""
    # 只保留 ASCII 字母、数字、下划线
    text = re.sub(r"[^A-Za-z0-9_]", "_", text)
    text = re.sub(r"_+", "_", text)
    text = text.strip("_")
    if len(text) > 40:
        text = text[:40]
    return text


def build_poc_names(entry: dict, idx: int) -> tuple[str, str, str]:
    """生成 POC 的文件名、类名和 poc_id，尽量使用英文信息。

    策略优先级：
    1. 有 CVE → 用 CVE 编号作为基础
    2. vendor 是纯 ASCII → 用 vendor + type
    3. 从 name 中提取所有 ASCII 单词
    4. 兜底用 autogen_{idx}
    """
    cve = entry.get("cve")
    vendor = entry.get("vendor", "")
    vuln_type = entry.get("vuln_type", "")
    name = entry.get("name", "")

    # 尝试从 name 提取所有 ASCII 单词
    ascii_words = re.findall(r"[A-Za-z][a-z]*", name)

    if cve:
        # CVE-2024-1234 → cve2024_1234
        cve_digits = cve[0].replace("CVE-", "").replace("-", "")
        cve_base = f"cve_{cve[0].replace('CVE-', '').replace('-', '_').lower()}"
        filename = cve_base
        class_name = f"Cve{cve_digits}"
    elif ascii_words and vendor and re.match(r"^[A-Za-z0-9_]+$", vendor):
        vendor_clean = to_snake_case(vendor)
        type_abbr = {"RCE": "Rce", "SQL注入": "Sqli", "文件上传": "Upload",
                     "文件读取": "Fileread", "文件下载": "Download", "反序列化": "Deser",
                     "未授权访问": "Unauthorized", "默认口令": "Weakpass", "信息泄露": "Infoleak",
                     "XXE": "Xxe", "SSRF": "Ssrf", "XSS": "Xss", "权限绕过": "Bypass"}
        type_part = type_abbr.get(vuln_type, vuln_type[:4].title())
        filename = f"{vendor_clean}_{type_part.lower()}"
        class_name = f"{vendor_clean.title().replace('_', '')}{type_part}"
    elif ascii_words:
        # 用 ASCII 单词组合
        words = [w for w in ascii_words if len(w) > 1][:4]
        base = "_".join(words).lower()
        filename = base
        class_name = "".join(w.title() for w in words)
    else:
        filename = f"autogen_{idx}"
        class_name = f"Autogen{idx}"

    # 去重和清理
    filename = to_snake_case(filename)
    class_name = to_snake_case(class_name).replace("_", "").title()
    if not class_name:
        class_name = f"Autogen{idx}"
    class_name += "POC"
    poc_id = class_name.replace("POC", "")

    return filename, class_name, poc_id


def generate_poc_skeleton(entry: dict, idx: int = 1) -> tuple[str, str]:
    """根据索引条目生成 BasePOC 骨架代码。返回 (代码, 文件名)。"""
    name = entry.get("name", "Unknown")
    cve = entry.get("cve")
    cve_str = f'"{cve[0]}"' if cve else "None"
    fofa = entry.get("fofa", "")
    vuln_type = entry.get("vuln_type", "其他")
    severity_map = {"RCE": "critical", "SQL注入": "high", "文件上传": "high",
                    "文件读取": "high", "反序列化": "critical", "未授权访问": "medium",
                    "默认口令": "medium", "信息泄露": "medium", "XXE": "high",
                    "SSRF": "high", "XSS": "medium", "权限绕过": "medium"}
    severity = severity_map.get(vuln_type, "high")

    filename_base, class_name, poc_id = build_poc_names(entry, idx)

    code = f'''"""{name} POC

漏洞说明:
    {name}

参考:
    - {entry.get("source", "")}: {entry.get("file", "")}
'''
    if fofa:
        code += f'''    - FOFA: {fofa}
'''
    code += f'''"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult


class {class_name}(BasePOC):
    name = "{name}"
    severity = "{severity}"
    category = "{vuln_type}"
    poc_id = "{poc_id}"
    cve = {cve_str}

    async def check(self):
        # TODO: 根据以下 Payload 实现检测逻辑
        # 参考文件: {entry.get("file", "")}
'''
    if fofa:
        code += f'''        # FOFA 指纹: {fofa}
'''
    code += f'''        #
        # 建议验证方式（选择一种）：
        # 1. 时间延迟验证（RCE/SQLi）: 发送无害命令如 ping/sleep，对比响应耗时
        # 2. 特征匹配验证（文件读取）: 读取已知文件如 /etc/passwd，匹配特征字符串
        # 3. 状态码/响应体验证: 发送特定 Payload，检查响应状态或内容变化
        #
        pass
'''
    return code, f"{filename_base}.py"


def save_poc_file(code: str, filename: str) -> str:
    """保存生成的 POC 文件。"""
    POC_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    filepath = POC_OUTPUT_DIR / filename
    counter = 1
    while filepath.exists():
        stem = Path(filename).stem
        suffix = Path(filename).suffix
        filepath = POC_OUTPUT_DIR / f"{stem}_{counter}{suffix}"
        counter += 1
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(code)
    return str(filepath)


def main():
    parser = argparse.ArgumentParser(description="POC 索引查询工具")
    parser.add_argument("--type", help="按漏洞类型筛选 (RCE/SQL注入/文件上传/...)")
    parser.add_argument("--vendor", help="按厂商筛选")
    parser.add_argument("--product", help="按产品筛选")
    parser.add_argument("--keyword", help="关键词模糊搜索 (名称/厂商/产品)")
    parser.add_argument("--cve", help="按 CVE 编号搜索")
    parser.add_argument("--fofa", help="按 FOFA 语法关键词搜索")
    parser.add_argument("--has-payload", action="store_true", help="只显示包含可执行 Payload 的 POC")
    parser.add_argument("--source", help="按来源筛选 (eeeeeeeeee-code/POC 或 gobysec/GobyVuls)")
    parser.add_argument("--limit", type=int, default=20, help="最多显示条数 (默认20)")
    parser.add_argument("--min-size", type=int, default=0, help="最小文件大小（字节），过滤占位符 (默认0)")
    parser.add_argument("--sort", choices=["quality", "cvss", "size"], default="quality",
                        help="排序方式: quality=质量分(默认), cvss=CVSS评分, size=文件大小")
    parser.add_argument("--list-vendors", action="store_true", help="列出所有厂商及数量")
    parser.add_argument("--list-types", action="store_true", help="列出所有漏洞类型及数量")
    parser.add_argument("--raw", action="store_true", help="以 JSON 格式输出原始数据")
    parser.add_argument("--gen-poc", action="store_true",
                        help="为查询结果自动生成 BasePOC 骨架代码到 modules/poc/")

    args = parser.parse_args()
    data = load_index()
    entries = data["entries"]

    # 列表模式
    if args.list_vendors:
        vendors = {}
        for e in entries:
            v = e.get("vendor")
            if v:
                vendors[v] = vendors.get(v, 0) + 1
        print("=== 厂商分布 ===")
        for v, c in sorted(vendors.items(), key=lambda x: x[1], reverse=True):
            print(f"  {v}: {c}")
        return

    if args.list_types:
        types = data["statistics"]["by_type"]
        print("=== 漏洞类型分布 ===")
        for t, c in sorted(types.items(), key=lambda x: x[1], reverse=True):
            print(f"  {t}: {c}")
        return

    # 筛选
    results = entries

    if args.type:
        results = [e for e in results if e.get("vuln_type") == args.type]

    if args.vendor:
        results = [e for e in results if args.vendor.lower() in (e.get("vendor") or "").lower()]

    if args.product:
        results = [e for e in results if args.product.lower() in (e.get("product") or "").lower()]

    if args.keyword:
        kw = args.keyword.lower()
        results = [
            e for e in results
            if kw in e["name"].lower()
            or kw in (e.get("vendor") or "").lower()
            or kw in (e.get("product") or "").lower()
        ]

    if args.cve:
        cve_upper = args.cve.upper()
        results = [e for e in results if e.get("cve") and any(cve_upper in c for c in e["cve"])]

    if args.fofa:
        results = [e for e in results if e.get("fofa") and args.fofa.lower() in e["fofa"].lower()]

    if args.has_payload:
        results = [e for e in results if e.get("has_payload")]

    if args.source:
        results = [e for e in results if e.get("source") == args.source]

    if args.min_size > 0:
        results = [e for e in results if e.get("file_size", 0) >= args.min_size]

    # 排序
    sort_key = {
        "quality": lambda e: (e.get("quality_score", 0), e.get("cvss") or 0),
        "cvss": lambda e: e.get("cvss") or 0,
        "size": lambda e: e.get("file_size", 0),
    }[args.sort]
    results = sorted(results, key=sort_key, reverse=True)

    print(f"共找到 {len(results)} 条记录 (限制显示前 {args.limit} 条)\n")

    if args.gen_poc:
        print("=== 自动生成 POC 骨架 ===")
        for idx, e in enumerate(results[: args.limit], 1):
            code, filename = generate_poc_skeleton(e, idx)
            saved_path = save_poc_file(code, filename)
            print(f"[{idx}] {e['name']}")
            print(f"    -> {saved_path}")
        print(f"\n共生成 {min(len(results), args.limit)} 个 POC 骨架文件")
        print("提示: 打开生成的文件，在 check() 方法中补充检测逻辑")
        return

    if args.raw:
        print(json.dumps(results[: args.limit], ensure_ascii=False, indent=2))
    else:
        for idx, e in enumerate(results[: args.limit], 1):
            print_entry(e, idx)


if __name__ == "__main__":
    main()
