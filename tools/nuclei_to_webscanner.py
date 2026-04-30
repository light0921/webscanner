#!/usr/bin/env python3
"""
Nuclei YAML 模板 -> WebScanner Python POC 批量转换器
用法: python nuclei_to_webscanner.py <nuclei_templates_dir> [output_dir]
"""

import os
import re
import yaml
import sys
from pathlib import Path

SEVERITY_MAP = {
    "critical": "SEVERITY_CRITICAL",
    "high":     "SEVERITY_HIGH",
    "medium":   "SEVERITY_MEDIUM",
    "low":      "SEVERITY_LOW",
    "info":     "SEVERITY_INFO",
}

CATEGORY_KEYWORDS = [
    ("xss",           "跨站脚本(XSS)"),
    ("sqli",          "SQL注入"),
    ("sql",           "SQL注入"),
    ("ssrf",          "服务端请求伪造(SSRF)"),
    ("lfi",           "本地文件包含(LFI)"),
    ("rfi",           "远程文件包含(RFI)"),
    ("rce",           "远程代码执行(RCE)"),
    ("cmdi",          "命令注入"),
    ("ssti",          "服务器端模板注入(SSTI)"),
    ("xxe",           "XML外部实体注入(XXE)"),
    ("deserial",      "反序列化漏洞"),
    ("auth-bypass",   "认证绕过"),
    ("exposure",      "信息泄露"),
    ("leak",          "信息泄露"),
    ("disclosure",    "信息泄露"),
    ("misconfig",     "安全配置错误"),
    ("redirect",      "开放重定向"),
    ("open-redirect", "开放重定向"),
    ("csrf",          "跨站请求伪造(CSRF)"),
    ("upload",        "文件上传漏洞"),
    ("traversal",     "路径穿越"),
    ("cve",           "CVE漏洞"),
    ("wordpress",     "WordPress漏洞"),
    ("wp",            "WordPress漏洞"),
    ("joomla",       "Joomla漏洞"),
    ("drupal",        "Drupal漏洞"),
    ("apache",        "Apache组件漏洞"),
    ("nginx",         "Nginx配置问题"),
    ("spring",        "Spring框架漏洞"),
    ("struts",        "Struts2漏洞"),
    ("log4j",        "Log4j2漏洞"),
    ("fastjson",      "Fastjson漏洞"),
    ("shiro",         "Shiro漏洞"),
    ("jwt",           "JWT安全问题"),
    ("graphql",       "GraphQL安全问题"),
    ("cors",          "CORS配置错误"),
    ("clickjacking",  "Clickjacking漏洞"),
    ("hijack",        "Web页面劫持"),
    ("dos",           "拒绝服务"),
]


def guess_category(tpl_id, tags):
    combined = (tpl_id + " " + " ".join(tags)).lower()
    for kw, label in CATEGORY_KEYWORDS:
        if kw in combined:
            return label
    return "Web安全漏洞"


def sanitize_class(name):
    parts = re.split(r"[-_.]", name)
    cls = "".join(p.capitalize() for p in parts if p)
    if not cls.endswith("POC"):
        cls += "POC"
    if cls and cls[0].isdigit():
        cls = "_" + cls
    return cls


def has_interactsh(matchers):
    for m in matchers:
        t = m.get("type", "")
        if t in ("interactsh_protocol", "interactsh_request"):
            return True
        for expr in m.get("dsl", []):
            if "interactsh" in expr.lower():
                return True
    return False


def get_test_payloads(tpl_id):
    """根据 Nuclei 模板 ID 生成对应的测试 payload"""
    lid = tpl_id.lower()
    if "xss" in lid:
        return ['"<script>alert(1)</script>"', '"<img src=x onerror=alert(1)>"']
    if "sql" in lid or "sqli" in lid:
        return ['"1\' OR 1=1-- "', '"1 AND 1=2"']
    if "ssrf" in lid:
        return ['"http://169.254.169.254/latest/meta-data/"', '"http://127.0.0.1:80"']
    if "lfi" in lid or "traversal" in lid:
        return ['"../../../../etc/passwd"', '"....//....//etc/passwd"']
    if "rce" in lid or "cmdi" in lid:
        return ['";id;"', '"|id"']
    if "ssti" in lid:
        return ['"{{7*7}}"', '"${7*7}"']
    if "xxe" in lid:
        return ['"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \\"file:///etc/passwd\\">]>"']
    if "redirect" in lid or "open-redirect" in lid:
        return ['"http://evil.com"', '"//evil.com"']
    if "cors" in lid:
        return ['""']  # CORS 检查响应头
    # 默认通用 payload
    return ['"PAYLOAD_TEST_12345"', '"TEST_PAYLOAD_67890"']


def build_check_code(tpl):
    """
    根据 Nuclei 模板生成 check() 方法代码
    返回 Python 代码字符串
    """
    tpl_id = tpl.get("id", "unknown")
    info = tpl.get("info", {})
    requests_block = tpl.get("http", tpl.get("requests", []))
    if not isinstance(requests_block, list):
        requests_block = []

    lines = []
    lines.append("        target_url = self.target.url.rstrip('/')")
    lines.append("")
    lines.append("        # 基线请求")
    lines.append("        base_resp = await self.http.get(target_url)")
    lines.append("        base_text = base_resp.get('text', '') if base_resp else ''")
    lines.append("        base_status = base_resp.get('status', 0) if base_resp else 0")
    lines.append("")

    test_payloads = get_test_payloads(tpl_id)

    for i, req in enumerate(requests_block[:5]):
        method = req.get("method", "GET").upper()
        paths = req.get("path", req.get("paths", []))
        body = req.get("body", "")
        req_headers = req.get("headers", {})
        matchers = req.get("matchers", [])
        matchers_cond = req.get("matchers-condition", "or")

        if not paths:
            continue

        lines.append("        # --- 请求块 {} ---".format(i+1))
        for p in (paths[:3]):
            p_str = str(p)
            # 构建测试 URL：把 Nuclei 模板变量替换成占位符
            # 先处理 {{BaseURL}} 前缀
            p_str = re.sub(r"\{\{BaseURL\}\}", "", p_str)
            p_str = re.sub(r"\{\{Scheme\}\}://\{\{Host\}\}", "", p_str)
            # 把其他 {{}} 变量替换成 PAYLOAD 占位符
            p_str = re.sub(r"\{\{[^}]+\}\}", "PAYLOAD", p_str)

            # 为每个 payload 生成测试代码
            for pi, payload_expr in enumerate(test_payloads[:2]):
                # 把 PAYLOAD 替换成实际的 payload 变量名
                test_path = p_str.replace("PAYLOAD", "{" + "payload{}".format(pi) + "}")
                url_expr = 'f"{{target_url}}{}"'.format(test_path)

                lines.append("        # 路径: {}".format(p_str[:80]))
                lines.append("        payload{} = {}".format(pi, payload_expr))
                lines.append("        test_url = {}".format(url_expr))

                if method == "GET":
                    lines.append("        resp = await self.http.get(test_url)")
                elif method == "POST":
                    if body:
                        lines.append('        resp = await self.http.post(test_url, data="{}")'.format(body.replace('"', '\\"')))
                    else:
                        lines.append("        resp = await self.http.post(test_url)")
                else:
                    lines.append("        resp = await self.http.request('{}', test_url)".format(method.lower()))

                lines.append("        if not resp: continue")
                lines.append("        text = resp.get('text', '')")
                lines.append("        status = resp.get('status', 0)")
                lines.append("        headers_str = str(resp.get('headers', {}))")
                lines.append("")

                # 生成 matchers 检测代码
                if matchers:
                    matcher_code = gen_matcher_code(matchers, matchers_cond, i)
                    lines.append(matcher_code)
                else:
                    # 无 matchers：简单启发式
                    lines.append("        # 无 matchers，启发式检测（需人工审核）")
                    lines.append("        if status != base_status or (text != base_text and len(text) > 0):")
                    lines.append('            self.logger.add_result(ScanResult(')
                    lines.append('                module="漏洞扫描",')
                    lines.append('                name=self.name,')
                    lines.append('                severity=self.severity,')
                    lines.append('                target=test_url,')
                    lines.append('                detail="疑似存在漏洞（启发式检测，需人工验证）",')
                    lines.append('                evidence=f"Payload: {test_url}",')
                    lines.append('                solution="请人工验证该问题"')
                    lines.append('            ))')
                    lines.append('            return True')
                lines.append("")

    if len(lines) <= 6:
        lines.append("        # TODO: 该模板检测逻辑复杂，请人工完善")
        lines.append("        # 原始 Nuclei ID: {}".format(tpl_id))
        lines.append("        pass")

    return "\n".join(lines)


def gen_matcher_code(matchers, condition, req_idx):
    """为一组 matchers 生成 Python 检测代码"""
    lines = []
    condition = condition.lower()

    for j, m in enumerate(matchers[:4]):
        mtype = m.get("type", "word")
        mcond = m.get("condition", "or")
        part = m.get("part", "body")

        var_map = {
            "body": "text",
            "header": "headers_str",
            "headers": "headers_str",
            "status": "status",
            "all": "text + headers_str",
        }
        target_var = var_map.get(part, "text")

        if mtype == "word":
            words = m.get("words", [])
            if not words:
                continue
            comment = "        # Matcher {}: word match (condition={})".format(j+1, mcond)
            lines.append(comment)
            for w in words[:5]:
                if len(w) < 3:
                    continue
                w_esc = w.replace('\\', '\\\\').replace('"', '\\"')
                lines.append('        if "{}" in {}.lower():'.format(w_esc, target_var))
                lines.append('            self.logger.add_result(ScanResult(')
                lines.append('                module="漏洞扫描",')
                lines.append('                name=self.name,')
                lines.append('                severity=self.severity,')
                lines.append('                target=test_url,')
                lines.append('                detail=f"{{self.name}} (word match)",')
                lines.append('                evidence=f"Matched: {}\\nPayload: {{test_url}}",'.format(w_esc[:50]))
                lines.append('                solution="请根据漏洞类型采取对应修复措施"')
                lines.append('            ))')
                lines.append('            return True')
            lines.append("")

        elif mtype == "regex":
            regexes = m.get("regex", m.get("regexes", []))
            comment = "        # Matcher {}: regex match".format(j+1)
            lines.append(comment)
            for r in regexes[:3]:
                r_esc = r.replace('\\', '\\\\').replace('"', '\\"')
                lines.append('        if re.search(r"{}", {}, re.IGNORECASE):'.format(r_esc, target_var))
                lines.append('            self.logger.add_result(ScanResult(')
                lines.append('                module="漏洞扫描",')
                lines.append('                name=self.name,')
                lines.append('                severity=self.severity,')
                lines.append('                target=test_url,')
                lines.append('                detail=f"{{self.name}} (regex match)",')
                lines.append('                evidence=f"Regex: {}\\nPayload: {{test_url}}",'.format(r_esc[:50]))
                lines.append('                solution="请根据漏洞类型采取对应修复措施"')
                lines.append('            ))')
                lines.append('            return True')
            lines.append("")

        elif mtype == "status":
            statuses = m.get("status", [])
            comment = "        # Matcher {}: status match".format(j+1)
            lines.append(comment)
            for s in statuses:
                lines.append("        if status == {}:".format(s))
                lines.append('            self.logger.add_result(ScanResult(')
                lines.append('                module="漏洞扫描",')
                lines.append('                name=self.name,')
                lines.append('                severity=self.severity,')
                lines.append('                target=test_url,')
                lines.append('                detail=f"{{self.name}} (status {{status}})",')
                lines.append('                evidence=f"Status: {{status}}\\nPayload: {{test_url}}",')
                lines.append('                solution="请根据漏洞类型采取对应修复措施"')
                lines.append('            ))')
                lines.append('            return True')
            lines.append("")

        else:
            lines.append('        # TODO: Matcher 类型 "{}" 需要人工实现'.format(mtype))

    if not lines:
        lines.append('        # TODO: 请人工实现 matchers 检测逻辑')

    return "\n".join(lines)


def convert_one(tpl_path):
    """
    转换单个 YAML 文件
    返回 (success: bool, data: tuple or None, reason: str)
    data = (class_name, py_code, tpl_id) if success
    """
    try:
        with open(tpl_path, "r", encoding="utf-8", errors="replace") as f:
            tpl = yaml.safe_load(f)
    except Exception as e:
        return (False, None, "YAML解析失败: {}".format(e))

    if not tpl or not isinstance(tpl, dict):
        return (False, None, "空或格式错误")

    # 只处理 HTTP 模板
    if "http" not in tpl and "requests" not in tpl:
        return (False, None, "非HTTP模板（跳过）")

    # 检查 interactsh
    requests_block = tpl.get("http", tpl.get("requests", []))
    if isinstance(requests_block, list):
        for req in requests_block:
            if has_interactsh(req.get("matchers", [])):
                return (False, None, "使用interactsh（暂不支持，跳过）")

    info = tpl.get("info", {})
    tpl_id = tpl.get("id", Path(tpl_path).stem)
    name = info.get("name", tpl_id)
    severity = SEVERITY_MAP.get(info.get("severity", "info").lower(), "SEVERITY_INFO")
    description = info.get("description", name)
    if isinstance(description, list):
        description = " ".join(description)
    tags = []
    if isinstance(info.get("tags"), str):
        tags = info.get("tags").split()
    reference = info.get("reference", [])
    if isinstance(reference, list):
        reference = reference[0] if reference else ""
    if isinstance(reference, dict):
        reference = str(reference)

    category = guess_category(tpl_id, tags)
    class_name = sanitize_class(tpl_id)

    # 生成 check 方法代码
    check_body = build_check_code(tpl)

    # 组装完整 Python 文件内容
    py_code = '''"""自动生成自 Nuclei 模板: {tpl_id}
源文件: {src_path}
"""

import re
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import {severity}


class {class_name}(BasePOC):
    name = "{name}"
    severity = {severity}
    category = "{category}"

    async def check(self):
        """{desc}

        原始 Nuclei 模板: {tpl_id}
        参考: {ref}
        """
{check_body}

        return None
'''.format(
        tpl_id=tpl_id,
        src_path=tpl_path,
        severity=severity,
        class_name=class_name,
        name=name.replace('"', '\\"'),
        category=category,
        desc=description.replace('"', '\\"')[:200],
        ref=str(reference)[:200] if reference else "",
        check_body=check_body,
    )

    return (True, (class_name, py_code, tpl_id), "OK")


def main():
    if len(sys.argv) < 2:
        print("用法: python nuclei_to_webscanner.py <nuclei_templates_dir> [output_dir]")
        print("  nuclei_templates_dir: Nuclei 模板仓库根目录")
        print("  output_dir: 输出目录（默认: ./converted_pocs）")
        sys.exit(1)

    templates_dir = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "./converted_pocs"

    if not os.path.isdir(templates_dir):
        print("[!] 目录不存在: {}".format(templates_dir))
        sys.exit(1)

    # 只收集 http/ 目录下的 yaml 文件
    http_dir = os.path.join(templates_dir, "http")
    yaml_files = []
    if os.path.isdir(http_dir):
        for root, _dirs, files in os.walk(http_dir):
            for f in files:
                if f.endswith((".yaml", ".yml")):
                    yaml_files.append(os.path.join(root, f))
    else:
        # 递归扫描所有 yaml
        for root, _dirs, files in os.walk(templates_dir):
            for f in files:
                if f.endswith((".yaml", ".yml")):
                    yaml_files.append(os.path.join(root, f))

    print("[+] 找到 {} 个 YAML 文件".format(len(yaml_files)))
    print("[+] 输出目录: {}".format(output_dir))
    print()

    os.makedirs(output_dir, exist_ok=True)

    stats = {"ok": 0, "skip": 0, "err": 0}
    converted_ids = set()

    for i, yf in enumerate(yaml_files):
        rel = os.path.relpath(yf, templates_dir)
        result, data, reason = convert_one(yf)

        if not result:
            stats["skip"] += 1
            if stats["skip"] <= 10 or stats["skip"] % 500 == 0:
                print("[~] 跳过 [{}]: {} ({})".format(stats["skip"], rel[:60], reason))
            continue

        class_name, py_code, tpl_id = data

        # 去重
        if tpl_id in converted_ids:
            stats["skip"] += 1
            continue
        converted_ids.add(tpl_id)

        # 写入文件
        py_name = tpl_id.replace("-", "_").replace(".", "_") + ".py"
        py_path = os.path.join(output_dir, py_name)
        try:
            with open(py_path, "w", encoding="utf-8") as f:
                f.write(py_code)
            stats["ok"] += 1
            if stats["ok"] <= 20 or stats["ok"] % 100 == 0:
                print("[+] [{}] 转换: {} -> {}".format(stats["ok"], rel[:50], py_name))
        except Exception as e:
            print("[!] 写入失败: {}: {}".format(py_name, e))
            stats["err"] += 1

    print()
    print("===== 转换完成 =====")
    print("  成功: {}".format(stats["ok"]))
    print("  跳过: {} (不支持的类型或重复)".format(stats["skip"]))
    print("  失败: {}".format(stats["err"]))
    print("  输出: {}".format(output_dir))


if __name__ == "__main__":
    main()
