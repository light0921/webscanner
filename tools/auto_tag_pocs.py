"""自动为 modules/poc/ 下的 POC 添加 tags 字段

规则：基于文件名和类名自动推断技术栈/漏洞类型标签。
"""

import os
import re
import ast

POC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules", "poc")

# 标签映射：keyword -> [tags]
TAG_MAP = {
    # 技术栈
    "shiro": ["shiro", "java"],
    "spring": ["spring", "java"],
    "struts": ["struts", "java"],
    "fastjson": ["fastjson", "java"],
    "weblogic": ["weblogic", "java"],
    "tomcat": ["tomcat", "java"],
    "jboss": ["jboss", "java"],
    "jetty": ["jetty", "java"],
    "wordpress": ["wordpress", "php"],
    "drupal": ["drupal", "php"],
    "joomla": ["joomla", "php"],
    "thinkphp": ["thinkphp", "php"],
    "laravel": ["laravel", "php"],
    "django": ["django", "python"],
    "express": ["express", "nodejs"],
    "nginx": ["nginx"],
    "apache": ["apache"],
    "iis": ["iis"],
    # 国产系统
    "weaver": ["weaver", "oa"],
    "yonyou": ["yonyou", "oa"],
    "hikvision": ["hikvision"],
    "ruijie": ["ruijie"],
    "seeyon": ["seeyon", "oa"],
    "tongda": ["tongda", "oa"],
    "kingdee": ["kingdee", "oa"],
    # 漏洞类型
    "sqli": ["sqli", "injection"],
    "sql": ["sqli", "injection"],
    "xss": ["xss"],
    "ssrf": ["ssrf"],
    "xxe": ["xxe"],
    "cmdi": ["cmdi", "rce"],
    "ssti": ["ssti", "rce"],
    "rce": ["rce"],
    "lfi": ["lfi"],
    "file_inclusion": ["lfi"],
    "file_upload": ["file_upload", "rce"],
    "csrf": ["csrf"],
    "cors": ["cors"],
    "crlf": ["crlf"],
    "idor": ["idor"],
    "jwt": ["jwt"],
    "deserialization": ["deserialization", "java"],
    "log4j": ["log4j", "java", "rce"],
    "nosql": ["nosql", "injection"],
    "graphql": ["graphql"],
    "swagger": ["swagger", "api"],
    "actuator": ["spring", "actuator", "java"],
    "backup": ["backup", "info_leak"],
    "env": ["env", "info_leak"],
    "git": ["git", "info_leak"],
    "saml": ["saml"],
    "oauth": ["oauth"],
    "weak_pass": ["weak_pass", "auth"],
    "password_policy": ["password_policy", "auth"],
    "session_fixation": ["session", "auth"],
    "cache_poisoning": ["cache_poisoning"],
    "host_header": ["host_header"],
    "method_tampering": ["method_tampering"],
    "request_smuggling": ["request_smuggling"],
    "prototype_pollution": ["prototype_pollution", "nodejs"],
    "rate_limit": ["rate_limit"],
    "dns_rebinding": ["dns_rebinding"],
    "open_redirect": ["open_redirect"],
    "web_cache_deception": ["web_cache_deception"],
    "websocket": ["websocket"],
    "sensitive_leak": ["sensitive_leak", "info_leak"],
    "directory_listing": ["directory_listing", "info_leak"],
    "dangerous_methods": ["dangerous_methods"],
    "http_headers": ["http_headers", "info_leak"],
    "cookie_security": ["cookie", "auth"],
    "ssl_tls": ["ssl", "tls"],
    "api_security": ["api"],
    "auth_bypass": ["auth_bypass", "auth"],
    "aws_metadata": ["aws", "ssrf"],
    "common_rce": ["rce"],
}


def infer_tags(filename: str, class_name: str) -> list:
    """根据文件名和类名推断标签"""
    text = f"{filename.lower()} {class_name.lower()}"
    tags = set()
    for keyword, tag_list in TAG_MAP.items():
        if keyword in text:
            tags.update(tag_list)
    return sorted(tags)


def has_tags_field(content: str) -> bool:
    """检查类是否已有 tags 字段"""
    return "tags" in content and "tags:" in content or "tags =" in content


def add_tags_to_file(filepath: str):
    """在 POC 文件的类定义中添加 tags 字段"""
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    filename = os.path.basename(filepath)
    if filename == "base.py":
        return

    # 提取类名（继承 BasePOC 的类）
    match = re.search(r'class\s+(\w+POC)\s*\([^)]*BasePOC[^)]*\):', content)
    if not match:
        return
    class_name = match.group(1)

    # 如果已有 tags 字段则跳过
    if has_tags_field(content):
        return

    tags = infer_tags(filename, class_name)
    if not tags:
        return  # 通用型 POC 不强行加空标签

    tags_str = ", ".join(f'"{t}"' for t in tags)
    tags_line = f'    tags = [{tags_str}]'

    # 在 class 定义后的第一个属性行之前插入 tags
    # 找到 class 定义行，然后在它的下一个非空行之前插入
    lines = content.splitlines()
    class_idx = None
    for i, line in enumerate(lines):
        if f"class {class_name}" in line:
            class_idx = i
            break
    if class_idx is None:
        return

    # 找到类体中第一个有缩进的属性定义（name/severity/category/passive）
    insert_idx = class_idx + 1
    for i in range(class_idx + 1, len(lines)):
        if lines[i].strip() and not lines[i].strip().startswith("#"):
            if lines[i].startswith("    ") or lines[i].startswith("\t"):
                insert_idx = i
                break
            else:
                break

    lines.insert(insert_idx, tags_line)
    new_content = "\n".join(lines)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(new_content)

    return tags


def main():
    updated = 0
    skipped = 0
    for filename in sorted(os.listdir(POC_DIR)):
        if not filename.endswith(".py") or filename.startswith("_"):
            continue
        filepath = os.path.join(POC_DIR, filename)
        tags = add_tags_to_file(filepath)
        if tags:
            print(f"[+] {filename} -> tags={tags}")
            updated += 1
        else:
            skipped += 1
    print(f"\n完成: 更新 {updated} 个, 跳过 {skipped} 个")


if __name__ == "__main__":
    main()
