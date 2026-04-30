"""HTTP安全响应头检测POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_INFO


class HTTPHeadersPOC(BasePOC):
    tags = ["http_headers", "info_leak"]
    name = "HTTP安全响应头缺失"
    passive = True  # 被动检测：只分析正常响应头，不发送攻击payload
    severity = SEVERITY_LOW
    category = "安全配置问题"

    # 必检安全头及对应描述
    REQUIRED_HEADERS = [
        ("x-frame-options",        "X-Frame-Options",         "防点击劫持"),
        ("x-content-type-options", "X-Content-Type-Options",  "防MIME嗅探"),
        ("content-security-policy","Content-Security-Policy", "防XSS/注入"),
        ("strict-transport-security", "Strict-Transport-Security", "强制HTTPS"),
        ("x-xss-protection",       "X-XSS-Protection",        "旧版浏览器XSS过滤"),
        ("referrer-policy",        "Referrer-Policy",         "防Referrer泄露"),
        ("permissions-policy",     "Permissions-Policy",      "限制浏览器功能API"),
    ]

    # 高危缺失（不直接影响RCE但容易被评分体系扣分）
    HIGH_PRIORITY_MISSING = [
        "x-frame-options", "content-security-policy", "strict-transport-security",
    ]

    async def check(self):
        resp = await self.http.get(self.target.url)
        if not resp:
            return None

        headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}
        missing = []
        missing_high_priority = []

        for header_key, header_name, description in self.REQUIRED_HEADERS:
            if header_key not in headers:
                missing.append((header_name, description))
                if header_key in self.HIGH_PRIORITY_MISSING:
                    missing_high_priority.append((header_name, description))

        if not missing:
            return None

        # 发现缺失头
        detail_parts = []
        evidence_parts = []
        for name, desc in missing:
            detail_parts.append(f"{name}({desc})")
        for name, desc in missing_high_priority:
            evidence_parts.append(f"{name} - {desc}")

        severity = SEVERITY_LOW
        detail_prefix = "多个HTTP安全响应头缺失"
        if missing_high_priority:
            severity = SEVERITY_MEDIUM
            detail_prefix = "关键HTTP安全响应头缺失"

        self.logger.add_result(ScanResult(
            module="漏洞扫描", name=self.name, severity=severity,
            target=self.target.url,
            detail=f"{detail_prefix}，影响安全评分: {', '.join(detail_parts)}",
            evidence=f"缺失的安全头:\n" + "\n".join(f"  - {n}: {d}" for n, d in missing_high_priority or missing),
            solution="在Web服务器/反向代理层统一配置安全响应头，推荐配置:\n"
                     "X-Frame-Options: DENY\n"
                     "X-Content-Type-Options: nosniff\n"
                     "Content-Security-Policy: default-src 'self'\n"
                     "Strict-Transport-Security: max-age=31536000; includeSubDomains"
        ))
        return True