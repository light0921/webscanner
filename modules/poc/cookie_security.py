"""Cookie 安全标志缺失检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO


class CookieSecurityPOC(BasePOC):
    tags = ["auth", "cookie"]
    name = "Cookie 安全属性缺失"
    passive = True  # 被动检测：只分析正常响应的Set-Cookie头
    severity = SEVERITY_MEDIUM
    category = "安全配置问题"

    # 需要检查的安全标志
    REQUIRED_FLAGS = ["httponly", "secure", "samesite"]

    async def check(self):
        resp = await self.http.get(self.target.url)
        if not resp:
            return None

        cookies = resp.get("cookies", {})
        headers = resp.get("headers", {})

        # 也从 Set-Cookie 响应头解析（更可靠）
        set_cookie_headers = []
        for h, v in headers.items():
            if h.lower() == "set-cookie":
                set_cookie_headers.append(v)

        if not cookies and not set_cookie_headers:
            return None

        issues = []
        cookie_details = []

        # 解析每个 Set-Cookie 头
        for sc in set_cookie_headers:
            sc_lower = sc.lower()
            cookie_name = sc.split("=")[0] if "=" in sc else sc
            missing_flags = []

            if "httponly" not in sc_lower:
                missing_flags.append("HttpOnly")
            if "secure" not in sc_lower:
                missing_flags.append("Secure")
            if "samesite" not in sc_lower:
                missing_flags.append("SameSite")

            if missing_flags:
                issues.append((cookie_name, missing_flags, sc[:100]))
                cookie_details.append(
                    f"Cookie [{cookie_name}]: 缺失 {', '.join(missing_flags)}"
                )

        # 如果没有 Set-Cookie 头，但有 cookies（可能是之前设置的），也做检查
        if not set_cookie_headers and cookies:
            # 无法判断标志，跳过（aiohttp CookieJar 不暴露标志）
            pass

        if not issues:
            return None

        # 判断严重程度
        severity = SEVERITY_LOW
        high_risk_names = ["session", "sid", "jsessionid", "phpsessid",
                           "aspsessionid", "connect.sid", "token"]
        for cookie_name, flags, _ in issues:
            if any(hk in cookie_name.lower() for hk in high_risk_names):
                if "httponly" in [f.lower() for f in flags]:
                    severity = SEVERITY_MEDIUM
                if "secure" in [f.lower() for f in flags]:
                    severity = SEVERITY_MEDIUM

        if any("secure" in [f.lower() for f in flags] for _, flags, _ in issues):
            severity = SEVERITY_MEDIUM  # 非 HTTPS 环境 Secure 无效，但仍是问题

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=severity,
            target=self.target.url,
            detail=f"共 {len(issues)} 个 Cookie 缺失安全属性",
            evidence="\n".join(cookie_details[:5]),
            solution="在 Set-Cookie 响应头中增加安全属性:\n"
                     "  Set-Cookie: sessionid=xxx; HttpOnly; Secure; SameSite=Strict\n\n"
                     "各属性说明:\n"
                     "  - HttpOnly: 防止 JavaScript 读取 Cookie（防 XSS 窃取）\n"
                     "  - Secure: 仅通过 HTTPS 传输 Cookie\n"
                     "  - SameSite=Strict/Lax: 防止 CSRF 攻击\n"
                     "若站点使用 Spring Boot，可在配置中设置:\n"
                     "  server.servlet.session.cookie.http-only=true\n"
                     "  server.servlet.session.cookie.secure=true\n"
                     "  server.servlet.session.cookie.same-site=strict"
        ))
        return True