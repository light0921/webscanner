"""危险 HTTP 方法（TRACE/OPTIONS）开启检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_MEDIUM, SEVERITY_LOW


class DangerousMethodsPOC(BasePOC):
    tags = ["dangerous_methods"]
    name = "危险 HTTP 方法开启（TRACE/OPTIONS）"
    severity = SEVERITY_LOW
    category = "安全配置问题"

    # 要检测的危险方法
    DANGEROUS_METHODS = ["TRACE", "TRACK", "OPTIONS"]

    # TRACE 响应特征（XST 攻击）
    TRACE_SIGNATURES = [
        "TRACE / HTTP",           # 请求行回显
        "<h1>TRACE",              # IIS TRACE 响应
        "TRACE ",                 # Apache TRACE 响应
        '<?xml version="1.0"', # TRACE 返回 XML
    ]

    # OPTIONS 响应特征
    OPTIONS_SIGNATURES = [
        "Allow:",                   # 标准 OPTIONS 响应头
        "Public:",                  # IIS 旧版
    ]

    async def check(self):
        findings = []

        # 1. 检测 TRACE / TRACK 方法
        for method in ["TRACE", "TRACK"]:
            resp = await self._send_method(method)
            if not resp:
                continue
            status = resp.get("status", 0)
            text = resp.get("text", "")

            # TRACE 通常返回 200 或 405
            if status not in (200, 405):
                continue

            # 200 时：验证是否为真正的 XST 回显（请求行回显）
            # 很多CDN/代理返回200但只是普通页面，不是真正的TRACE支持
            if status == 200:
                # XST 特征：响应中必须包含请求行回显（如 "TRACE / HTTP"）
                # 或包含请求中的自定义头（用于确认回显）
                is_xst = False
                for sig in self.TRACE_SIGNATURES:
                    if sig in text:
                        is_xst = True
                        break
                # 额外验证：发送带自定义头的TRACE，检查是否回显
                if not is_xst:
                    is_xst = await self._verify_xst(method)

                if is_xst:
                    evidence = text[:300] if text else ""
                    # 现代浏览器已缓解XST（SameSite Cookie、CSP等）
                    # 公网CDN/代理支持TRACE是常见行为，统一降为中危
                    findings.append({
                        "method": method,
                        "severity": "medium",
                        "detail": f"HTTP {method} 方法已开启（可导致 XST 攻击）",
                        "evidence": evidence,
                    })
                # 如果不是真正的XST回显，只是CDN返回的普通200，不报漏洞

            # 405 = 方法被拒绝，但存在（泄露支持的方法）
            elif status == 405:
                allow = resp.get("headers", {}).get("Allow", "")
                if method.upper() in allow.upper():
                    findings.append({
                        "method": method,
                        "severity": "low",
                        "detail": f"HTTP {method} 方法返回 405，但 Allow 头包含该方法",
                        "evidence": f"Allow: {allow}",
                    })

        # 2. 检测 OPTIONS 方法（泄露支持的方法列表）
        options_resp = await self._send_method("OPTIONS")
        if options_resp:
            status = options_resp.get("status", 0)
            headers = options_resp.get("headers", {})
            allow = headers.get("Allow", "")
            public = headers.get("Public", "")

            if allow or public:
                methods = allow or public
                dangerous = [m for m in ["PUT", "DELETE", "TRACE", "TRACK", "PATCH"]
                            if m in methods.upper()]
                severity = "medium" if dangerous else "low"
                detail = f"OPTIONS 方法开启，泄露支持的方法: {methods}"
                if dangerous:
                    detail += f"，含危险方法: {', '.join(dangerous)}"

                findings.append({
                    "method": "OPTIONS",
                    "severity": severity,
                    "detail": detail,
                    "evidence": f"Allow: {allow}\nPublic: {public}",
                })

        if not findings:
            return None

        # 汇总结果
        max_severity = "low"
        for f in findings:
            if f["severity"] == "high":
                max_severity = "high"
                break
            if f["severity"] == "medium" and max_severity != "high":
                max_severity = "medium"

        from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW
        sev = {"high": SEVERITY_HIGH, "medium": SEVERITY_MEDIUM, "low": SEVERITY_LOW}[max_severity]

        evidence_all = "\n---\n".join(f["evidence"] for f in findings if f["evidence"])
        detail_all = "；".join(f["detail"] for f in findings)

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=sev,
            target=self.target.url,
            detail=detail_all,
            evidence=evidence_all,
            solution="1. 禁用 TRACE/TRACK 方法：\n"
                     "   Apache: TraceEnable Off\n"
                     "   Nginx: 在 location 中限制 allow_methods\n"
                     "   IIS: 在 ISAPI 筛选器中移除 TRACE 映射\n"
                     "2. 限制 OPTIONS 方法返回的方法列表，仅保留 GET/POST/HEAD\n"
                     "3. 使用 WAF 拦截 TRACE 请求"
        ))
        return True

    async def _verify_xst(self, method: str) -> bool:
        """验证是否为真正的 XST 回显：发送带自定义头的请求，检查是否回显"""
        try:
            custom_header = {"X-Scanner-Test": "xst-verify-12345"}
            resp = await self.http.request(method, self.target.url, headers=custom_header)
            if not resp:
                return False
            text = resp.get("text", "")
            # 如果响应中包含我们发送的自定义头值，说明是真实的回显
            return "xst-verify-12345" in text
        except Exception:
            return False

    async def _send_method(self, method: str):
        """发送非标准 HTTP 方法请求"""
        try:
            # aiohttp 支持自定义方法
            resp = await self.http.request(method, self.target.url)
            return resp
        except Exception:
            return None