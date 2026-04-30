"""
HTTP 方法篡改检测 POC
检测目标是否对 HTTP 方法处理不当，可能导致访问控制绕过
"""
from modules.poc.base import BasePOC, ScanResult


class HTTPMethodTamperingPOC(BasePOC):
    tags = ["method_tampering"]
    """HTTP 方法篡改检测"""

    name = "HTTP方法篡改"
    severity = "中危"
    description = "检测目标是否对 HTTP 方法处理不当，可能导致访问控制绕过"

    # 需要保护的敏感端点
    SENSITIVE_ENDPOINTS = [
        "/admin",
        "/admin/",
        "/administrator",
        "/manager",
        "/console",
        "/config",
        "/settings",
        "/api/admin",
        "/api/config",
        "/api/users",
        "/api/settings",
        "/.env",
        "/.git/config",
        "/backup.zip",
        "/debug",
        "/server-status",
        "/actuator",
        "/actuator/",
    ]

    # 用于绕过的方法
    TAMPER_METHODS = [
        "HEAD",
        "OPTIONS",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "TRACE",
        "TRACK",
        "CONNECT",
        "PURGE",
    ]

    async def check(self):
        """检测 HTTP 方法篡改漏洞"""
        found_any = False

        # 获取基线 (GET 请求)
        base_resp = await self.http.get(self.target.url)
        if not base_resp:
            return None
        base_status = base_resp.get("status", 0)
        base_text_len = len(base_resp.get("text", ""))

        # 检测1: OPTIONS 方法泄露敏感信息
        resp = await self.http.options(self.target.url)
        if resp:
            resp_headers = resp.get("headers", {})
            allow = resp_headers.get("allow", "")
            if allow:
                # 检查是否暴露了危险方法
                dangerous_methods = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]
                exposed = [m for m in dangerous_methods if m in allow]
                if exposed:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name=self.name, severity="低危",
                        target=self.target.url,
                        detail=f"OPTIONS 方法暴露了危险 HTTP 方法: {', '.join(exposed)}",
                        evidence=f"Allow: {allow}",
                        solution="在 Web 服务器配置中限制允许的 HTTP 方法；"
                                 "只允许 GET, POST, OPTIONS, HEAD"
                    ))
                    found_any = True

        # 检测2: 方法混淆绕过访问控制
        for endpoint in self.SENSITIVE_ENDPOINTS[:5]:
            test_url = self.target.url.rstrip("/") + endpoint

            # 先尝试 GET
            get_resp = await self.http.get(test_url)
            if not get_resp:
                continue
            get_status = get_resp.get("status", 0)

            # 如果 GET 返回 403/401，尝试其他方法
            if get_status in [401, 403]:
                for method in ["POST", "HEAD", "OPTIONS"]:
                    resp = await self.http.request(method, test_url)
                    if not resp:
                        continue
                    status = resp.get("status", 0)

                    # 方法混淆绕过
                    if status == 200 or (status not in [401, 403] and status != get_status):
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="HTTP方法绕过",
                            severity="中危",
                            target=test_url,
                            detail=f"通过 HTTP 方法混淆绕过访问控制 (GET→{method})",
                            evidence=f"GET 状态: {get_status}\n"
                                     f"{method} 状态: {status}\n"
                                     f"端点: {endpoint}",
                            solution="对所有 HTTP 方法实施统一的访问控制；"
                                     "不要依赖 HTTP 方法进行权限控制"
                        ))
                        found_any = True
                        break

            # 检测3: 未授权访问敏感端点 (状态码 200)
            if get_status == 200:
                text = get_resp.get("text", "")
                # 检查是否包含管理界面特征
                admin_indicators = ["admin", "manage", "config", "setting", "user list"]
                for ind in admin_indicators:
                    if ind in text.lower() and ind not in (await self.http.get(self.target.url)).get("text", "").lower():
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="敏感端点未授权访问",
                            severity="高危",
                            target=test_url,
                            detail=f"敏感端点 {endpoint} 可未授权访问",
                            evidence=f"端点: {endpoint}\n状态码: 200\n"
                                     f"包含管理界面特征: {ind}",
                            solution="为所有敏感端点实施强认证和授权；"
                                     "配置访问控制列表 (ACL)"
                        ))
                        found_any = True
                        break

        # 检测4: HTTP 方法覆盖 (通过 X-HTTP-Method-Override 头)
        override_headers = [
            {"X-HTTP-Method-Override": "GET"},
            {"X-HTTP-Method": "GET"},
            {"X-Method-Override": "GET"},
        ]
        for headers in override_headers:
            resp = await self.http.post(self.target.url, headers=headers)
            if resp and resp.get("status", 0) == 200:
                # 可能方法被覆盖
                pass  # 需要更复杂的验证

        return found_any if found_any else None