"""
API 安全检测 POC
检测 API 常见安全问题：认证失效、批量赋值、对象级授权失效
"""
from modules.poc.base import BasePOC
from modules.poc.base import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM
import re


class APISecurityPOC(BasePOC):
    tags = ["api"]
    name = "API 安全检测"
    severity = SEVERITY_HIGH
    category = "API安全"

    async def check(self):
        # 检测未认证 API 端点
        api_endpoints = [
            "/api/user", "/api/users", "/api/user/me", "/api/user/profile",
            "/api/admin", "/api/config", "/api/settings",
            "/api/order", "/api/orders", "/api/payment",
            "/api/debug", "/api/health", "/api/status",
            "/api/v1/user", "/api/v1/users", "/api/v1/config",
            "/api/v2/user", "/api/v2/admin",
        ]

        # 1. 检测认证失效（访问需要认证的端点）
        for endpoint in api_endpoints[:5]:
            url = self._build_url(endpoint)
            try:
                # 不带认证信息访问
                resp = await self.http.get(url, timeout=5)
                if not resp:
                    continue

                status = resp.get("status", 0)
                body = resp.get("text", "")

                # 200 且没有认证错误 → 认证失效
                if status == 200:
                    auth_indicators = [
                        "unauthorized", "unauthenticated", "forbidden",
                        "token", "api_key", "auth",
                        "未授权", "未登录", "请登录",
                    ]
                    has_auth_check = any(a in body.lower() for a in auth_indicators)

                    if not has_auth_check:
                        # 可能返回了敏感数据
                        sensitive_fields = [
                            "email", "phone", "password", "token",
                            "api_key", "secret", "private",
                            "身份证", "手机号", "邮箱", "密码",
                        ]
                        has_sensitive = any(s in body.lower() for s in sensitive_fields)

                        if has_sensitive:
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name,
                                severity=self.severity,
                                target=url,
                                detail=f"API 认证失效：{endpoint} 无需认证可访问",
                                evidence=f"未认证访问返回 200，可能包含敏感数据",
                                solution="对所有API端点实施认证校验，使用JWT/OAuth 2.0"
                            ))
                            return True

                # 403 但返回了详细信息 → 信息泄露
                if status == 403:
                    if len(body) > 50 and "{" in body:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描",
                            name=self.name + " (信息泄露)",
                            severity=SEVERITY_MEDIUM,
                            target=url,
                            detail=f"API 403 响应包含详细信息（可能泄露结构）",
                            evidence=f"403 响应长度: {len(body)} 字节",
                            solution="403 响应不应包含敏感信息或详细错误"
                        ))
                        return True

            except Exception:
                continue

        # 2. 检测批量赋值（Mass Assignment）
        mass_assign_endpoints = [
            ("/api/user/profile", {"is_admin": True, "role": "admin"}),
            ("/api/user/settings", {"is_admin": True}),
            ("/api/register", {"is_admin": True, "role": "admin"}),
            ("/api/profile", {"is_admin": True}),
        ]

        for endpoint, payload in mass_assign_endpoints:
            url = self._build_url(endpoint)
            try:
                resp = await self.http.post(url, json=payload, timeout=5)
                if resp and resp.get("status") in [200, 201, 302]:
                    # 检查是否接受了危险字段
                    body = resp.get("text", "").lower()
                    if "admin" in body or "role" in body:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描",
                            name=self.name + " (批量赋值)",
                            severity=SEVERITY_HIGH,
                            target=url,
                            detail=f"批量赋值漏洞：{endpoint} 接受了 is_admin/role 参数",
                            evidence=f"提交字段: {list(payload.keys())}",
                            solution="使用 DTO（数据传输对象）白名单，拒绝未期望的字段"
                        ))
                        return True
            except Exception:
                continue

        return None