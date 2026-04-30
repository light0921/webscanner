"""
弱密码策略检测 POC
检测目标是否允许弱密码、缺少密码复杂度要求
"""
from modules.poc.base import BasePOC
from modules.poc.base import ScanResult
from core.config import SEVERITY_MEDIUM


class PasswordPolicyPOC(BasePOC):
    tags = ["auth", "password_policy"]
    name = "弱密码策略检测"
    severity = SEVERITY_MEDIUM
    category = "认证安全"

    async def check(self):
        # 检测注册/修改密码/密码重置端点
        endpoints = [
            "/register", "/api/register",
            "/reset-password", "/api/reset-password",
            "/forgot-password", "/api/forgot-password",
            "/change-password", "/api/change-password",
            "/signup", "/api/signup",
            "/user/register", "/account/register",
        ]

        weak_passwords = ["123456", "password", "qwerty", "111111", "abc123"]

        for endpoint in endpoints:
            url = self._build_url(endpoint)
            try:
                resp = await self.http.get(url, timeout=5)
                if not resp or resp.get("status") == 404:
                    continue

                # 尝试注册/重置密码请求
                for weak_pwd in weak_passwords[:2]:
                    test_data = {
                        "password": weak_pwd,
                        "confirm_password": weak_pwd,
                        "email": "test@example.com",
                        "username": "testuser123",
                    }

                    resp = await self.http.post(url, json=t_data, timeout=5)
                    if not resp:
                        continue

                    body = resp.get("text", "").lower()
                    status = resp.get("status", 0)

                    # 如果弱密码被接受（201/200 且无错误提示）
                    if status in [200, 201, 302]:
                        error_indicators = [
                            "password", "weak", "too short", "too simple",
                            "复杂度", "弱密码", "密码强度",
                        ]
                        has_error = any(e in body for e in error_indicators)

                        if not has_error:
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name,
                                severity=self.severity,
                                target=url,
                                detail=f"密码策略过弱：允许使用弱密码 '{weak_pwd}'",
                                evidence=f"端点 {endpoint} 接受弱密码，无复杂度校验",
                                solution="实施密码复杂度要求（8位以上，含大小写+数字+特殊字符）"
                            ))
                            return True

                    # 检查错误信息是否泄露敏感信息
                    if status in [400, 422]:
                        leak_indicators = [
                            "min", "length", "require", "must",
                            "最少", "长度", "必须", "要求",
                        ]
                        for indicator in leak_indicators:
                            if indicator in body:
                                # 信息泄露：密码策略泄露（低风险）
                                pass

            except Exception:
                continue

        return None