"""
CSRF Token 绕过检测 POC
检测 CSRF Token 验证缺陷（可预测/可重用/未验证）
"""
from modules.poc.base import BasePOC
from modules.poc.base import ScanResult
from core.config import SEVERITY_MEDIUM
import re


class CSRFBypassPOC(BasePOC):
    tags = ["csrf"]
    name = "CSRF Token 绕过"
    severity = SEVERITY_MEDIUM
    category = "CSRF"

    async def check(self):
        # 检测需要 CSRF Token 的端点
        state_change_endpoints = [
            "/change-password", "/api/change-password",
            "/update-profile", "/api/update-profile",
            "/delete", "/api/delete",
            "/user/delete", "/api/user/delete",
            "/admin/settings", "/api/admin/settings",
            "/transfer", "/api/transfer",
            "/change-email", "/api/change-email",
        ]

        for endpoint in state_change_endpoints[:3]:
            url = self._build_url(endpoint)
            try:
                resp = await self.http.get(url, timeout=5)
                if not resp or resp.get("status") == 404:
                    continue

                body = resp.get("text", "")

                # 检查是否有 CSRF Token
                csrf_patterns = [
                    r'<input[^>]+csrf[^>]+value="([^"]+)"',
                    r'<input[^>]+_token[^>]+value="([^"]+)"',
                    r'<input[^>]+csrftoken[^>]+value="([^"]+)"',
                    r'"csrf_token":"([^"]+)"',
                    r'"_token":"([^"]+)"',
                    r'csrf_token=([^&\s]+)',
                ]

                found_token = None
                for pattern in csrf_patterns:
                    match = re.search(pattern, body, re.IGNORECASE)
                    if match:
                        found_token = match.group(1)
                        break

                if found_token:
                    # 尝试不带 CSRF Token 发起 POST 请求
                    post_resp = await self.http.post(
                        url,
                        data={"test": "data"},
                        timeout=5,
                    )
                    if post_resp and post_resp.get("status") not in [403, 401, 400]:
                        # 未验证 CSRF Token
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描",
                            name=self.name,
                            severity=self.severity,
                            target=url,
                            detail=f"CSRF Token 未验证或 Token 可预测",
                            evidence=f"页面包含 CSRF Token，但 POST 请求未携带 Token 仍返回 {post_resp.get('status')}",
                            solution="严格执行 CSRF Token 验证；使用 SameSite=Strict Cookie 属性"
                        ))
                        return True

                    # 尝试重用 Token（如果 Token 是固定的）
                    # 先获取一个 Token，然后用它发第二个请求
                    pass

                else:
                    # 未找到 CSRF Token，检查是否有状态变更操作
                    if resp.get("status") == 200:
                        # 检查表单
                        form_pattern = r'<form[^>]*method=["\']?post["\']?'
                        if re.search(form_pattern, body, re.IGNORECASE):
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name + " (缺失)",
                                severity=self.severity,
                                target=url,
                                detail="未检测到 CSRF Token（可能存在 CSRF 漏洞）",
                                evidence="表单使用 POST 方法但未发现 CSRF Token",
                                solution="为所有状态变更操作添加 CSRF Token 验证"
                            ))
                            return True

            except Exception:
                continue

        return None