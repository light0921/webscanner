"""
会话固定 (Session Fixation) 检测 POC
检测目标是否在登录过程中不更新 Session ID，导致会话固定攻击
"""
from modules.poc.base import BasePOC, ScanResult


class SessionFixationPOC(BasePOC):
    tags = ["auth", "session"]
    """会话固定检测"""

    name = "会话固定"
    severity = "中危"
    description = "检测目标是否存在会话固定漏洞：登录后不更新 Session ID"

    # 常见 Session ID 参数名
    SESSION_PARAMS = [
        "PHPSESSID", "JSESSIONID", "ASPSESSIONID", "ASP.NET_SessionId",
        "sessionid", "session_id", "sid", "connect.sid", "session",
        "__Host-session", "__Secure-session", "auth", "token"
    ]

    async def check(self):
        """检测会话固定漏洞"""
        # 步骤1: 获取未登录时的 Session ID
        pre_login_resp = await self.http.get(self.target.url)
        if not pre_login_resp:
            return None

        pre_cookies = self._extract_cookies(pre_login_resp.get("headers", {}))

        # 查找 Session ID
        pre_session_id = None
        pre_session_name = None
        for name in self.SESSION_PARAMS:
            if name in pre_cookies:
                pre_session_id = pre_cookies[name]
                pre_session_name = name
                break

        if not pre_session_id:
            # 尝试从响应正文中查找 Session ID
            body = pre_login_resp.get("text", "")
            import re
            match = re.search(r'name=["\']?session_id["\']? value=["\']([^"\']+)', body, re.I)
            if match:
                pre_session_id = match.group(1)
                pre_session_name = "session_id"

        if not pre_session_id:
            return None  # 无法获取 Session ID，跳过检测

        # 步骤2: 检查登录后 Session ID 是否变化
        # 尝试访问需要登录的页面，观察 Session ID 是否变化
        login_indicators = ["/login", "/signin", "/auth", "/account", "/profile"]
        session_changed = False

        for indicator in login_indicators:
            test_url = self.target.url.rstrip("/") + indicator
            resp = await self.http.get(test_url)
            if not resp:
                continue

            # 检查 Set-Cookie 头是否更新了 Session ID
            resp_headers = resp.get("headers", {})
            set_cookie = resp_headers.get("set-cookie", "")
            for name in self.SESSION_PARAMS:
                if name + "=" in set_cookie:
                    # Session ID 被重新设置
                    import re
                    match = re.search(rf'{name}=([^;]+)', set_cookie)
                    if match:
                        new_session_id = match.group(1)
                        if new_session_id != pre_session_id:
                            session_changed = True
                        break

        # 步骤3: 检查 Cookie 属性
        if pre_session_id:
            # 获取登录页面的 Cookie 属性
            login_url = self.target.url.rstrip("/") + "/login"
            resp = await self.http.get(login_url)
            if resp:
                resp_headers = resp.get("headers", {})
                set_cookie = resp_headers.get("set-cookie", "")

                # 检查 HttpOnly
                httponly_missing = "httponly" not in set_cookie.lower()
                # 检查 Secure
                secure_missing = "secure" not in set_cookie.lower()
                # 检查 SameSite
                samesite_missing = "samesite" not in set_cookie.lower()

                issues = []
                if httponly_missing:
                    issues.append("缺少 HttpOnly")
                if secure_missing and self.target.url.startswith("https"):
                    issues.append("缺少 Secure")
                if samesite_missing:
                    issues.append("缺少 SameSite")

                if issues:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="会话Cookie属性缺失",
                        severity="低危",
                        target=login_url,
                        detail=f"会话 Cookie 缺少安全属性: {', '.join(issues)}",
                        evidence=f"Cookie: {set_cookie[:200]}\n"
                                 f"缺失属性: {', '.join(issues)}",
                        solution="为所有会话 Cookie 设置 HttpOnly 和 Secure 属性；"
                                 "设置 SameSite=Strict 或 Lax 防止 CSRF；"
                                 "登录后生成新的 Session ID"
                    ))
                    return True

            # 如果 Session ID 在访问登录页面后没有变化，可能存在会话固定
            if not session_changed and pre_session_id:
                # 这是一个潜在问题，但无法直接验证，记录为信息
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="信息",
                    target=self.target.url,
                    detail="Session ID 在登录流程中可能未更新 (需手动验证)",
                    evidence=f"访问登录页面前后 Session ID 可能相同\n"
                             f"Pre-session: {pre_session_name}={pre_session_id[:20]}...",
                    solution="登录成功后立即生成新的 Session ID；"
                             "实施会话固定防护"
                ))
                return True

        return None

    def _extract_cookies(self, headers):
        """从响应头提取 Cookie"""
        cookies = {}
        set_cookie = headers.get("set-cookie", "") if isinstance(headers, dict) else ""
        if set_cookie:
            import re
            for match in re.finditer(r'(\w+)=([^;]+)', set_cookie):
                cookies[match.group(1)] = match.group(2)
        return cookies