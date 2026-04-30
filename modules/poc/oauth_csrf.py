"""OAuth CSRF + Redirect URI 攻击检测 POC

检测 OAuth 2.0 实现中的两个关键漏洞：
1. CSRF（state 参数缺失/可预测）：攻击者可绑定受害者账户到攻击者身份
2. Redirect URI 未验证：攻击者可劫持授权码（authorization code interception）

这是区别于 oauth_misconfig.py（检测 well-known 配置问题）的
主动攻击检测，模拟真实攻击场景。
"""

import re
import random
import string
from typing import Optional
from urllib.parse import urljoin, urlparse

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM


class OAuthCSRFPOC(BasePOC):
    tags = ["oauth", "auth", "csrf"]
    name = "OAuth CSRF + Redirect URI 攻击"
    severity = SEVERITY_HIGH
    category = "认证漏洞"

    # OAuth 授权端点路径
    OAUTH_AUTHORIZE_PATHS = [
        "/oauth/authorize", "/oauth2/authorize",
        "/authorize", "/oauth2/v1/authorize",
        "/connect/authorize", "/oidc/authorize",
        "/api/oauth/authorize", "/login/oauth/authorize",
        "/oauth/authorization", "/oauth2/auth",
        "/v1/oauth/authorize", "/oauth/v2/authorize",
    ]

    # 常见 client_id 探测值
    CLIENT_IDS = [
        "test", "app", "client", "web", "public",
        "api", "mobile", "spa", "auth", "openid",
    ]

    # 恶意的 redirect_uri
    EVIL_REDIRECTS = [
        "https://evil.com/callback",
        "https://attacker.com/oauth/callback",
        "https://localhost.evil.com/callback",
        "https://{original_host}.evil.com/callback",
        "//evil.com/callback",  # 协议相对 URL
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        # 1. 发现 OAuth 授权端点
        auth_endpoint, auth_params = await self._discover_authorize_endpoint(target)
        if not auth_endpoint:
            return None

        findings = []

        # 2. 检查 CSRF（state 参数）
        csrf_result = await self._check_csrf(auth_endpoint, auth_params)
        if csrf_result:
            findings.append(csrf_result)

        # 3. 检查 Redirect URI 验证
        redirect_result = await self._check_redirect_uri(auth_endpoint, auth_params)
        if redirect_result:
            findings.append(redirect_result)

        # 4. 检查 response_type=token 隐式流（token 泄露风险）
        implicit_result = await self._check_implicit_flow(auth_endpoint, auth_params)
        if implicit_result:
            findings.append(implicit_result)

        if not findings:
            return None

        # 聚合报告
        for f in findings:
            self.logger.add_result(f)

        return True

    # ─── 端点发现 ───

    async def _discover_authorize_endpoint(self, target: str):
        """发现 OAuth 授权端点"""
        for path in self.OAUTH_AUTHORIZE_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url)
            if not resp:
                continue

            status = resp.get("status", 0)
            text = resp.get("text", "")

            if status in (200, 302, 400, 401):
                # 特征：返回 OAuth 相关错误
                oauth_indicators = [
                    "redirect_uri", "client_id", "response_type",
                    "invalid_request", "unauthorized_client",
                    "unsupported_response_type", "OAuth",
                    "authorization", "grant_type",
                ]
                match_count = sum(1 for ind in oauth_indicators if ind.lower() in text.lower())
                if match_count >= 2:
                    # 提取支持的参数
                    params = set()
                    param_pattern = re.findall(r'["\'](redirect_uri|client_id|response_type|scope|state)["\']', text)
                    if param_pattern:
                        params = set(param_pattern)
                    return url, {"response_type": "code", "client_id": "test", "scope": "openid"}

                # 302 也是正常响应（重定向到 login 或直接到 redirect_uri）
                if status == 302:
                    location = resp.get("headers", {}).get("Location", "")
                    if any(kw in location.lower() for kw in ["redirect", "oauth", "authorize"]):
                        return url, {"response_type": "code", "client_id": "test"}

        return None, None

    # ─── CSRF 检测 ───

    async def _check_csrf(self, auth_url: str, params: dict) -> Optional[ScanResult]:
        """检查 OAuth state 参数是否存在（防 CSRF）"""
        base_params = {**params}
        base_params["redirect_uri"] = "https://example.com/callback"

        # 发送不带 state 的请求
        param_str = "&".join(f"{k}={v}" for k, v in base_params.items())
        url = f"{auth_url}?{param_str}"
        resp = await self.http.get(url, allow_redirects=True)
        if not resp:
            return None

        text = resp.get("text", "")
        status = resp.get("status", 0)
        final_url = resp.get("url", "")

        # 如果服务端不要求 state 就跳转，说明 state 非必填 → CSRF 风险
        if status == 302 or "example.com" in final_url:
            redirect_loc = resp.get("headers", {}).get("Location", "")
            # 检查是否包含 code= 或 #access_token=
            if "code=" in redirect_loc or "access_token=" in redirect_loc:
                return ScanResult(
                    module="漏洞扫描",
                    name=f"{self.name}（CSRF）",
                    severity=SEVERITY_HIGH,
                    target=auth_url,
                    detail=(
                        "OAuth 授权端点接受无 state 参数的请求并成功跳转，"
                        "缺少 CSRF 保护。攻击者可构造恶意链接绑定受害者账户。"
                    ),
                    evidence=(
                        f"请求: {url}\n"
                        f"跳转: {redirect_loc[:200]}\n"
                        f"state 参数非必填 → CSRF 可攻击"
                    ),
                    solution=(
                        "1. 强制要求 state 参数，拒绝无 state 的授权请求\n"
                        "2. state 值使用加密安全的随机数（至少 128 位）\n"
                        "3. 服务端绑定 state 到用户 session，验证回调时一致\n"
                        "4. 使用 PKCE (Proof Key for Code Exchange) 增强安全性"
                    ),
                )

        # 检查是否返回了缺少 state 的错误提示（说明服务端做了防护）
        if "state" in text.lower() and any(
            e in text.lower() for e in ["required", "missing", "invalid", "must"]
        ):
            self.logger.log("  [OAuth] state 参数被强制要求，CSRF 防护正常")
            return None

        return None

    # ─── Redirect URI 检测 ───

    async def _check_redirect_uri(self, auth_url: str, params: dict) -> Optional[ScanResult]:
        """检查 Redirect URI 验证是否严格"""
        target_host = urlparse(self.target.url).netloc

        for client_id in self.CLIENT_IDS[:5]:
            base_params = {
                "response_type": "code",
                "client_id": client_id,
            }

            for evil_redirect in self.EVIL_REDIRECTS[:3]:
                evil_redirect = evil_redirect.replace("{original_host}", target_host)
                test_params = {**base_params, "redirect_uri": evil_redirect}

                param_str = "&".join(f"{k}={v}" for k, v in test_params.items())
                url = f"{auth_url}?{param_str}"
                resp = await self.http.get(url)
                if not resp:
                    continue

                text = resp.get("text", "")
                status = resp.get("status", 0)
                location = resp.get("headers", {}).get("Location", "")

                # 如果服务端接受恶意 redirect_uri 并跳转，确认漏洞
                if status in (302, 301, 303, 307, 308) and (
                    evil_redirect.split("://")[-1].split("/")[0] in location
                    or "code=" in location
                ):
                    return ScanResult(
                        module="漏洞扫描",
                        name=f"{self.name}（Redirect URI 绕过）",
                        severity=SEVERITY_CRITICAL,
                        target=auth_url,
                        detail=(
                            f"OAuth 授权端点未严格验证 redirect_uri！\n"
                            f"恶意 redirect_uri={evil_redirect} 被接受，"
                            f"攻击者可劫持授权码完成账户接管。\n"
                            f"有效 client_id: {client_id}"
                        ),
                        evidence=(
                            f"请求: {url}\n"
                            f"跳转到恶意地址: {location[:300]}\n"
                            f"服务端未拒绝恶意 redirect_uri"
                        ),
                        solution=(
                            "1. 严格白名单验证 redirect_uri，精确匹配完整 URL\n"
                            "2. 禁止通配符匹配和子域名通配\n"
                            "3. 禁止协议相对 URL（//evil.com/callback）\n"
                            "4. 对 redirect_uri 进行前后缀精确比对\n"
                            "5. 使用 PKCE 防止授权码劫持"
                        ),
                    )

                # 检查错误信息中是否包含 redirect_uri 相关提示
                if status == 400 and any(
                    ind in text.lower()
                    for ind in ["redirect_uri", "redirect", "redirect_uri_mismatch"]
                ):
                    # 服务端拒绝了 → 再做更细粒度的绕过测试
                    bypass_redirects = [
                        f"https://{target_host}.evil.com/callback",
                        f"https://{target_host}%40evil.com/callback",
                        f"https://{target_host}/@evil.com/callback",
                    ]
                    for bypass in bypass_redirects:
                        bypass_params = {**base_params, "redirect_uri": bypass}
                        bypass_param_str = "&".join(f"{k}={v}" for k, v in bypass_params.items())
                        bypass_url = f"{auth_url}?{bypass_param_str}"
                        bypass_resp = await self.http.get(bypass_url)
                        if not bypass_resp:
                            continue
                        bypass_location = bypass_resp.get("headers", {}).get("Location", "")
                        if bypass_resp.get("status") in (302, 301, 303) and (
                            "evil.com" in bypass_location or "code=" in bypass_location
                        ):
                            return ScanResult(
                                module="漏洞扫描",
                                name=f"{self.name}（Redirect URI 绕过）",
                                severity=SEVERITY_CRITICAL,
                                target=auth_url,
                                detail=(
                                    f"OAuth Redirect URI 验证存在绕过！\n"
                                    f"绕过 payload: {bypass}\n"
                                    f"原始主机 {target_host}，恶意重定向被接受"
                                ),
                                evidence=f"跳转到: {bypass_location[:300]}",
                                solution="使用严格的 URI 逐字节匹配，不依赖宽松的域名解析",
                            )

        return None

    # ─── 隐式流检测 ───

    async def _check_implicit_flow(self, auth_url: str, params: dict) -> Optional[ScanResult]:
        """检查是否允许隐式授权流（token 直接通过 URL fragment 返回）"""
        implicit_params = {
            "response_type": "token",
            "client_id": "test",
            "redirect_uri": "https://example.com/callback",
        }

        param_str = "&".join(f"{k}={v}" for k, v in implicit_params.items())
        url = f"{auth_url}?{param_str}"
        resp = await self.http.get(url)
        if not resp:
            return None

        location = resp.get("headers", {}).get("Location", "")
        status = resp.get("status", 0)

        # 隐式流被接受 → token 通过 URL fragment 回传
        if status in (302, 303) and "access_token=" in location:
            fragment = ""
            if "#" in location:
                fragment = location.split("#")[-1]
            return ScanResult(
                module="漏洞扫描",
                name=f"{self.name}（隐式流风险）",
                severity=SEVERITY_MEDIUM,
                target=auth_url,
                detail=(
                    "OAuth 授权端点支持 implicit grant type，"
                    "access_token 通过 URL fragment 返回，存在 token 泄露风险。\n"
                    "攻击者可通过 referer、浏览器历史、JS 等方式获取 token。"
                ),
                evidence=f"response_type=token 被接受\n跳转: {location[:200]}",
                solution=(
                    "1. 禁用 implicit grant，使用 authorization_code + PKCE\n"
                    "2. 如无法禁用，设置 token TTL 尽可能短（5-10分钟）\n"
                    "3. 使用响应模式 form_post 代替 fragment"
                ),
            )

        return None
