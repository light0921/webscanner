"""
OAuth/OIDC 配置错误检测 POC
检测 OAuth 2.0 / OpenID Connect 配置安全问题
"""
from modules.poc.base import BasePOC
from modules.poc.base import ScanResult
from core.config import SEVERITY_HIGH


class OAuthMisconfigPOC(BasePOC):
    tags = ["oauth"]
    name = "OAuth/OIDC 配置错误"
    severity = SEVERITY_HIGH
    category = "认证安全"

    async def check(self):
        # 常见 OAuth/OIDC 端点
        oauth_endpoints = [
            "/oauth/authorize", "/oauth/token", "/oauth/register",
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
            "/oauth2/authorize", "/oauth2/token",
            "/api/oauth/authorize", "/api/oauth/token",
            "/login/oauth/authorize", "/login/oauth/token",
            "/connect/authorize", "/connect/token",
            "/v2/oauth/authorize", "/v2/oauth/token",
        ]

        well_known_urls = [
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
            "/.well-known/oauth",
        ]

        # 检查 well-known 配置
        for wk in well_known_urls:
            url = self._build_url(wk)
            try:
                resp = await self.http.get(url, timeout=5)
                if resp and resp.get("status") == 200:
                    body = resp.get("text", "")

                    # 检查是否有敏感信息泄露
                    import json
                    try:
                        config = json.loads(body)

                        # 检查不安全的授权类型
                        grant_types = config.get("grant_types_supported", [])
                        if "implicit" in grant_types:
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name,
                                severity="中危",
                                target=url,
                                detail="OAuth 配置允许 implicit 授权（可能导致 token 泄露）",
                                evidence=f"grant_types_supported: {grant_types}",
                                solution="禁用 implicit 授权类型，使用 authorization_code + PKCE"
                            ))
                            return True

                        # 检查是否要求 PKCE
                        if "authorization_code" in grant_types and not config.get("code_challenge_methods_supported"):
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name,
                                severity="中危",
                                target=url,
                                detail="OAuth 授权端点未要求 PKCE",
                                evidence="code_challenge_methods_supported 字段缺失",
                                solution="启用 PKCE（S256 方法），防止授权码劫持"
                            ))
                            return True

                    except (json.JSONDecodeError, AttributeError):
                        pass

            except Exception:
                continue

        # 检查 OAuth 授权端点是否验证 redirect_uri
        for endpoint in oauth_endpoints[:3]:
            url = self._build_url(endpoint)
            try:
                resp = await self.http.get(
                    f"{url}?response_type=code&client_id=test&redirect_uri=https://evil.com/callback",
                    timeout=5,
                )
                if resp and resp.get("status") == 200:
                    body = resp.get("text", "").lower()
                    if "evil.com" in body or "redirect" in body:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描",
                            name=self.name,
                            severity=self.severity,
                            target=url,
                            detail="OAuth 授权端点未验证 redirect_uri（开放重定向风险）",
                            evidence="redirect_uri=https://evil.com/callback 未被拒绝",
                            solution="严格验证 redirect_uri，使用白名单机制"
                        ))
                        return True
            except Exception:
                continue

        return None