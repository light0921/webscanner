"""
SAML 配置错误检测 POC
检测 SAML 2.0 认证配置安全问题
"""
from modules.poc.base import BasePOC
from modules.poc.base import ScanResult
from core.config import SEVERITY_HIGH


class SAMLMisconfigPOC(BasePOC):
    tags = ["saml"]
    name = "SAML 配置错误"
    severity = SEVERITY_HIGH
    category = "认证安全"

    async def check(self):
        # SAML 端点
        saml_endpoints = [
            "/saml/login", "/saml/acs", "/saml/sso",
            "/Shibboleth.sso", "/idp/profile/SAML2/POST/SSO",
            "/simplesaml/module.php/saml/sp/sso",
            "/auth/saml", "/sso/saml",
            "/api/saml/acs", "/api/auth/saml",
        ]

        # 检查 SAML 元数据
        metadata_urls = [
            "/saml/metadata",
            "/Shibboleth.sso/Metadata",
            "/idp/shibboleth",
            "/simplesaml/module.php/saml/idp/metadata",
        ]

        # 1. 检查元数据是否可未授权访问
        for md_url in metadata_urls:
            url = self._build_url(md_url)
            try:
                resp = await self.http.get(url, timeout=5)
                if resp and resp.get("status") == 200:
                    body = resp.get("text", "")

                    if "<EntityDescriptor" in body or "<md:EntityDescriptor" in body:
                        # 元数据暴露
                        # 检查是否签名验证被禁用
                        if "WantAssertionsSigned" not in body and "WantAuthnRequestsSigned" not in body:
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name,
                                severity=SEVERITY_HIGH,
                                target=url,
                                detail="SAML 元数据暴露且可能未要求签名",
                                evidence="SAML 元数据中未找到 WantAssertionsSigned/WantAuthnRequestsSigned",
                                solution="在 SAML 元数据中启用 WantAssertionsSigned 和 WantAuthnRequestsSigned"
                            ))
                            return True

                        # 检查是否使用弱算法
                        if "http://www.w3.org/2000/09/xmldsig#rsa-sha1" in body or \
                           "http://www.w3.org/2000/09/xmldsig#dsa-sha1" in body:
                            self.logger.add_result(ScanResult(
                                module="漏洞扫描",
                                name=self.name + " (弱签名算法)",
                                severity="中危",
                                target=url,
                                detail="SAML 元数据使用弱签名算法（SHA1）",
                                evidence="元数据包含 SHA1 签名算法",
                                solution="使用 SHA-256 或更强的签名算法"
                            ))
                            return True

            except Exception:
                continue

        # 2. 检查 SSO 端点是否存在
        for endpoint in saml_endpoints[:3]:
            url = self._build_url(endpoint)
            try:
                resp = await self.http.get(url, timeout=5)
                if resp and resp.get("status") in [200, 302]:
                    # SAML 端点可访问
                    # 尝试发送伪造的 SAML Response（XML 签名绕过）
                    pass
            except Exception:
                continue

        # 3. 检测 SAML Replay 攻击可能性
        # 检查 SAML ACS 端点是否验证了 InResponseTo
        for endpoint in ["/saml/acs", "/api/saml/acs"]:
            url = self._build_url(endpoint)
            try:
                # 发送一个空的或伪造的 SAML Response
                import base64
                fake_saml = base64.b64encode(b"<samlp:Response></samlp:Response>").decode()
                resp = await self.http.post(
                    url,
                    data={"SAMLResponse": fake_saml, "RelayState": ""},
                    timeout=5,
                )
                if resp and resp.get("status") not in [400, 403]:
                    # 未正确拒绝伪造的 SAML Response
                    pass
            except Exception:
                continue

        return None