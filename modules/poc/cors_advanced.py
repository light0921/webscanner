"""
CORS (跨域资源共享) 错误配置检测 POC
检测目标是否存在宽松的 CORS 配置，可导致敏感数据泄露
"""
from modules.poc.base import BasePOC, ScanResult


class CORSMisconfigPOC(BasePOC):
    tags = ["cors"]
    """CORS 错误配置检测 (覆盖已有检测的增强版)"""

    name = "CORS错误配置"
    poc_id = "CORSSecurity"  # 覆盖自动发现的键名
    severity = "中危"
    description = "检测目标 CORS 配置是否过于宽松，可能导致敏感数据跨域泄露"

    # 测试用的恶意 Origin
    MALICIOUS_ORIGINS = [
        "https://evil.com",
        "https://attacker.com",
        "http://malicious-site.com",
        "null",  # 来自 file:// 或 sandboxed iframe
        "https://target.com.evil.com",  # 子域名绕过尝试
    ]

    async def check(self):
        """检测 CORS 配置错误"""
        found_any = False

        for malicious_origin in self.MALICIOUS_ORIGINS:
            headers = {"Origin": malicious_origin}
            resp = await self.http.get(self.target.url, headers=headers)
            if not resp:
                continue

            resp_headers = resp.get("headers", {})
            acao = resp_headers.get("access-control-allow-origin", "")
            acac = resp_headers.get("access-control-allow-credentials", "")
            acm = resp_headers.get("access-control-allow-methods", "")
            acheaders = resp_headers.get("access-control-allow-headers", "")

            # 检查1: Access-Control-Allow-Origin 反射了恶意 Origin
            if acao and (acao == malicious_origin or acao == "*"):
                risk_level = "高危" if acao == "*" else "中危"
                credential_risk = "是" if acac.lower() == "true" else "否"

                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=risk_level,
                    target=self.target.url,
                    detail=f"CORS 配置过于宽松: Access-Control-Allow-Origin: {acao}",
                    evidence=f"恶意 Origin: {malicious_origin}\n"
                             f"响应 ACAO: {acao}\n"
                             f"允许凭据: {acac}\n"
                             f"允许方法: {acm}\n"
                             f"允许头: {acheaders}\n"
                             f"凭据泄露风险: {credential_risk}",
                    solution="明确指定允许的 Origin 白名单，避免使用 '*' 或反射 Origin；"
                             "当允许凭据时 (Allow-Credentials: true)，ACAO 不能为 '*'"
                ))
                found_any = True

            # 检查2: 通配符 * 且允许凭据 (这是明确的规范违规)
            if acao == "*" and acac.lower() == "true":
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="CORS配置冲突",
                    severity="高危",
                    target=self.target.url,
                    detail="CORS 配置冲突: ACAO='*' 且 ACAC='true' (规范禁止)",
                    evidence=f"ACAO: {acao}\nACAC: {acac}",
                    solution="当使用 Access-Control-Allow-Credentials: true 时，"
                             "Access-Control-Allow-Origin 不能使用 '*'，必须指定具体域名"
                ))
                found_any = True

        # 检查3: 预检请求绕过
        preflight_headers = {
            "Origin": "https://evil.com",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "X-Custom-Header"
        }
        resp = await self.http.options(self.target.url, headers=preflight_headers)
        if resp:
            resp_headers = resp.get("headers", {})
            acao = resp_headers.get("access-control-allow-origin", "")
            if acao == "*" or "evil.com" in acao:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="中危",
                    target=self.target.url,
                    detail="CORS 预检请求配置过于宽松",
                    evidence=f"预检请求 Origin 被接受: evil.com\nACAO: {acao}",
                    solution="限制预检请求可接受的 Origin、方法和请求头"
                ))
                found_any = True

        return found_any if found_any else None