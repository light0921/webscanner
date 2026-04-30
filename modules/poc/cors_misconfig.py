"""CORS跨域配置错误检测POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM


class CORSMisconfigPOC(BasePOC):
    tags = ["cors"]
    name = "CORS跨域配置错误"
    severity = SEVERITY_HIGH
    category = "配置错误漏洞"

    # 测试用的Origin头
    TEST_ORIGINS = [
        "https://evil.com",
        "https://example.com",
        "http://attacker.xyz",
    ]

    async def check(self):
        for origin in self.TEST_ORIGINS:
            resp = await self.http.get(
                self.target.url,
                headers={"Origin": origin},
            )
            if not resp:
                continue

            headers = resp.get("headers", {})
            # 标准化响应头名（小写）
            headers_lower = {k.lower(): v for k, v in headers.items()}

            acao = headers_lower.get("access-control-allow-origin", "")
            acac = headers_lower.get("access-control-allow-credentials", "")

            # 情况1: ACAO=* 且 ACAC=true -> 极度危险
            if acao == "*" and acac.lower() == "true":
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=SEVERITY_HIGH,
                    target=self.target.url,
                    detail="CORS配置极度危险：Access-Control-Allow-Origin='*' 且 Allow-Credentials=true，任意站点可携带用户Cookie读取数据",
                    evidence=f"Origin: {origin}\nACAO: {acao}\nACAC: {acac}",
                    solution="禁止 ACAO='*' 配合 credentials=true，必须指定具体域名而非通配符"
                ))
                return True

            # 情况2: ACAO直接反射了Origin值（信任了任意来源）
            if acao == origin:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=SEVERITY_MEDIUM,
                    target=self.target.url,
                    detail=f"CORS配置存在风险：服务器反射Origin={origin}，理论上任意恶意站点均可读取数据",
                    evidence=f"Origin: {origin}\nACAO: {acao}\nACAC: {acac}",
                    solution="CORS Origin白名单应精确匹配，不应反射任意Origin；如非必要关闭CORS或限制为内部域名"
                ))
                return True

            # 情况3: NULL Origin被信任
            if acao and "null" in acao.lower():
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=SEVERITY_HIGH,
                    target=self.target.url,
                    detail="CORS配置风险：允许NULL Origin，攻击者可通过iframe sandbox构造NULL Origin读取数据",
                    evidence=f"Origin: {origin}\nACAO: {acao}",
                    solution="禁止NULL Origin，应设置为受信任的特定域名"
                ))
                return True

        return None