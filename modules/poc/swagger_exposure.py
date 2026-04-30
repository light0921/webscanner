"""Swagger / OpenAPI 文档暴露检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_MEDIUM, SEVERITY_INFO


class SwaggerExposurePOC(BasePOC):
    name = "Swagger/OpenAPI 文档暴露"
    severity = SEVERITY_MEDIUM
    category = "信息泄露"

    PATHS = [
        # Swagger 2.x
        "swagger-ui.html", "swagger-ui/", "swagger/",
        "api/swagger-ui.html", "api/swagger-ui/",
        "v2/api-docs", "api-docs", "swagger.json",
        "api/swagger.json", "swagger/api-docs",
        # Swagger 3.x / OpenAPI 3
        "swagger-ui/index.html", "swagger-ui/",
        "v3/api-docs", "api/v3/api-docs",
        "openapi.json", "openapi.yaml", "api/openapi.json",
        "open-api.json", "api/open-api.json",
        ".well-known/openapi",
        # API Blueprint / RAML
        "api-docs/", "apidocs/", "api/docs",
        "docs/", "documentation/", "api-documentation/",
        # Springfox / Springdoc
        "swagger-resources/configuration/ui",
        "swagger-resources/configuration/security",
        "swagger-resources",
        # 通用 API 路径
        "api/", "api/help", "api/debug",
        "apis/", "service/", "services/",
        "rest/", "rest/api/",
    ]

    # 响应内容特征
    SWAGGER_KEYWORDS = [
        "swagger", "openapi", "apiVersion", "basePath",
        "paths:", "info:", "servers:", "components:",
        "swaggerUi", "SwaggerUI", "swagger-bundle",
        "operationId", "tags:", "definitions:",
        "x-www-form-urlencoded", "application/json",
    ]

    async def check(self):
        for path in self.PATHS:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if not resp:
                continue
            status = resp.get("status", 0)
            if status in (404, 403, 401):
                continue
            text = resp.get("text", "")
            if not text or len(text) < 50:
                continue

            text_lower = text.lower()
            matched = [kw for kw in self.SWAGGER_KEYWORDS if kw.lower() in text_lower]

            if not matched:
                continue

            # 判断严重程度
            severity = SEVERITY_MEDIUM
            detail = f"发现 API 文档暴露: /{path}"
            if any(kw in text_lower for kw in
                   ["password", "token", "secret", "api-key", "authorization"]):
                severity = SEVERITY_MEDIUM  # 仍然是中危，但更值得关注
                detail = f"API 文档暴露（含敏感字段）: /{path}"

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=severity,
                target=url,
                detail=detail,
                evidence=f"匹配关键词: {', '.join(matched[:8])}\n"
                         f"响应长度: {len(text)} 字节",
                solution="1. 生产环境禁用 Swagger/OpenAPI 文档页面\n"
                         "2. 在 application.properties 中配置:\n"
                         "   springdoc.api-docs.enabled=false\n"
                         "   springdoc.swagger-ui.enabled=false\n"
                         "3. 或通过 Nginx 反向代理屏蔽 /swagger-* 和 /v2/api-docs 等路径\n"
                         "4. 若必须保留文档，需加身份认证"
            ))
            return True
        return None
