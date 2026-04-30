"""常见框架高危漏洞检测"""

import re
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class CommonRCEPOC(BasePOC):
    tags = ["rce"]
    name = "常见框架高危漏洞"
    severity = SEVERITY_CRITICAL
    category = "RCE/未授权访问"

    async def check(self):
        await self._spring_actuator()
        await self._druid_monitor()
        await self._swagger_api()
        await self._apisix()
        await self._nacos()
        await self._elastic()
        return None

    async def _spring_actuator(self):
        endpoints = ["actuator/env", "actuator/health", "actuator/mappings", "env", "health"]
        for ep in endpoints:
            url = self._build_url(ep)
            resp = await self.http.get(url)
            if resp and resp["status"] == 200:
                indicators = ["profiles", "server.port", "local.server.port", "status", "UP", "DOWN"]
                if any(i in resp["text"] for i in indicators):
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="Spring Boot Actuator未授权访问", severity=SEVERITY_HIGH,
                        target=url,
                        detail="Spring Boot Actuator 端点未授权可访问，可能泄露配置信息、数据库密码等",
                        evidence=resp["text"][:300],
                        solution="禁用或限制Actuator端点访问，配置management.endpoints.web.exposure.exclude"
                    ))
                    return

    async def _druid_monitor(self):
        paths = ["druid/index.html", "druid/login.html", "druid/weburi.html", "druid/websession.html"]
        for p in paths:
            url = self._build_url(p)
            resp = await self.http.get(url)
            if resp and resp["status"] == 200 and "Druid Stat Index" in resp["text"]:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="Druid监控台未授权访问", severity=SEVERITY_HIGH,
                    target=url,
                    detail="Druid 数据库连接池监控页面未授权可访问，可能泄露SQL语句、数据库连接信息",
                    solution="配置Druid登录验证，限制IP访问"
                ))
                return

    async def _swagger_api(self):
        paths = ["swagger-ui.html", "swagger-ui/index.html", "v2/api-docs", "v3/api-docs", "api/swagger.json"]
        for p in paths:
            url = self._build_url(p)
            resp = await self.http.get(url)
            if resp and resp["status"] == 200:
                if "swagger" in resp["text"].lower() or "openapi" in resp["text"].lower():
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="Swagger API文档暴露", severity=SEVERITY_HIGH,
                        target=url,
                        detail="Swagger API文档接口未授权可访问，可能泄露全部API接口定义",
                        solution="生产环境禁用Swagger，或配置Basic认证"
                    ))
                    return

    async def _apisix(self):
        url = self._build_url("apisix/admin")
        resp = await self.http.get(url)
        if resp and resp["status"] in (200, 401):
            if "apisix" in resp["text"].lower():
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="Apache APISIX管理接口暴露", severity=SEVERITY_HIGH,
                    target=url,
                    detail="APISIX Admin API 可能未授权或弱认证",
                    solution="禁用默认Admin API或配置强认证"
                ))

    async def _nacos(self):
        # 方式1: 直接测API路径
        url = self._build_url("nacos/v1/auth/users/login")
        resp = await self.http.get(url)
        if resp and resp["status"] == 200 and "nacos" in resp["text"].lower():
            self.logger.add_result(ScanResult(
                module="漏洞扫描", name="Nacos服务发现接口暴露", severity=SEVERITY_HIGH,
                target=url,
                detail="Nacos 服务注册中心接口暴露，可能存在默认口令nacos/nacos",
                solution="修改默认密码，配置访问控制"
            ))
            return
        # 方式2: 测根路径（返回200且内容包含nacos）
        url2 = self._build_url("nacos")
        resp2 = await self.http.get(url2)
        if resp2 and resp2["status"] == 200 and "nacos" in resp2["text"].lower():
            self.logger.add_result(ScanResult(
                module="漏洞扫描", name="Nacos服务发现接口暴露", severity=SEVERITY_HIGH,
                target=url2,
                detail="Nacos 服务注册中心根路径暴露，可能存在默认口令nacos/nacos",
                solution="修改默认密码，配置访问控制"
            ))

    async def _elastic(self):
        url = self._build_url("_cat/indices")
        resp = await self.http.get(url)
        if resp and resp["status"] == 200 and "green" in resp["text"]:
            self.logger.add_result(ScanResult(
                module="漏洞扫描", name="Elasticsearch未授权访问", severity=SEVERITY_CRITICAL,
                target=url,
                detail="Elasticsearch 集群未授权可访问，可读取全部索引数据",
                solution="配置xpack.security，启用认证和TLS"
            ))