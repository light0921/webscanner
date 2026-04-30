"""Spring Actuator 端点暴露检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_INFO


class SpringActuatorPOC(BasePOC):
    tags = ["actuator", "java", "spring"]
    name = "Spring Actuator 端点暴露"
    severity = SEVERITY_HIGH
    category = "信息泄露"

    # Actuator 默认端点（Spring Boot 1.x 和 2.x）
    ENDPOINTS = [
        "actuator", "actuator/", "actuator/env",
        "actuator/configprops", "actuator/beans",
        "actuator/heapdump", "actuator/mappings",
        "actuator/metrics", "actuator/conditions",
        "actuator/loggers", "actuator/scheduledtasks",
        "actuator/threaddump", "actuator/dump",
        "actuator/trace", "actuator/auditevents",
        "actuator/refresh", "actuator/shutdown",
        # Spring Boot 1.x 风格
        "env", "configprops", "beans", "heapdump",
        "mappings", "metrics", "trace", "dump",
        "autoconfig", "archaius", "hystrix.stream",
        "jolokia", "logfile", "liquibase",
        "shutdown", "trace", "refresh",
        # 管理端点变体
        "management/env", "management/health",
        "management/metrics", "management/mappings",
        "admin/env", "admin/health",
    ]

    # 响应中出现的特征字符串
    LEAK_KEYWORDS = [
        "applicationConfig", "server.port", "spring.datasource",
        "systemProperties", "systemEnvironment", "JAVA_HOME",
        "PATH", "SHELL", "DB_", "PASSWORD", "SECRET",
        "com.sun.management", "java.vm", "os.arch",
        "activeProfiles", "propertySources",
        "mappings", "handlerMethods", "bean",
        "heapdump", "threaddump",
    ]

    async def check(self):
        for path in self.ENDPOINTS:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if not resp:
                continue
            status = resp.get("status", 0)
            if status in (404, 403, 401):
                continue
            text = resp.get("text", "")
            if not text or len(text) < 20:
                continue

            # 检查是否真的是 Actuator 响应
            text_lower = text.lower()
            matched_kws = [kw for kw in self.LEAK_KEYWORDS if kw.lower() in text_lower]

            if not matched_kws:
                continue

            # 判断严重程度
            severity = SEVERITY_MEDIUM
            detail = f"Spring Actuator 端点暴露: /{path}"
            if any(kw in text_lower for kw in
                   ["password", "secret", "db_", "datasource", "java_home", "shell", "path"]):
                severity = SEVERITY_HIGH
                detail = f"Spring Actuator 泄露敏感配置信息: /{path}"
            elif "heapdump" in path or "env" in path:
                severity = SEVERITY_HIGH
                detail = f"Spring Actuator 高危端点暴露: /{path}（可能包含敏感配置）"

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=severity,
                target=url,
                detail=detail,
                evidence=f"匹配关键词: {', '.join(matched_kws[:5])}\n"
                         f"响应长度: {len(text)} 字节",
                solution="1. 生产环境禁用 Actuator 端点或限制访问IP\n"
                         "2. 在 application.properties 中配置:\n"
                         "   management.endpoints.web.exposure.include=health,info\n"
                         "   management.endpoint.env.enabled=false\n"
                         "3. 配置 Spring Security 对 /actuator/** 路径进行认证"
            ))
            return True
        return None