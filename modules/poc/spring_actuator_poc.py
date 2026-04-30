"""Spring Boot Actuator 敏感端点暴露检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_INFO


class SpringActuatorPOC(BasePOC):
    tags = ["actuator", "java", "spring"]
    name = "Spring Boot Actuator 敏感端点暴露"
    severity = SEVERITY_HIGH
    category = "Spring框架漏洞"

    # 常见的 Actuator 端点（Spring Boot 1.x 和 2.x 路径略有不同）
    ENDPOINTS = [
        # Spring Boot 2.x（默认 /actuator/ 前缀）
        "/actuator",
        "/actuator/env",
        "/actuator/configprops",
        "/actuator/beans",
        "/actuator/heapdump",
        "/actuator/mappings",
        "/actuator/metrics",
        "/actuator/threaddump",
        "/actuator/httptrace",
        "/actuator/scheduledtasks",
        "/actuator/conditions",
        # Spring Boot 1.x（无前缀）
        "/env",
        "/configprops",
        "/beans",
        "/heapdump",
        "/mappings",
        "/metrics",
        "/dump",
        "/trace",
        "/autoconfig",
        # 管理端点
        "/manage",
        "/manage/env",
        "/manage/beans",
        # 自定义配置路径
        "/_cat",
        "/_cluster",
        "/actuator/health",
        "/actuator/info",
    ]

    # 敏感端点（确认存在漏洞）
    SENSITIVE = [
        "env", "configprops", "beans", "heapdump",
        "mappings", "threaddump", "httptrace",
    ]

    async def check(self):
        """
        Spring Boot Actuator 端点暴露检测

        危害：
        1. /env /configprops → 泄露数据库密码、API Key 等
        2. /beans → 泄露 Spring Bean 信息
        3. /heapdump → 可提取内存中的敏感信息
        4. /mappings → 泄露所有路由信息（配合其他漏洞）
        5. 如果 /env 可写（POST），可修改环境变量→RCE

        修复：
        1. 配置 management.endpoints.web.exposure.include=health,info
        2. 配置 management.endpoint.heapdump.enabled=false
        3. 添加 Spring Security 认证
        """
        target = self.target.url.rstrip("/")

        found_sensitive = []
        found_all = []

        for endpoint in self.ENDPOINTS:
            test_url = f"{target}{endpoint}"
            resp = await self.http.get(test_url)
            if not resp:
                continue

            status = resp.get("status", 0)
            text = resp.get("text", "")
            ctype = resp.get("headers", {}).get("content-type", "")

            # 200 且有内容 → 端点存在
            if status == 200 and len(text) > 10:
                # 判断是 Actuator 响应
                is_actuator = False
                text_lower = text.lower()

                # 特征判断
                if "application/json" in ctype:
                    is_actuator = True
                if any(kw in text_lower for kw in [
                    '"propertySources"', '"beans"', '"mem"',
                    '"threads"', '"timestamp"', '"status"',
                    '"diskSpace"', '"jvm"',
                ]):
                    is_actuator = True

                if is_actuator:
                    found_all.append(endpoint)

                    # 判断是否敏感
                    for s in self.SENSITIVE:
                        if s in endpoint:
                            found_sensitive.append(endpoint)
                            break

        if found_sensitive:
            severity = SEVERITY_HIGH if any(
                e in str(found_sensitive) for e in ["heapdump", "env", "beans"]
            ) else SEVERITY_MEDIUM

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=severity,
                target=target,
                detail=f"发现 {len(found_sensitive)} 个敏感 Actuator 端点暴露",
                evidence="暴露的敏感端点: {}\n所有端点: {}".format(
                    ", ".join(found_sensitive[:5]),
                    ", ".join(found_all[:8])
                ),
                solution="1. 配置 management.endpoints.web.exposure.include=health,info\n"
                        "2. 配置 management.endpoint.heapdump.enabled=false\n"
                        "3. 添加 Spring Security 认证保护 Actuator 端点\n"
                        "4. 生产环境禁用 /env 的 POST 方法"
            ))
            return True
        elif found_all:
            self.logger.add_result(ScanResult(
                module="信息收集",
                name="Spring Boot Actuator 端点暴露（低危）",
                severity=SEVERITY_INFO,
                target=target,
                detail=f"发现 Actuator 端点，但无敏感信息泄露: {', '.join(found_all[:3])}",
                evidence="暴露端点: {}".format(", ".join(found_all[:3])),
                solution="即使当前无敏感信息泄露，也建议限制 Actuator 访问权限"
            ))
            return True

        return None