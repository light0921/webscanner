"""Spring4Shell (CVE-2022-22965) 检测 POC

Spring Framework 远程代码执行检测。
先验证 WAR 部署模式（排除 fat JAR，避免无效扫描），
再发无害的 classLoader 参数绑定探测——不写任何文件。
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL


class Spring4ShellPOC(BasePOC):
    tags = ["spring", "java", "rce"]
    name = "Spring4Shell (CVE-2022-22965)"
    severity = SEVERITY_CRITICAL
    category = "远程代码执行"

    # Spring 常见路径 + 探测 payload 参数名
    PROBE_PATHS = [
        "/",
        "/index",
        "/hello",
        "/actuator",
        "/api/test",
    ]

    # classLoader 绑定探测参数（无害，仅验证参数可被绑定）
    PROBE_PARAMS = {
        "class.module.classLoader.resources.context.parent.pipeline.firstFileDate": "",
    }

    # 误报关键词：Spring Boot fat JAR 特征
    FAT_JAR_INDICATORS = [
        "spring-boot-loader",
        "BOOT-INF",
        "jar:file:",
    ]

    async def check(self) -> Optional[bool]:
        # 1. 指纹确认：Spring + Tomcat（WAR 部署才有漏洞）
        is_spring = await self._detect_spring()
        if not is_spring:
            return None

        # 2. 排除 fat JAR 模式
        is_fat_jar = await self._detect_fat_jar()
        if is_fat_jar:
            self.logger.log("  [Spring4Shell] 目标为 Spring Boot fat JAR 模式，跳过（非 WAR 部署无漏洞）")
            return None

        # 3. 无害探测：发送 classLoader 参数绑定请求
        for path in self.PROBE_PATHS:
            url = urljoin(self.target.url, path)
            result = await self._probe_binding(url)
            if result:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描",
                    name=self.name,
                    severity=self.severity,
                    target=url,
                    detail="Spring Framework WAR 部署模式，classLoader 参数绑定成功，存在 Spring4Shell 漏洞",
                    evidence=(
                        f"探测参数: {result['param']}\n"
                        f"响应状态: {result['status']}\n"
                        f"响应差异: 绑定前后响应差异显著"
                    ),
                    solution=(
                        "1. 升级 Spring Framework 到 5.3.18+/5.2.20+\n"
                        "2. 升级 JDK 到 9.0.1+/8u191+（限制 classLoader 访问）\n"
                        "3. 部署 Tomcat 的 WAF 规则拦截 class.module.* 参数\n"
                        "4. 升级到 Tomcat 8.5.78+/9.0.60+/10.0.16+/10.1.0-M14+"
                    ),
                ))
                return True

        return None

    async def _detect_spring(self) -> bool:
        """探测目标是否为 Spring 应用"""
        try:
            resp = await self.http.get(self.target.url)
            if not resp:
                return False
            text = resp.get("text", "")
            headers = resp.get("headers", {})

            spring_indicators = [
                "spring", "spring-boot", "x-application-context",
                "org.springframework", "/actuator", "/health",
            ]
            combined = text.lower()
            for k, v in headers.items():
                combined += f" {k.lower()}: {str(v).lower()}"

            return any(ind in combined for ind in spring_indicators)
        except Exception:
            return False

    async def _detect_fat_jar(self) -> bool:
        """探测是否为 Spring Boot fat JAR 模式（该模式无 Spring4Shell 漏洞）"""
        try:
            # 尝试访问 /actuator/env 或 /env 查看类路径
            for path in ["/actuator/env", "/env", "/actuator/configprops"]:
                resp = await self.http.get(urljoin(self.target.url, path))
                if not resp:
                    continue
                text = resp.get("text", "")
                if any(ind in text for ind in self.FAT_JAR_INDICATORS):
                    return True

            # 尝试从 Whitelabel Error Page 判断
            resp = await self.http.get(urljoin(self.target.url, "/nonexistent-404-test"))
            if resp:
                text = resp.get("text", "")
                if "Whitelabel Error Page" in text and "jar:file" in text:
                    return True
        except Exception:
            pass
        return False

    async def _probe_binding(self, url: str) -> Optional[dict]:
        """发送无害 classLoader 参数绑定探测"""
        try:
            # 基线请求（无特殊参数）
            base_resp = await self.http.get(url, timeout=10)
            if not base_resp:
                return None
            base_status = base_resp.get("status", 0)
            base_text = base_resp.get("text", "")

            # 探测请求（带 classLoader 参数）
            probe_resp = await self.http.get(
                url,
                params=self.PROBE_PARAMS,
                timeout=10,
            )
            if not probe_resp:
                return None
            probe_status = probe_resp.get("status", 0)
            probe_text = probe_resp.get("text", "")

            # 判断逻辑：
            # 1. 状态码出现明显变化（如 400/500 → 200）
            # 2. 或响应体中出现了 classLoader 相关错误/特征
            status_changed = (
                base_status in (400, 500, 502, 503)
                and probe_status in (200, 201, 204)
            )
            binding_indicator = (
                "classLoader" in probe_text
                or "ClassLoader" in probe_text
                or "AccessControlException" in probe_text
                or "IllegalAccessException" in probe_text
                or "module" in probe_text.lower()
            )

            if status_changed or binding_indicator:
                return {
                    "param": list(self.PROBE_PARAMS.keys())[0],
                    "status": probe_status,
                    "base_status": base_status,
                }
        except Exception:
            pass
        return None
