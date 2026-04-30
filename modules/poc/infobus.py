"""中创中间件 InforBus 检测 POC

中创中间件 InforBus 是国家信创目录中的国产 JavaEE 应用服务器中间件，
广泛用于政府电子政务/智慧城市/大型国企的企业服务总线(ESB)和业务应用服务器。
覆盖：
  - 控制台未授权访问
  - 企业服务总线(ESB)接口暴露
  - 敏感信息泄露
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class InforBusPOC(BasePOC):
    tags = ["infobus", "zhongchuang", "middleware", "java", "china", "info_leak", "xintong"]
    name = "中创 InforBus 控制台未授权"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [8080, 8088, 9060, 8443, 80, 443, 7001]

    FINGERPRINT_PATHS = [
        ("/infobus/", ["infobus", "InforBus", "inforbus"]),
        ("/console/", ["infobus", "InforBus", "inforbus"]),
        ("/", ["infobus", "InforBus", "inforbus"]),
    ]

    SENSITIVE_PATHS = [
        # 控制台
        ("/infobus/console/login", ["login", "password", "infobus"], "控制台登录页"),
        ("/infobus/console/index", ["index", "console", "infobus"], "控制台首页 (未授权)"),
        # API
        ("/infobus/api/server/info", ["server", "info", "version"], "服务器信息 API"),
        ("/infobus/api/esb/services", ["service", "esb", "endpoint"], "ESB 服务列表"),
        ("/infobus/api/datasource/list", ["datasource", "jdbc", "pool"], "数据源配置"),
        # 服务端点
        ("/infobus/services/", ["service", "wsdl"], "WebService 服务列表"),
        ("/infobus/esb/", ["esb", "service", "route"], "企业服务总线入口"),
        # 配置文件
        ("/infobus/conf/server.properties", ["server", "port", "config"], "服务器配置"),
    ]

    IB_INDICATORS = [
        "infobus", "InforBus", "inforbus",
        "中创", "CVICSE",
        "中创中间件",
        "infobus",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_ib = False
            for fpath, keywords in self.FINGERPRINT_PATHS:
                try:
                    resp = await self.http.get(f"{base}{fpath}", use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)

                if status in (200, 302, 401) and any(
                    kw.lower() in text.lower() for kw in keywords
                ):
                    is_ib = True
                    found.append({"url": f"{base}{fpath}", "desc": "InforBus 指纹确认",
                                  "snippet": text[:200]})
                    break

                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["InforBus", "CVICSE", "infobus"]):
                    is_ib = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"InforBus 指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_ib:
                return None

            for path, keywords, desc in self.SENSITIVE_PATHS:
                try:
                    resp = await self.http.get(f"{base}{path}", use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                if status == 200 and any(kw.lower() in text.lower() for kw in keywords):
                    found.append({"url": f"{base}{path}", "desc": desc,
                                  "snippet": text[:300].replace("\n", " ")})
            return found

        results = await asyncio.gather(*[_probe_port(p) for p in self.PORTS])
        all_findings = []
        for f in results:
            if f:
                all_findings.extend(f)

        if not all_findings:
            return None

        hit_count = len(all_findings)
        ds_config = any("数据源" in f["desc"] for f in all_findings)

        detail_lines = [f"发现中创 InforBus 中间件，命中 {hit_count} 个端点："]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if ds_config:
            detail_lines.append(
                "\n数据源配置可访问！攻击者可获取数据库连接信息，\n"
                "结合 InforBus ESB 接口可能造成大规模数据泄露。"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL if ds_config else SEVERITY_HIGH,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 启用 InforBus 控制台认证（默认通常是关闭的）\n"
                "2. 修改默认控制台端口为非标准端口\n"
                "3. 防火墙限制控制台端口仅运维 IP 访问\n"
                "4. 对 ESB 服务接口添加认证和授权\n"
                "5. 升级到中创中间件最新安全版本"
            ),
        ))
        return True
