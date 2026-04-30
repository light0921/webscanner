"""宝兰德 BES AppServer 检测 POC

宝兰德 BES (BES Application Server) 是国家信创目录中的国产 JavaEE 应用服务器，
广泛用于政府电子政务/电信运营商/金融行业，常作为 WebLogic/WebSphere 的替代。
覆盖：
  - 控制台未授权访问 (BES Console)
  - JNDI 注入探测
  - 敏感配置泄露
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class BESAppServerPOC(BasePOC):
    tags = ["bes", "blande", "middleware", "java", "china", "info_leak", "xintong"]
    name = "宝兰德 BES 控制台未授权"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [8080, 8088, 9060, 8443, 80, 443, 7001, 7002]

    FINGERPRINT_PATHS = [
        ("/bes/", ["bes", "blande", "宝兰德"]),
        ("/console/", ["bes", "BES", "blande"]),
        ("/", ["bes", "BES AppServer", "blande"]),
    ]

    SENSITIVE_PATHS = [
        # 控制台
        ("/bes/console/login", ["login", "password", "bes"], "BES 控制台登录页"),
        ("/bes/console/index", ["index", "console", "server"], "BES 控制台首页 (未授权)"),
        ("/bes/console/applications", ["application", "deploy", "status"], "应用列表 (可部署 WAR)"),
        # API
        ("/bes/api/server/info", ["server", "version", "info"], "服务器信息 API"),
        ("/bes/api/jndi/list", ["jndi", "datasource", "resource"], "JNDI 资源列表"),
        ("/bes/api/datasource/config", ["datasource", "jdbc", "password"], "数据源配置 (含密码)"),
        # 服务端点
        ("/bes/services/", ["service", "wsdl"], "WebService 服务列表"),
        # 配置文件
        ("/bes/conf/server.conf", ["port", "host", "server"], "服务器配置文件"),
    ]

    BES_INDICATORS = [
        "bes", "BES", "blande",
        "宝兰德", "BES AppServer",
        "bes/console",
        "blande.com",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_bes = False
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
                    is_bes = True
                    found.append({"url": f"{base}{fpath}", "desc": "BES AppServer 指纹确认",
                                  "snippet": text[:200]})
                    break

                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["BES", "blande", "BesAppServer"]):
                    is_bes = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"BES 指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_bes:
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
        app_list = any("应用列表" in f["desc"] for f in all_findings)

        detail_lines = [f"发现宝兰德 BES AppServer，命中 {hit_count} 个端点："]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if app_list:
            detail_lines.append(
                "\n控制台未授权访问！攻击者可直接：\n"
                "  1. 查看已部署的应用列表\n"
                "  2. 部署恶意 WAR/EAR 应用实现 RCE\n"
                "  3. 管理 JNDI 数据源/资源"
            )
        if ds_config:
            detail_lines.append(
                "\n数据源配置含数据库密码！可被直接提取。"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL if (app_list or ds_config) else SEVERITY_HIGH,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 启用 BES Console 认证 (admin console user/password)\n"
                "2. 修改默认控制台端口为非标准端口\n"
                "3. 防火墙限制控制台端口仅运维 IP 访问\n"
                "4. 禁用不必要的 REST API 端点\n"
                "5. 升级到宝兰德 BES 最新安全版本"
            ),
        ))
        return True
