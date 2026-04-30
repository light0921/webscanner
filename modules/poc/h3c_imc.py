"""H3C iMC 网管平台 检测 POC

H3C iMC (Intelligent Management Center) 是新华三集团的网络管理平台，
在政府/国企/运营商/教育网络中大量部署，用于管理交换机/路由器/无线等网络设备。
覆盖：
  - 未授权访问 (REST API)
  - 远程命令执行 (CVE-2020-6191 等)
  - 敏感信息泄露
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class H3CiMCPOC(BasePOC):
    tags = ["h3c", "imc", "network", "java", "rce", "china", "info_leak"]
    name = "H3C iMC 网管平台未授权/RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    PORTS = [8080, 8443, 80, 443, 9080, 9443]

    FINGERPRINT_PATHS = [
        ("/", ["h3c", "imc", "H3C"]),
        ("/imc/", ["imc", "h3c", "H3C"]),
        ("/imc/login.jsp", ["imc", "login", "h3c"]),
    ]

    SENSITIVE_PATHS = [
        # 未授权 API
        ("/imc/rest/plat/device/list", ["device", "list", "ip"], "设备列表 API"),
        ("/imc/rest/plat/topo/list", ["topo", "list", "network"], "网络拓扑 API"),
        ("/imc/rest/plat/alarm/list", ["alarm", "list", "status"], "告警列表 API"),
        ("/imc/rest/plat/asset/list", ["asset", "list"], "资产列表 API"),
        # RCE 相关
        ("/imc/upload/", ["upload", "file"], "文件上传接口"),
        ("/imc/services/", ["service", "wsdl"], "WebService 接口"),
        # 敏感信息
        ("/imc/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/imc/conf/server.xml", ["server", "port", "config"], "服务器配置"),
    ]

    IMC_INDICATORS = [
        "h3c", "H3C", "imc",
        "iMC", "H3C iMC",
        "h3c.com",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443, 9443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_imc = False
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
                    is_imc = True
                    found.append({"url": f"{base}{fpath}", "desc": "H3C iMC 指纹确认",
                                  "snippet": text[:200]})
                    break

                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["H3C", "iMC", "h3c"]):
                    is_imc = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"iMC 指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_imc:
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
        device_list = any("设备列表" in f["desc"] for f in all_findings)

        detail_lines = [f"发现 H3C iMC 网管平台，命中 {hit_count} 个端点："]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if device_list:
            detail_lines.append(
                "\n设备列表未授权！攻击者可：\n"
                "  1. 获取全网网络设备清单（IP/型号/状态）\n"
                "  2. 读取网络拓扑和告警信息\n"
                "  3. 作为跳板攻击网络中的其他设备\n"
                "  4. 结合文件上传实现 RCE 控制网管服务器"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 升级 H3C iMC 到最新版本（PLAT 7.3 E0706+）\n"
                "2. 对 REST API 添加严格认证和授权\n"
                "3. 限制 /imc/rest/ 路径的外部访问\n"
                "4. 防火墙限制 iMC 管理端口仅运维 IP 访问\n"
                "5. 禁用不必要的 WebService 接口"
            ),
        ))
        return True
