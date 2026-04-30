"""东方通 TongLINK/Q 检测 POC

东方通 TongLINK/Q 是国家信创目录中的国产消息中间件，在政务/金融/电信系统中
用于分布式系统之间的可靠消息传输，通常与 TongWeb 配套部署。
覆盖：
  - 控制台未授权访问
  - 队列/通道信息泄露
  - JMX 管理接口暴露
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class TongLinkQPOC(BasePOC):
    tags = ["tonglink", "tongtech", "middleware", "mq", "china", "info_leak", "xintong"]
    name = "东方通 TongLINK/Q 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [8080, 8088, 8081, 18080, 28080, 80, 9060]

    FINGERPRINT_PATHS = [
        ("/tlq/", ["tonglink", "tlq", "tongtech"]),
        ("/console/", ["tonglink", "TLQ", "tongtech"]),
        ("/", ["tonglink", "TongLINK", "tongtech"]),
    ]

    SENSITIVE_PATHS = [
        # 控制台
        ("/tlq/console/login", ["login", "password", "tonglink"], "TLQ 控制台登录页"),
        ("/tlq/console/index", ["index", "console", "queue"], "TLQ 控制台首页 (未授权)"),
        ("/tlq/console/queue/list", ["queue", "list", "name"], "消息队列列表"),
        ("/tlq/console/channel/list", ["channel", "list", "status"], "消息通道列表"),
        # API
        ("/tlq/api/server/info", ["server", "version", "info"], "服务器信息 API"),
        ("/tlq/api/queue/stats", ["queue", "stats", "messages"], "队列统计信息"),
        ("/tlq/api/connection/list", ["connection", "client", "list"], "连接客户端列表"),
        # JMX 接口
        ("/tlq/jmx/", ["jmx", "mbean", "domain"], "JMX 管理接口 (潜在 RCE)"),
        # 配置文件
        ("/tlq/conf/tlq.conf", ["queue", "port", "config"], "TLQ 配置文件"),
    ]

    TLQ_INDICATORS = [
        "tonglink", "TongLINK", "tlq",
        "tongtech", "东方通",
        "TongLINK/Q", "TLQ",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_tlq = False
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
                    is_tlq = True
                    found.append({"url": f"{base}{fpath}", "desc": "TongLINK/Q 指纹确认",
                                  "snippet": text[:200]})
                    break

                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["TongLINK", "TLQ", "tongtech"]):
                    is_tlq = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"TLQ 指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_tlq:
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
        queue_list = any("队列" in f["desc"] for f in all_findings)
        jmx_found = any("JMX" in f["desc"] for f in all_findings)

        detail_lines = [f"发现东方通 TongLINK/Q 消息中间件，命中 {hit_count} 个端点："]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if queue_list:
            detail_lines.append(
                "\n消息队列列表未授权！攻击者可：\n"
                "  1. 查看队列名称和消息数量\n"
                "  2. 读取/消费/篡改消息内容\n"
                "  3. 注入恶意消息到队列中"
            )
        if jmx_found:
            detail_lines.append(
                "\nJMX 管理接口暴露！可结合 JMX 反序列化实现 RCE。"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 启用 TongLINK/Q 控制台认证\n"
                "2. 修改默认控制台端口\n"
                "3. 防火墙限制消息中间件端口仅内网访问\n"
                "4. 禁用或限制 JMX 管理接口\n"
                "5. 升级到东方通最新安全版本"
            ),
        ))
        return True
