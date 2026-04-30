"""ActiveMQ RCE 检测 POC (CVE-2023-46604 + 未授权)

Apache ActiveMQ 经典版未授权访问及 OpenWire 协议反序列化 RCE。
2023 年 10 月披露后大规模在野利用，勒索软件团伙常用入口。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class ActiveMQRCEPOC(BasePOC):
    tags = ["activemq", "java", "mq", "rce", "devops"]
    name = "ActiveMQ RCE (CVE-2023-46604)"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    # HTTP Console 端口
    HTTP_PORTS = [8161, 8162, 80, 443, 8080, 8443]
    # OpenWire 协议端口
    OPENWIRE_PORTS = [61616, 61617]

    # Console 指纹端点
    CONSOLE_ENDPOINTS = [
        ("/admin/", ["ActiveMQ", "Apache ActiveMQ", "Broker"], "Admin Console"),
        ("/api/jolokia/read/org.apache.activemq:type=Broker,brokerName=localhost", ["BrokerName", "Uptime", "TotalEnqueueCount"], "Jolokia Broker 信息"),
        ("/api/jolokia/read/org.apache.activemq:type=Broker,brokerName=localhost/TotalConnectionsCount", ["value", "timestamp"], "连接数"),
        ("/api/jolokia/list", ["org.apache.activemq", "MBean", "Type=Broker"], "Jolokia MBean 列表"),
        ("/admin/queueBrowse/", ["messages", "queue", "body"], "消息浏览（可能泄露业务数据）"),
    ]

    # ActiveMQ 特征关键词
    AMQ_INDICATORS = [
        "ActiveMQ", "activemq", "Apache ActiveMQ",
        "jolokia", "hawtio", "camel",
        "Broker", "Queue", "Topic",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host
        findings = []

        # 1. HTTP Console 检测
        async def _probe_http(port: int) -> list:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []
            for path, keywords, desc in self.CONSOLE_ENDPOINTS:
                url = f"{base}{path}"
                try:
                    resp = await self.http.get(url, use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                if status == 200 and len(text) > 30:
                    match_count = sum(1 for kw in keywords if kw.lower() in text.lower())
                    if match_count >= 2 or (
                        match_count >= 1 and "ActiveMQ" in text
                    ):
                        found.append({
                            "url": url, "desc": desc,
                            "type": "HTTP Console",
                            "snippet": text[:300].replace("\n", " "),
                        })
            return found

        # 2. OpenWire 协议检测
        async def _probe_openwire(port: int) -> Optional[dict]:
            """通过原生 TCP 检测 OpenWire 协议"""
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=3
                )
            except Exception:
                return None

            try:
                # OpenWire 协议握手：发送协议版本探测
                # WireFormatInfo: type=1, magic=0
                openwire_probe = bytes([
                    1,                      # type: WireFormatInfo
                    0, 0, 0, 44,           # length
                    0, 0, 0, 12,           # version
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  # magic
                ])
                writer.write(openwire_probe)
                await writer.drain()

                data = await asyncio.wait_for(reader.read(64), timeout=3)
                if data and len(data) >= 4:
                    # ActiveMQ OpenWire 响应特征：type=1, 长度>0
                    resp_type = data[0]
                    if resp_type == 1:
                        return {"port": port, "openwire": True,
                                "data_hex": data[:16].hex()}
                return None
            except Exception:
                return None
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        http_results = await asyncio.gather(*[_probe_http(p) for p in self.HTTP_PORTS])
        ow_results = await asyncio.gather(*[_probe_openwire(p) for p in self.OPENWIRE_PORTS])

        for f in http_results:
            findings.extend(f)
        ow_hits = [r for r in ow_results if r is not None]

        if not findings and not ow_hits:
            return None

        # 构建报告
        detail_lines = []
        if findings:
            detail_lines.append(f"发现 ActiveMQ HTTP Console，命中 {len(findings)} 个端点：")
            for f in findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']}")
            jolokia_hit = any("jolokia" in f["url"] for f in findings)
            if jolokia_hit:
                detail_lines.append(
                    "\nJolokia 端点可用！攻击者可能通过 CVE-2023-46604 "
                    "利用 OpenWire 反序列化实现 RCE。"
                )
                detail_lines.append(
                    "也可通过 Jolokia API 调用 MBean 方法执行命令或修改配置。"
                )

        if ow_hits:
            detail_lines.append(
                f"\n发现 OpenWire 协议端口: "
                f"{', '.join(str(r['port']) for r in ow_hits)}"
            )
            detail_lines.append(
                "OpenWire 端口暴露是 CVE-2023-46604 攻击的前提条件，"
                "攻击者通过发送特制序列化数据可实现远程代码执行。"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL,
            target=host,
            detail="\n".join(detail_lines),
            evidence=(
                (findings[0]["snippet"] if findings else "")
                + ("\nOpenWire 端口开放" if ow_hits else "")
            ),
            solution=(
                "1. 立即升级 ActiveMQ 到 5.15.16+/5.16.7+/5.17.6+/5.18.3+\n"
                "2. 如无法升级：关闭 OpenWire 协议或限制 61616 端口访问\n"
                "3. 启用 ActiveMQ JAAS 认证\n"
                "4. 配置 Jolokia 访问控制（设置 username/password）\n"
                "5. 防火墙限制 8161/61616 端口仅内网可访问"
            ),
        ))
        return True
