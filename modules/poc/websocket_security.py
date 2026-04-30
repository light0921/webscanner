"""
WebSocket 安全检测 POC
检测 WebSocket 端点是否存在安全问题：未加密、无认证、输入验证缺失等
"""
import urllib.parse
from modules.poc.base import BasePOC, ScanResult


class WebSocketSecurityPOC(BasePOC):
    tags = ["websocket"]
    """WebSocket 安全检测"""

    name = "WebSocket安全"
    severity = "中危"
    description = "检测 WebSocket 端点是否存在未加密、认证缺失、输入验证不足等安全问题"

    # WebSocket 常见端点
    WS_ENDPOINTS = [
        "/ws",
        "/ws/",
        "/websocket",
        "/websocket/",
        "/socket.io/",
        "/socket.io",
        "/api/ws",
        "/api/websocket",
        "/api/socket",
        "/live",
        "/live/",
        "/stream",
        "/stream/",
        "/events",
        "/events/",
        "/push",
        "/push/",
        "/notifications",
        "/notifications/",
        "/chat",
        "/chat/",
        "/realtime",
        "/realtime/",
    ]

    # WebSocket 协议升级头
    WS_UPGRADE_HEADERS = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="
    }

    async def check(self):
        """检测 WebSocket 安全问题"""
        found_any = False

        # 检查1: 是否使用未加密的 ws:// (而非 wss://)
        # 这需要在爬虫阶段发现 WebSocket URL，这里做基础检测
        ws_url = self.target.url.replace("https://", "ws://")
        ws_url = ws_url.replace("http://", "ws://")

        # 检查2: 测试 WebSocket 升级
        for endpoint in self.WS_ENDPOINTS:
            test_url = self.target.url.rstrip("/") + endpoint
            # 尝试 WebSocket 升级
            headers = dict(self.WS_UPGRADE_HEADERS)
            resp = await self.http.get(test_url, headers=headers)
            if not resp:
                continue

            status = resp.get("status", 0)
            headers_lower = {k.lower(): v for k, v in resp.get("headers", {}).items()}

            # 101 Switching Protocols 表示 WebSocket 升级成功
            if status == 101:
                upgrade = headers_lower.get("upgrade", "")
                if "websocket" in upgrade.lower():
                    # 检查是否要求认证
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name=self.name, severity="信息",
                        target=test_url,
                        detail=f"发现 WebSocket 端点 (未验证是否需要认证)",
                        evidence=f"端点: {endpoint}\n"
                                 f"状态码: 101 Switching Protocols\n"
                                 f"Upgrade: {upgrade}",
                        solution="确保 WebSocket 连接要求认证；"
                                 "对所有 WebSocket 消息进行输入验证；"
                                 "使用 WSS (WebSocket over TLS) 加密通信"
                    ))
                    found_any = True

        # 检查3: 查找页面中的 WebSocket URL (未加密 ws://)
        resp = await self.http.get(self.target.url)
        if resp:
            text = resp.get("text", "")
            # 查找 ws:// 链接
            import re
            ws_urls = re.findall(r'["\'](ws://[^"\']+)["\']', text)
            wss_urls = re.findall(r'["\'](wss://[^"\']+)["\']', text)

            if ws_urls:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="WebSocket未加密",
                    severity="中危",
                    target=self.target.url,
                    detail=f"发现未加密的 WebSocket 连接 (ws://)",
                    evidence=f"发现 {len(ws_urls)} 个未加密 WebSocket URL:\n"
                             + "\n".join(ws_urls[:5]),
                    solution="使用 WSS (WebSocket over TLS) 替代 WS；"
                             "确保所有 WebSocket 通信都经过加密"
                ))
                found_any = True

            if wss_urls:
                # 信息性记录
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="WebSocket端点发现",
                    severity="信息",
                    target=self.target.url,
                    detail=f"发现加密 WebSocket 连接 (wss://)",
                    evidence=f"发现 {len(wss_urls)} 个加密 WebSocket URL:\n"
                             + "\n".join(wss_urls[:5]),
                    solution="确保 WebSocket 端点实施了正确的认证和授权；"
                             "对所有消息进行输入验证和输出编码"
                ))

        # 检查4: Sec-WebSocket-Protocol 协商
        for endpoint in ["/socket.io/", "/ws/"]:
            test_url = self.target.url.rstrip("/") + endpoint
            headers = dict(self.WS_UPGRADE_HEADERS)
            headers["Sec-WebSocket-Protocol"] = "graphql-ws, v0.x"
            resp = await self.http.get(test_url, headers=headers)
            if resp and resp.get("status", 0) == 101:
                resp_headers = resp.get("headers", {})
                ws_protocol = resp_headers.get("Sec-WebSocket-Protocol", "")
                if ws_protocol:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="WebSocket协议协商",
                        severity="信息",
                        target=test_url,
                        detail="WebSocket 协议协商成功",
                        evidence=f"协商的协议: {ws_protocol}",
                        solution="确保只接受预期的 WebSocket 子协议；"
                                 "验证所有协议特定的消息格式"
                    ))

        return found_any if found_any else None