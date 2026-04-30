"""OOB 反连服务端 —— HTTP回调 + DNS回调 + REST API查询"""

import asyncio
import json
import time
import socket
import struct
from typing import Optional, Dict, Any
from urllib.parse import parse_qs, urlparse

from modules.oob.token_store import TokenStore


class OOBHttpServer:
    """
    OOB HTTP 回调服务

    路由：
      GET/POST /c/<token>        → 记录回调，返回 200 OK
      GET      /api/poll         → 查询 token 状态 ?token=xxx
      GET      /api/stats        → 服务统计
      GET      /                 → 状态页
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 8080,
                 store: Optional[TokenStore] = None,
                 external_host: Optional[str] = None):
        self.host = host
        self.port = port
        self.store = store or TokenStore()
        self.external_host = external_host or self._guess_external_host()
        self._server: Optional[asyncio.Server] = None
        self._running = False

    def _guess_external_host(self) -> str:
        """尝试猜测外部可访问地址（取第一个非127非169的IP）"""
        try:
            hostname = socket.gethostname()
            addrs = socket.getaddrinfo(hostname, None, socket.AF_INET)
            for addr in addrs:
                ip = addr[4][0]
                if not ip.startswith("127.") and not ip.startswith("169.254"):
                    return ip
        except Exception:
            pass
        return "127.0.0.1"

    def get_callback_url(self, token: str) -> str:
        """生成该 token 的 HTTP 回调 URL"""
        return f"http://{self.external_host}:{self.port}/c/{token}"

    async def start(self):
        """启动 HTTP 服务"""
        await self.store.start()
        self._server = await asyncio.start_server(
            self._handle_request, self.host, self.port
        )
        self._running = True
        addr = self._server.sockets[0].getsockname()
        print(f"[OOB] HTTP 回调服务已启动: http://{addr[0]}:{addr[1]}")
        print(f"[OOB] 外部回调地址: http://{self.external_host}:{self.port}")

    async def stop(self):
        """停止 HTTP 服务"""
        self._running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        await self.store.stop()
        print("[OOB] HTTP 回调服务已停止")

    async def _handle_request(self, reader: asyncio.StreamReader,
                              writer: asyncio.StreamWriter):
        """处理单个 HTTP 请求（极简HTTP/1.1解析）"""
        try:
            # 读取请求头（最多 8KB）
            raw_request = await asyncio.wait_for(reader.read(8192), timeout=5.0)
        except asyncio.TimeoutError:
            writer.close()
            await writer.wait_closed()
            return

        try:
            request_text = raw_request.decode("utf-8", errors="replace")
        except Exception:
            request_text = ""

        # 解析请求行
        lines = request_text.split("\r\n")
        if not lines:
            self._write_response(writer, 400, "Bad Request")
            return

        request_line = lines[0]
        parts = request_line.split()
        if len(parts) < 2:
            self._write_response(writer, 400, "Bad Request")
            return

        method = parts[0].upper()
        path = parts[1]
        parsed = urlparse(path)
        path_only = parsed.path

        # 提取 headers
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        # 提取 source_ip
        peer = writer.get_extra_info("peername")
        source_ip = peer[0] if peer else "unknown"

        # 读取 body（如果有 Content-Length）
        body = ""
        content_length = int(headers.get("content-length", 0))
        if content_length > 0:
            header_end = raw_request.find(b"\r\n\r\n")
            if header_end >= 0:
                already_read = len(raw_request) - header_end - 4
                if already_read < content_length:
                    remaining = content_length - already_read
                    try:
                        extra = await asyncio.wait_for(
                            reader.read(remaining), timeout=5.0
                        )
                        body = extra.decode("utf-8", errors="replace")
                    except asyncio.TimeoutError:
                        pass
                else:
                    body = raw_request[header_end + 4:].decode(
                        "utf-8", errors="replace"
                    )

        # 路由分发
        if path_only.startswith("/c/"):
            token = path_only[3:].split("/")[0].split("?")[0]
            await self._handle_callback(writer, token, method, source_ip,
                                        headers, body, request_text)
        elif path_only == "/api/poll":
            query = parse_qs(parsed.query)
            token_list = query.get("token", [""])
            await self._handle_poll(writer, token_list[0])
        elif path_only == "/api/stats":
            await self._handle_stats(writer)
        elif path_only == "/":
            await self._handle_index(writer)
        else:
            self._write_response(writer, 404, "Not Found",
                                 body="OOB Server: 404")

    async def _handle_callback(self, writer, token: str, method: str,
                               source_ip: str, headers: Dict[str, str],
                               body: str, raw_request: str):
        """处理回调请求：/c/<token>"""
        success = await self.store.record_callback(
            token=token,
            protocol="http",
            source_ip=source_ip,
            data={
                "method": method,
                "user_agent": headers.get("user-agent", ""),
                "body": body[:2048],  # 限制 body 大小
                "raw": raw_request[:4096],
            },
        )
        if success:
            self._write_response(
                writer, 200, "OK",
                body="OK",
                extra_headers={"Content-Type": "text/plain"}
            )
        else:
            self._write_response(
                writer, 404, "Not Found",
                body="Token not found or expired",
                extra_headers={"Content-Type": "text/plain"}
            )

    async def _handle_poll(self, writer, token: str):
        """处理轮询请求：/api/poll?token=xxx"""
        entry = await self.store.get(token)
        if not entry:
            self._write_json(writer, 404,
                             {"found": False, "error": "Token not found"})
            return

        self._write_json(writer, 200, {
            "found": True,
            "token": token,
            "hit_count": entry.hit_count,
            "created_at": entry.created_at,
            "is_expired": entry.is_expired,
            "records": [
                {
                    "protocol": r.protocol,
                    "source_ip": r.source_ip,
                    "timestamp": r.timestamp,
                    "data": r.data,
                }
                for r in entry.records
            ],
        })

    async def _handle_stats(self, writer):
        """处理统计请求：/api/stats"""
        stats = await self.store.stats()
        self._write_json(writer, 200, {
            **stats,
            "server_time": time.time(),
            "external_host": self.external_host,
            "http_port": self.port,
        })

    async def _handle_index(self, writer):
        """处理首页"""
        html = f"""<!DOCTYPE html>
<html><head><title>WebScanner OOB</title></head>
<body>
<h1>WebScanner OOB 反连平台</h1>
<p>状态: 运行中</p>
<p>外部地址: <code>http://{self.external_host}:{self.port}</code></p>
<p>HTTP回调: <code>http://{self.external_host}:{self.port}/c/&lt;token&gt;</code></p>
<hr>
<p><a href="/api/stats">查看统计</a></p>
</body></html>"""
        self._write_response(writer, 200, "OK", body=html,
                             extra_headers={"Content-Type": "text/html; charset=utf-8"})

    def _write_response(self, writer, status_code: int, status_text: str,
                        body: str = "", extra_headers: Optional[Dict[str, str]] = None):
        """写入 HTTP 响应"""
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)

        header_lines = f"HTTP/1.1 {status_code} {status_text}\r\n"
        for k, v in headers.items():
            header_lines += f"{k}: {v}\r\n"
        header_lines += f"Content-Length: {len(body.encode('utf-8'))}\r\n"
        header_lines += "\r\n"

        writer.write(header_lines.encode("utf-8") + body.encode("utf-8"))
        writer.write_eof()

    def _write_json(self, writer, status_code: int, data: Dict[str, Any]):
        """写入 JSON 响应"""
        body = json.dumps(data, ensure_ascii=False, indent=2)
        self._write_response(writer, status_code, "OK", body=body,
                             extra_headers={"Content-Type": "application/json; charset=utf-8"})


class OOBDnsServer:
    """
    OOB DNS 回调服务（极简 UDP DNS 服务器）

    只处理 A/AAAA 查询，将 {token}.oob.<domain> 解析到本机IP。
    收到查询即记录回调。
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 5353,
                 store: Optional[TokenStore] = None,
                 domain_suffix: str = "oob.local",
                 resolve_ip: Optional[str] = None):
        self.host = host
        self.port = port
        self.store = store or TokenStore()
        self.domain_suffix = domain_suffix.lower()
        self.resolve_ip = resolve_ip or self._guess_ip()
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._running = False

    def _guess_ip(self) -> str:
        try:
            hostname = socket.gethostname()
            addrs = socket.getaddrinfo(hostname, None, socket.AF_INET)
            for addr in addrs:
                ip = addr[4][0]
                if not ip.startswith("127.") and not ip.startswith("169.254"):
                    return ip
        except Exception:
            pass
        return "127.0.0.1"

    def get_dns_domain(self, token: str) -> str:
        """生成该 token 的 DNS 回调域名"""
        return f"{token}.{self.domain_suffix}"

    async def start(self):
        """启动 DNS 服务"""
        loop = asyncio.get_event_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: self._DnsProtocol(self),
            local_addr=(self.host, self.port),
        )
        self._running = True
        print(f"[OOB] DNS 回调服务已启动: {self.host}:{self.port}")
        print(f"[OOB] DNS 回调域名: *.{self.domain_suffix} → {self.resolve_ip}")

    async def stop(self):
        """停止 DNS 服务"""
        self._running = False
        if self._transport:
            self._transport.close()
        print("[OOB] DNS 回调服务已停止")

    class _DnsProtocol(asyncio.DatagramProtocol):
        """DNS UDP 协议处理器"""

        def __init__(self, server: "OOBDnsServer"):
            self.server = server

        def connection_made(self, transport):
            pass

        def datagram_received(self, data: bytes, addr):
            asyncio.create_task(self._handle_dns(data, addr))

        async def _handle_dns(self, data: bytes, addr):
            try:
                request = self._parse_dns_request(data)
                if not request:
                    return

                txid, flags, qdcount, domain = request
                token = self._extract_token(domain)
                source_ip = addr[0]

                if token:
                    await self.server.store.record_callback(
                        token=token,
                        protocol="dns",
                        source_ip=source_ip,
                        data={"query_domain": domain, "query_type": "A"},
                    )

                # 构建响应
                response = self._build_response(txid, domain, self.server.resolve_ip)
                self.server._transport.sendto(response, addr)
            except Exception:
                pass

        def _parse_dns_request(self, data: bytes):
            """解析 DNS 请求，返回 (txid, flags, qdcount, domain_str)"""
            if len(data) < 12:
                return None
            txid = struct.unpack("!H", data[0:2])[0]
            flags = struct.unpack("!H", data[2:4])[0]
            qdcount = struct.unpack("!H", data[4:6])[0]

            # 解析查询域名
            offset = 12
            labels = []
            while offset < len(data):
                length = data[offset]
                if length == 0:
                    break
                if length >= 192:  # 压缩指针，暂不处理
                    break
                offset += 1
                labels.append(data[offset:offset + length].decode("utf-8", errors="replace"))
                offset += length

            domain = ".".join(labels).lower()
            return txid, flags, qdcount, domain

        def _extract_token(self, domain: str) -> Optional[str]:
            """从域名中提取 token，如 abc123.oob.local → abc123"""
            if not domain.endswith(self.server.domain_suffix):
                return None
            prefix = domain[:-(len(self.server.domain_suffix) + 1)]
            # 支持多级子域名，取最前面的 token
            return prefix.split(".")[0] if prefix else None

        def _build_response(self, txid: int, domain: str, ip: str) -> bytes:
            """构建 DNS A 记录响应"""
            # Header: txid, flags(0x8180=标准响应), qdcount=1, ancount=1, nscount=0, arcount=0
            header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)

            # Question section
            question = b""
            for label in domain.split("."):
                question += bytes([len(label)]) + label.encode()
            question += b"\x00"  # 结束标记
            question += struct.pack("!HH", 1, 1)  # Type=A, Class=IN

            # Answer section
            answer = b""
            for label in domain.split("."):
                answer += bytes([len(label)]) + label.encode()
            answer += b"\x00"
            answer += struct.pack("!HHIH", 1, 1, 300, 4)  # Type=A, Class=IN, TTL=300, Rdlength=4

            # IP 地址
            ip_parts = [int(p) for p in ip.split(".")]
            answer += bytes(ip_parts)

            return header + question + answer


class OOBServer:
    """
    OOB 反连平台统一入口

    同时管理 HTTP 和 DNS 服务，提供统一启停接口。
    """

    def __init__(self,
                 http_host: str = "0.0.0.0",
                 http_port: int = 8080,
                 dns_host: str = "0.0.0.0",
                 dns_port: int = 5353,
                 domain_suffix: str = "oob.local",
                 external_host: Optional[str] = None,
                 store: Optional[TokenStore] = None):
        self.store = store or TokenStore()
        self.http = OOBHttpServer(
            host=http_host, port=http_port,
            store=self.store, external_host=external_host,
        )
        self.dns = OOBDnsServer(
            host=dns_host, port=dns_port,
            store=self.store, domain_suffix=domain_suffix,
            resolve_ip=external_host or self.http.external_host,
        )

    async def start(self):
        await self.http.start()
        try:
            await self.dns.start()
        except Exception as e:
            print(f"[!] DNS 服务启动失败（非关键）: {e}")

    async def stop(self):
        await self.http.stop()
        await self.dns.stop()

    def get_http_url(self, token: str) -> str:
        return self.http.get_callback_url(token)

    def get_dns_domain(self, token: str) -> str:
        return self.dns.get_dns_domain(token)
