"""Redis 未授权访问检测 POC

原生 TCP 连接 Redis 端口，发送 PING → 验证 → INFO → CONFIG GET。
基于 asyncio 原生 socket，不依赖外部 Redis 库。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class RedisUnauthPOC(BasePOC):
    tags = ["redis", "devops", "info_leak", "rce"]
    name = "Redis 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [6379, 6380, 6381, 9736, 16379]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[dict]:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=3
                )
            except Exception:
                return None

            try:
                def _read_line() -> bytes:
                    """累积读取直到遇到 \\r\\n"""
                    data = b""
                    while not data.endswith(b"\r\n"):
                        chunk = reader.read(1)
                        if not chunk:
                            return data
                        data += chunk
                    return data

                # PING → 期望 +PONG
                writer.write(b"PING\r\n")
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(64), timeout=3)
                if not resp or b"PONG" not in resp:
                    return None

                result = {"port": port, "ping": "OK"}

                # INFO → 获取服务器详细信息
                writer.write(b"INFO\r\n")
                await writer.drain()
                info_data = await asyncio.wait_for(reader.read(4096), timeout=5)
                if info_data:
                    info_str = info_data.decode("utf-8", errors="replace")
                    # 解析关键信息
                    for line in info_str.split("\r\n"):
                        if line.startswith("redis_version:"):
                            result["version"] = line.split(":", 1)[1]
                        elif line.startswith("os:"):
                            result["os"] = line.split(":", 1)[1]
                        elif line.startswith("connected_clients:"):
                            result["clients"] = line.split(":", 1)[1]
                        elif line.startswith("used_memory_human:"):
                            result["memory"] = line.split(":", 1)[1]
                    result["info_len"] = len(info_str)

                # CONFIG GET dir → 检测是否可读取配置（认证失败会返回 -NOAUTH）
                writer.write(b"CONFIG GET dir\r\n")
                await writer.drain()
                config_data = await asyncio.wait_for(reader.read(1024), timeout=3)
                if config_data and b"-NOAUTH" not in config_data and config_data != b"":
                    result["config_accessible"] = True
                    try:
                        dir_line = config_data.decode().split("\r\n")[1][1:]  # 跳过 $前缀
                        result["dir"] = dir_line
                    except Exception:
                        pass

                # CONFIG GET dbfilename → 可通过主从复制或写 cron 实现 RCE
                writer.write(b"CONFIG GET dbfilename\r\n")
                await writer.drain()
                dbfile_data = await asyncio.wait_for(reader.read(1024), timeout=3)
                if dbfile_data and b"-NOAUTH" not in dbfile_data:
                    result["dbfile_accessible"] = True

                writer.write(b"QUIT\r\n")
                await writer.drain()
                return result if len(result) > 2 else None
            except Exception:
                return None
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        results = await asyncio.gather(*[_probe_port(p) for p in self.PORTS])
        hits = [r for r in results if r is not None]

        if not hits:
            return None

        best = hits[0]
        detail = [f"发现 Redis {best.get('version', 'unknown')} 未授权访问: {host}:{best['port']}"]

        if best.get("config_accessible"):
            detail.append(
                "\n可读取 Redis 配置！攻击者可：\n"
                "  1. 通过 CONFIG SET dir 修改持久化路径写入 cron/ssh key → RCE\n"
                "  2. 通过主从复制加载恶意 .so 模块 → RCE\n"
                "  3. 通过 SLAVEOF 实现主从复制窃取数据\n"
                "  4. 直接 FLUSHALL 破坏数据"
            )
            severity = SEVERITY_CRITICAL
        else:
            severity = SEVERITY_HIGH

        detail.append(f"\nRedis 信息: version={best.get('version','?')}, os={best.get('os','?')}, "
                      f"clients={best.get('clients','?')}, memory={best.get('memory','?')}")

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=severity,
            target=f"{host}:{best['port']}",
            detail="\n".join(detail),
            evidence=f"PING → PONG\nINFO → {best.get('info_len', 0)} 字节\n"
                     f"CONFIG GET dir → {'可读' if best.get('config_accessible') else '受限'}\n"
                     f"CONFIG GET dbfilename → {'可读' if best.get('dbfile_accessible') else '受限'}",
            solution=(
                "1. 设置 requirepass 密码认证\n"
                "2. 修改 bind 127.0.0.1 不绑定公网地址\n"
                "3. 配置 protected-mode yes\n"
                "4. 使用 iptables/firewall 限制 6379 访问来源\n"
                "5. 升级 Redis 到 6.0+ 启用 ACL 用户体系\n"
                "6. rename CONFIG/SLAVEOF/FLUSHALL 等危险命令"
            ),
        ))
        return True
