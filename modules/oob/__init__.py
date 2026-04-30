"""OOB 反连平台模块

提供 HTTP/DNS 双协议回调服务，用于盲打漏洞验证：
- 盲 SSRF / 盲 XXE / 盲命令注入 / Log4j JNDI 等

用法:
    from modules.oob import OOBServer, OOBClient, TokenStore
"""

from modules.oob.token_store import TokenStore, TokenEntry, CallbackRecord
from modules.oob.server import OOBServer, OOBHttpServer, OOBDnsServer
from modules.oob.client import OOBClient

__all__ = [
    "TokenStore",
    "TokenEntry",
    "CallbackRecord",
    "OOBServer",
    "OOBHttpServer",
    "OOBDnsServer",
    "OOBClient",
]
