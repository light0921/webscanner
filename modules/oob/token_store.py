"""OOB Token 存储层 —— 内存存储 + TTL过期 + 协程安全"""

import asyncio
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any
from collections import OrderedDict


@dataclass
class CallbackRecord:
    """单次回调记录"""
    protocol: str           # "http" | "dns" | "ldap" | "rmi" | "ftp"
    source_ip: str
    timestamp: float
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TokenEntry:
    """Token 条目，包含所有回调记录和元数据"""
    token: str
    created_at: float
    ttl: int                # 过期时间（秒）
    records: List[CallbackRecord] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_expired(self) -> bool:
        return time.time() - self.created_at > self.ttl

    @property
    def hit_count(self) -> int:
        return len(self.records)


class TokenStore:
    """
    OOB Token 内存存储器

    - 协程安全（asyncio.Lock）
    - 自动 TTL 过期清理（后台任务）
    - 支持 HTTP / DNS / LDAP / RMI / FTP 多协议回调
    """

    DEFAULT_TTL = 300       # 默认 5 分钟过期
    CLEANUP_INTERVAL = 60   # 每 60 秒清理一次过期 token

    def __init__(self, default_ttl: int = DEFAULT_TTL):
        self._store: Dict[str, TokenEntry] = OrderedDict()
        self._lock = asyncio.Lock()
        self._default_ttl = default_ttl
        self._cleanup_task: Optional[asyncio.Task] = None
        self._running = False

    async def start(self):
        """启动后台清理任务"""
        self._running = True
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())

    async def stop(self):
        """停止后台清理任务"""
        self._running = False
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass

    async def register(self, token: str, ttl: Optional[int] = None,
                       metadata: Optional[Dict[str, Any]] = None) -> TokenEntry:
        """注册一个新 token"""
        entry = TokenEntry(
            token=token,
            created_at=time.time(),
            ttl=ttl or self._default_ttl,
            metadata=metadata or {},
        )
        async with self._lock:
            self._store[token] = entry
            # LRU: 移到末尾
            self._store.move_to_end(token)
        return entry

    async def record_callback(self, token: str, protocol: str,
                              source_ip: str,
                              data: Optional[Dict[str, Any]] = None) -> bool:
        """
        记录一次回调。如果 token 不存在或已过期，返回 False。
        """
        record = CallbackRecord(
            protocol=protocol,
            source_ip=source_ip,
            timestamp=time.time(),
            data=data or {},
        )
        async with self._lock:
            entry = self._store.get(token)
            if not entry or entry.is_expired:
                return False
            entry.records.append(record)
            self._store.move_to_end(token)
        return True

    async def get(self, token: str) -> Optional[TokenEntry]:
        """查询 token 状态（不删除）"""
        async with self._lock:
            entry = self._store.get(token)
            if entry and entry.is_expired:
                return None
            return entry

    async def poll(self, token: str, timeout: float = 30.0,
                   interval: float = 1.0) -> Optional[TokenEntry]:
        """
        轮询等待回调。在 timeout 秒内每隔 interval 秒检查一次。
        如果收到回调或超时，返回当前 TokenEntry（或 None）。
        """
        start = time.time()
        while time.time() - start < timeout:
            entry = await self.get(token)
            if entry and entry.hit_count > 0:
                return entry
            await asyncio.sleep(interval)
        return await self.get(token)

    async def delete(self, token: str) -> bool:
        """手动删除 token"""
        async with self._lock:
            if token in self._store:
                del self._store[token]
                return True
            return False

    async def list_tokens(self) -> List[str]:
        """列出所有有效 token"""
        async with self._lock:
            return [t for t, e in self._store.items() if not e.is_expired]

    async def stats(self) -> Dict[str, Any]:
        """返回存储统计信息"""
        async with self._lock:
            total = len(self._store)
            expired = sum(1 for e in self._store.values() if e.is_expired)
            hit = sum(e.hit_count for e in self._store.values())
            return {
                "total_tokens": total,
                "expired_tokens": expired,
                "active_tokens": total - expired,
                "total_callbacks": hit,
            }

    async def _cleanup_loop(self):
        """后台任务：定期清理过期 token"""
        while self._running:
            try:
                await asyncio.sleep(self.CLEANUP_INTERVAL)
                await self._do_cleanup()
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _do_cleanup(self):
        """执行清理"""
        expired_tokens = []
        async with self._lock:
            for token, entry in list(self._store.items()):
                if entry.is_expired:
                    expired_tokens.append(token)
            for token in expired_tokens:
                del self._store[token]
