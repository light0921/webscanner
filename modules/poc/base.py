"""POC基类"""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field

try:
    from modules.insertion_points import InsertionPoint, InsertionPointTester
except ImportError:
    InsertionPoint = None  # type: ignore[misc,assignment]
    InsertionPointTester = None  # type: ignore[misc,assignment]


@dataclass
class ScanResult:
    """漏洞扫描结果"""
    module: str
    name: str
    severity: str  # 高危/中危/低危/信息
    target: str
    detail: str
    evidence: str
    solution: str
    cve: str = ""
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        """转换为字典（供报告生成器使用）"""
        return {
            "module": self.module,
            "name": self.name,
            "severity": self.severity,
            "target": self.target,
            "detail": self.detail,
            "evidence": self.evidence,
            "solution": self.solution,
            "cve": self.cve,
            "references": self.references,
        }


class BasePOC(ABC):
    name = "BasePOC"
    severity = "info"
    category = "其他"
    passive = False  # True = 被动检测（不发送攻击payload，只分析正常响应）
    tags: List[str] = []  # 指纹标签，用于智能匹配调度

    def __init__(
        self,
        http,
        target,
        logger,
        attack_params: dict = None,
        insertion_points: list = None,
    ):
        self.http = http
        self.target = target
        self.logger = logger
        self.attack_params = attack_params or {}
        self._insertion_points: List = insertion_points or []
        self._tester = None

    @abstractmethod
    async def check(self) -> Optional[Dict[str, Any]]:
        """返回漏洞详情字典或None"""
        pass

    def _build_url(self, path: str) -> str:
        return f"{self.target.base_url}/{path.lstrip('/')}"

    def get_params(self, defaults: list) -> list:
        """合并爬虫发现的参数和默认参数，爬虫参数优先"""
        if self.attack_params:
            return list(self.attack_params.keys()) + [p for p in defaults if p not in self.attack_params]
        return defaults

    async def discover_insertion_points(self) -> List:
        """异步发现当前目标的所有插入点

        优先使用VulnScan预传入的插入点，如无则实时发现。
        在POC的check()方法中调用:
            points = await self.discover_insertion_points()
        """
        if self._insertion_points:
            return self._insertion_points
        if InsertionPointTester is None:
            return []
        if self._tester is None:
            self._tester = InsertionPointTester(
                self.http, self.target, self.logger,
            )
        self._insertion_points = await self._tester.discover(
            attack_params=self.attack_params,
        )
        return self._insertion_points

    def filter_insertion_points(
        self,
        locations: Optional[List[str]] = None,
        methods: Optional[List[str]] = None,
    ) -> List:
        """按位置和/或方法过滤已发现的插入点"""
        points = self._insertion_points
        if not points:
            return []
        if InsertionPointTester is None:
            return points
        return InsertionPointTester(
            self.http, self.target, self.logger,
        ).filter_points(points, locations=locations, methods=methods)

    # ================================================================
    # Ghost Bits 编码器集成
    # ================================================================

    def encode_payload(self, payload: str, techniques: List[str] = None) -> List[str]:
        """对 payload 应用 Ghost Bits 编码，返回去重后的编码变体列表

        用法:
            variants = self.encode_payload("' OR 1=1--")
            for v in variants:
                resp = await self.http.get(url + v)
        """
        try:
            from modules.encoders import encode
            return encode(payload)
        except Exception:
            return []

    def encode_path_traversal(self, path: str, max_variants: int = 80) -> List[str]:
        """对路径穿越 payload 生成 Ghost Bits 编码变体

        自动检测是否包含 ../ 等穿越标记，仅对穿越类 payload 编码。
        返回 Jetty hex collapse / Unicode cast / full-width / combo 全部变体。

        用法:
            async def check(self):
                payload = "../../etc/passwd"
                for variant in self.encode_path_traversal(payload):
                    url = self._build_url(variant)
                    resp = await self.http.get(url)
                    if resp and "root:" in resp.get("text", ""):
                        ...
        """
        try:
            from modules.encoders import encode_path_traversal as ept
            return ept(path, max_variants=max_variants)
        except Exception:
            return []

    # ================================================================
    # 40x 绕过辅助
    # ================================================================

    # IP/Host/URL 伪造 Header 列表
    _BYPASS_40X_HEADERS = [
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Forwarded-For": "10.0.0.1"},
        {"X-Real-IP": "127.0.0.1"},
        {"X-Client-IP": "127.0.0.1"},
        {"True-Client-IP": "127.0.0.1"},
        {"X-Forwarded-Host": "localhost"},
        {"X-Host": "localhost"},
        {"X-Original-URL": None},   # None = 用当前请求路径
        {"X-Rewrite-URL": None},
    ]

    async def bypass_40x(self, url: str, method: str = "GET", **req_kwargs) -> Optional[Dict[str, Any]]:
        """当请求返回 403/401 时，尝试多种 Header 伪造绕过

        返回成功绕过后的响应 dict，若全部失败返回 None。

        用法:
            resp = await self.http.get(url)
            if resp and resp["status"] == 403:
                resp = await self.bypass_40x(url)
                if resp and resp["status"] == 200:
                    # 绕过成功
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        current_path = parsed.path

        for headers in self._BYPASS_40X_HEADERS:
            # 处理 X-Original-URL / X-Rewrite-URL（值为 None 时用当前路径）
            final_headers = {}
            for k, v in headers.items():
                if v is None:
                    final_headers[k] = current_path
                else:
                    final_headers[k] = v

            resp = await self.http.request(
                method, url, headers=final_headers, use_cache=False, **req_kwargs,
            )
            if resp and resp.get("status", 0) not in (401, 403, 404):
                return resp
        return None
