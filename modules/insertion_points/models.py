"""插入点数据模型 - 定义可注入位置的统一抽象"""

from dataclasses import dataclass, field
from typing import Dict, Any, Tuple
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunparse


@dataclass
class InsertionPoint:
    """表示一个HTTP请求中的可注入位置

    支持的位置类型:
        - query: URL查询参数 (?id=1)
        - post_data: 表单数据 (application/x-www-form-urlencoded)
        - header: HTTP请求头
        - cookie: Cookie值
        - json: JSON请求体字段
        - xml: XML请求体节点值
        - multipart: multipart/form-data 字段
        - path: URL路径段 (/user/123)
        - fragment: URL片段标识符 (#section)
        - body_raw: 原始请求体内容

    使用方式:
        point = InsertionPoint(location="query", name="id", value="1",
                               url="http://target.com/page?id=1", method="GET")
        new_url, kwargs = point.inject("' OR '1'='1")
        resp = await http.request("GET", new_url, use_cache=False, **kwargs)
    """

    location: str
    name: str
    value: str
    url: str
    method: str = "GET"
    content_type: str = ""
    base_request: Dict[str, Any] = field(default_factory=dict)

    VALID_LOCATIONS = frozenset({
        "query", "post_data", "header", "cookie",
        "json", "xml", "multipart", "path", "fragment", "body_raw",
    })

    def __post_init__(self):
        if self.location not in self.VALID_LOCATIONS:
            raise ValueError(f"不支持的插入点位置: {self.location}")

    def inject(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        """构造注入后的请求参数

        Returns:
            (new_url, kwargs) — 可直接展开为:
            await http.request(self.method, new_url, use_cache=False, **kwargs)
        """
        method_name = f"_inject_{self.location}"
        injector = getattr(self, method_name, None)
        if injector is None:
            raise ValueError(f"未实现的注入位置: {self.location}")
        return injector(payload)

    # ------------------------------------------------------------------ #
    # 各位置类型的注入实现
    # ------------------------------------------------------------------ #

    def _inject_query(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        parsed = urlparse(self.url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs[self.name] = [payload]
        new_query = urlencode(qs, doseq=True)
        new_url = urlunparse((
            parsed.scheme, parsed.netloc, parsed.path,
            parsed.params, new_query, parsed.fragment,
        ))
        return new_url, {}

    def _inject_post_data(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        data = dict(self.base_request.get("data", {}))
        data[self.name] = payload
        return self.url, {"data": data}

    def _inject_header(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        # 注意：header值需要清理换行符，防止请求走私
        safe_payload = payload.replace("\n", "").replace("\r", "")
        return self.url, {"headers": {self.name: safe_payload}}

    def _inject_cookie(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        return self.url, {"headers": {"Cookie": f"{self.name}={payload}"}}

    def _inject_json(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        json_data = dict(self.base_request.get("json", {}))
        json_data[self.name] = payload
        return self.url, {"json": json_data}

    def _inject_xml(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        import re as _re
        body = self.base_request.get("data", "")
        if not isinstance(body, str):
            return self.url, {"data": body}
        # 简单替换: <name>value</name> -> <name>payload</name>
        pattern = (
            _re.escape(f"<{self.name}>") +
            r".*?" +
            _re.escape(f"</{self.name}>")
        )
        repl = f"<{self.name}>{payload}</{self.name}>"
        new_body = _re.sub(pattern, repl, body, count=1)
        return self.url, {"data": new_body}

    def _inject_multipart(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        data = dict(self.base_request.get("data", {}))
        data[self.name] = payload
        return self.url, {"data": data}

    def _inject_path(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        parsed = urlparse(self.url)
        path_parts = parsed.path.strip("/").split("/")
        try:
            idx = int(self.name.replace("__path_", ""))
            if 0 <= idx < len(path_parts):
                path_parts[idx] = quote(payload, safe="")
        except (ValueError, IndexError):
            pass
        new_path = "/" + "/".join(path_parts)
        new_url = urlunparse((
            parsed.scheme, parsed.netloc, new_path,
            parsed.params, parsed.query, parsed.fragment,
        ))
        return new_url, {}

    def _inject_fragment(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        parsed = urlparse(self.url)
        new_url = urlunparse((
            parsed.scheme, parsed.netloc, parsed.path,
            parsed.params, parsed.query, payload,
        ))
        return new_url, {}

    def _inject_body_raw(self, payload: str) -> Tuple[str, Dict[str, Any]]:
        return self.url, {"data": payload}

    # ------------------------------------------------------------------ #
    # 辅助方法
    # ------------------------------------------------------------------ #

    def __hash__(self) -> int:
        return hash((self.location, self.name, self.url, self.method))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, InsertionPoint):
            return NotImplemented
        return (
            self.location == other.location
            and self.name == other.name
            and self.url == other.url
            and self.method == other.method
        )

    def __repr__(self) -> str:
        return (
            f"InsertionPoint({self.location}/{self.method} "
            f"{self.name}={self.value[:30]!r} @ {self.url[:50]})"
        )
