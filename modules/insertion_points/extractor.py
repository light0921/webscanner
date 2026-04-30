"""插入点提取器 - 从URL、请求、响应中自动发现可注入位置"""

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from bs4 import BeautifulSoup

from .models import InsertionPoint


class InsertionPointExtractor:
    """从各种来源自动提取可注入点

    支持来源:
        - URL: query参数、path动态段、fragment
        - 参数字典: 转换为query/post_data/json/multipart插入点
        - 请求头: 提取常见可注入header
        - Cookie: 提取每个cookie
        - HTTP响应: 从HTML表单、JSON结构中提取
    """

    # 值得测试的HTTP头（避免测试所有头，减少噪音）
    INTERESTING_HEADERS: List[str] = [
        "User-Agent", "Referer", "X-Forwarded-For", "X-Real-IP",
        "X-Requested-With", "Accept", "Accept-Language", "Origin",
        "Authorization", "X-Api-Key", "X-Auth-Token", "Content-Type",
    ]

    def __init__(self, http=None):
        self.http = http

    # ------------------------------------------------------------------ #
    # 公开API
    # ------------------------------------------------------------------ #

    def from_url(self, url: str, method: str = "GET") -> List[InsertionPoint]:
        """从URL中提取插入点（query、path动态段、fragment）"""
        points: List[InsertionPoint] = []
        parsed = urlparse(url)

        # Query 参数
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            for name, values in qs.items():
                for v in values:
                    points.append(InsertionPoint(
                        location="query", name=name, value=v,
                        url=url, method=method,
                    ))

        # Path 动态段（数字ID、UUID、日期等）
        path_parts = parsed.path.strip("/").split("/")
        for i, part in enumerate(path_parts):
            if self._is_dynamic_path_segment(part):
                points.append(InsertionPoint(
                    location="path", name=f"__path_{i}", value=part,
                    url=url, method=method,
                ))

        # Fragment
        if parsed.fragment:
            points.append(InsertionPoint(
                location="fragment", name="fragment", value=parsed.fragment,
                url=url, method=method,
            ))

        return points

    def from_params(
        self,
        params: Dict[str, Any],
        url: str,
        method: str = "GET",
        content_type: str = "",
    ) -> List[InsertionPoint]:
        """从参数字典中提取插入点"""
        points: List[InsertionPoint] = []
        for name, values in params.items():
            if isinstance(values, list):
                for v in values:
                    loc = self._infer_location(method, content_type)
                    points.append(InsertionPoint(
                        location=loc, name=name, value=str(v),
                        url=url, method=method, content_type=content_type,
                    ))
            else:
                loc = self._infer_location(method, content_type)
                points.append(InsertionPoint(
                    location=loc, name=name, value=str(values),
                    url=url, method=method, content_type=content_type,
                ))
        return points

    def from_headers(
        self,
        headers: Dict[str, str],
        url: str,
        method: str = "GET",
    ) -> List[InsertionPoint]:
        """从请求头中提取值得测试的插入点"""
        points: List[InsertionPoint] = []
        for name in self.INTERESTING_HEADERS:
            if name in headers:
                points.append(InsertionPoint(
                    location="header", name=name, value=headers[name],
                    url=url, method=method,
                ))
        return points

    def from_cookies(
        self,
        cookies: Dict[str, str],
        url: str,
        method: str = "GET",
    ) -> List[InsertionPoint]:
        """从Cookie中提取插入点"""
        points: List[InsertionPoint] = []
        for name, value in cookies.items():
            points.append(InsertionPoint(
                location="cookie", name=name, value=value,
                url=url, method=method,
            ))
        return points

    def from_body(
        self,
        body: Any,
        url: str,
        method: str = "POST",
        content_type: str = "",
    ) -> List[InsertionPoint]:
        """从请求体中提取插入点"""
        if not body:
            return []

        ct = (content_type or "").lower()

        if ct.startswith("application/json"):
            return self._from_json_body(body, url, method)
        if ct.startswith("application/xml") or ct.startswith("text/xml"):
            return self._from_xml_body(body, url, method)
        if ct.startswith("multipart/form-data"):
            if isinstance(body, dict):
                return self.from_params(body, url, method, content_type)
            return []

        # 默认尝试解析为 form data
        if isinstance(body, dict):
            return self.from_params(
                body, url, method, "application/x-www-form-urlencoded",
            )
        if isinstance(body, str):
            # 先尝试 JSON
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    return self._from_json_body(parsed, url, method)
            except (json.JSONDecodeError, TypeError):
                pass
            # 再尝试 query string
            try:
                parsed = parse_qs(body, keep_blank_values=True)
                if parsed:
                    return self.from_params(
                        parsed, url, method,
                        "application/x-www-form-urlencoded",
                    )
            except Exception:
                pass
        return []

    async def from_response(
        self,
        resp: Dict[str, Any],
        url: str,
    ) -> List[InsertionPoint]:
        """从HTTP响应中提取插入点（表单、隐藏字段、JSON结构）"""
        points: List[InsertionPoint] = []
        text = resp.get("text", "")
        if not text:
            return points

        content_type = resp.get("headers", {}).get("Content-Type", "")

        if "text/html" in content_type or text.strip().startswith("<"):
            points.extend(self._from_html(text, url))
        elif (
            "application/json" in content_type
            or text.strip().startswith("{")
        ):
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    for k, v in data.items():
                        if isinstance(v, str):
                            points.append(InsertionPoint(
                                location="json", name=k, value=v,
                                url=url, method="GET",
                                content_type="application/json",
                            ))
            except (json.JSONDecodeError, TypeError):
                pass

        return points

    # ------------------------------------------------------------------ #
    # 内部实现
    # ------------------------------------------------------------------ #

    def _from_json_body(
        self,
        body: Any,
        url: str,
        method: str,
    ) -> List[InsertionPoint]:
        """从JSON体中提取字段"""
        points: List[InsertionPoint] = []
        if isinstance(body, dict):
            for k, v in body.items():
                val = str(v) if isinstance(v, (str, int, float, bool)) else ""
                points.append(InsertionPoint(
                    location="json", name=k, value=val,
                    url=url, method=method,
                    content_type="application/json",
                    base_request={"json": body},
                ))
        return points

    def _from_xml_body(
        self,
        body: str,
        url: str,
        method: str,
    ) -> List[InsertionPoint]:
        """从XML体中提取节点值"""
        points: List[InsertionPoint] = []
        pattern = re.compile(r"<([a-zA-Z_][a-zA-Z0-9_]*)>([^<]*)</\1>")
        for match in pattern.finditer(body):
            tag, value = match.group(1), match.group(2)
            points.append(InsertionPoint(
                location="xml", name=tag, value=value,
                url=url, method=method,
                content_type="application/xml",
                base_request={"data": body},
            ))
        return points

    def _from_html(self, html: str, base_url: str) -> List[InsertionPoint]:
        """从HTML中提取表单参数和隐藏字段"""
        points: List[InsertionPoint] = []
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return points

        from urllib.parse import urljoin

        # 提取表单参数
        for form in soup.find_all("form"):
            action = form.get("action") or base_url
            method = (form.get("method") or "get").upper()
            full_url = urljoin(base_url, action)

            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name") or inp.get("id", "")
                if not name:
                    continue
                itype = (inp.get("type") or "text").lower()
                if itype in ("submit", "button", "reset", "image"):
                    continue
                value = inp.get("value", "")

                location = "post_data" if method == "POST" else "query"
                points.append(InsertionPoint(
                    location=location, name=name, value=value,
                    url=full_url, method=method,
                ))

        # 提取隐藏字段（即使不在form中）
        for inp in soup.find_all("input", type="hidden"):
            name = inp.get("name") or inp.get("id", "")
            if name:
                points.append(InsertionPoint(
                    location="post_data", name=name, value=inp.get("value", ""),
                    url=base_url, method="POST",
                ))

        return points

    @staticmethod
    def _is_dynamic_path_segment(part: str) -> bool:
        """判断路径段是否为动态参数（数字ID、UUID、日期等）"""
        if not part or len(part) < 2:
            return False
        # 纯数字
        if part.isdigit():
            return True
        # 十六进制ID (8+位)
        if re.match(r"^[0-9a-f]{8,}$", part, re.I):
            return True
        # UUID格式
        if re.match(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            part, re.I,
        ):
            return True
        # 日期格式 2024-01-01
        if re.match(r"^\d{4}-\d{2}-\d{2}$", part):
            return True
        # 日期格式 20240101
        if re.match(r"^\d{8}$", part):
            return True
        return False

    @staticmethod
    def _infer_location(method: str, content_type: str) -> str:
        """根据方法和Content-Type推断插入点位置"""
        ct = (content_type or "").lower()
        if ct.startswith("application/json"):
            return "json"
        if ct.startswith("multipart/form-data"):
            return "multipart"
        if method.upper() == "POST":
            return "post_data"
        return "query"
