"""Nuclei 模板执行器 - 构造请求、发送、匹配、提取"""

from typing import Any, Dict, List, Optional, Tuple

from .parser import Template, TemplateRequest
from .variables import VariableResolver
from .matcher_engine import MatcherEngine, MatchContext
from .extractor_engine import ExtractorEngine


class TemplateExecutor:
    """执行 Nuclei 模板的核心引擎"""

    def __init__(self, http, target_url: str, logger=None):
        self.http = http
        self.target_url = target_url
        self.logger = logger

    async def execute(self, template: Template) -> List[Dict[str, Any]]:
        """执行模板，返回所有命中结果

        Returns:
            [{"matched": True, "url": ..., "matcher_name": ..., "extracted": {...}}, ...]
        """
        results: List[Dict[str, Any]] = []
        resolver = VariableResolver(self.target_url, template.variables)

        for req in template.requests:
            req_results = await self._execute_request(req, resolver)
            results.extend(req_results)
            if req.stop_at_first_match and req_results:
                break

        return results

    async def _execute_request(
        self,
        req: TemplateRequest,
        resolver: VariableResolver,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []

        # 构造所有要请求的 URL
        urls = self._build_urls(req, resolver)

        for url, method, headers, body in urls:
            resp = await self._send_request(
                method, url, headers, body,
                allow_redirects=req.host_redirects,
            )
            if not resp:
                continue

            ctx = MatchContext(resp)
            matched = MatcherEngine.match(
                ctx, req.matchers, req.matchers_condition,
            )

            if matched:
                extracted = ExtractorEngine.extract(ctx, req.extractors)
                matcher_names = [m.name for m in req.matchers if m.name]
                results.append({
                    "matched": True,
                    "url": resp.get("url", url),
                    "status": resp.get("status", 0),
                    "matcher_names": matcher_names,
                    "extracted": extracted,
                    "request_raw": resp.get("request_raw", ""),
                    "response_raw": resp.get("response_raw", ""),
                })

                if req.stop_at_first_match:
                    break

        return results

    def _build_urls(
        self,
        req: TemplateRequest,
        resolver: VariableResolver,
    ) -> List[Tuple[str, str, Dict[str, str], str]]:
        """构造请求列表 (url, method, headers, body)"""
        urls: List[Tuple[str, str, Dict[str, str], str]] = []

        # raw 请求模式
        if req.raw_requests:
            for raw in req.raw_requests:
                resolved = resolver.resolve(raw)
                method, url, headers, body = self._parse_raw_request(resolved)
                urls.append((url, method, headers, body))
            return urls

        # method + path 模式
        headers = resolver.resolve_dict(req.headers)
        body = resolver.resolve(req.body)

        for path in req.paths:
            resolved_path = resolver.resolve(path)
            urls.append((resolved_path, req.method, headers, body))

        return urls

    @staticmethod
    def _parse_raw_request(raw: str) -> Tuple[str, str, Dict[str, str], str]:
        """解析原始 HTTP 请求文本

        Returns:
            (method, url, headers, body)
        """
        lines = raw.replace("\r\n", "\n").split("\n")
        if not lines:
            return "GET", "", {}, ""

        # 解析请求行: GET /path HTTP/1.1
        request_line = lines[0].strip()
        parts = request_line.split()
        method = parts[0] if len(parts) >= 1 else "GET"
        path = parts[1] if len(parts) >= 2 else "/"

        # 解析 headers
        headers: Dict[str, str] = {}
        body = ""
        i = 1
        while i < len(lines):
            line = lines[i]
            if line.strip() == "":
                # body 开始
                body = "\n".join(lines[i + 1:])
                break
            if ":" in line:
                key, val = line.split(":", 1)
                headers[key.strip()] = val.strip()
            i += 1

        # 构造完整 URL
        host = headers.get("Host", "")
        scheme = "https" if "https" in request_line.lower() else "http"
        url = f"{scheme}://{host}{path}"

        return method, url, headers, body

    async def _send_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: str,
        allow_redirects: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """发送 HTTP 请求"""
        kwargs: Dict[str, Any] = {"use_cache": False}
        if headers:
            kwargs["headers"] = headers
        if body:
            kwargs["data"] = body

        try:
            return await self.http.request(
                method, url, allow_redirects=allow_redirects, **kwargs,
            )
        except Exception:
            return None
