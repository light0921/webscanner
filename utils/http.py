"""异步HTTP请求封装 - 支持重试、代理、Cookie/Session、速率限制、响应缓存"""

import asyncio
import aiohttp
import ssl
import random
import time
from collections import OrderedDict
from typing import Dict, Optional, Any, List
from urllib.parse import urlencode, urljoin
from core.config import DEFAULT_HEADERS, DEFAULT_TIMEOUT


class AsyncHTTP:
    # 响应缓存默认配置
    DEFAULT_CACHE_SIZE = 200
    DEFAULT_CACHE_TTL = 60  # 秒
    MAX_RAW_LEN = 8192      # 原始报文截断长度

    def __init__(
        self,
        concurrency: int = 50,
        timeout: int = DEFAULT_TIMEOUT,
        headers: Optional[Dict] = None,
        proxies: Optional[List[str]] = None,
        retry: int = 2,
        retry_delay: float = 1.0,
        cookies: Optional[Dict] = None,
        allow_redirects: bool = True,
        rate_limit: int = 0,
        delay_ms: int = 0,
        verify_ssl: bool = False,  # 默认不验证（扫描内网自签证书场景）
        cache_size: int = DEFAULT_CACHE_SIZE,
        cache_ttl: int = DEFAULT_CACHE_TTL,
        oob_client=None,
        auth_manager=None,
    ):
        self.concurrency = concurrency
        self.timeout = aiohttp.ClientTimeout(total=timeout, connect=5)
        self.headers = {**DEFAULT_HEADERS, **(headers or {})}
        self.proxies = proxies or []
        self.retry = retry
        self.retry_delay = retry_delay
        self.cookies = cookies or {}
        self.allow_redirects = allow_redirects
        self.rate_limit = rate_limit  # 0 = 不限
        self.delay_ms = delay_ms      # 0 = 不限
        self.semaphore = asyncio.Semaphore(concurrency)
        self._session: Optional[aiohttp.ClientSession] = None
        self.verify_ssl = verify_ssl
        if verify_ssl:
            # 验证 SSL 证书（扫描互联网目标时启用）
            self.ssl_ctx = ssl.create_default_context()
        else:
            # 不验证（默认，适用于内网自签证书场景）
            self.ssl_ctx = ssl.create_default_context()
            self.ssl_ctx.check_hostname = False
            self.ssl_ctx.verify_mode = ssl.CERT_NONE
        self._cookie_jar = aiohttp.CookieJar()
        self._last_request_time = 0.0

        # WAF 避让状态
        self.waf_detected = False          # 是否检测到 WAF
        self.consecutive_403 = 0           # 连续 403/429 计数
        self.adaptive_delay = 0.0          # 自适应延迟（秒）
        self.proxy_index = 0               # 当前代理索引（多代理轮换）
        self._waf_alerted = False          # 是否已打印 WAF 避让提示

        # 响应缓存（LRU）
        self._cache_size = cache_size
        self._cache_ttl = cache_ttl
        self._cache: OrderedDict = OrderedDict()
        self._cache_lock = asyncio.Lock()

        # OOB 反连客户端（可选）
        self.oob = oob_client

        # 认证管理器（可选）
        self.auth = auth_manager

    async def __aenter__(self):
        connector = aiohttp.TCPConnector(
            ssl=self.ssl_ctx,
            limit=100,
            enable_cleanup_closed=True,
            force_close=True,
        )
        self._session = aiohttp.ClientSession(
            connector=connector,
            timeout=self.timeout,
            headers=self.headers,
            cookie_jar=self._cookie_jar,
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._session:
            await self._session.close()

    def _get_proxy(self) -> Optional[str]:
        """轮换代理，无代理时返回 None"""
        if not self.proxies:
            return None
        return random.choice(self.proxies)

    def _build_cache_key(self, method: str, url: str, **kwargs) -> str:
        """构建缓存 key：method + url + data 摘要"""
        data = kwargs.get("data") or kwargs.get("json") or ""
        return f"{method}:{url}:{hash(str(data))}"

    def _format_request_raw(self, method: str, url: str,
                            headers: Dict[str, str], body: Any = None) -> str:
        """格式化请求原始报文"""
        lines = [f"{method} {url} HTTP/1.1"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        if body:
            body_str = str(body)[:self.MAX_RAW_LEN]
            if len(str(body)) > self.MAX_RAW_LEN:
                body_str += "\n... [已截断，总长超出 8KB]"
            lines.append(body_str)
        else:
            lines.append("[无请求体]")
        return "\n".join(lines)

    def _format_response_raw(self, status: int,
                             headers: Dict[str, str], text: str) -> str:
        """格式化响应原始报文"""
        lines = [f"HTTP/1.1 {status}"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        body = text[:self.MAX_RAW_LEN]
        if len(text) > self.MAX_RAW_LEN:
            body += "\n... [已截断，总长超出 8KB]"
        lines.append(body)
        return "\n".join(lines)

    async def request(
        self,
        method: str,
        url: str,
        retry_count: int = 0,
        use_cache: bool = True,
        **kwargs,
    ) -> Optional[Dict[str, Any]]:
        # ===== 缓存命中检查（被动检测默认启用，主动攻击应传 use_cache=False） =====
        cache_key = self._build_cache_key(method, url, **kwargs)
        if use_cache:
            async with self._cache_lock:
                if cache_key in self._cache:
                    cached_time, cached_resp = self._cache[cache_key]
                    if time.time() - cached_time < self._cache_ttl:
                        # 移到末尾（LRU）
                        self._cache.move_to_end(cache_key)
                        return cached_resp
                    else:
                        del self._cache[cache_key]

        async with self.semaphore:
            # 速率限制
            if self.rate_limit > 0:
                min_interval = 1.0 / self.rate_limit
                now = time.time()
                elapsed = now - self._last_request_time
                if elapsed < min_interval:
                    await asyncio.sleep(min_interval - elapsed)
                self._last_request_time = time.time()

            # 固定间隔
            if self.delay_ms > 0:
                await asyncio.sleep(self.delay_ms / 1000.0)

            # WAF 自适应延迟（检测到 WAF 或连续 403/429 时自动降速）
            if self.adaptive_delay > 0:
                await asyncio.sleep(self.adaptive_delay)

            proxy = self._get_proxy()
            request_kwargs = {
                "ssl": self.ssl_ctx,
                "allow_redirects": self.allow_redirects,
                **kwargs,
            }
            # 将 requests 风格的 files 参数转为 aiohttp FormData
            files = request_kwargs.pop("files", None)
            if files:
                data = aiohttp.FormData()
                # 如果已有 data 字段，合并到 FormData 中
                existing_data = request_kwargs.get("data")
                if existing_data and isinstance(existing_data, dict):
                    for k, v in existing_data.items():
                        data.add_field(k, str(v))
                for field_name, file_info in files.items():
                    if isinstance(file_info, tuple) and len(file_info) >= 2:
                        filename, content = file_info[0], file_info[1]
                        content_type = file_info[2] if len(file_info) > 2 else "application/octet-stream"
                        data.add_field(field_name, content, filename=filename, content_type=content_type)
                    else:
                        data.add_field(field_name, str(file_info))
                request_kwargs["data"] = data

            # 认证管理：确保 session 有效并应用认证 headers
            if self.auth:
                await self.auth.ensure_session()
                req_headers = self.auth.apply_auth_headers(self.headers)
            else:
                req_headers = dict(self.headers)
            req_headers.update(kwargs.get("headers", {}))
            if self.cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
                req_headers["Cookie"] = cookie_str
            req_body = kwargs.get("data") or kwargs.get("json")
            request_raw = self._format_request_raw(method, url, req_headers, req_body)

            try:
                async with self._session.request(method, url, proxy=proxy, **request_kwargs) as resp:
                    # 自动收集 Set-Cookie
                    for name, value in resp.cookies.items():
                        self.cookies[name] = value.value

                    text = await resp.text(errors="replace")

                    # ===== WAF 避让：状态码检测 =====
                    status = resp.status
                    if status in (403, 405, 406, 429, 503):
                        self.consecutive_403 += 1
                        # 行为检测：连续拦截 >= 3 次 → 自动标记 WAF（无需 InfoGather 预确认）
                        if self.consecutive_403 >= 3 and not self.waf_detected:
                            self.waf_detected = True
                            if not self._waf_alerted:
                                print(f"[!] 行为检测: 连续 {self.consecutive_403} 次拦截 (状态码 {status})，自动标记 WAF，启动 Ghost Bits 绕过")
                                self._waf_alerted = True
                        # 自适应降速
                        if self.consecutive_403 >= 3:
                            self.adaptive_delay = min(self.adaptive_delay + 1.0, 10.0)
                            if self.consecutive_403 == 3:
                                print(f"[!] WAF 拦截频繁，自动降速: delay={self.adaptive_delay}s")
                            # 多代理时尝试切换
                            if len(self.proxies) > 1:
                                self.proxy_index = (self.proxy_index + 1) % len(self.proxies)
                                print(f"[!] 切换代理: {self.proxies[self.proxy_index]}")
                    else:
                        # 正常响应，逐步恢复
                        self.consecutive_403 = max(0, self.consecutive_403 - 1)
                        if self.consecutive_403 == 0 and self.adaptive_delay > 0:
                            self.adaptive_delay = max(0, self.adaptive_delay - 0.5)

                    response_raw = self._format_response_raw(
                        status, dict(resp.headers), text
                    )

                    result = {
                        "status": status,
                        "headers": dict(resp.headers),
                        "text": text,
                        "url": str(resp.url),
                        "ok": resp.ok,
                        "cookies": {k: v for k, v in resp.cookies.items()},
                        "history": [str(r.url) for r in resp.history],
                        "request_raw": request_raw,
                        "response_raw": response_raw,
                    }

                    # 写入缓存（仅缓存 GET/HEAD 请求，且响应成功）
                    if use_cache and method.upper() in ("GET", "HEAD") and resp.ok:
                        async with self._cache_lock:
                            self._cache[cache_key] = (time.time(), result)
                            self._cache.move_to_end(cache_key)
                            # LRU 淘汰
                            while len(self._cache) > self._cache_size:
                                self._cache.popitem(last=False)

                    return result
            except asyncio.TimeoutError:
                if retry_count < self.retry:
                    await asyncio.sleep(self.retry_delay * (retry_count + 1))
                    return await self.request(method, url, retry_count=retry_count + 1, use_cache=use_cache, **kwargs)
                return None
            except (aiohttp.ClientError, ssl.SSLError) as e:
                if retry_count < self.retry:
                    await asyncio.sleep(self.retry_delay * (retry_count + 1))
                    return await self.request(method, url, retry_count=retry_count + 1, use_cache=use_cache, **kwargs)
                return None
            except Exception:
                return None

    async def get(self, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        return await self.request("OPTIONS", url, **kwargs)

    def get_cookies(self) -> Dict[str, str]:
        return dict(self.cookies)

    def set_cookie(self, name: str, value: str):
        self.cookies[name] = value

    def clear_cookies(self):
        self.cookies.clear()
        self._cookie_jar.clear()
