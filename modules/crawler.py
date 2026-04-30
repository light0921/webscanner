"""爬虫模块 - 递归发现链接、提取参数、收集攻击面"""

import asyncio
import re
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
from typing import List, Set, Dict, Optional, Tuple
from bs4 import BeautifulSoup
from collections import deque
from utils.logger import ScanResult
from core.config import SEVERITY_INFO


class Crawler:
    """轻量级爬虫：深度优先递归，提取所有链接+参数
    新增：robots.txt 尊重、Vue/React 路由提取"""

    def __init__(self, http, target, logger, max_depth: int = 3, max_urls: int = 500):
        self.http = http
        self.target = target
        self.logger = logger
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.visited: Set[str] = set()
        self.discovered: List[str] = []          # 所有发现的 URL
        self.params: Dict[str, Dict[str, List[str]]] = {}  # url -> {param: [values]}
        self.target_root = target.base_url
        self._queue: deque = deque()
        # robots.txt 解析结果
        self._disallowed: List[str] = []
        self._robots_loaded = False

    async def run(self):
        """启动爬虫，从首页开始"""
        self.logger.log(f"  [爬虫] 启动，最大深度={self.max_depth}，最大URL数={self.max_urls}")
        await self._load_robots_txt()
        self._add_url(self.target_root, depth=0)

        while self._queue and len(self.visited) < self.max_urls:
            url, depth = self._queue.popleft()
            if url in self.visited:
                continue
            self.visited.add(url)
            self.discovered.append(url)

            if depth < self.max_depth:
                await self._crawl_page(url, depth)

        self.logger.log(f"  [爬虫] 完成，发现 {len(self.discovered)} 个URL，已去重 {len(self.visited)} 个")
        self._log_stats()
        return self

    def _add_url(self, url: str, depth: int = 0):
        """入队前做域名过滤 + robots.txt 检查"""
        if url in self.visited:
            return
        parsed = urlparse(url)
        # 只爬同域名
        if parsed.hostname != urlparse(self.target_root).hostname:
            return
        # 跳过静态资源锚点
        if not parsed.path and not parsed.query:
            return
        # 检查 robots.txt
        if self._is_disallowed(url):
            return
        self._queue.append((url, depth))

    async def _crawl_page(self, url: str, depth: int):
        """抓取单个页面，提取链接和参数"""
        resp = await self.http.get(url)
        if not resp:
            return

        html = resp.get("text", "")
        status = resp.get("status", 0)
        if status != 200 or not html:
            return

        # 1. 提取链接
        await self._extract_links(html, url, depth)

        # 2. 提取表单参数
        await self._extract_forms(html, url)

        # 3. 提取 JS 中的 URL
        await self._extract_js_urls(html, url, depth)

        # 4. 提取 JSON/AJAX 接口
        await self._extract_api_urls(html, url)

    async def _extract_links(self, html: str, base_url: str, depth: int):
        """从 HTML 提取所有 href/src/action"""
        soup = BeautifulSoup(html, "html.parser")
        links = set()

        for tag in soup.find_all(["a", "link", "area"]):
            href = tag.get("href") or tag.get("hreflang")
            if href:
                links.add(href)

        for tag in soup.find_all(["script", "img", "iframe", "source", "embed"]):
            src = tag.get("src")
            if src:
                links.add(src)

        for tag in soup.find_all("form"):
            action = tag.get("action") or ""
            if action:
                links.add(action)

        for link in links:
            full_url = urljoin(base_url, link)
            parsed = urlparse(full_url)
            # 去掉 fragment
            clean = urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                                parsed.params, parsed.query, ""))
            self._add_url(clean, depth + 1)

    async def _load_robots_txt(self):
        """获取并解析 robots.txt，提取 Disallow 规则"""
        if self._robots_loaded:
            return
        self._robots_loaded = True

        robots_url = f"{self.target_root}/robots.txt"
        resp = await self.http.get(robots_url)
        if not resp or resp.get("status") != 200:
            return

        text = resp.get("text", "")
        if not text:
            return

        # 解析 Disallow 规则（简化版，支持 * 通配符转正则）
        current_agent = None
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            lower = line.lower()
            if lower.startswith("user-agent:"):
                agent = line.split(":", 1)[1].strip()
                current_agent = agent
            elif lower.startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and (current_agent == "*" or "bot" in current_agent.lower()):
                    # 将通配符转为正则用于匹配
                    import fnmatch
                    self._disallowed.append(path)
            elif lower.startswith("allow:"):
                # Allow 规则暂不处理（需优先级排序，简化版忽略）
                pass

        if self._disallowed:
            self.logger.log(f"  [爬虫] robots.txt 发现 {len(self._disallowed)} 条 Disallow 规则")

    def _is_disallowed(self, url: str) -> bool:
        """检查 URL 是否被 robots.txt 禁止"""
        if not self._disallowed:
            return False
        parsed = urlparse(url)
        path = parsed.path or "/"
        for rule in self._disallowed:
            # 简单前缀匹配（robots.txt 标准行为）
            if rule == "/":
                continue  # Disallow: / 禁止所有，但扫描器通常忽略
            if path.startswith(rule):
                return True
            # 支持 * 通配符
            if "*" in rule:
                import fnmatch
                if fnmatch.fnmatch(path, rule):
                    return True
        return False

    async def _extract_forms(self, html: str, base_url: str):
        """提取表单参数（含隐藏字段）"""
        soup = BeautifulSoup(html, "html.parser")
        forms = soup.find_all("form")

        for form in forms:
            form_action = form.get("action") or base_url
            method = (form.get("method") or "get").upper()
            full_url = urljoin(base_url, form_action)

            inputs: Dict[str, List[str]] = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name") or inp.get("id", "")
                if not name:
                    continue
                v = inp.get("value", "")
                itype = (inp.get("type") or "text").lower()

                if itype in ("submit", "button", "reset", "image"):
                    continue
                if itype == "checkbox" or itype == "radio":
                    if name not in inputs:
                        inputs[name] = []
                    if v and v not in inputs[name]:
                        inputs[name].append(v)
                else:
                    inputs[name] = [v] if v else [""]

            if inputs:
                self.params[full_url] = inputs

    async def _extract_js_urls(self, html: str, base_url: str, depth: int):
        """从 <script> 标签和 JS 代码中提取 URL 路径"""
        soup = BeautifulSoup(html, "html.parser")
        # 提取内联 JS
        for script in soup.find_all("script"):
            js = script.string or ""
            await self._parse_js_content(js, base_url, depth)

        # 提取外部 JS 文件路径
        for script in soup.find_all("script", src=True):
            src = script.get("src", "")
            full_url = urljoin(base_url, src)
            parsed = urlparse(full_url)
            clean = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
            self._add_url(clean, depth + 1)
            # 抓取 JS 文件内容再解析
            js_resp = await self.http.get(full_url)
            if js_resp:
                await self._parse_js_content(js_resp.get("text", ""), base_url, depth)

    async def _parse_js_content(self, js: str, base_url: str, depth: int):
        """从 JS 源码中提取 API 路径 + Vue/React 路由"""
        # 通用路径提取
        patterns = [
            r"""['"](/[_a-zA-Z0-9\-/.]{3,})['"]""",
            r"""url\s*:\s*['"]([^'"]+)['"]""",
            r"""apiUrl\s*[=:]\s*['"]([^'"]+)['"]""",
            # Vue Router: path: '/xxx', redirect: '/xxx'
            r"""path\s*:\s*['"](/[^'"]{2,})['"]""",
            r"""redirect\s*:\s*['"](/[^'"]{2,})['"]""",
            # React Router: <Route path="/xxx" />, route={{path:"/xxx"}}
            r"""path\s*=\s*["'](/[^"']{2,})["']""",
            r"""route\s*=\{\{.*?path\s*:\s*["'](/[^"']{2,})["']""",
            # 通用路由定义
            r"""router\.get\s*\(\s*['"](/[^'"]+)['"]""",
            r"""router\.post\s*\(\s*['"](/[^'"]+)['"]""",
            r"""app\.get\s*\(\s*['"](/[^'"]+)['"]""",
            r"""app\.post\s*\(\s*['"](/[^'"]+)['"]""",
        ]
        for pat in patterns:
            for match in re.finditer(pat, js):
                path = match.group(1)
                if path.startswith("/") and len(path) > 2:
                    full_url = urljoin(base_url, path)
                    parsed = urlparse(full_url)
                    clean = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
                    self._add_url(clean, depth + 1)

    async def _extract_api_urls(self, html: str, base_url: str):
        """提取页面中的 JSON/AJAX 接口引用"""
        patterns = [
            r'api["\']?\s*:\s*["\']([^"\']+)["\']',
            r'baseURL["\']?\s*[=:]\s*["\']([^"\']+)["\']',
            r'endpoint["\']?\s*[=:]\s*["\']([^"\']+)["\']',
        ]
        for pat in patterns:
            for match in re.finditer(pat, html):
                path = match.group(1)
                if path.startswith("/"):
                    full_url = urljoin(base_url, path)
                    self._add_url(full_url, 0)

    def _log_stats(self):
        """统计日志"""
        if not self.discovered:
            return

        # 按路径分类
        stat = {"dirs": set(), "files": set(), "apis": set()}
        for url in self.discovered:
            parsed = urlparse(url)
            path = parsed.path.rstrip("/")
            if any(path.startswith(p) for p in ["/api", "/v1", "/v2", "/rest", "/graphql"]):
                stat["apis"].add(path)
            elif "." in path.split("/")[-1]:
                stat["files"].add(path)
            else:
                stat["dirs"].add(path)

        self.logger.set_info(f"{self.target_root}_crawled_urls", self.discovered)
        self.logger.set_info(f"{self.target_root}_crawled_params", self.params)

        if stat["dirs"]:
            self.logger.log(f"  [爬虫] 目录 {len(stat['dirs'])} 个，文件 {len(stat['files'])} 个，API {len(stat['apis'])} 个")

    def get_all_urls(self) -> List[str]:
        """返回去重后的所有发现 URL"""
        return list(self.visited)

    def get_urls_with_params(self) -> List[Tuple[str, Dict[str, List[str]]]]:
        """返回含参数的 URL 及参数列表"""
        return [(url, params) for url, params in self.params.items()
                if url in self.visited]
