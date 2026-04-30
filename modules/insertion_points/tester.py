"""插入点测试器 - 为POC提供便捷的发现和测试API"""

import asyncio
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import InsertionPoint
from .extractor import InsertionPointExtractor


class InsertionPointTester:
    """为POC提供便捷的插入点发现和测试接口

    典型用法:
        tester = InsertionPointTester(self.http, self.target, self.logger)
        points = await tester.discover()

        for point in points:
            for payload in payloads:
                resp = await tester.test(point, payload)
                if matcher(resp):
                    return True
    """

    def __init__(self, http, target=None, logger=None):
        self.http = http
        self.target = target
        self.logger = logger
        self.extractor = InsertionPointExtractor(http)

    async def discover(
        self,
        url: Optional[str] = None,
        attack_params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
    ) -> List[InsertionPoint]:
        """自动发现目标的所有插入点

        发现来源（按优先级）:
        1. URL本身的query/path/fragment
        2. 爬虫传入的 attack_params（同时生成GET和POST插入点）
        3. 页面抓取：自动请求目标页面，提取表单和隐藏字段
        4. 传入的 headers/cookies

        Args:
            url: 目标URL（默认从 self.target.url 获取）
            attack_params: 爬虫发现的参数字典
            headers: 已知请求头
            cookies: 已知Cookie

        Returns:
            去重后的插入点列表
        """
        target_url = url or (self.target.url if self.target else None)
        if not target_url:
            raise ValueError("必须提供 url 或 target")

        points: List[InsertionPoint] = []

        # 1. 从URL提取
        points.extend(self.extractor.from_url(target_url))

        # 2. 从 attack_params 提取（同时生成 query 和 post_data）
        if attack_params:
            for name, values in attack_params.items():
                if isinstance(values, list):
                    for v in values:
                        points.append(InsertionPoint(
                            location="query", name=name, value=str(v),
                            url=target_url, method="GET",
                        ))
                        points.append(InsertionPoint(
                            location="post_data", name=name, value=str(v),
                            url=target_url, method="POST",
                        ))
                else:
                    points.append(InsertionPoint(
                        location="query", name=name, value=str(values),
                        url=target_url, method="GET",
                    ))
                    points.append(InsertionPoint(
                        location="post_data", name=name, value=str(values),
                        url=target_url, method="POST",
                    ))

        # 3. 从响应自动探测（仅当 http 可用时）
        if self.http:
            try:
                resp = await self.http.get(target_url)
                if resp and resp.get("text"):
                    html_points = await self.extractor.from_response(
                        resp, target_url,
                    )
                    points.extend(html_points)
            except Exception:
                pass

        # 4. 从 headers/cookies
        if headers:
            points.extend(
                self.extractor.from_headers(headers, target_url),
            )
        if cookies:
            points.extend(
                self.extractor.from_cookies(cookies, target_url),
            )

        # 去重：按 (location, name, url, method) 去重
        seen: set = set()
        unique: List[InsertionPoint] = []
        for p in points:
            key = (p.location, p.name, p.url, p.method)
            if key not in seen:
                seen.add(key)
                unique.append(p)

        if self.logger and unique:
            stats: Dict[str, int] = {}
            for p in unique:
                stats[p.location] = stats.get(p.location, 0) + 1
            self.logger.log(
                f"  [插入点] 发现 {len(unique)} 个插入点: {stats}"
            )

        return unique

    async def test(
        self,
        point: InsertionPoint,
        payload: str,
    ) -> Optional[Dict[str, Any]]:
        """在指定插入点注入payload并发送请求

        Args:
            point: 目标插入点
            payload: 测试载荷

        Returns:
            HTTP响应字典，或None（请求失败）
        """
        new_url, kwargs = point.inject(payload)
        return await self.http.request(
            point.method, new_url, use_cache=False, **kwargs,
        )

    async def test_with_baseline(
        self,
        point: InsertionPoint,
        payload: str,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """测试payload，同时获取基线响应（原始值）

        Returns:
            (baseline_resp, test_resp)
        """
        base_url, base_kwargs = point.inject(point.value)
        baseline_resp = await self.http.request(
            point.method, base_url, use_cache=False, **base_kwargs,
        )
        test_resp = await self.test(point, payload)
        return baseline_resp, test_resp

    async def test_batch(
        self,
        points: List[InsertionPoint],
        payloads: List[str],
        concurrency: int = 10,
    ) -> List[Tuple[InsertionPoint, str, Optional[Dict[str, Any]]]]:
        """批量并发测试多个插入点和payload组合

        Args:
            points: 插入点列表
            payloads: payload列表
            concurrency: 并发数

        Returns:
            [(point, payload, resp), ...]
        """
        sem = asyncio.Semaphore(concurrency)

        async def _test_one(
            point: InsertionPoint, payload: str,
        ) -> Tuple[InsertionPoint, str, Optional[Dict[str, Any]]]:
            async with sem:
                resp = await self.test(point, payload)
                return point, payload, resp

        tasks = [
            _test_one(p, pl)
            for p in points
            for pl in payloads
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        clean: List[Tuple[InsertionPoint, str, Optional[Dict[str, Any]]]] = []
        for r in results:
            if isinstance(r, Exception):
                if self.logger:
                    self.logger.log(
                        f"  [!] 插入点批量测试异常: {r}"
                    )
            else:
                clean.append(r)
        return clean

    def filter_points(
        self,
        points: List[InsertionPoint],
        locations: Optional[List[str]] = None,
        methods: Optional[List[str]] = None,
    ) -> List[InsertionPoint]:
        """按位置和/或方法过滤插入点"""
        result = points
        if locations:
            result = [p for p in result if p.location in locations]
        if methods:
            methods_upper = [m.upper() for m in methods]
            result = [p for p in result if p.method.upper() in methods_upper]
        return result

    async def fuzz(
        self,
        points: List[InsertionPoint],
        payload_generator: Callable[[InsertionPoint], List[str]],
        matcher: Callable[[InsertionPoint, str, Optional[Dict]], bool],
        concurrency: int = 10,
    ) -> List[Tuple[InsertionPoint, str, Dict[str, Any]]]:
        """通用fuzz接口：为每个插入点生成payload，并发测试，返回匹配结果

        Args:
            points: 插入点列表
            payload_generator: 函数，接收插入点返回payload列表
            matcher: 函数，接收(point, payload, resp)返回bool
            concurrency: 并发数

        Returns:
            匹配成功的 (point, payload, resp) 列表
        """
        sem = asyncio.Semaphore(concurrency)
        hits: List[Tuple[InsertionPoint, str, Dict[str, Any]]] = []

        async def _fuzz_one(point: InsertionPoint) -> None:
            payloads = payload_generator(point)
            for payload in payloads:
                async with sem:
                    resp = await self.test(point, payload)
                if resp and matcher(point, payload, resp):
                    hits.append((point, payload, resp))
                    # 找到一个就停止该插入点的测试（减少噪音）
                    break

        await asyncio.gather(*[_fuzz_one(p) for p in points])
        return hits
