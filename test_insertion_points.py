"""多插入点自动发现模块单元测试"""

import asyncio
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.insertion_points import (
    InsertionPoint,
    InsertionPointExtractor,
    InsertionPointTester,
)


# ------------------------------------------------------------------ #
# FakeHTTP: 用于测试的 mock HTTP 客户端
# ------------------------------------------------------------------ #

class FakeHTTP:
    """模拟 AsyncHTTP 的异步请求行为"""

    def __init__(self, responses=None):
        self.responses = responses or {}
        self.request_log = []
        self.oob = None

    async def request(self, method, url, use_cache=True, **kwargs):
        self.request_log.append((method, url, kwargs))
        key = f"{method}:{url}"
        if key in self.responses:
            return self.responses[key]
        # 默认返回空成功响应
        return {
            "status": 200,
            "headers": {},
            "text": "",
            "url": url,
            "ok": True,
            "cookies": {},
            "history": [],
            "request_raw": f"{method} {url}",
            "response_raw": "HTTP/1.1 200 OK",
        }

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def post(self, url, **kwargs):
        return await self.request("POST", url, **kwargs)


# ------------------------------------------------------------------ #
# InsertionPoint 模型测试
# ------------------------------------------------------------------ #

def test_insertion_point_query():
    """测试 query 位置注入"""
    print("[TEST] InsertionPoint query 注入")
    p = InsertionPoint(
        location="query", name="id", value="1",
        url="http://target.com/page?id=1&name=test",
    )
    new_url, kwargs = p.inject("' OR '1'='1")
    assert "id=%27+OR+%271%27%3D%271" in new_url
    assert "name=test" in new_url
    assert kwargs == {}
    print("[PASS] query 注入正确")


def test_insertion_point_post_data():
    """测试 post_data 位置注入"""
    print("[TEST] InsertionPoint post_data 注入")
    p = InsertionPoint(
        location="post_data", name="username", value="admin",
        url="http://target.com/login", method="POST",
    )
    new_url, kwargs = p.inject("admin'--")
    assert new_url == p.url
    assert kwargs["data"]["username"] == "admin'--"
    print("[PASS] post_data 注入正确")


def test_insertion_point_header():
    """测试 header 位置注入"""
    print("[TEST] InsertionPoint header 注入")
    p = InsertionPoint(
        location="header", name="X-Api-Key", value="abc123",
        url="http://target.com/api",
    )
    new_url, kwargs = p.inject("key\r\nInjected: bad")
    assert new_url == p.url
    # 换行符应被清理，防止请求走私
    assert "\n" not in kwargs["headers"]["X-Api-Key"]
    assert kwargs["headers"]["X-Api-Key"] == "keyInjected: bad"
    print("[PASS] header 注入正确（换行符已清理）")


def test_insertion_point_cookie():
    """测试 cookie 位置注入"""
    print("[TEST] InsertionPoint cookie 注入")
    p = InsertionPoint(
        location="cookie", name="session", value="xxx",
        url="http://target.com/",
    )
    new_url, kwargs = p.inject("yyy")
    assert new_url == p.url
    assert kwargs["headers"]["Cookie"] == "session=yyy"
    print("[PASS] cookie 注入正确")


def test_insertion_point_json():
    """测试 json 位置注入"""
    print("[TEST] InsertionPoint json 注入")
    p = InsertionPoint(
        location="json", name="query", value="hello",
        url="http://target.com/api", method="POST",
        content_type="application/json",
        base_request={"json": {"query": "hello", "limit": 10}},
    )
    new_url, kwargs = p.inject("<script>")
    assert new_url == p.url
    assert kwargs["json"]["query"] == "<script>"
    assert kwargs["json"]["limit"] == 10
    print("[PASS] json 注入正确")


def test_insertion_point_xml():
    """测试 xml 位置注入"""
    print("[TEST] InsertionPoint xml 注入")
    body = "<request><name>admin</name><pass>secret</pass></request>"
    p = InsertionPoint(
        location="xml", name="name", value="admin",
        url="http://target.com/api", method="POST",
        base_request={"data": body},
    )
    new_url, kwargs = p.inject("root")
    assert new_url == p.url
    assert "<name>root</name>" in kwargs["data"]
    assert "<pass>secret</pass>" in kwargs["data"]
    print("[PASS] xml 注入正确")


def test_insertion_point_path():
    """测试 path 位置注入"""
    print("[TEST] InsertionPoint path 注入")
    p = InsertionPoint(
        location="path", name="__path_1", value="123",
        url="http://target.com/user/123/profile",
    )
    new_url, kwargs = p.inject("../admin")
    assert "/user/..%2Fadmin/profile" in new_url
    assert kwargs == {}
    print("[PASS] path 注入正确")


def test_insertion_point_fragment():
    """测试 fragment 位置注入"""
    print("[TEST] InsertionPoint fragment 注入")
    p = InsertionPoint(
        location="fragment", name="fragment", value="section1",
        url="http://target.com/page#section1",
    )
    new_url, kwargs = p.inject("section2")
    assert new_url == "http://target.com/page#section2"
    assert kwargs == {}
    print("[PASS] fragment 注入正确")


def test_insertion_point_body_raw():
    """测试 body_raw 位置注入"""
    print("[TEST] InsertionPoint body_raw 注入")
    p = InsertionPoint(
        location="body_raw", name="body", value="original",
        url="http://target.com/api", method="POST",
    )
    new_url, kwargs = p.inject("replaced")
    assert new_url == p.url
    assert kwargs["data"] == "replaced"
    print("[PASS] body_raw 注入正确")


def test_insertion_point_invalid_location():
    """测试非法 location 抛出异常"""
    print("[TEST] InsertionPoint 非法 location")
    try:
        InsertionPoint(
            location="unknown", name="x", value="y",
            url="http://target.com/",
        )
        assert False, "应抛出 ValueError"
    except ValueError as e:
        assert "不支持" in str(e)
    print("[PASS] 非法 location 正确抛出 ValueError")


def test_insertion_point_equality():
    """测试插入点去重（hash/eq）"""
    print("[TEST] InsertionPoint 去重")
    p1 = InsertionPoint("query", "id", "1", "http://t.com/?id=1", "GET")
    p2 = InsertionPoint("query", "id", "2", "http://t.com/?id=1", "GET")
    p3 = InsertionPoint("query", "id", "1", "http://t.com/?id=1", "POST")
    assert p1 == p2
    assert p1 != p3
    assert len({p1, p2, p3}) == 2
    print("[PASS] 去重逻辑正确")


# ------------------------------------------------------------------ #
# InsertionPointExtractor 测试
# ------------------------------------------------------------------ #

def test_extractor_from_url():
    """测试从URL提取插入点"""
    print("[TEST] Extractor.from_url")
    extractor = InsertionPointExtractor()
    points = extractor.from_url(
        "http://target.com/api/v1/user/123/item/456?foo=bar&baz=qux#section",
        method="GET",
    )
    locations = [p.location for p in points]
    assert "query" in locations
    assert "path" in locations
    assert "fragment" in locations

    # 验证 query 参数
    query_names = {p.name for p in points if p.location == "query"}
    assert query_names == {"foo", "baz"}

    # 验证 path 动态段
    path_points = [p for p in points if p.location == "path"]
    assert len(path_points) == 2  # 123 和 456
    print(f"[PASS] 从URL提取 {len(points)} 个插入点")


def test_extractor_from_params():
    """测试从参数字典提取并推断位置"""
    print("[TEST] Extractor.from_params")
    extractor = InsertionPointExtractor()

    # GET + 无content_type -> query
    pts = extractor.from_params({"id": "1"}, "http://t.com/", "GET")
    assert pts[0].location == "query"

    # POST + 无content_type -> post_data
    pts = extractor.from_params({"id": "1"}, "http://t.com/", "POST")
    assert pts[0].location == "post_data"

    # application/json -> json
    pts = extractor.from_params(
        {"id": "1"}, "http://t.com/", "POST", "application/json",
    )
    assert pts[0].location == "json"
    print("[PASS] 参数位置推断正确")


def test_extractor_from_headers():
    """测试从请求头提取插入点"""
    print("[TEST] Extractor.from_headers")
    extractor = InsertionPointExtractor()
    headers = {
        "User-Agent": "Mozilla/5.0",
        "X-Api-Key": "secret123",
        "Custom-Header": "ignore",  # 不在 INTERESTING_HEADERS 中
    }
    pts = extractor.from_headers(headers, "http://t.com/")
    names = {p.name for p in pts}
    assert "User-Agent" in names
    assert "X-Api-Key" in names
    assert "Custom-Header" not in names
    print(f"[PASS] 提取 {len(pts)} 个值得测试的header")


def test_extractor_from_body_json():
    """测试从JSON body提取插入点"""
    print("[TEST] Extractor.from_body (JSON)")
    extractor = InsertionPointExtractor()
    pts = extractor.from_body(
        {"query": "test", "limit": 10},
        "http://t.com/api", "POST", "application/json",
    )
    assert len(pts) == 2
    assert pts[0].location == "json"
    print("[PASS] JSON body 提取正确")


def test_extractor_from_body_xml():
    """测试从XML body提取插入点"""
    print("[TEST] Extractor.from_body (XML)")
    extractor = InsertionPointExtractor()
    pts = extractor.from_body(
        "<root><name>admin</name></root>",
        "http://t.com/api", "POST", "application/xml",
    )
    assert len(pts) == 1
    assert pts[0].location == "xml"
    assert pts[0].name == "name"
    print("[PASS] XML body 提取正确")


def test_extractor_from_body_auto_detect():
    """测试 body 自动检测（字符串先尝试JSON再尝试form）"""
    print("[TEST] Extractor.from_body (auto detect)")
    extractor = InsertionPointExtractor()

    # 字符串 JSON
    pts = extractor.from_body('{"q":"test"}', "http://t.com/", "POST")
    assert pts[0].location == "json"

    # 字符串 form data
    pts = extractor.from_body("q=test&p=1", "http://t.com/", "POST")
    assert pts[0].location == "post_data"
    print("[PASS] Body 自动检测正确")


async def test_extractor_from_response_html():
    """测试从HTML响应提取表单"""
    print("[TEST] Extractor.from_response (HTML)")
    extractor = InsertionPointExtractor()
    html = """
    <html>
    <form action="/search" method="post">
        <input name="q" value="default">
        <input type="hidden" name="token" value="abc">
    </form>
    </html>
    """
    resp = {
        "status": 200,
        "headers": {"Content-Type": "text/html"},
        "text": html,
    }
    pts = await extractor.from_response(resp, "http://t.com/")
    names = {p.name for p in pts}
    assert "q" in names
    assert "token" in names
    print(f"[PASS] HTML响应提取 {len(pts)} 个插入点")


async def test_extractor_from_response_json():
    """测试从JSON响应提取字段"""
    print("[TEST] Extractor.from_response (JSON)")
    extractor = InsertionPointExtractor()
    resp = {
        "status": 200,
        "headers": {"Content-Type": "application/json"},
        "text": '{"next": "/api/page2", "data": "value"}',
    }
    pts = await extractor.from_response(resp, "http://t.com/")
    names = {p.name for p in pts}
    assert "next" in names
    assert "data" in names
    print(f"[PASS] JSON响应提取 {len(pts)} 个插入点")


def test_extractor_dynamic_path():
    """测试路径段动态检测"""
    print("[TEST] Extractor._is_dynamic_path_segment")
    extractor = InsertionPointExtractor()
    assert extractor._is_dynamic_path_segment("123")
    assert extractor._is_dynamic_path_segment("deadbeef12345678")
    assert extractor._is_dynamic_path_segment("550e8400-e29b-41d4-a716-446655440000")
    assert extractor._is_dynamic_path_segment("2024-01-01")
    assert not extractor._is_dynamic_path_segment("static")
    assert not extractor._is_dynamic_path_segment("")  # 空字符串不算
    print("[PASS] 动态路径段检测正确")


# ------------------------------------------------------------------ #
# InsertionPointTester 测试
# ------------------------------------------------------------------ #

async def test_tester_discover():
    """测试 Tester.discover 统一发现"""
    print("[TEST] Tester.discover")
    http = FakeHTTP(responses={
        "GET:http://t.com/page": {
            "status": 200,
            "headers": {"Content-Type": "text/html"},
            "text": '<form action="/search"><input name="q"></form>',
            "url": "http://t.com/page",
            "ok": True, "cookies": {}, "history": [],
            "request_raw": "", "response_raw": "",
        }
    })
    tester = InsertionPointTester(http, target=None, logger=None)
    pts = await tester.discover(
        url="http://t.com/page?id=1",
        attack_params={"foo": "bar"},
    )
    locations = {p.location for p in pts}
    assert "query" in locations
    assert "post_data" in locations  # 来自表单
    print(f"[PASS] discover 发现 {len(pts)} 个插入点: {locations}")


def test_tester_filter():
    """测试 Tester.filter_points"""
    print("[TEST] Tester.filter_points")
    tester = InsertionPointTester(None)
    points = [
        InsertionPoint("query", "id", "1", "http://t.com/", "GET"),
        InsertionPoint("post_data", "name", "a", "http://t.com/", "POST"),
        InsertionPoint("header", "UA", "b", "http://t.com/", "GET"),
    ]
    filtered = tester.filter_points(points, locations=["query", "header"])
    assert len(filtered) == 2
    assert all(p.location != "post_data" for p in filtered)
    print("[PASS] filter_points 正确")


async def test_tester_test():
    """测试 Tester.test 实际发请求"""
    print("[TEST] Tester.test")
    http = FakeHTTP()
    tester = InsertionPointTester(http)
    point = InsertionPoint(
        location="query", name="id", value="1",
        url="http://t.com/page?id=1",
    )
    resp = await tester.test(point, "injected")
    assert resp is not None
    assert len(http.request_log) == 1
    method, url, kwargs = http.request_log[0]
    assert method == "GET"
    assert "injected" in url
    print("[PASS] test 正确发送注入请求")


async def test_tester_test_with_baseline():
    """测试 Tester.test_with_baseline"""
    print("[TEST] Tester.test_with_baseline")
    http = FakeHTTP()
    tester = InsertionPointTester(http)
    point = InsertionPoint(
        location="query", name="id", value="1",
        url="http://t.com/page?id=1",
    )
    base, test = await tester.test_with_baseline(point, "injected")
    assert base is not None
    assert test is not None
    assert len(http.request_log) == 2
    # 第一个请求是基线，第二个是注入
    assert "id=1" in http.request_log[0][1]
    assert "id=injected" in http.request_log[1][1]
    print("[PASS] test_with_baseline 发送基线+注入请求")


async def test_tester_batch():
    """测试 Tester.test_batch 批量并发"""
    print("[TEST] Tester.test_batch")
    http = FakeHTTP()
    tester = InsertionPointTester(http)
    points = [
        InsertionPoint("query", "id", "1", "http://t.com/?id=1"),
        InsertionPoint("query", "name", "a", "http://t.com/?name=a"),
    ]
    payloads = ["p1", "p2"]
    results = await tester.test_batch(points, payloads, concurrency=10)
    assert len(results) == 4  # 2 points * 2 payloads
    print(f"[PASS] batch 并发完成 {len(results)} 次测试")


async def test_tester_fuzz():
    """测试 Tester.fuzz 通用fuzz接口"""
    print("[TEST] Tester.fuzz")
    http = FakeHTTP(responses={
        "GET:http://t.com/?id=p1": {
            "status": 200, "headers": {}, "text": "error sql syntax",
            "url": "", "ok": True, "cookies": {}, "history": [],
            "request_raw": "", "response_raw": "",
        }
    })
    tester = InsertionPointTester(http)
    points = [InsertionPoint("query", "id", "1", "http://t.com/?id=1")]

    def gen_payloads(_point):
        return ["p1", "p2"]

    def matcher(_point, _payload, resp):
        return resp is not None and "sql syntax" in resp.get("text", "")

    hits = await tester.fuzz(points, gen_payloads, matcher, concurrency=2)
    assert len(hits) == 1
    assert hits[0][1] == "p1"
    print("[PASS] fuzz 正确命中匹配")


# ------------------------------------------------------------------ #
# 主测试运行器
# ------------------------------------------------------------------ #

async def run_all_tests():
    print("=" * 60)
    print("多插入点自动发现模块单元测试")
    print("=" * 60)

    # InsertionPoint 模型
    test_insertion_point_query()
    test_insertion_point_post_data()
    test_insertion_point_header()
    test_insertion_point_cookie()
    test_insertion_point_json()
    test_insertion_point_xml()
    test_insertion_point_path()
    test_insertion_point_fragment()
    test_insertion_point_body_raw()
    test_insertion_point_invalid_location()
    test_insertion_point_equality()

    # Extractor
    test_extractor_from_url()
    test_extractor_from_params()
    test_extractor_from_headers()
    test_extractor_from_body_json()
    test_extractor_from_body_xml()
    test_extractor_from_body_auto_detect()
    await test_extractor_from_response_html()
    await test_extractor_from_response_json()
    test_extractor_dynamic_path()

    # Tester
    await test_tester_discover()
    test_tester_filter()
    await test_tester_test()
    await test_tester_test_with_baseline()
    await test_tester_batch()
    await test_tester_fuzz()

    print("=" * 60)
    print("全部测试通过 [OK]")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(run_all_tests())
