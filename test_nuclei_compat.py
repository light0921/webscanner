"""Nuclei 模板兼容模块单元测试"""

import asyncio
import sys
import os
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.nuclei_compat import (
    TemplateParser, TemplateExecutor, NucleiTemplateRegistry,
    VariableResolver, MatcherEngine, MatchContext, ExtractorEngine,
)
from modules.nuclei_compat.parser import Matcher, Extractor, TemplateRequest
from core.config import SEVERITY_INFO


# ------------------------------------------------------------------ #
# FakeHTTP
# ------------------------------------------------------------------ #

class FakeHTTP:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.request_log = []

    async def request(self, method, url, use_cache=True, **kwargs):
        self.request_log.append((method, url, kwargs))
        key = f"{method}:{url}"
        if key in self.responses:
            return self.responses[key]
        return {
            "status": 200, "headers": {}, "text": "",
            "url": url, "ok": True, "cookies": {},
            "history": [], "request_raw": "", "response_raw": "",
        }


# ------------------------------------------------------------------ #
# 解析器测试
# ------------------------------------------------------------------ #

def test_parser_simple_template():
    """测试解析简单模板"""
    print("[TEST] 解析简单模板")
    yaml_content = """
id: test-template
info:
  name: Test Template
  author: test
  severity: high
  tags: test,tech
http:
  - method: GET
    path:
      - "{{BaseURL}}/test"
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "test"
        part: body
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(yaml_content)
        path = f.name

    try:
        template = TemplateParser.parse_file(path)
        assert template is not None
        assert template.template_id == "test-template"
        assert template.info.name == "Test Template"
        assert template.info.severity == "high"
        assert "test" in template.info.tags
        assert len(template.requests) == 1
        assert template.requests[0].method == "GET"
        assert template.requests[0].paths == ["{{BaseURL}}/test"]
        assert len(template.requests[0].matchers) == 2
        print("[PASS] 简单模板解析正确")
    finally:
        os.unlink(path)


def test_parser_with_extractors():
    """测试解析带 extractors 的模板"""
    print("[TEST] 解析带 extractors 的模板")
    yaml_content = """
id: git-config
info:
  name: Git Config
  severity: medium
http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
    matchers:
      - type: word
        part: body
        words:
          - "[core]"
    extractors:
      - type: regex
        part: body
        group: 1
        regex:
          - "url = (.*)"
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(yaml_content)
        path = f.name

    try:
        template = TemplateParser.parse_file(path)
        assert template is not None
        req = template.requests[0]
        assert len(req.extractors) == 1
        assert req.extractors[0].extractor_type == "regex"
        assert req.extractors[0].group == 1
        assert "url = (.*)" in req.extractors[0].regexes
        print("[PASS] extractors 解析正确")
    finally:
        os.unlink(path)


# ------------------------------------------------------------------ #
# 变量替换测试
# ------------------------------------------------------------------ #

def test_variable_resolver():
    """测试内置变量替换"""
    print("[TEST] 变量替换")
    resolver = VariableResolver("http://example.com:8080/path/to/file.html")

    assert resolver.resolve("{{BaseURL}}") == "http://example.com:8080/path/to/file.html"
    assert resolver.resolve("{{RootURL}}") == "http://example.com:8080"
    assert resolver.resolve("{{Hostname}}") == "example.com:8080"
    assert resolver.resolve("{{Host}}") == "example.com"
    assert resolver.resolve("{{Port}}") == "8080"
    assert resolver.resolve("{{Scheme}}") == "http"
    assert resolver.resolve("{{Path}}") == "/path/to/file.html"
    assert resolver.resolve("{{File}}") == "file.html"
    assert resolver.resolve("{{Dir}}") == "/path/to/"

    # 测试路径替换
    text = resolver.resolve("{{BaseURL}}/admin")
    assert text == "http://example.com:8080/path/to/file.html/admin"
    print("[PASS] 变量替换正确")


# ------------------------------------------------------------------ #
# 匹配引擎测试
# ------------------------------------------------------------------ #

def test_match_status():
    """测试 status matcher"""
    print("[TEST] status matcher")
    ctx = MatchContext({"status": 200, "headers": {}, "text": "ok"})
    matcher = Matcher(matcher_type="status", status_codes=[200, 301])
    assert MatcherEngine._match_one(ctx, matcher) is True

    matcher2 = Matcher(matcher_type="status", status_codes=[404])
    assert MatcherEngine._match_one(ctx, matcher2) is False
    print("[PASS] status matcher 正确")


def test_match_word():
    """测试 word matcher"""
    print("[TEST] word matcher")
    ctx = MatchContext({"status": 200, "headers": {}, "text": "Hello World"})

    # or 条件
    m1 = Matcher(matcher_type="word", words=["Hello", "Foo"], condition="or")
    assert MatcherEngine._match_one(ctx, m1) is True

    # and 条件
    m2 = Matcher(matcher_type="word", words=["Hello", "World"], condition="and")
    assert MatcherEngine._match_one(ctx, m2) is True

    m3 = Matcher(matcher_type="word", words=["Hello", "Foo"], condition="and")
    assert MatcherEngine._match_one(ctx, m3) is False

    # negative
    m4 = Matcher(matcher_type="word", words=["Foo"], negative=True)
    assert MatcherEngine._match_one(ctx, m4) is True
    print("[PASS] word matcher 正确")


def test_match_regex():
    """测试 regex matcher"""
    print("[TEST] regex matcher")
    ctx = MatchContext({"status": 200, "headers": {}, "text": "admin panel v1.2.3"})

    m = Matcher(matcher_type="regex", regexes=[r"admin panel v([\d.]+)"])
    assert MatcherEngine._match_one(ctx, m) is True

    m2 = Matcher(matcher_type="regex", regexes=[r"notfound"])
    assert MatcherEngine._match_one(ctx, m2) is False
    print("[PASS] regex matcher 正确")


def test_match_dsl():
    """测试 dsl matcher"""
    print("[TEST] dsl matcher")
    ctx = MatchContext({"status": 200, "headers": {}, "text": "<html>test</html>"})

    m = Matcher(matcher_type="dsl", dsl_expressions=["contains(body, \"test\")"])
    assert MatcherEngine._match_one(ctx, m) is True

    m2 = Matcher(matcher_type="dsl", dsl_expressions=["!contains(body, \"notfound\")"])
    assert MatcherEngine._match_one(ctx, m2) is True

    m3 = Matcher(matcher_type="dsl", dsl_expressions=["status_code == 200"])
    assert MatcherEngine._match_one(ctx, m3) is True

    m4 = Matcher(matcher_type="dsl", dsl_expressions=["status_code != 200"])
    assert MatcherEngine._match_one(ctx, m4) is False
    print("[PASS] dsl matcher 正确")


def test_match_combined():
    """测试 matchers-condition and/or"""
    print("[TEST] matchers-condition")
    ctx = MatchContext({"status": 200, "headers": {}, "text": "Hello World"})

    matchers = [
        Matcher(matcher_type="status", status_codes=[200]),
        Matcher(matcher_type="word", words=["Hello"]),
    ]

    assert MatcherEngine.match(ctx, matchers, "and") is True
    assert MatcherEngine.match(ctx, matchers, "or") is True

    matchers_fail = [
        Matcher(matcher_type="status", status_codes=[200]),
        Matcher(matcher_type="word", words=["NotFound"]),
    ]
    assert MatcherEngine.match(ctx, matchers_fail, "and") is False
    assert MatcherEngine.match(ctx, matchers_fail, "or") is True
    print("[PASS] matchers-condition 正确")


# ------------------------------------------------------------------ #
# 提取引擎测试
# ------------------------------------------------------------------ #

def test_extract_regex():
    """测试 regex extractor"""
    print("[TEST] regex extractor")
    ctx = MatchContext({"status": 200, "headers": {}, "text": "version: 1.2.3\nbuild: 456"})

    ext = Extractor(extractor_type="regex", regexes=[r"version: ([\d.]+)"], group=1)
    results = ExtractorEngine._extract_one(ctx, ext)
    assert results == ["1.2.3"]
    print("[PASS] regex extractor 正确")


def test_extract_json():
    """测试 json extractor"""
    print("[TEST] json extractor")
    ctx = MatchContext({"status": 200, "headers": {}, "text": '{"name": "test", "version": "1.0"}'})

    ext = Extractor(extractor_type="json", json_keys=["name", "version"])
    results = ExtractorEngine._extract_one(ctx, ext)
    assert "test" in results
    assert "1.0" in results
    print("[PASS] json extractor 正确")


def test_extract_kval():
    """测试 kval extractor"""
    print("[TEST] kval extractor")
    ctx = MatchContext({
        "status": 200,
        "headers": {"Set-Cookie": "session=abc123; path=/", "X-Auth": "token"},
        "text": "",
    })

    ext = Extractor(extractor_type="kval", kval_keys=["session"], part="header")
    results = ExtractorEngine._extract_one(ctx, ext)
    assert any("abc123" in r for r in results)
    print("[PASS] kval extractor 正确")


# ------------------------------------------------------------------ #
# 执行器测试
# ------------------------------------------------------------------ #

async def test_executor_simple():
    """测试执行器执行简单模板"""
    print("[TEST] TemplateExecutor 简单模板")
    http = FakeHTTP({
        "GET:http://target.com/test": {
            "status": 200,
            "headers": {},
            "text": "Hello World",
            "url": "http://target.com/test",
            "ok": True, "cookies": {}, "history": [],
            "request_raw": "", "response_raw": "",
        }
    })

    yaml_content = """
id: simple-test
info:
  name: Simple Test
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/test"
    matchers:
      - type: word
        words:
          - "Hello"
        part: body
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(yaml_content)
        path = f.name

    try:
        template = TemplateParser.parse_file(path)
        executor = TemplateExecutor(http, "http://target.com")
        results = await executor.execute(template)
        assert len(results) == 1
        assert results[0]["matched"] is True
        assert results[0]["url"] == "http://target.com/test"
        print("[PASS] 执行器简单模板正确")
    finally:
        os.unlink(path)


async def test_executor_extractors():
    """测试执行器带 extractors"""
    print("[TEST] TemplateExecutor 带 extractors")
    http = FakeHTTP({
        "GET:http://target.com/.git/config": {
            "status": 200,
            "headers": {},
            "text": "[core]\nurl = https://user:pass@github.com/test.git",
            "url": "http://target.com/.git/config",
            "ok": True, "cookies": {}, "history": [],
            "request_raw": "", "response_raw": "",
        }
    })

    yaml_content = """
id: git-config-test
info:
  name: Git Config Test
  severity: medium
http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
    matchers:
      - type: word
        part: body
        words:
          - "[core]"
    extractors:
      - type: regex
        part: body
        group: 1
        regex:
          - "url = (.*)"
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(yaml_content)
        path = f.name

    try:
        template = TemplateParser.parse_file(path)
        executor = TemplateExecutor(http, "http://target.com")
        results = await executor.execute(template)
        assert len(results) == 1
        assert "regex" in results[0]["extracted"]
        assert "https://user:pass@github.com/test.git" in results[0]["extracted"]["regex"]
        print("[PASS] 执行器 extractors 正确")
    finally:
        os.unlink(path)


# ------------------------------------------------------------------ #
# 注册表测试
# ------------------------------------------------------------------ #

def test_registry_discover():
    """测试模板注册表发现"""
    print("[TEST] NucleiTemplateRegistry 发现")
    # 创建临时模板目录
    tmpdir = tempfile.mkdtemp()
    template_dir = os.path.join(tmpdir, "http", "test")
    os.makedirs(template_dir, exist_ok=True)

    yaml_content = """
id: registry-test
info:
  name: Registry Test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
"""
    template_path = os.path.join(template_dir, "registry-test.yaml")
    with open(template_path, "w", encoding="utf-8") as f:
        f.write(yaml_content)

    try:
        registry = NucleiTemplateRegistry(tmpdir)
        pocs = registry.discover(max_templates=10)
        assert "registry-test" in pocs
        cls = pocs["registry-test"]
        assert cls.name == "Registry Test"
        assert cls.severity == SEVERITY_INFO
        print("[PASS] 注册表发现正确")
    finally:
        import shutil
        shutil.rmtree(tmpdir)


# ------------------------------------------------------------------ #
# 主测试运行器
# ------------------------------------------------------------------ #

async def run_all_tests():
    print("=" * 60)
    print("Nuclei 模板兼容模块单元测试")
    print("=" * 60)

    # 解析器
    test_parser_simple_template()
    test_parser_with_extractors()

    # 变量
    test_variable_resolver()

    # 匹配
    test_match_status()
    test_match_word()
    test_match_regex()
    test_match_dsl()
    test_match_combined()

    # 提取
    test_extract_regex()
    test_extract_json()
    test_extract_kval()

    # 执行器
    await test_executor_simple()
    await test_executor_extractors()

    # 注册表
    test_registry_discover()

    print("=" * 60)
    print("全部测试通过 [OK]")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(run_all_tests())
