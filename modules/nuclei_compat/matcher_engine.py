"""Nuclei 匹配引擎 - 执行 matchers 判断响应是否命中"""

import re
from typing import Any, Dict, List, Optional

from .parser import Matcher


class MatchContext:
    """匹配上下文，封装响应数据供 matchers 使用"""

    def __init__(self, resp: Dict[str, Any]):
        self.status = resp.get("status", 0)
        self.headers = resp.get("headers", {})
        self.text = resp.get("text", "")
        self.body = self.text
        self.header_str = self._headers_to_str(self.headers)
        self.all = f"{self.header_str}\n\n{self.body}"
        self.content_length = len(self.text)

    @staticmethod
    def _headers_to_str(headers: Dict[str, str]) -> str:
        lines = []
        for k, v in headers.items():
            if isinstance(v, list):
                for item in v:
                    lines.append(f"{k}: {item}")
            else:
                lines.append(f"{k}: {v}")
        return "\n".join(lines)

    def get_part(self, part: str) -> str:
        """获取指定部分的文本"""
        part = part.lower()
        if part in ("body", ""):
            return self.body
        if part == "header":
            return self.header_str
        if part == "all":
            return self.all
        if part == "all_headers":
            return self.header_str
        if part == "server":
            return self.headers.get("Server", "")
        if part == "cookie":
            return self.headers.get("Set-Cookie", "")
        if part == "response":
            return self.all
        # 特定 header 名
        return self.headers.get(part, "")


class MatcherEngine:
    """执行 Nuclei matchers"""

    @staticmethod
    def match(ctx: MatchContext, matchers: List[Matcher], condition: str = "or") -> bool:
        """判断一组 matchers 是否命中

        Args:
            ctx: 匹配上下文
            matchers: matcher 列表
            condition: and / or
        """
        if not matchers:
            return False

        results = [MatcherEngine._match_one(ctx, m) for m in matchers]

        if condition.lower() == "and":
            return all(results)
        return any(results)

    @staticmethod
    def _match_one(ctx: MatchContext, matcher: Matcher) -> bool:
        result = False

        if matcher.matcher_type == "status":
            result = ctx.status in matcher.status_codes
        elif matcher.matcher_type == "word":
            result = MatcherEngine._match_word(ctx, matcher)
        elif matcher.matcher_type == "regex":
            result = MatcherEngine._match_regex(ctx, matcher)
        elif matcher.matcher_type == "dsl":
            result = MatcherEngine._match_dsl(ctx, matcher)
        elif matcher.matcher_type == "size":
            result = ctx.content_length in matcher.sizes
        elif matcher.matcher_type == "binary":
            # 二进制匹配简化：当作 hex 字符串在 body 中搜索
            result = MatcherEngine._match_binary(ctx, matcher)

        if matcher.negative:
            result = not result
        return result

    @staticmethod
    def _match_word(ctx: MatchContext, matcher: Matcher) -> bool:
        text = ctx.get_part(matcher.part)
        if matcher.case_insensitive:
            text = text.lower()
            words = [w.lower() for w in matcher.words]
        else:
            words = matcher.words

        if not words:
            return False

        if matcher.condition.lower() == "and":
            return all(w in text for w in words)
        return any(w in text for w in words)

    @staticmethod
    def _match_regex(ctx: MatchContext, matcher: Matcher) -> bool:
        text = ctx.get_part(matcher.part)
        flags = re.IGNORECASE if matcher.case_insensitive else 0

        if not matcher.regexes:
            return False

        if matcher.condition.lower() == "and":
            return all(
                re.search(pat, text, flags) is not None
                for pat in matcher.regexes
            )
        return any(
            re.search(pat, text, flags) is not None
            for pat in matcher.regexes
        )

    @staticmethod
    def _match_binary(ctx: MatchContext, matcher: Matcher) -> bool:
        """简化二进制匹配：hex 字符串在 body 中搜索"""
        for hex_str in matcher.binary:
            try:
                pattern = bytes.fromhex(hex_str)
                if pattern in ctx.body.encode("utf-8", errors="ignore"):
                    return True
            except ValueError:
                continue
        return False

    @staticmethod
    def _match_dsl(ctx: MatchContext, matcher: Matcher) -> bool:
        """执行 DSL 表达式（简化版）"""
        for expr in matcher.dsl_expressions:
            if not MatcherEngine._eval_dsl(expr, ctx):
                return False
        return True

    @staticmethod
    def _eval_dsl(expr: str, ctx: MatchContext) -> bool:
        """评估单条 DSL 表达式

        支持的语法:
        - contains(body, "xxx")
        - contains(tolower(body), "xxx")
        - !contains(body, "xxx") -> not contains(...)
        - status_code == 200
        - status_code != 404
        - len(body) > 100
        - len(header) < 50
        """
        expr = expr.strip()

        # 处理前置否定: !contains(...)
        negated = False
        if expr.startswith("!"):
            negated = True
            expr = expr[1:].strip()

        result = False

        # contains(haystack, needle)
        contains_match = re.match(
            r'contains\s*\(\s*(\w+)\s*,\s*"([^"]*)"\s*\)',
            expr, re.IGNORECASE,
        )
        if contains_match:
            func_name = contains_match.group(1).lower()
            needle = contains_match.group(2)

            if func_name == "tolower":
                # contains(tolower(body), "xxx") -> 先取 body 再 lower
                inner = re.match(
                    r'tolower\s*\(\s*(\w+)\s*\)',
                    contains_match.group(0),
                    re.IGNORECASE,
                )
                # 简化处理：直接从 ctx 取 part 然后 lower
                part_name = "body"
                haystack = ctx.get_part(part_name).lower()
            else:
                haystack = ctx.get_part(func_name).lower() if func_name == "body" else ctx.get_part(func_name)
                if func_name == "body":
                    haystack = haystack.lower()

            result = needle.lower() in haystack.lower() if func_name == "body" else needle in haystack
            if negated:
                result = not result
            return result

        # 简单 contains 变体处理
        simple_contains = re.match(
            r'contains\s*\(\s*(\w+)\s*,\s*"([^"]*)"\s*\)',
            expr, re.IGNORECASE,
        )
        if simple_contains:
            part = simple_contains.group(1)
            needle = simple_contains.group(2)
            haystack = ctx.get_part(part)
            if part.lower() == "body":
                haystack = haystack.lower()
                needle = needle.lower()
            result = needle in haystack
            return not result if negated else result

        # status_code 比较
        status_match = re.match(
            r'status_code\s*([=!><]+)\s*(\d+)',
            expr,
        )
        if status_match:
            op = status_match.group(1)
            val = int(status_match.group(2))
            sc = ctx.status
            if op == "==":
                result = sc == val
            elif op == "!=":
                result = sc != val
            elif op == ">":
                result = sc > val
            elif op == "<":
                result = sc < val
            elif op == ">=":
                result = sc >= val
            elif op == "<=":
                result = sc <= val
            return not result if negated else result

        # len(body/header) 比较
        len_match = re.match(
            r'len\s*\(\s*(\w+)\s*\)\s*([=!><]+)\s*(\d+)',
            expr,
        )
        if len_match:
            part = len_match.group(1)
            op = len_match.group(2)
            val = int(len_match.group(3))
            length = len(ctx.get_part(part))
            if op == "==":
                result = length == val
            elif op == "!=":
                result = length != val
            elif op == ">":
                result = length > val
            elif op == "<":
                result = length < val
            elif op == ">=":
                result = length >= val
            elif op == "<=":
                result = length <= val
            return not result if negated else result

        # 默认不匹配的未知 DSL
        return False
