"""Nuclei 提取引擎 - 执行 extractors 从响应中提取数据"""

import json
import re
from typing import Any, Dict, List

from .parser import Extractor
from .matcher_engine import MatchContext


class ExtractorEngine:
    """执行 Nuclei extractors"""

    @staticmethod
    def extract(ctx: MatchContext, extractors: List[Extractor]) -> Dict[str, List[str]]:
        """从响应中提取数据

        Returns:
            {extractor_name: [value1, value2, ...], ...}
        """
        results: Dict[str, List[str]] = {}
        for ext in extractors:
            name = ext.name or ext.extractor_type
            values = ExtractorEngine._extract_one(ctx, ext)
            if values:
                if name in results:
                    results[name].extend(values)
                else:
                    results[name] = values
        return results

    @staticmethod
    def _extract_one(ctx: MatchContext, ext: Extractor) -> List[str]:
        if ext.extractor_type == "regex":
            return ExtractorEngine._extract_regex(ctx, ext)
        if ext.extractor_type == "json":
            return ExtractorEngine._extract_json(ctx, ext)
        if ext.extractor_type == "xpath":
            return ExtractorEngine._extract_xpath(ctx, ext)
        if ext.extractor_type == "kval":
            return ExtractorEngine._extract_kval(ctx, ext)
        return []

    @staticmethod
    def _extract_regex(ctx: MatchContext, ext: Extractor) -> List[str]:
        text = ctx.get_part(ext.part)
        results = []
        for pattern in ext.regexes:
            for match in re.finditer(pattern, text):
                if ext.group <= len(match.groups()):
                    results.append(match.group(ext.group))
                elif match.group(0):
                    results.append(match.group(0))
        return results

    @staticmethod
    def _extract_json(ctx: MatchContext, ext: Extractor) -> List[str]:
        text = ctx.get_part(ext.part)
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return []

        results = []
        for key in ext.json_keys:
            val = ExtractorEngine._get_json_value(data, key)
            if val is not None:
                results.append(str(val))
        return results

    @staticmethod
    def _get_json_value(data: Any, key: str) -> Any:
        """支持点号路径如 data.user.name"""
        parts = key.split(".")
        current = data
        for part in parts:
            if isinstance(current, dict):
                current = current.get(part)
            elif isinstance(current, list) and part.isdigit():
                idx = int(part)
                if 0 <= idx < len(current):
                    current = current[idx]
                else:
                    return None
            else:
                return None
            if current is None:
                return None
        return current

    @staticmethod
    def _extract_xpath(ctx: MatchContext, ext: Extractor) -> List[str]:
        """XPath 提取（简化版，依赖 lxml）"""
        try:
            from lxml import etree
        except ImportError:
            return []

        text = ctx.get_part(ext.part)
        results = []
        for query in ext.xpath_queries:
            try:
                tree = etree.HTML(text)
                if tree is None:
                    continue
                nodes = tree.xpath(query)
                for node in nodes:
                    if isinstance(node, str):
                        results.append(node)
                    elif hasattr(node, "text"):
                        results.append(node.text or "")
                    else:
                        results.append(str(node))
            except Exception:
                pass
        return results

    @staticmethod
    def _extract_kval(ctx: MatchContext, ext: Extractor) -> List[str]:
        """从 header/cookie 中提取键值"""
        text = ctx.get_part(ext.part)
        results = []
        for key in ext.kval_keys:
            # 简单在 header 字符串中搜索 Key: value
            pattern = re.compile(
                rf"{re.escape(key)}\s*[:=]\s*([^;\n\r]+)",
                re.IGNORECASE,
            )
            for match in pattern.finditer(text):
                results.append(match.group(1).strip())
        return results
