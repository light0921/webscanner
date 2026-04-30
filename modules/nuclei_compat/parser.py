"""Nuclei YAML 模板解析器"""

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import yaml


@dataclass
class TemplateInfo:
    """模板元数据"""
    name: str = ""
    severity: str = "info"
    description: str = ""
    tags: List[str] = field(default_factory=list)
    reference: List[str] = field(default_factory=list)
    author: str = ""
    classification: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Matcher:
    """响应匹配器"""
    matcher_type: str  # status/word/regex/dsl/size/binary
    part: str = "body"  # body/header/all/all_headers/server/cookie
    condition: str = "or"  # and/or
    negative: bool = False
    case_insensitive: bool = False
    # 各类型特有数据
    words: List[str] = field(default_factory=list)
    regexes: List[str] = field(default_factory=list)
    status_codes: List[int] = field(default_factory=list)
    dsl_expressions: List[str] = field(default_factory=list)
    sizes: List[int] = field(default_factory=list)
    binary: List[str] = field(default_factory=list)
    # 命名（用于技术识别）
    name: str = ""


@dataclass
class Extractor:
    """数据提取器"""
    extractor_type: str  # regex/json/xpath/kval
    part: str = "body"
    name: str = ""
    # 各类型特有数据
    regexes: List[str] = field(default_factory=list)
    group: int = 1
    json_keys: List[str] = field(default_factory=list)
    xpath_queries: List[str] = field(default_factory=list)
    kval_keys: List[str] = field(default_factory=list)
    attribute: str = ""


@dataclass
class TemplateRequest:
    """HTTP 请求定义"""
    method: str = "GET"
    paths: List[str] = field(default_factory=lambda: ["{{BaseURL}}"])
    raw_requests: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    matchers: List[Matcher] = field(default_factory=list)
    extractors: List[Extractor] = field(default_factory=list)
    matchers_condition: str = "or"
    stop_at_first_match: bool = False
    host_redirects: bool = False
    max_redirects: int = 3
    # payload 相关
    payloads: Dict[str, Any] = field(default_factory=dict)
    attack: str = ""  # batteringram/pitchfork/clusterbomb


@dataclass
class Template:
    """Nuclei 模板"""
    template_id: str
    info: TemplateInfo
    requests: List[TemplateRequest]
    variables: Dict[str, str] = field(default_factory=dict)
    self_contained: bool = False


class TemplateParser:
    """解析 Nuclei YAML 模板文件"""

    @staticmethod
    def parse_file(filepath: str) -> Optional[Template]:
        """解析单个模板文件"""
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                data = yaml.safe_load(f)
        except Exception:
            return None
        if not data or not isinstance(data, dict):
            return None
        return TemplateParser._parse_dict(data)

    @staticmethod
    def _parse_dict(data: Dict[str, Any]) -> Optional[Template]:
        template_id = data.get("id", "")
        if not template_id:
            return None

        info = TemplateParser._parse_info(data.get("info", {}))
        requests = TemplateParser._parse_requests(data.get("http", []))
        if not requests:
            return None

        variables = data.get("variables", {})
        self_contained = data.get("self-contained", False)

        return Template(
            template_id=template_id,
            info=info,
            requests=requests,
            variables=variables,
            self_contained=self_contained,
        )

    @staticmethod
    def _parse_info(info_data: Dict[str, Any]) -> TemplateInfo:
        tags_str = info_data.get("tags", "")
        tags = [t.strip() for t in tags_str.split(",") if t.strip()] if isinstance(tags_str, str) else []

        ref = info_data.get("reference", [])
        if isinstance(ref, str):
            ref = [ref]

        return TemplateInfo(
            name=info_data.get("name", ""),
            severity=info_data.get("severity", "info"),
            description=info_data.get("description", ""),
            tags=tags,
            reference=ref,
            author=info_data.get("author", ""),
            classification=info_data.get("classification", {}),
            metadata=info_data.get("metadata", {}),
        )

    @staticmethod
    def _parse_requests(reqs_data: List[Dict[str, Any]]) -> List[TemplateRequest]:
        requests = []
        if not isinstance(reqs_data, list):
            return requests

        for req in reqs_data:
            if not isinstance(req, dict):
                continue

            # method + path 模式
            method = req.get("method", "GET")
            paths = req.get("path", [])
            if isinstance(paths, str):
                paths = [paths]

            # raw 模式
            raw_requests = req.get("raw", [])
            if isinstance(raw_requests, str):
                raw_requests = [raw_requests]

            headers = req.get("headers", {})
            body = req.get("body", "")

            matchers = TemplateParser._parse_matchers(req.get("matchers", []))
            extractors = TemplateParser._parse_extractors(req.get("extractors", []))

            requests.append(TemplateRequest(
                method=method,
                paths=paths,
                raw_requests=raw_requests,
                headers=headers,
                body=body,
                matchers=matchers,
                extractors=extractors,
                matchers_condition=req.get("matchers-condition", "or"),
                stop_at_first_match=req.get("stop-at-first-match", False),
                host_redirects=req.get("host-redirects", False),
                max_redirects=req.get("max-redirects", 3),
                payloads=req.get("payloads", {}),
                attack=req.get("attack", ""),
            ))

        return requests

    @staticmethod
    def _parse_matchers(matchers_data: List[Dict[str, Any]]) -> List[Matcher]:
        matchers = []
        if not isinstance(matchers_data, list):
            return matchers

        for m in matchers_data:
            if not isinstance(m, dict):
                continue

            mtype = m.get("type", "")
            if not mtype:
                continue

            matcher = Matcher(
                matcher_type=mtype,
                part=m.get("part", "body"),
                condition=m.get("condition", "or"),
                negative=m.get("negative", False),
                case_insensitive=m.get("case-insensitive", False),
                name=m.get("name", ""),
            )

            if mtype == "status":
                status = m.get("status", [])
                if isinstance(status, int):
                    status = [status]
                matcher.status_codes = status
            elif mtype == "word":
                words = m.get("words", [])
                if isinstance(words, str):
                    words = [words]
                matcher.words = words
            elif mtype == "regex":
                regexes = m.get("regex", [])
                if isinstance(regexes, str):
                    regexes = [regexes]
                matcher.regexes = regexes
            elif mtype == "dsl":
                dsl = m.get("dsl", [])
                if isinstance(dsl, str):
                    dsl = [dsl]
                matcher.dsl_expressions = dsl
            elif mtype == "size":
                sizes = m.get("size", [])
                if isinstance(sizes, int):
                    sizes = [sizes]
                matcher.sizes = sizes
            elif mtype == "binary":
                binary = m.get("binary", [])
                if isinstance(binary, str):
                    binary = [binary]
                matcher.binary = binary

            matchers.append(matcher)

        return matchers

    @staticmethod
    def _parse_extractors(extractors_data: List[Dict[str, Any]]) -> List[Extractor]:
        extractors = []
        if not isinstance(extractors_data, list):
            return extractors

        for e in extractors_data:
            if not isinstance(e, dict):
                continue

            etype = e.get("type", "")
            if not etype:
                continue

            ext = Extractor(
                extractor_type=etype,
                part=e.get("part", "body"),
                name=e.get("name", ""),
                group=e.get("group", 1),
                attribute=e.get("attribute", ""),
            )

            if etype == "regex":
                regexes = e.get("regex", [])
                if isinstance(regexes, str):
                    regexes = [regexes]
                ext.regexes = regexes
            elif etype == "json":
                keys = e.get("json", [])
                if isinstance(keys, str):
                    keys = [keys]
                ext.json_keys = keys
            elif etype == "xpath":
                queries = e.get("xpath", [])
                if isinstance(queries, str):
                    queries = [queries]
                ext.xpath_queries = queries
            elif etype == "kval":
                kvals = e.get("kval", [])
                if isinstance(kvals, str):
                    kvals = [kvals]
                ext.kval_keys = kvals

            extractors.append(ext)

        return extractors
