"""Nuclei 模板兼容模块

让 WebScanner 能够直接加载和执行 Nuclei YAML 模板，
享受 7000+ 社区模板的红利。

使用方式:
    from modules.nuclei_compat import TemplateParser, TemplateExecutor, NucleiTemplateRegistry

    # 解析单个模板
    template = TemplateParser.parse_file("nuclei-templates/http/xxx.yaml")

    # 执行模板
    executor = TemplateExecutor(http, target_url)
    results = await executor.execute(template)

    # 批量加载
    registry = NucleiTemplateRegistry("nuclei-templates")
    poc_classes = registry.discover(max_templates=500)
"""

from .parser import TemplateParser, Template, TemplateInfo, TemplateRequest, Matcher, Extractor
from .variables import VariableResolver
from .matcher_engine import MatcherEngine, MatchContext
from .extractor_engine import ExtractorEngine
from .executor import TemplateExecutor
from .poc_adapter import NucleiTemplateRegistry, create_nuclei_poc_class

__all__ = [
    "TemplateParser", "Template", "TemplateInfo", "TemplateRequest",
    "Matcher", "Extractor",
    "VariableResolver",
    "MatcherEngine", "MatchContext",
    "ExtractorEngine",
    "TemplateExecutor",
    "NucleiTemplateRegistry", "create_nuclei_poc_class",
]
