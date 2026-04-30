"""Nuclei 模板 POC 适配器 - 将模板包装为 BasePOC 子类"""

import os
from typing import Any, Dict, List, Optional, Type

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_INFO, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL

from .parser import Template, TemplateParser
from .executor import TemplateExecutor


# severity 映射
SEVERITY_MAP = {
    "critical": SEVERITY_CRITICAL,
    "high": SEVERITY_HIGH,
    "medium": SEVERITY_MEDIUM,
    "low": SEVERITY_LOW,
    "info": SEVERITY_INFO,
    "unknown": SEVERITY_INFO,
}


def create_nuclei_poc_class(template: Template) -> Type[BasePOC]:
    """动态创建 Nuclei 模板对应的 POC 类

    每个模板生成一个独立的 BasePOC 子类，可直接注册到 VulnScan。
    """
    template_id = template.template_id
    info = template.info

    class NucleiTemplatePOC(BasePOC):
        name = info.name or template_id
        severity = SEVERITY_MAP.get(info.severity.lower(), SEVERITY_INFO)
        category = "Nuclei模板"
        tags = [t.lower() for t in info.tags]
        # 标记为 nuclei 模板来源
        nuclei_template_id = template_id

        def __init__(self, http, target, logger, attack_params=None, insertion_points=None):
            super().__init__(http, target, logger, attack_params, insertion_points)
            self._template = template

        async def check(self) -> Optional[bool]:
            executor = TemplateExecutor(
                self.http, self.target.url, self.logger,
            )
            results = await executor.execute(self._template)

            if not results:
                return None

            for r in results:
                detail = f"Nuclei 模板 {template_id} 命中"
                if r["matcher_names"]:
                    detail += f" (matchers: {', '.join(r['matcher_names'])})"

                evidence_parts = [f"URL: {r['url']}", f"状态码: {r['status']}"]
                if r["extracted"]:
                    for k, vals in r["extracted"].items():
                        evidence_parts.append(f"提取 [{k}]: {', '.join(vals[:3])}")

                self.logger.add_result(ScanResult(
                    module="漏洞扫描(Nuclei)",
                    name=self.name,
                    severity=self.severity,
                    target=r["url"],
                    detail=detail,
                    evidence="\n".join(evidence_parts),
                    solution=info.description or "参考 Nuclei 模板修复建议",
                    request_raw=r.get("request_raw", ""),
                    response_raw=r.get("response_raw", ""),
                ))

            return True

    # 设置类名，方便调试
    NucleiTemplatePOC.__name__ = f"Nuclei_{template_id}"
    NucleiTemplatePOC.__qualname__ = f"Nuclei_{template_id}"

    return NucleiTemplatePOC


class NucleiTemplateRegistry:
    """Nuclei 模板注册表 - 自动发现和加载模板"""

    def __init__(self, templates_dir: str = "nuclei-templates"):
        self.templates_dir = templates_dir
        self._loaded: Dict[str, Type[BasePOC]] = {}

    def discover(self, max_templates: int = 500) -> Dict[str, Type[BasePOC]]:
        """发现 templates_dir 下的 YAML 模板并转换为 POC 类

        Args:
            max_templates: 最大加载数量（避免过多模板拖慢启动）

        Returns:
            {template_id: POCClass, ...}
        """
        if not os.path.isdir(self.templates_dir):
            return {}

        discovered: Dict[str, Type[BasePOC]] = {}
        count = 0

        for root, _dirs, files in os.walk(self.templates_dir):
            for filename in files:
                if not filename.endswith(".yaml"):
                    continue
                filepath = os.path.join(root, filename)
                template = TemplateParser.parse_file(filepath)
                if not template:
                    continue

                # 跳过非 HTTP 模板（当前只支持 HTTP）
                if not template.requests:
                    continue

                poc_cls = create_nuclei_poc_class(template)
                discovered[template.template_id] = poc_cls
                count += 1

                if count >= max_templates:
                    break
            if count >= max_templates:
                break

        self._loaded = discovered
        if discovered:
            print(f"[*] Nuclei 模板注册表: 加载 {len(discovered)} 个模板")
        return discovered

    def get_poc_classes(self) -> List[Type[BasePOC]]:
        """返回所有已加载的 POC 类"""
        return list(self._loaded.values())

    def get_by_id(self, template_id: str) -> Optional[Type[BasePOC]]:
        """根据模板 ID 获取 POC 类"""
        return self._loaded.get(template_id)
