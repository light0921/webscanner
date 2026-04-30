"""SARIF 2.1.0 报告生成器

兼容 GitHub Code Scanning / GitLab SAST / Azure DevOps Security 标签页。
"""

import json
import os
from datetime import datetime
from typing import Optional


# severity -> SARIF level 映射
_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "高危": "error",
    "中危": "warning",
    "medium": "warning",
    "低危": "note",
    "low": "note",
    "信息": "none",
    "info": "none",
}


def _to_level(severity: str) -> str:
    return _SEVERITY_TO_LEVEL.get(severity.lower(), "warning")


def generate_sarif_report(logger, output_path: str = "scan_report.sarif") -> str:
    """将扫描结果转换为 SARIF 2.1.0 格式"""

    results = []
    rules = {}

    for r in logger.results:
        rule_id = r.name.replace(" ", "_").replace("/", "_")
        level = _to_level(r.severity)

        # 去重规则定义
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": r.name,
                "shortDescription": {"text": r.detail[:256] if r.detail else r.name},
                "defaultConfiguration": {"level": level},
            }

            result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": r.detail or r.name},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r.target},
                    "region": {"startLine": 1, "startColumn": 1}
                }
            }],
            "properties": {
                "severity": r.severity,
                "module": r.module,
                "evidence": r.evidence,
                "solution": r.solution,
                "timestamp": r.timestamp,
                "request_raw": r.request_raw,
                "response_raw": r.response_raw,
            }
        }
        results.append(result)

    summary = logger.summary()

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "WebScanner",
                    "informationUri": "https://github.com/your-org/webscanner",
                    "version": "1.2.0",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            }],
            "properties": {
                "scanner": "WebScanner",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "summary": summary,
                "info": logger.info_data,
            }
        }]
    }

    output_path = output_path or "scan_report.sarif"
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)

    return output_path
