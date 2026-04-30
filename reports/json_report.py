"""JSON 报告生成器"""

import json
import os
from datetime import datetime
from typing import Optional


def generate_json_report(logger, output_path: str = "scan_report.json") -> str:
    summary = logger.summary()
    results = [r.to_dict() for r in logger.results]

    report = {
        "scanner": "WebScanner",
        "version": "1.0",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": summary,
        "info": logger.info_data,
        "logs": logger.logs,
        "results": results,
    }

    # 确保目录存在
    output_path = output_path or "scan_report.json"
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    return output_path
