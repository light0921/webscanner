"""CSV 报告生成器"""

import csv
import os
from datetime import datetime


def generate_csv_report(logger, output_path: str = "scan_report.csv") -> str:
    output_path = output_path or "scan_report.csv"
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        # 表头
        writer.writerow([
            "序号", "模块", "漏洞名称", "风险等级",
            "目标URL", "详情", "证据", "修复建议", "时间"
        ])

        for i, result in enumerate(logger.results, 1):
            writer.writerow([
                i,
                result.module,
                result.name,
                result.severity.upper(),
                result.target,
                result.detail,
                result.evidence,
                result.solution,
                result.timestamp,
            ])

        # 空行后写摘要
        writer.writerow([])
        writer.writerow(["=== 扫描摘要 ==="])
        summary = logger.summary()
        writer.writerow(["风险等级", "数量"])
        writer.writerow(["严重 (critical)", summary["critical"]])
        writer.writerow(["高危 (high)", summary["high"]])
        writer.writerow(["中危 (medium)", summary["medium"]])
        writer.writerow(["低危 (low)", summary["low"]])
        writer.writerow(["信息 (info)", summary["info"]])
        writer.writerow(["总计", summary["total"]])

    return output_path
