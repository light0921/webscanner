"""日志与结果收集"""

import time
from typing import List, Dict, Any
from core.config import SEVERITY_INFO


class ScanResult:
    def __init__(self, module: str, name: str, severity: str, target: str,
                 detail: str = "", evidence: str = "", solution: str = "",
                 request_raw: str = "", response_raw: str = ""):
        self.module = module
        self.name = name
        self.severity = severity
        self.target = target
        self.detail = detail
        self.evidence = evidence
        self.solution = solution
        self.request_raw = request_raw
        self.response_raw = response_raw
        self.timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "name": self.name,
            "severity": self.severity,
            "target": self.target,
            "detail": self.detail,
            "evidence": self.evidence,
            "solution": self.solution,
            "request_raw": self.request_raw,
            "response_raw": self.response_raw,
            "timestamp": self.timestamp,
        }


class Logger:
    def __init__(self):
        self.results: List[ScanResult] = []
        self.logs: List[str] = []
        self.info_data: Dict[str, Any] = {}

    def log(self, msg: str):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self.logs.append(line)
        print(line)

    def add_result(self, result: ScanResult):
        self.results.append(result)
        self.log(f"[{result.severity.upper()}] {result.name} -> {result.target}")

    def set_info(self, key: str, value: Any):
        self.info_data[key] = value

    def get_results_by_severity(self, severity: str) -> List[ScanResult]:
        return [r for r in self.results if r.severity == severity]

    def summary(self) -> Dict[str, int]:
        from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW
        return {
            "critical": len(self.get_results_by_severity(SEVERITY_CRITICAL)),
            "high": len(self.get_results_by_severity(SEVERITY_HIGH)),
            "medium": len(self.get_results_by_severity(SEVERITY_MEDIUM)),
            "low": len(self.get_results_by_severity(SEVERITY_LOW)),
            "info": len(self.get_results_by_severity(SEVERITY_INFO)),
            "total": len(self.results),
        }
