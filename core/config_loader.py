"""配置加载器 - 支持 YAML 配置文件 + CLI 参数合并"""

import os
import yaml
from typing import Dict, Any, Optional, List


# 扫描策略预设（profile）
# 用户可通过 --profile fast/standard/deep 快速切换
SCAN_PROFILES = {
    "fast": {
        "modules": ["info", "asset", "vuln"],
        "crawl_depth": 0,
        "crawl_max_urls": 0,
        "only_pocs": [
            # 高危 RCE / 反序列化
            "Log4j2RCE", "ShiroDeserialization", "FastjsonRCE",
            "Struts2RCE", "SpringActuator", "CommonRCE",
            # 高危注入
            "SQLi", "SSRF", "XXE", "CMDi", "Deserialization", "SSTI",
            # 高危文件操作
            "FileUploadRCE",
        ],
        "rate_limit": 0,
        "description": "快速扫描：信息收集+资产发现+高危POC，不爬虫，5分钟内出结果",
    },
    "standard": {
        "modules": ["info", "asset", "vuln", "crawl"],
        "crawl_depth": 3,
        "crawl_max_urls": 500,
        "only_pocs": None,  # None = 全部POC
        "rate_limit": 0,
        "description": "标准扫描：全量模块+爬虫，当前默认行为",
    },
    "deep": {
        "modules": ["info", "asset", "vuln", "crawl", "subdomain"],
        "crawl_depth": 5,
        "crawl_max_urls": 2000,
        "only_pocs": None,
        "rate_limit": 10,  # 更保守，降低被封概率
        "description": "深度扫描：全量POC+深度爬虫+子域名，最全面但最慢",
    },
}


class Config:
    def __init__(self, config_path: Optional[str] = None):
        self._data: Dict[str, Any] = {}
        if config_path and os.path.exists(config_path):
            self._load(config_path)

    def _load(self, path: str):
        with open(path, "r", encoding="utf-8") as f:
            self._data = yaml.safe_load(f) or {}

    def get(self, key: str, default: Any = None) -> Any:
        """支持点号路径，如 config.get("http.timeout")"""
        keys = key.split(".")
        value = self._data
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
            else:
                return default
            if value is None:
                return default
        return value

    def merge_cli(self, args) -> Dict[str, Any]:
        """将 CLI 参数覆盖配置文件值，返回合并后的字典"""
        merged: Dict[str, Any] = dict(self._data)

        # CLI 参数优先级最高
        if hasattr(args, "concurrency") and args.concurrency != 50:
            merged["concurrency"] = args.concurrency
        if hasattr(args, "timeout") and args.timeout != 10:
            merged["timeout"] = args.timeout
        if hasattr(args, "output") and args.output:
            merged.setdefault("report", {})["output"] = args.output
        if hasattr(args, "modules") and args.modules:
            merged["modules"] = args.modules.split(",")
        if hasattr(args, "no_report") and args.no_report:
            merged.setdefault("report", {})["format"] = "none"

        return merged

    @property
    def concurrency(self) -> int:
        return self.get("concurrency", 50)

    @property
    def timeout(self) -> int:
        return self.get("timeout", 10)

    @property
    def retry(self) -> int:
        return self.get("retry", 2)

    @property
    def retry_delay(self) -> float:
        return float(self.get("retry_delay", 1.0))

    @property
    def proxies(self) -> List[str]:
        return self.get("proxies", [])

    @property
    def allow_redirects(self) -> bool:
        return self.get("http.allow_redirects", True)

    @property
    def crawl_depth(self) -> int:
        return self.get("crawl_depth", 3)

    @property
    def crawl_max_urls(self) -> int:
        return self.get("crawl_max_urls", 500)

    @property
    def user_agent(self) -> str:
        return self.get("http.user_agent", "")

    @property
    def auth_cookie(self) -> str:
        return self.get("auth_cookie", "")

    @property
    def modules(self) -> List[str]:
        return self.get("modules", ["info", "asset", "vuln"])

    @property
    def report_format(self) -> str:
        return self.get("report.format", "html")

    @property
    def report_output(self) -> str:
        return self.get("report.output", "scan_report.html")

    @property
    def report_include_headers(self) -> bool:
        return self.get("report.include_headers", False)

    @property
    def report_include_evidence(self) -> bool:
        return self.get("report.include_evidence", True)

    @property
    def skip_pocs(self) -> List[str]:
        return self.get("skip_pocs", [])

    @property
    def rate_limit(self) -> int:
        return self.get("rate_limit", 0)

    @property
    def delay_ms(self) -> int:
        return self.get("delay", 0)

    @property
    def verify_ssl(self) -> bool:
        return self.get("http.verify_ssl", False)

    @property
    def profile(self) -> str:
        return self.get("profile", "standard")

    def apply_profile(self, profile_name: Optional[str] = None) -> dict:
        """应用扫描策略，返回该策略下的配置字典

        优先用传入的 profile_name，否则用配置文件中的 profile。
        """
        name = profile_name or self.profile
        if name not in SCAN_PROFILES:
            name = "standard"
        return dict(SCAN_PROFILES[name])
