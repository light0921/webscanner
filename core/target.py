"""目标解析与管理"""

import re
import ipaddress
from urllib.parse import urlparse
from typing import List


class Target:
    def __init__(self, raw: str):
        self.raw = raw.strip()
        self.url = self._normalize_url(self.raw)
        self.parsed = urlparse(self.url)
        self.host = self.parsed.hostname or ""
        self.port = self.parsed.port or (443 if self.parsed.scheme == "https" else 80)
        self.scheme = self.parsed.scheme or "http"
        self.path = self.parsed.path or "/"
        self.base_url = f"{self.scheme}://{self.host}:{self.port}" if self.port not in (80, 443) else f"{self.scheme}://{self.host}"
        self.root = self.base_url  # 别名，兼容子域名模块

    def _normalize_url(self, url: str) -> str:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        return url.rstrip("/")

    def __repr__(self):
        return f"Target({self.url})"


def parse_targets(inputs: List[str]) -> List[Target]:
    """解析目标列表，支持URL、IP、CIDR"""
    targets = []
    for item in inputs:
        item = item.strip()
        if not item:
            continue
        # CIDR
        if "/" in item and not item.startswith(("http://", "https://")):
            try:
                network = ipaddress.ip_network(item, strict=False)
                for ip in network.hosts():
                    targets.append(Target(str(ip)))
            except ValueError:
                targets.append(Target(item))
        else:
            targets.append(Target(item))
    return targets
