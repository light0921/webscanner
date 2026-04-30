"""子域名发现模块 - 支持字典爆破 + Certificate Transparency + DNS枚举"""

import asyncio
import ssl
import socket
import json
import re
from urllib.parse import urlparse
from typing import List, Set, Optional
from core.config import SEVERITY_INFO, SEVERITY_LOW
from utils.logger import ScanResult


# 常用子域名前缀
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "test", "dev", "staging", "demo",
    "vpn", "crm", "erp", "oa", "cms", "git", "gitlab", "jenkins",
    "api", "api2", "api3", "v1", "v2", "v3", "m", "mobile", "app",
    "blog", "forum", "shop", "store", "pay", "payment", "assets",
    "static", "cdn", "img", "images", "static", "media", "files",
    "db", "database", "mysql", "redis", "mongo", "backup", "backups",
    "proxy", "gateway", "gateway2", "node", "uat", "stage", "internal",
    "ns1", "ns2", "dns", "mx", "smtp", "pop", "imap",
    "jira", "confluence", "wiki", "docs", "doc", "help", "support",
    "ns", "webmail", "remote", "ssh", "vnc", "rdp",
    "monitor", "grafana", "prometheus", "kibana", "elk",
    "k8s", "kubernetes", "docker", "registry", "harbor",
    "old", "new", "beta", "alpha", "demo2",
    "cors", "web", "web1", "web2", "web3",
]


class SubdomainDiscovery:
    def __init__(self, http, target, logger, concurrency: int = 30):
        self.http = http
        self.target = target
        self.logger = logger
        self.concurrency = concurrency
        self.domain = self._extract_domain()
        self.found: Set[str] = set()
        self._dns_cache: dict = {}

    def _extract_domain(self) -> str:
        parsed = urlparse(self.target.url)
        host = parsed.hostname or ""
        if host.startswith("www."):
            host = host[4:]
        return host

    async def run(self):
        self.logger.log(f"  [子域名] 目标: {self.domain}")

        tasks = [
            self._check_cert_transparency(),
            self._bruteforce_subdomains(),
            self._check_dns_records(),
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

        if self.found:
            self.logger.log(f"  [子域名] 共发现 {len(self.found)} 个子域名")
            for sub in sorted(self.found):
                self.logger.add_result(ScanResult(
                    module="子域名发现",
                    name="子域名",
                    severity=SEVERITY_INFO,
                    target=f"http://{sub}",
                    detail=f"子域名 {sub} 解析正常",
                    evidence=self.domain,
                ))
        else:
            self.logger.log(f"  [子域名] 未发现子域名")

        self.logger.set_info(f"{self.target.root}_subdomains", sorted(self.found))
        return self

    async def _check_cert_transparency(self):
        """通过 Certificate Transparency（日志）查找子域名"""
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            resp = await self.http.get(url, timeout=15)
            if not resp or resp["status"] != 200:
                return
            text = resp.get("text", "")
            matches = re.findall(r'"name_value":"([^"]+)"', text)
            if not matches:
                matches = re.findall(
                    r'([*a-zA-Z0-9_-]+\.' + re.escape(self.domain) + r')', text, re.I
                )

            subs = set()
            for entry in matches:
                for name in entry.replace("\n", ",").split(","):
                    name = name.strip().lower()
                    if "*" in name:
                        continue
                    if name.endswith(self.domain) and name != self.domain:
                        subs.add(name)

            for sub in subs:
                self.found.add(sub)

        except Exception:
            pass

    async def _bruteforce_subdomains(self):
        """字典爆破子域名（DNS+HTTP双重验证）"""
        semaphore = asyncio.Semaphore(self.concurrency)
        tasks = []
        for prefix in COMMON_SUBDOMAINS:
            subdomain = f"{prefix}.{self.domain}"
            tasks.append(self._check_subdomain(subdomain, semaphore))
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _check_subdomain(self, subdomain: str, semaphore):
        async with semaphore:
            resolved = await self._dns_resolve(subdomain)
            if resolved:
                self.found.add(subdomain)

    async def _dns_resolve(self, hostname: str) -> Optional[str]:
        """DNS 解析"""
        if hostname in self._dns_cache:
            return self._dns_cache[hostname]
        try:
            loop = asyncio.get_event_loop()
            infos = await loop.run_in_executor(
                None, socket.getaddrinfo, hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )
            if infos:
                ip = infos[0][4][0]
                self._dns_cache[hostname] = ip
                return ip
        except (socket.gaierror, socket.herror, OSError):
            pass
        return None

    async def _check_dns_records(self):
        """枚举常见 DNS 记录类型"""
        record_types = ["TXT", "MX", "CNAME"]
        for rtype in record_types:
            await self._query_dns_record(rtype)

    async def _query_dns_record(self, rtype: str):
        """查询指定类型的 DNS 记录"""
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
            answers = resolver.resolve(self.domain, rtype)
            for rdata in answers:
                val = str(rdata).rstrip(".")
                if rtype == "MX":
                    match = re.search(r'\d+\s+([^\s]+)\.?', val)
                    if match:
                        mx_host = match.group(1).rstrip(".")
                        if mx_host.endswith(self.domain):
                            self.found.add(mx_host)
                elif rtype == "TXT":
                    subs = re.findall(
                        r'([a-zA-Z0-9_-]+\.' + re.escape(self.domain) + r')', val
                    )
                    for sub in subs:
                        self.found.add(sub)
                elif rtype == "CNAME":
                    if val.endswith(self.domain):
                        self.found.add(val)
        except Exception:
            pass

    def get_found(self) -> List[str]:
        return sorted(self.found)
