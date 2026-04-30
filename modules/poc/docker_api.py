"""Docker API 未授权访问检测 POC

多端口探测 → Docker API 特征匹配 → 确认版本/容器列表。
覆盖 5 个常见端口 + 5 个 API 端点，多特征交叉验证避免误报。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class DockerAPIPOC(BasePOC):
    tags = ["docker", "info_leak"]
    name = "Docker API 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    # Docker Remote API 常见暴露端口
    PORTS = [2375, 2376, 4243, 80, 443]

    # 用于特征验证的 API 端点
    ENDPOINTS = [
        ("/version", ["Version", "ApiVersion", "GitCommit", "GoVersion"]),
        ("/info", ["Containers", "Images", "Driver", "ServerVersion"]),
        ("/containers/json", ["Id", "Image", "Names"]),
        ("/images/json", ["Id", "RepoTags"]),
        ("/_ping", ["OK"]),
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> list:
            scheme = "https" if port == 2376 else "http"
            base = f"{scheme}://{host}:{port}"
            found = []
            for path, keywords in self.ENDPOINTS:
                url = f"{base}{path}"
                try:
                    resp = await self.http.get(url)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                if status in (200, 201) and any(kw in text for kw in keywords):
                    found.append({
                        "url": url, "status": status,
                        "keywords_found": [k for k in keywords if k in text][:3],
                        "snippet": text[:300].replace("\n", " "),
                    })
                    if len(found) >= 3:
                        break
            return found

        results = await asyncio.gather(*[_probe_port(p) for p in self.PORTS])

        all_findings = []
        for findings in results:
            all_findings.extend(findings)

        hit_count = len(all_findings)

        if hit_count >= 2:
            detail_lines = [
                f"发现 Docker Remote API 未授权访问，命中 {hit_count} 个端点："
            ]
            for f in all_findings:
                detail_lines.append(
                    f"  - {f['url']} (HTTP {f['status']}, 关键词: {', '.join(f['keywords_found'])})"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=self.severity,
                target=self.target.url,
                detail="\n".join(detail_lines),
                evidence=all_findings[0]["snippet"] if all_findings else "",
                solution=(
                    "1. 启用 Docker TLS 认证（--tlsverify）\n"
                    "2. 使用防火墙限制 2375/2376 端口仅允许可信IP访问\n"
                    "3. 配置 Docker daemon.json 的 hosts 白名单\n"
                    "4. 避免在生产环境直接暴露 Docker API"
                ),
            ))
            return True

        return None
