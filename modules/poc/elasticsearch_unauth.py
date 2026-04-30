"""Elasticsearch 未授权访问检测 POC

多端口探测 ES 节点，验证是否无需认证即可访问集群/索引数据。
支持 ES 7.x/8.x 多版本 API 差异，交叉验证避免误报。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class ElasticsearchUnauthPOC(BasePOC):
    tags = ["elasticsearch", "devops", "info_leak"]
    name = "Elasticsearch 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [9200, 9300, 80, 443, 8080, 8443]

    ENDPOINTS = [
        ("/", ["cluster_name", "cluster_uuid", "version", "tagline"], "根路径信息"),
        ("/_cat/indices?format=json", ["health", "status", "index", "pri", "rep"], "索引列表"),
        ("/_cat/nodes?format=json", ["ip", "heap", "ram", "node.role", "master"], "节点列表"),
        ("/_cat/shards?format=json", ["shard", "prirep", "state", "node"], "分片列表"),
        ("/_cat/health?format=json", ["cluster", "status", "node.total", "shards"], "集群健康"),
        ("/_nodes", ["nodes", "cluster_name", "transport_address"], "节点详情"),
        ("/_cluster/health", ["cluster_name", "status", "number_of_nodes"], "集群状态"),
        ("/_security/_authenticate", ["username", "roles", "full_name"], "认证状态"),
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> list:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []
            for path, keywords, desc in self.ENDPOINTS:
                url = f"{base}{path}"
                try:
                    resp = await self.http.get(url, use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                if status == 200 and len(text) > 50:
                    match_count = sum(1 for kw in keywords if kw.lower() in text.lower())
                    if match_count >= 2:
                        found.append({
                            "url": url, "desc": desc,
                            "match_count": match_count,
                            "snippet": text[:300].replace("\n", " "),
                        })
            return found

        results = await asyncio.gather(*[_probe_port(p) for p in self.PORTS])
        all_findings = []
        for f in results:
            all_findings.extend(f)

        hit_count = len(all_findings)

        if hit_count >= 2:
            # 检查是否有索引数据泄露
            indices_hit = any("indices" in f["url"] for f in all_findings)
            security_hit = any("_authenticate" in f["url"] for f in all_findings)

            detail_lines = [
                f"发现 Elasticsearch 未授权访问，命中 {hit_count} 个端点："
            ]
            for f in all_findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']} (匹配 {f['match_count']} 个关键词)")

            if indices_hit:
                detail_lines.append(
                    "\n可读取索引列表！攻击者可直接导出所有索引数据，"
                    "包含业务数据、日志、PII 等敏感信息。"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL if indices_hit else SEVERITY_HIGH,
                target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
                detail="\n".join(detail_lines),
                evidence=all_findings[0]["snippet"] if all_findings else "",
                solution=(
                    "1. 启用 ES 安全特性：xpack.security.enabled=true\n"
                    "2. 配置用户名/密码认证 + TLS 加密\n"
                    "3. 使用防火墙限制 9200 端口仅集群内部访问\n"
                    "4. 配置最小权限角色模型 (RBAC)\n"
                    "5. 禁止 ES 绑定到 0.0.0.0（network.host: 127.0.0.1）"
                ),
            ))
            return True

        if hit_count == 1:
            f = all_findings[0]
            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=f"{self.name}（疑似）",
                severity=SEVERITY_HIGH,
                target=f["url"],
                detail=f"可疑 Elasticsearch 暴露: {f['desc']}",
                evidence=f["snippet"],
                solution="确认 ES 是否需要认证，配置安全策略",
            ))
            return True

        return None
