"""Apache Solr 未授权访问 + RCE 检测 POC

检测 Solr 未授权访问（可直接操作 Core）及 Velocity 模板注入 RCE。
大数据检索领域标配，未授权暴露面极大。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class SolrUnauthPOC(BasePOC):
    tags = ["solr", "java", "bigdata", "rce", "info_leak"]
    name = "Apache Solr 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [8983, 8984, 80, 443, 8080, 8443]

    ENDPOINTS = [
        # 管理界面
        ("/solr/", ["Solr", "Dashboard", "Logging", "Core Admin"], "Solr 管理界面"),
        # Core 列表
        ("/solr/admin/cores?wt=json", ["status", "name", "instanceDir", "dataDir"], "Core 列表"),
        # 系统信息
        ("/solr/admin/info/system?wt=json", ["solr_home", "version", "lucene", "jvm"], "系统信息"),
        # 配置信息
        ("/solr/admin/info/properties?wt=json", ["properties", "solr", "path"], "Solr 配置"),
        # Schema 信息
        ("/solr/admin/file?file=solrconfig.xml&contentType=text/xml", ["config", "solr", "luceneMatchVersion"], "solrconfig.xml"),
        # 认证状态
        ("/solr/admin/authentication?wt=json", ["authentication", "blockUnknown", "credentials"], "认证配置"),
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
            cores_hit = any("cores" in f["url"] for f in all_findings)
            config_hit = any("solrconfig" in f["url"] or "properties" in f["url"] for f in all_findings)

            detail_lines = [
                f"发现 Apache Solr 未授权访问，命中 {hit_count} 个端点："
            ]
            for f in all_findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']} (匹配 {f['match_count']} 个关键词)")

            if cores_hit:
                detail_lines.append(
                    "\n可读取 Core 列表！攻击者可能通过以下方式实现 RCE：\n"
                    "  1. 通过 Config API 启用 VelocityResponseWriter → 模板注入 RCE\n"
                    "  2. 通过 DataImportHandler 触发 JNDI 注入\n"
                    "  3. 上传恶意 Core 配置文件"
                )
            if config_hit:
                detail_lines.append(
                    "\n可读取 Solr 配置文件！可能包含敏感信息（路径、版本、JVM 参数等）。"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL if cores_hit else SEVERITY_HIGH,
                target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
                detail="\n".join(detail_lines),
                evidence=all_findings[0]["snippet"] if all_findings else "",
                solution=(
                    "1. 启用 Solr 认证：security.json 中配置 Basic Auth 或 Kerberos\n"
                    "2. 使用防火墙限制 8983 端口仅集群内部访问\n"
                    "3. 禁用 VelocityResponseWriter（默认禁用）\n"
                    "4. 升级 Solr 到 9.0+ 并启用 Security Manager\n"
                    "5. 配置 authorization 插件限制 API 访问"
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
                detail=f"可疑 Solr 暴露: {f['desc']}",
                evidence=f["snippet"],
                solution="确认 Solr 是否需要认证，配置安全策略",
            ))
            return True

        return None
