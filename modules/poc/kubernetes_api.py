"""Kubernetes API 未授权访问检测 POC

多端口探测 K8s API Server，验证是否无需认证即可访问集群资源。
覆盖 HTTP (8080) 和 HTTPS (6443/443) 端口，多端点交叉验证避免误报。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class KubernetesAPIPOC(BasePOC):
    tags = ["kubernetes", "k8s", "devops", "info_leak"]
    name = "Kubernetes API 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [6443, 8080, 443, 8443, 30000]

    # 端点列表：(路径, 验证关键词, 说明)
    ENDPOINTS = [
        ("/api/v1/pods", ["items", "metadata", "namespace", "containers"], "Pod 列表（含敏感信息）"),
        ("/api/v1/namespaces", ["items", "metadata", "namespace"], "命名空间列表"),
        ("/api/v1/secrets", ["items", "data", "secret"], "Secrets 列表（最高危！）"),
        ("/api/v1/configmaps", ["items", "data", "ConfigMap"], "ConfigMap 列表"),
        ("/api/v1/nodes", ["items", "node", "kubelet"], "Node 列表"),
        ("/api/v1/services", ["items", "ClusterIP", "Service"], "Service 列表"),
        ("/apis/apps/v1/deployments", ["items", "deployment", "replicas"], "Deployment 列表"),
        ("/apis/rbac.authorization.k8s.io/v1/clusterroles", ["items", "rules", "ClusterRole"], "ClusterRole 列表（RBAC信息）"),
        ("/version", ["major", "minor", "gitVersion"], "K8s 版本信息"),
        ("/api", ["kind", "APIVersions", "versions"], "API 端点列表"),
        ("/openapi/v2", ["swagger", "definitions", "apiVersion"], "OpenAPI 规范"),
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> list:
            scheme = "https" if port in (6443, 443, 8443) else "http"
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
                    if sum(1 for kw in keywords if kw in text) >= 2:
                        found.append({
                            "url": url, "desc": desc,
                            "match_count": sum(1 for kw in keywords if kw in text),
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
                f"发现 Kubernetes API Server 未授权访问，命中 {hit_count} 个端点："
            ]
            for f in all_findings:
                detail_lines.append(
                    f"  - {f['url']} → {f['desc']} (匹配 {f['match_count']} 个关键词)"
                )

            # 特别标注 secrets 端点
            secrets_hit = any("/secrets" in f["url"] for f in all_findings)
            if secrets_hit:
                detail_lines.append(
                    "\n  ⚠ 可读取 Secrets 资源！攻击者可直接获取集群所有凭证，"
                    "包含 ServiceAccount Token、数据库密码、TLS 证书等。"
                    "利用 ServiceAccount Token 可进一步控制整个集群（容器逃逸）。"
                )
                severity = SEVERITY_CRITICAL
            else:
                severity = SEVERITY_HIGH

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=severity,
                target=f"{host}:{port}",
                detail="\n".join(detail_lines),
                evidence=all_findings[0]["snippet"] if all_findings else "",
                solution=(
                    "1. 启用 RBAC 认证（--authorization-mode=RBAC,Node）\n"
                    "2. 配置 API Server 的 --anonymous-auth=false 禁止匿名访问\n"
                    "3. 使用 ServiceAccount Token 投影并绑定最小权限 Role\n"
                    "4. 使用防火墙限制 6443/8080 端口仅允许集群内部访问\n"
                    "5. 启用 Pod Security Admission 防止 ServiceAccount Token 泄露\n"
                    "6. 审计 Kubernetes API Server 日志监控异常访问"
                ),
            ))
            return True

        # 单端点命中，降低阈值报告
        if hit_count == 1:
            f = all_findings[0]
            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=f"{self.name}（疑似）",
                severity=SEVERITY_HIGH,
                target=f["url"],
                detail=f"可疑 Kubernetes API 暴露: {f['desc']}",
                evidence=f["snippet"],
                solution="确认 API Server 是否需要认证，配置适当的 RBAC 策略",
            ))
            return True

        return None
