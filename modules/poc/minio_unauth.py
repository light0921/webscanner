"""MinIO 未授权访问检测 POC

S3 兼容对象存储未授权检测。MinIO 默认无认证，
可列举所有 Bucket、读取/写入对象，常见于 DevOps 和私有云环境。
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class MinIOUnauthPOC(BasePOC):
    tags = ["minio", "s3", "devops", "info_leak"]
    name = "MinIO 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [9000, 9001, 80, 443, 8080, 8443]

    ENDPOINTS = [
        # Bucket 列表（最致命——可看到所有存储桶）
        (
            "/api/v1/buckets",
            ["buckets", "name", "creation_date", "objects"],
            "Bucket 列表（可列举所有存储桶）"
        ),
        # 服务状态
        (
            "/minio/health/ready",
            ["OK"],
            "健康检查端点"
        ),
        # 集群信息
        (
            "/minio/health/cluster",
            ["version", "peerInfo", "onlineDisks"],
            "集群信息"
        ),
        # 服务器信息
        (
            "/minio/admin/v3/info",
            ["MinIO", "version", "platform", "goVersion"],
            "服务器信息"
        ),
        # 用户/策略列表
        (
            "/minio/admin/v3/users",
            ["users", "accessKey", "userName"],
            "用户列表"
        ),
        # 配置信息
        (
            "/minio/admin/v3/config",
            ["config", "server", "region"],
            "服务器配置"
        ),
        # 根路径（Web Console）
        (
            "/",
            ["MinIO", "minio", "console", "object storage"],
            "MinIO Console 入口"
        ),
        # 匿名 bucket 访问试探
        (
            "/minio/",
            ["MinIO", "minio"],
            "MinIO 短路径"
        ),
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
                # 特殊处理 /minio/health/ready（只返回 "OK" 字符串）
                if path == "/minio/health/ready" and text.strip() == "OK":
                    found.append({"url": url, "desc": desc, "match_count": 1,
                                  "snippet": "OK"})
                    continue
                if status == 200 and len(text) > 10:
                    match_count = sum(1 for kw in keywords if kw.lower() in text.lower())
                    if match_count >= 2 or (
                        match_count >= 1 and "MinIO" in text
                    ):
                        found.append({
                            "url": url, "desc": desc,
                            "match_count": max(match_count, 1),
                            "snippet": text[:300].replace("\n", " "),
                        })
            return found

        results = await asyncio.gather(*[_probe_port(p) for p in self.PORTS])
        all_findings = []
        for f in results:
            all_findings.extend(f)

        hit_count = len(all_findings)

        if hit_count >= 2:
            bucket_hit = any("buckets" in f["url"] for f in all_findings)
            user_hit = any("users" in f["url"] for f in all_findings)

            detail_lines = [
                f"发现 MinIO 未授权访问，命中 {hit_count} 个端点："
            ]
            for f in all_findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']} (匹配 {f['match_count']} 个关键词)")

            if bucket_hit:
                detail_lines.append(
                    "\n可列举所有 Bucket！攻击者可直接：\n"
                    "  1. 读取/下载所有对象（包含备份数据、日志、文件）\n"
                    "  2. 上传恶意文件到公开 Bucket\n"
                    "  3. 删除数据造成数据丢失"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL if bucket_hit else SEVERITY_HIGH,
                target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
                detail="\n".join(detail_lines),
                evidence=all_findings[0]["snippet"] if all_findings else "",
                solution=(
                    "1. 启用 MinIO 身份认证（MINIO_ROOT_USER/MINIO_ROOT_PASSWORD）\n"
                    "2. 配置 IAM 策略，限制匿名访问和 bucket 级权限\n"
                    "3. 使用 TLS 加密通信（MINIO_ROOT_TLS_ENABLE=on）\n"
                    "4. 防火墙限制 9000/9001 端口访问来源\n"
                    "5. 定期审计 Bucket Policy 和 Access Key 使用情况"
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
                detail=f"可疑 MinIO 暴露: {f['desc']}",
                evidence=f["snippet"],
                solution="确认 MinIO 是否需要认证，配置安全策略",
            ))
            return True

        return None
