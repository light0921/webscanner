"""Jenkins Script Console 未授权访问检测 POC

探测 Jenkins Script Console，验证是否可执行任意 Groovy 脚本。
覆盖多端口 + 多路径交叉验证，通过指纹检测确认 Jenkins 实例，
再尝试访问 Script Console 和 API 端点确认未授权风险。
"""

import asyncio
import re
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class JenkinsConsolePOC(BasePOC):
    tags = ["jenkins", "java", "devops", "rce"]
    name = "Jenkins Script Console 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [8080, 8443, 80, 443, 8888]

    # Jenkins 指纹端点
    FINGERPRINT_PATHS = [
        ("/jenkins/api/json", ["Jenkins", "numExecutors", "assignedLabels"]),
        ("/api/json", ["Jenkins", "numExecutors", "assignedLabels", "primaryView"]),
    ]

    # Script Console 端点（直接 RCE）
    SCRIPT_CONSOLE_PATHS = [
        "/jenkins/script",
        "/script",
        "/jenkins/script/",
        "/script/",
    ]

    # 其他敏感端点
    SENSITIVE_PATHS = [
        ("/jenkins/computer/api/json", ["computer", "displayName", "executors"], "节点列表"),
        ("/jenkins/credentials/store/system/domain/_/api/json", ["credentials", "description", "fingerprint"], "凭据存储"),
        ("/jenkins/job/", ["project", "build", "healthReport", "property"], "Job 列表"),
        ("/jenkins/pluginManager/api/json", ["plugins", "plugin", "version"], "插件列表（可识别已知漏洞）"),
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _fingerprint_port(port: int) -> Optional[str]:
            scheme = "https" if port in (8443, 443) else "http"
            base = f"{scheme}://{host}:{port}"

            for path, keywords in self.FINGERPRINT_PATHS:
                url = f"{base}{path}"
                try:
                    resp = await self.http.get(url, use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                if status == 200:
                    if sum(1 for kw in keywords if kw.lower() in text.lower()) >= 2:
                        return base

            # 回退：尝试登录页
            try:
                resp = await self.http.get(f"{base}/jenkins/login", use_cache=False)
                if not resp:
                    resp = await self.http.get(f"{base}/login", use_cache=False)
            except Exception:
                return None
            if resp:
                text = resp.get("text", "")
                if "Jenkins" in text or "Dashboard [Jenkins]" in text:
                    return base
            return None

        results = await asyncio.gather(*[_fingerprint_port(p) for p in self.PORTS])
        base_url = next((b for b in results if b), None)

        if not base_url:
            return None

        # 2. 确认 Script Console 可访问
        findings = []
        console_accessible = False

        for console_path in self.SCRIPT_CONSOLE_PATHS:
            url = f"{base_url}{console_path}"
            try:
                resp = await self.http.get(url, use_cache=False)
            except Exception:
                continue
            if not resp:
                continue

            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status == 200:
                # 确认是 Script Console 页面（无需登录即可访问）
                console_indicators = [
                    "Script Console", "Groovy script", "println",
                    "Execute", "Result", "scriptText",
                    "ace_editor", "textarea",
                ]
                match_count = sum(1 for ind in console_indicators if ind in text)
                if match_count >= 2:
                    console_accessible = True
                    findings.append({
                        "url": url,
                        "desc": "Script Console 可访问（无需认证）",
                        "snippet": text[:400],
                        "match_count": match_count,
                    })
                    break
                # Script Console 可能返回 302 重定向到登录页
                elif match_count == 0 and "login" in text.lower():
                    self.logger.log(f"  [Jenkins] Script Console 需认证，跳过")
                    return None

        # 3. 探测其他敏感端点
        for path, keywords, desc in self.SENSITIVE_PATHS:
            url = f"{base_url}{path}"
            try:
                resp = await self.http.get(url, use_cache=False)
            except Exception:
                continue
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)
            if status == 200 and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({
                    "url": url,
                    "desc": desc,
                    "snippet": text[:300],
                    "match_count": sum(1 for kw in keywords if kw.lower() in text.lower()),
                })

        if console_accessible:
            # Script Console 可访问 → 直接 RCE，最高危
            detail_lines = [
                "发现 Jenkins Script Console 未授权访问，可实现直接 RCE！",
                "攻击者可执行任意 Groovy 脚本：",
                "  - 读取文件系统: println(new File('/etc/passwd').text)",
                "  - 执行命令: println('id'.execute().text)",
                "  - 反弹 Shell 或植入后门",
            ]
            if len(findings) > 1:
                detail_lines.append(f"\n额外发现 {len(findings)-1} 个未授权端点：")
                for f in findings[1:]:
                    detail_lines.append(f"  - {f['url']} → {f['desc']}")

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL,
                target=findings[0]["url"],
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 立即启用 Jenkins 认证（安全设置 → 启用安全）\n"
                    "2. 使用矩阵授权策略（Matrix-based security），最小权限原则\n"
                    "3. 配置反向代理（Nginx/Apache）进行 IP 白名单访问控制\n"
                    "4. 禁用或严格限制 Script Console 访问权限\n"
                    "5. 审计 Jenkins 用户和凭证，检查是否有后门账号或凭据泄露\n"
                    "6. 升级 Jenkins 到最新版本，修复已知 CVE"
                ),
            ))
            return True

        # 有敏感端点暴露但 Script Console 受限
        if findings:
            detail_lines = [
                f"发现 Jenkins 实例存在未授权访问端点（{len(findings)} 个）："
            ]
            for f in findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']}")
            detail_lines.append("Script Console 可能受保护，但其他端点已暴露敏感信息")

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=f"{self.name}（敏感信息）",
                severity=SEVERITY_HIGH,
                target=base_url,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution="启用 Jenkins 认证并限制 API 端点的匿名访问权限",
            ))
            return True

        return None
