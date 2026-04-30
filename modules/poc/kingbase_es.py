"""人大金仓 KingbaseES 检测 POC

人大金仓 KingbaseES 是信创数据库中市场占有率第二的国产数据库（仅次于达梦），
基于 PostgreSQL 深度定制，在政府/央企信创替代中大量部署。
覆盖：
  - Manager/KStudio 管理工具未授权
  - 数据库端口暴露
  - Web 控制台未授权访问
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class KingbaseESPOC(BasePOC):
    tags = ["kingbase", "kingbasees", "database", "china", "info_leak", "xintong"]
    name = "人大金仓 KingbaseES 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [54321, 5432, 8080, 8081, 8443, 80, 443]

    FINGERPRINT_PATHS = [
        ("/kingbase/", ["kingbase", "kingbasees", "kingbase"]),
        ("/manager/", ["kingbase", "KingbaseES", "kingbase"]),
        ("/", ["kingbase", "KingbaseES"]),
    ]

    MANAGER_PATHS = [
        ("/kingbase/console/login", ["login", "kingbase", "password"], "Manager 控制台"),
        ("/kingbase/api/server/info", ["server", "version", "info"], "服务器信息 API"),
        ("/kingbase/api/db/list", ["database", "list"], "数据库实例列表"),
        ("/kingbase/api/user/list", ["user", "list", "role"], "数据库用户列表"),
        ("/kingbase/api/query/execute", ["query", "execute", "sql"], "SQL 查询接口 (高危)"),
    ]

    KB_INDICATORS = [
        "kingbase", "Kingbase", "KingbaseES",
        "人大金仓", "金仓数据库",
        "kingbase.com.cn",
        "kingbaseES",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_kingbase = False
            for fpath, keywords in self.FINGERPRINT_PATHS:
                try:
                    resp = await self.http.get(f"{base}{fpath}", use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)

                if status in (200, 302, 401) and any(
                    kw.lower() in text.lower() for kw in keywords
                ):
                    is_kingbase = True
                    found.append({"url": f"{base}{fpath}", "desc": "KingbaseES 指纹确认",
                                  "snippet": text[:200]})
                    break

                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["kingbase", "KingbaseES"]):
                    is_kingbase = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"KingbaseES 指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_kingbase:
                return None

            for path, keywords, desc in self.MANAGER_PATHS:
                try:
                    resp = await self.http.get(f"{base}{path}", use_cache=False)
                except Exception:
                    continue
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                if status == 200 and any(kw.lower() in text.lower() for kw in keywords):
                    found.append({"url": f"{base}{path}", "desc": desc,
                                  "snippet": text[:300].replace("\n", " ")})
            return found

        results = await asyncio.gather(*[_probe_port(p) for p in self.PORTS])
        all_findings = []
        for f in results:
            if f:
                all_findings.extend(f)

        if not all_findings:
            return None

        hit_count = len(all_findings)
        sql_api = any("SQL" in f["desc"] for f in all_findings)

        detail_lines = [f"发现 KingbaseES 管理控制台，命中 {hit_count} 个端点："]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if sql_api:
            detail_lines.append(
                "\nSQL 查询接口未授权！攻击者可：\n"
                "  1. 直接执行任意 SQL 语句\n"
                "  2. 读取/修改数据库数据\n"
                "  3. 可能通过 UDF 扩展实现命令执行\n"
                "  4. KingbaseES 兼容 PostgreSQL 协议，可用 psql 直连"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL if sql_api else SEVERITY_HIGH,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 启用 KingbaseES Manager 控制台认证\n"
                "2. 修改默认数据库密码（建议复杂密码）\n"
                "3. 防火墙限制 54321/5432 端口仅内网访问\n"
                "4. 禁用 SQL 查询接口或添加严格权限控制\n"
                "5. 升级到 KingbaseES 最新安全版本\n"
                "6. 启用数据库审计日志"
            ),
        ))
        return True
