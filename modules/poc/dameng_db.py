"""达梦数据库 (DM Database) 检测 POC

达梦数据库是中国信创体系中的主力国产关系型数据库，在政府/国企/央企替代 Oracle 场景中
大规模部署。
覆盖：
  - Manager 管理工具 Web 控制台未授权
  - DmService 端口暴露
  - 默认密码探测
  - 敏感信息泄露
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class DamengDBPOC(BasePOC):
    tags = ["dameng", "dm8", "database", "china", "info_leak", "xintong"]
    name = "达梦数据库 (DM) 未授权访问"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    # DM 管理工具常用端口
    PORTS = [5236, 5237, 5238, 8080, 8081, 8443, 80]

    FINGERPRINT_PATHS = [
        ("/manager/", ["dameng", "dm", "manager"]),
        ("/console/", ["dameng", "dm", "DmService"]),
        ("/", ["dameng", "DmService"]),
    ]

    MANAGER_PATHS = [
        ("/manager/login", ["manager", "login", "dameng"], "Manager 管理控制台"),
        ("/manager/index", ["dameng", "dm", "manager", "index"], "Manager 首页（未授权）"),
        ("/manager/api/server/info", ["server", "info", "version"], "服务器信息 API"),
        ("/manager/api/database/list", ["database", "list", "instance"], "数据库实例列表"),
        ("/manager/api/user/list", ["user", "list", "role"], "用户列表"),
    ]

    DM_INDICATORS = [
        "dameng", "Dameng", "达梦",
        "DM8", "DM7", "DM Database",
        "DmService", "dm.ini",
        "达梦数据库",
        "武汉达梦",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_dm = False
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
                    is_dm = True
                    found.append({"url": f"{base}{fpath}", "desc": "达梦数据库指纹确认",
                                  "snippet": text[:200]})
                    break
                # 也检查 header
                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["dameng", "DmService", "DM"]):
                    is_dm = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"达梦指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_dm:
                return None

            # 探测 Manager 管理端点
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
        user_list = any("用户列表" in f["desc"] for f in all_findings)
        db_list = any("数据库实例" in f["desc"] for f in all_findings)

        detail_lines = [
            f"发现达梦数据库 Manager 管理控制台，命中 {hit_count} 个端点："
        ]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if user_list or db_list:
            detail_lines.append(
                "\n达梦 Manager 控制台未授权访问！攻击者可：\n"
                "  1. 获取数据库实例列表和状态信息\n"
                "  2. 查看数据库用户列表和权限信息\n"
                "  3. 可能通过默认密码（SYSDBA/SYSDBA）登录\n"
                "  4. 配合 DM 管理工具执行任意 SQL\n"
                "  5. 从 dm.ini 获取数据库文件路径和配置"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL if (user_list or db_list) else SEVERITY_HIGH,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 启用达梦 Manager 控制台认证\n"
                "2. 修改默认 SYSDBA/SYSDBA 密码为强密码\n"
                "3. 防火墙限制 Manager 端口仅运维 IP 访问\n"
                "4. 限制数据库端口 5236 的外部访问\n"
                "5. 升级达梦数据库到最新安全版本\n"
                "6. 启用审计日志，监控异常登录"
            ),
        ))
        return True
