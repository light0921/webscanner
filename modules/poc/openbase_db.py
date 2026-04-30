"""神通数据库 (OpenBASE) 检测 POC

神通数据库 (OpenBASE/ShenTong DB) 是天津神舟通用数据技术有限公司开发的国产数据库，
是国家信创目录中的重要数据库产品，广泛用于军工/政务/航天等领域。
覆盖：
  - Web 管理工具未授权
  - 数据库端口暴露
  - 敏感信息泄露
"""

import asyncio
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class OpenBASEPOC(BasePOC):
    tags = ["openbase", "shentong", "database", "china", "info_leak", "xintong"]
    name = "神通数据库 (OpenBASE) 未授权"
    severity = SEVERITY_CRITICAL
    category = "未授权访问"

    PORTS = [2003, 2103, 8080, 8081, 8443, 80, 443]

    FINGERPRINT_PATHS = [
        ("/oscar/", ["oscar", "openbase", "神通"]),
        ("/manager/", ["openbase", "oscar", "shentong"]),
        ("/", ["openbase", "oscar", "shentong"]),
    ]

    MANAGER_PATHS = [
        ("/oscar/manager/login", ["login", "password", "oscar"], "Oscar Manager 控制台"),
        ("/oscar/manager/index", ["index", "manager", "database"], "Manager 首页 (未授权)"),
        ("/oscar/api/db/status", ["status", "database", "instance"], "数据库状态 API"),
        ("/oscar/api/user/list", ["user", "list", "role"], "数据库用户列表"),
        ("/oscar/api/table/list", ["table", "schema", "data"], "数据表列表"),
        # 配置文件
        ("/oscar/conf/oscar.conf", ["database", "port", "config"], "Oscar 配置文件"),
    ]

    OB_INDICATORS = [
        "openbase", "OpenBASE", "oscar",
        "神通数据库", "神舟通用",
        "shentong", "Oscar",
    ]

    async def check(self) -> Optional[bool]:
        host = self.target.host

        async def _probe_port(port: int) -> Optional[list]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{host}:{port}"
            found = []

            is_ob = False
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
                    is_ob = True
                    found.append({"url": f"{base}{fpath}", "desc": "神通数据库指纹确认",
                                  "snippet": text[:200]})
                    break

                server_hdr = resp.get("headers", {}).get("Server", "")
                if any(kw in server_hdr for kw in ["oscar", "OpenBASE", "ShenTong"]):
                    is_ob = True
                    found.append({"url": f"{base}{fpath}",
                                  "desc": f"神通数据库指纹 (Server: {server_hdr})",
                                  "snippet": server_hdr})
                    break

            if not is_ob:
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
        table_list = any("数据表" in f["desc"] for f in all_findings)

        detail_lines = [f"发现神通数据库管理工具，命中 {hit_count} 个端点："]
        for f in all_findings:
            detail_lines.append(f"  - {f['url']} -> {f['desc']}")

        if table_list:
            detail_lines.append(
                "\n数据表列表未授权访问！攻击者可：\n"
                "  1. 浏览所有数据库对象（表/视图/存储过程）\n"
                "  2. 可能通过默认账户登录（sysdba/oscar 等）\n"
                "  3. 执行 SQL 语句操作数据"
            )

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=self.name,
            severity=SEVERITY_CRITICAL if table_list else SEVERITY_HIGH,
            target=f"{host}:{all_findings[0]['url'].split('://')[1].split('/')[0] if all_findings else host}",
            detail="\n".join(detail_lines),
            evidence=all_findings[0]["snippet"] if all_findings else "",
            solution=(
                "1. 启用神通数据库管理工具认证\n"
                "2. 修改默认 sysdba/oscar 数据库密码\n"
                "3. 防火墙限制 2003/2103 数据库端口仅内网访问\n"
                "4. 升级到神通数据库最新安全版本\n"
                "5. 启用数据库审计日志"
            ),
        ))
        return True
