"""奇安信 天擎 EDR 检测 POC

奇安信天擎是政企市场占有率第一的终端安全管理系统 (EDR/EPP)，
覆盖防病毒/终端管控/准入控制/数据防泄露等功能，在政府/国企/央企中广泛部署。
覆盖：
  - 未授权 API 访问 (终端管理/策略管理)
  - 信息泄露 (终端信息/用户信息)
  - 控制台未授权
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class QianxinEDRPOC(BasePOC):
    tags = ["qianxin", "skyeye", "edr", "security", "china", "info_leak", "cms"]
    name = "奇安信 天擎 EDR 未授权/信息泄露"
    severity = SEVERITY_CRITICAL
    category = "信息泄露"

    FINGERPRINT_PATHS = [
        "/", "/console/", "/console/login",
        "/skyeye/", "/skyeye/login",
        "/edr/", "/qax/",
    ]

    VULN_PATHS = [
        # 未授权 API
        ("/console/api/v1/terminal/list", ["terminal", "list", "hostname"], "终端列表 API"),
        ("/console/api/v1/terminal/group", ["group", "terminal"], "终端分组 API"),
        ("/console/api/v1/policy/list", ["policy", "list"], "策略列表 API"),
        ("/console/api/v1/virus/list", ["virus", "list", "scan"], "病毒扫描记录 API"),
        ("/console/api/v1/user/list", ["user", "list", "role"], "用户列表 API"),
        ("/console/api/v1/alarm/list", ["alarm", "list"], "告警列表 API"),
        # 控制台
        ("/console/login", ["login", "password", "skyeye"], "天擎控制台登录"),
        ("/console/api/v1/server/status", ["server", "status", "version"], "服务器状态 API"),
        # 敏感信息
        ("/console/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/console/config/sys.conf", ["config", "database", "password"], "系统配置文件"),
    ]

    QX_INDICATORS = [
        "qianxin", "奇安信", "skyeye",
        "qax",
        "奇安信天擎",
        "/console/", "/skyeye/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_qx = False
        for fp_path in self.FINGERPRINT_PATHS:
            url = urljoin(target, fp_path)
            resp = await self.http.get(url)
            if not resp:
                continue
            text = resp.get("text", "")
            headers = resp.get("headers", {})
            status = resp.get("status", 0)
            if status != 200:
                continue
            combined = text + str(headers)

            if any(ind.lower() in combined.lower() for ind in self.QX_INDICATORS):
                is_qx = True
                break

            server = headers.get("Server", "")
            if any(kw in server for kw in ["skyeye", "QAX", "qianxin"]):
                is_qx = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["SKYEYE", "QAX_", "QIANXIN"]):
                    is_qx = True
                    break

            if is_qx:
                break

        if not is_qx:
            return None

        self.logger.log("  [Qianxin] 检测到奇安信天擎 EDR，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status == 200 and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({"url": url, "desc": desc, "snippet": text[:400]})

        if findings:
            terminal_list = any("终端列表" in f["desc"] for f in findings)

            detail_lines = [f"奇安信天擎 EDR 存在 {len(findings)} 处未授权访问/敏感暴露："]
            for f in findings:
                detail_lines.append(f"  - {f['url']} -> {f['desc']}")

            if terminal_list:
                detail_lines.append(
                    "\n终端列表未授权！攻击者可：\n"
                    "  1. 获取全网终端设备清单（主机名/IP/OS/状态）\n"
                    "  2. 查看病毒扫描记录和安全告警\n"
                    "  3. 获取安全策略配置（防火墙/准入规则）\n"
                    "  4. 发现未打补丁的终端设备作为进一步攻击入口"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL,
                target=target,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 升级天擎控制台到最新版本\n"
                    "2. 对所有 API 接口添加认证和 RBAC 授权\n"
                    "3. 限制 /console/api/ 的外部访问（仅内网）\n"
                    "4. 配置天擎控制台的防火墙白名单\n"
                    "5. 启用 API 调用审计日志"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为奇安信天擎 EDR，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="奇安信天擎 EDR 指纹已确认",
            solution="确认天擎版本后手工验证，联系奇安信获取安全补丁",
        ))
        return True
