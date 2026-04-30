"""金蝶云星空 (Kingdee Cloud) 检测 POC

金蝶云星空是金蝶的主力 SaaS/私有化 ERP 产品，在制造业国企中广泛部署。
覆盖：
  - 反序列化 RCE (CommonFileServer 接口)
  - 文件上传接口
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class KingdeeCloudPOC(BasePOC):
    tags = ["kingdee", "erp", "java", "rce", "cms"]
    name = "金蝶云星空 (Kingdee Cloud) RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/Home/Index", "/Account/Login",
        "/K3Cloud/", "/K3Cloud/Home",
        "/Kingdee/", "/KDWeb/",
    ]

    VULN_PATHS = [
        # 反序列化/RCE 接口
        ("/K3Cloud/Kingdee.BOS.ServiceFacade.ServicesStub.DevReportService.GetReportData.common.kdsvc",
         ["Kingdee", "service", "BOS"], "DevReport 服务接口"),
        ("/K3Cloud/CommonFileServer/", ["file", "upload", "download"], "CommonFileServer (文件操作)"),
        ("/K3Cloud/Kingdee.BOS.ServiceFacade.ServicesStub.UpdUserSrv.SaveUser.common.kdsvc",
         ["user", "save", "BOS"], "用户服务接口"),
        # 敏感端点
        ("/K3Cloud/Services/", ["service", "K3Cloud", "BOS"], "服务列表"),
        ("/K3Cloud/Kingdee.BOS.ServiceFacade.ServicesStub.User.UserService.GetUserList.common.kdsvc",
         ["user", "list", "BOS"], "用户列表接口"),
        # 配置文件
        ("/K3Cloud/Web.config", ["connectionString", "database", "password"], "Web.config 配置文件"),
    ]

    KD_INDICATORS = [
        "kingdee", "Kingdee", "金蝶",
        "K3Cloud", "Kingdee Cloud",
        "KDWeb", "Kingdee.BOS",
        "云星空", "/K3Cloud/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_kingdee = False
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
            if any(ind.lower() in combined.lower() for ind in self.KD_INDICATORS):
                is_kingdee = True
                break

            # 检查 Cookie/Header 特征
            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["KD", "K3CLOUD", "KINGDEE"]):
                    is_kingdee = True
                    break

            if is_kingdee:
                break

        if not is_kingdee:
            return None

        self.logger.log("  [Kingdee] 检测到金蝶云星空，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            # kdsvc 接口通常返回 200 或 500（反序列化错误）
            if "kdsvc" in path:
                if status in (200, 500) and len(text) > 20:
                    findings.append({"url": url, "desc": desc, "snippet": text[:300]})
            elif status == 200 and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({"url": url, "desc": desc, "snippet": text[:300]})

        if findings:
            has_kdsvc = any("kdsvc" in f["url"] for f in findings)
            has_webconfig = any("Web.config" in f["url"] for f in findings)

            detail_lines = [f"金蝶云星空 存在 {len(findings)} 处敏感暴露："]
            for f in findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']}")

            if has_kdsvc:
                detail_lines.append(
                    "\n发现反序列化服务接口（.kdsvc）！\n"
                    "  - CommonFileServer 接口历史上存在多个反序列化 RCE\n"
                    "  - 可通过构造恶意二进制数据直接 getshell\n"
                    "  - BOS ServiceFacade 多个接口存在类似漏洞"
                )
            if has_webconfig:
                detail_lines.append(
                    "\nWeb.config 可访问！攻击者可直接获取数据库连接字符串和密钥。"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL,
                target=target,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 升级金蝶云星空到最新补丁版本\n"
                    "2. 对 CommonFileServer 和 kdsvc 接口添加认证\n"
                    "3. 限制 /K3Cloud/ 路径的外部访问\n"
                    "4. 配置 WAF 规则拦截针对 .kdsvc 接口的恶意请求\n"
                    "5. 禁止访问 Web.config 等配置文件"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为金蝶云星空，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="金蝶 指纹已确认",
            solution="确认版本后查找对应 CVE，升级到最新补丁版本",
        ))
        return True
