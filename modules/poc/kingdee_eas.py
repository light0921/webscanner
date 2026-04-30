"""金蝶 EAS 检测 POC

金蝶 EAS (Enterprise Application Suite) 是面向大型集团企业的本地化 ERP 产品线，
在制造业/建筑/零售/物流等行业广泛部署，与金蝶云星空为并列的主力产品线。
覆盖：
  - 反序列化 RCE (CVE-2023-25230 等)
  - 远程命令执行 (多个 CVE)
  - 敏感信息泄露 (配置文件/数据库密码)
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class KingdeeEASPOC(BasePOC):
    tags = ["kingdee", "eas", "erp", "java", "rce", "cms"]
    name = "金蝶 EAS 反序列化/命令执行"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/eas/", "/eas/index.jsp",
        "/eas/login.jsp", "/eas/portal/",
        "/eas/portal/index.jsp", "/eas/js/",
    ]

    VULN_PATHS = [
        # 反序列化接口
        ("/eas/servlet/EASInvokeServlet", ["invoke", "method", "params"], "EAS 调用 Servlet (反序列化入口)"),
        ("/eas/servlet/RegisterServlet", ["register", "service", "method"], "EAS 注册 Servlet (反序列化)"),
        ("/eas/services/EASService", ["service", "method"], "EAS WebService 接口"),
        # 文件上传
        ("/eas/upload/", ["upload", "file"], "EAS 上传目录"),
        ("/eas/servlet/UploadServlet", ["upload", "file"], "Upload Servlet"),
        # RCE 探测 (no-op probe)
        ("/eas/servlet/InvokeServlet", ["invoke"], "Invoke Servlet (命令执行入口)"),
        # 敏感信息
        ("/eas/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/eas/WEB-INF/classes/eas.properties", ["jdbc", "password", "datasource"], "eas.properties 配置泄露"),
        # 管理控制台
        ("/eas/console/", ["console", "admin", "login"], "EAS 管理控制台"),
    ]

    EAS_INDICATORS = [
        "kingdee", "Kingdee", "金蝶",
        "eas/portal",
        "金蝶EAS", "Kingdee EAS",
        "/eas/servlet/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_eas = False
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

            if any(ind.lower() in combined.lower() for ind in self.EAS_INDICATORS):
                is_eas = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["EAS_", "KINGDEE", "KD_"]):
                    is_eas = True
                    break

            if is_eas:
                break

        if not is_eas:
            return None

        self.logger.log("  [EAS] 检测到金蝶 EAS ERP，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status in (200, 403, 500) and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({"url": url, "desc": desc, "snippet": text[:300]})

        if findings:
            detail_lines = [f"金蝶 EAS 存在 {len(findings)} 处漏洞/敏感暴露："]
            for f in findings:
                detail_lines.append(f"  - {f['url']} -> {f['desc']}")

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL,
                target=target,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 升级金蝶 EAS 到最新版本\n"
                    "2. 对 EASInvokeServlet 等敏感接口添加认证\n"
                    "3. 禁用不必要的 Servlet 和 WebService 接口\n"
                    "4. 限制 /eas/servlet/ 和 /eas/console/ 的外部访问\n"
                    "5. 禁止直接访问 WEB-INF 目录"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为金蝶 EAS ERP，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="金蝶 EAS 指纹已确认",
            solution="确认 EAS 版本后查找对应 CVE，升级到最新安全补丁版本",
        ))
        return True
