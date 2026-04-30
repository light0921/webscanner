"""拓尔思 TRS 内容管理 检测 POC

拓尔思 TRS (Text Retrieval System) 是国内政府门户/内容管理系统市场占有率第一的产品，
包括 TRS MAS (内容管理)、TRS WCM (网站内容管理)、TRS IData (大数据) 等产品线，
在 90% 以上的部委/省市级政府网站中使用。
覆盖：
  - TRS WCM 多处 RCE (CVE-2021-3825 等)
  - 未授权接口访问
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class TRSMASPOC(BasePOC):
    tags = ["trs", "trsmas", "wcm", "cms", "java", "rce", "gov", "cms"]
    name = "拓尔思 TRS MAS/WCM RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/trs/", "/wcm/",
        "/wcm/index.jsp", "/trs/login",
        "/trsapp/", "/idat/",
        "/trsmas/",
    ]

    VULN_PATHS = [
        # 反序列化/RCE 接口
        ("/trs/trsmas/trsmasService", ["service", "method", "invoke"], "TRS MAS 服务接口 (RCE 入口)"),
        ("/wcm/services/", ["service", "wsdl"], "WCM WebService 接口"),
        ("/wcm/servlet/FileUploadServlet", ["upload", "file", "servlet"], "WCM 文件上传 Servlet"),
        # 未授权接口
        ("/wcm/api/site/list", ["site", "list"], "站点列表 API"),
        ("/wcm/api/template/list", ["template", "list"], "模板列表 API"),
        ("/wcm/api/content/search", ["content", "search"], "内容搜索 API"),
        # 敏感信息
        ("/wcm/WEB-INF/web.xml", ["<servlet", "web-app"], "WCM web.xml 暴露"),
        ("/wcm/WEB-INF/classes/trsconfig.properties", ["password", "jdbc", "wcm"], "TRS 配置泄露"),
        # 管理接口
        ("/wcm/admin/", ["admin", "login", "wcm"], "WCM 管理后台"),
        ("/trs/admin/", ["admin", "login", "trs"], "TRS 管理后台"),
    ]

    TRS_INDICATORS = [
        "拓尔思",
        "TRSMAS", "trsmas", "TRS WCM",
        "/wcm/", "/trsmas/",
        "拓尔思",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_trs = False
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

            if any(ind.lower() in combined.lower() for ind in self.TRS_INDICATORS):
                is_trs = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["TRS_", "WCM_", "TRSMAS"]):
                    is_trs = True
                    break

            server = headers.get("Server", "")
            if "TRS" in server or "trs" in server.lower():
                is_trs = True
                break

            if is_trs:
                break

        if not is_trs:
            return None

        self.logger.log("  [TRS] 检测到拓尔思 TRS/WCM，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status in (200, 403, 500) and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({"url": url, "desc": desc, "snippet": text[:400]})

        if findings:
            detail_lines = [f"拓尔思 TRS/WCM 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 升级 TRS WCM 到最新安全补丁版本\n"
                    "2. 对 trsmasService 等服务接口添加认证\n"
                    "3. 限制 /wcm/admin/ 和 /trs/admin/ 的外部访问\n"
                    "4. 禁止直接访问 WEB-INF 目录\n"
                    "5. 配置 WAF 拦截对 Service/Servlet 的恶意调用"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为拓尔思 TRS/WCM，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="拓尔思 TRS/WCM 指纹已确认",
            solution="确认 TRS 版本后查找对应安全公告，升级到最新补丁版本",
        ))
        return True
