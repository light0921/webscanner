"""红帆 iOffice OA 检测 POC

红帆 iOA (iOffice) 是国内医疗行业市场占有率最高的OA系统，由红帆科技开发，
全国三甲医院覆盖率超过70%，在医疗/政府行业广泛部署。
覆盖：
  - 任意文件上传 (多种上传接口)
  - 未授权访问 (API 接口)
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class HongfanOAPOC(BasePOC):
    tags = ["hongfan", "ioffice", "oa", "java", "rce", "medical", "cms"]
    name = "红帆 iOffice OA 未授权/文件上传"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/ioffice/", "/ioffice/index.jsp",
        "/ioffice/login.jsp", "/ioffice/login.jsp.html",
        "/ioffice/js/", "/ioffice/prg/",
    ]

    VULN_PATHS = [
        # 文件上传接口
        ("/ioffice/prg/set/iocom/ioFileUpload.jsp", ["upload", "file"], "ioFileUpload 文件上传"),
        ("/ioffice/prg/set/iocom/upload.jsp", ["upload", "file"], "upload 文件上传"),
        ("/ioffice/prg/set/report/upload.aspx", ["upload", "file", "report"], "报表上传"),
        # 未授权 API
        ("/ioffice/rest/api/user/list", ["user", "list"], "用户列表 REST API"),
        ("/ioffice/rest/api/dept/list", ["dept", "department"], "部门列表 REST API"),
        ("/ioffice/rest/api/getOrgInfo", ["org", "info"], "组织信息 API"),
        # 敏感信息
        ("/ioffice/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/ioffice/WEB-INF/classes/jdbc.properties", ["jdbc", "password", "url"], "JDBC 配置暴露"),
        # 接口暴露
        ("/ioffice/prg/set/xml/", ["xml", "config"], "XML 配置文件目录"),
    ]

    HF_INDICATORS = [
        "iOffice", "ioffice", "红帆",
        "hongfan",
        "/ioffice/prg/",
        "红帆OA", "iOffice.net",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_hf = False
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

            if any(ind.lower() in combined.lower() for ind in self.HF_INDICATORS):
                is_hf = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["IOFFICE", "IOA_", "HF_", "ASP.NET_SessionId"]):
                    is_hf = True
                    break

            if is_hf:
                break

        if not is_hf:
            return None

        self.logger.log("  [Hongfan] 检测到红帆 iOffice OA，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status in (200, 403) and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({"url": url, "desc": desc, "snippet": text[:300]})

        if findings:
            detail_lines = [f"红帆 iOffice OA 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 联系红帆科技获取最新安全补丁\n"
                    "2. 删除不需要的上传接口或添加严格认证\n"
                    "3. 对 REST API 添加访问控制\n"
                    "4. 禁止访问 WEB-INF 目录\n"
                    "5. 配置防火墙限制管理接口的外部访问"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为红帆 iOffice OA，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="红帆 iOffice OA 指纹已确认",
            solution="确认版本后手工验证，联系红帆获取安全补丁",
        ))
        return True
