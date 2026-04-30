"""用友 U8 Cloud 检测 POC

用友 U8 Cloud 是面向中型集团企业的云ERP产品，在制造/流通/服务行业中广泛部署。
覆盖：
  - 反序列化 RCE (CVE-2022-22971 等)
  - 未授权 API 访问
  - 文件上传接口
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class YonyouU8CloudPOC(BasePOC):
    tags = ["yonyou", "u8cloud", "erp", "java", "rce", "cms"]
    name = "用友 U8 Cloud 反序列化 RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/u8cloud/", "/u8cloud/login",
        "/u8cloud/index.jsp", "/u8cloud/portal",
        "/u8cloud/api/", "/servlet/",
    ]

    VULN_PATHS = [
        # 反序列化 RCE (历史漏洞路径)
        ("/servlet/U8CloudFileUploadServlet", ["upload", "file", "U8"], "U8Cloud 文件上传 Servlet"),
        ("/servlet/FileReceiveServlet", ["receive", "file", "upload"], "FileReceive 反序列化入口"),
        ("/servlet/U8CloudServiceServlet", ["service", "method", "params"], "U8Cloud 服务接口 (反序列化)"),
        # 文件上传
        ("/u8cloud/api/file/upload", ["upload", "file"], "文件上传 API"),
        ("/u8cloud/file/upload", ["upload", "file"], "文件上传接口"),
        # 敏感信息
        ("/u8cloud/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/u8cloud/WEB-INF/classes/application.properties", ["jdbc", "password", "datasource"], "应用配置泄露"),
        # OpenAPI 接口
        ("/u8cloud/openapi/", ["openapi", "service"], "OpenAPI 接口暴露"),
    ]

    U8C_INDICATORS = [
        "u8cloud", "U8Cloud", "U8 Cloud",
        "yonyou",
        "/u8cloud/portal", "/u8cloud/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_u8c = False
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

            if any(ind.lower() in combined.lower() for ind in self.U8C_INDICATORS):
                is_u8c = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["U8CLOUD", "U8C_", "ERPSESSION"]):
                    is_u8c = True
                    break

            server = headers.get("Server", "")
            if "U8Cloud" in server or "u8cloud" in server.lower():
                is_u8c = True
                break

            if is_u8c:
                break

        if not is_u8c:
            return None

        self.logger.log("  [U8Cloud] 检测到用友 U8 Cloud，开始漏洞探测...")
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
            detail_lines = [f"用友 U8 Cloud 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 升级 U8 Cloud 到最新版本\n"
                    "2. 对 FileReceive Servlet 添加严格认证\n"
                    "3. 限制 /servlet/ 路径的外部访问\n"
                    "4. 禁用不必要的 OpenAPI 接口\n"
                    "5. 配置 WAF 拦截反序列化攻击 payload"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为用友 U8 Cloud ERP，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="用友 U8 Cloud 指纹已确认",
            solution="确认版本后查找对应 CVE，升级到最新安全补丁版本",
        ))
        return True
