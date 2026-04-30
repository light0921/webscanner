"""用友畅捷通 T+ 检测 POC

用友畅捷通 T+ 是用友面向中小企业的云ERP/财务软件，市场占有率极高，
覆盖数百万小微企业，同时也被部分事业单位使用。
覆盖：
  - 反序列化 RCE (多版本)
  - 任意文件上传
  - 未授权接口访问
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class YonyouChanjetPOC(BasePOC):
    tags = ["yonyou", "chanjet", "tplus", "erp", "java", "rce", "cms"]
    name = "用友畅捷通 T+ 反序列化 RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/tplus/", "/tplus/index.html",
        "/tplus/login.html", "/tplus/api/",
        "/tplus/js/", "/tplus/images/",
        "/chanjet/",
    ]

    VULN_PATHS = [
        # 反序列化 RCE 接口
        ("/tplus/api/FileUploadService", ["service", "upload", "file"], "FileUpload 服务 (反序列化入口)"),
        ("/tplus/api/Ufida.T.SM.UA.UploadFileService", ["upload", "service"], "UploadFile 服务 (反序列化)"),
        # 文件上传
        ("/tplus/UploadFile/upload.aspx", ["upload", "file"], "upload.aspx 文件上传"),
        ("/tplus/upload/", ["upload", "file"], "上传目录探测"),
        # 接口暴露
        ("/tplus/api/UserService", ["user", "service"], "用户服务接口"),
        ("/tplus/api/AccountService", ["account", "service"], "账套服务接口"),
        # 敏感信息
        ("/tplus/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/tplus/WEB-INF/classes/db.properties", ["jdbc", "password"], "数据库配置泄露"),
    ]

    CJ_INDICATORS = [
        "chanjet", "Chanjet", "畅捷通",
        "tplus", "TPlus",
        "chanjet.com",
        "畅捷通T+", "用友畅捷通",
        "/tplus/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_cj = False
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

            if any(ind.lower() in combined.lower() for ind in self.CJ_INDICATORS):
                is_cj = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["CHANJET", "TPLUS", "T+_", "UFIDA"]):
                    is_cj = True
                    break

            if is_cj:
                break

        if not is_cj:
            return None

        self.logger.log("  [Chanjet] 检测到用友畅捷通 T+，开始漏洞探测...")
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
            detail_lines = [f"用友畅捷通 T+ 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 升级畅捷通 T+ 到最新版本\n"
                    "2. 对 FileUpload 等敏感服务添加认证\n"
                    "3. 限制 /tplus/api/ 接口的外部访问\n"
                    "4. 配置 WAF 拦截对 FileUploadService 的恶意请求\n"
                    "5. 审计 upload 目录清理 webshell"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为用友畅捷通 T+，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="用友畅捷通 T+ 指纹已确认",
            solution="确认版本后查找对应 CVE，升级到最新版本",
        ))
        return True
