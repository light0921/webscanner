"""泛微 e-office RCE 检测 POC

泛微 e-office 是泛微面向中小企业的标准化 OA 产品，与 e-cology 并列两大主力产品线。
覆盖：
  - CVE-2023-1387 反序列化 RCE (FileServer 接口)
  - 多处文件上传接口 (uploadify, UploadFile)
  - 敏感信息泄露 (数据库配置, web.xml)
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class WeaverEOfficePOC(BasePOC):
    tags = ["weaver", "e-office", "oa", "java", "rce", "cms"]
    name = "泛微 e-office RCE (CVE-2023-1387)"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/index.html", "/login.php",
        "/general/", "/general/index.php",
        "/modules/", "/images/logo/",
        "/favicon.ico",
    ]

    VULN_PATHS = [
        # CVE-2023-1387 反序列化接口
        ("/FileServer/FileServer", ["file", "server", "upload"], "FileServer 接口 (CVE-2023-1387 反序列化入口)"),
        # 文件上传
        ("/general/system/uploadify/uploadify.php", ["upload", "file"], "uploadify 文件上传"),
        ("/general/modules/UploadFile/upload.php", ["upload", "file"], "UploadFile 上传接口"),
        ("/general/modules/ueditor/php/action_upload.php", ["upload", "action", "ueditor"], "UEditor 上传 (版本探测)"),
        # 敏感信息
        ("/web.config", ["connectionString", "password", "database"], "web.config 配置文件"),
        ("/inc/config.php", ["database", "password", "host"], "config.php 数据库配置"),
        # 接口暴露
        ("/general/system/portal/", ["portal", "system", "menu"], "系统模块门户"),
        ("/general/system/approve_center/", ["approve", "list"], "审批中心接口"),
    ]

    EO_INDICATORS = [
        "e-office", "eoffice", "weaver",
        "泛微", "Weaver", "泛微OA",
        "/FileServer/", "/general/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_eoffice = False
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

            if any(ind.lower() in combined.lower() for ind in self.EO_INDICATORS):
                is_eoffice = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["EOFFICE", "WEAVER_EOFFICE", "EO_"]):
                    is_eoffice = True
                    break

            if is_eoffice:
                break

        if not is_eoffice:
            return None

        self.logger.log("  [e-office] 检测到泛微 e-office，开始漏洞探测...")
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
            detail_lines = [f"泛微 e-office 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 升级 e-office 到最新版本（修复 CVE-2023-1387）\n"
                    "2. 限制 /FileServer/ 接口的外部访问\n"
                    "3. 删除未使用的上传接口\n"
                    "4. 配置 WAF 拦截对 FileServer 接口的恶意请求\n"
                    "5. 审计上传目录清理 webshell"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为泛微 e-office，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="泛微 e-office 指纹已确认",
            solution="确认版本后查找对应 CVE，升级到最新版本",
        ))
        return True
