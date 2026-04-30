"""大汉网络 JCMS 检测 POC

大汉网络 (Dahan JCMS) 是国内政府网站群管理平台的主要供应商之一，
在省市级政府门户网站群建设中市场占有率超过30%，与拓尔思并列为两大政府CMS。
覆盖：
  - 任意文件上传 (fckeditor/UEditor 等编辑器接口)
  - 目录遍历
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class DahanJCMSPOC(BasePOC):
    tags = ["dahan", "jcms", "cms", "java", "rce", "gov", "cms"]
    name = "大汉网络 JCMS 文件上传/RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/jcms/", "/jcms/index.htm",
        "/jcms/login.htm", "/jcms/admin/",
        "/dahan/", "/dahan/login/",
        "/css/", "/images/",
    ]

    VULN_PATHS = [
        # 编辑器上传接口
        ("/jcms/editor/fckeditor/editor/filemanager/connectors/upload.html",
         ["upload", "file", "fckeditor"], "FCKeditor 文件上传"),
        ("/jcms/ueditor/php/controller.php?action=upload",
         ["upload", "file"], "UEditor 文件上传"),
        ("/jcms/editor/upload/", ["upload", "file"], "编辑器上传目录"),
        # 文件上传 API
        ("/jcms/interfaces/uploadFile.jsp", ["upload", "file"], "uploadFile 上传接口"),
        ("/jcms/servlet/UploadFile", ["upload", "file"], "UploadFile Servlet"),
        # 目录遍历
        ("/jcms/resource/", ["resource", "file", "directory"], "资源目录遍历"),
        ("/jcms/template/", ["template", "file"], "模板目录暴露"),
        # 敏感信息
        ("/jcms/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/jcms/WEB-INF/classes/jcms.properties", ["password", "jdbc"], "JCMS 配置泄露"),
        # 管理接口
        ("/jcms/admin/index.htm", ["admin", "jcms", "管理"], "JCMS 管理后台"),
    ]

    DH_INDICATORS = [
        "dahan", "Dahan", "大汉",
        "jcms", "JCMS",
        "大汉网络",
        "dahanjcms",
        "大汉JCMS",
        "/jcms/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_dh = False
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

            if any(ind.lower() in combined.lower() for ind in self.DH_INDICATORS):
                is_dh = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["DAHAN", "JCMS_", "DH_"]):
                    is_dh = True
                    break

            if is_dh:
                break

        if not is_dh:
            return None

        self.logger.log("  [JCMS] 检测到大汉网络 JCMS，开始漏洞探测...")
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
            detail_lines = [f"大汉网络 JCMS 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 联系大汉网络获取最新安全补丁\n"
                    "2. 删除不必要的编辑器上传接口（FCKeditor/UEditor）\n"
                    "3. 对上传接口添加认证和文件类型白名单\n"
                    "4. 禁止目录遍历访问\n"
                    "5. 禁止直接访问 WEB-INF 目录"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为大汉网络 JCMS，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="大汉网络 JCMS 指纹已确认",
            solution="确认 JCMS 版本后手工验证，联系大汉获取安全补丁",
        ))
        return True
