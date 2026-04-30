"""华天动力 OA 检测 POC

华天动力 OA 是国内政府市场占有率较高的协同办公系统，面向政府/事业单位/国企。
覆盖：
  - 任意文件上传 (多种接口)
  - 未授权 API 访问
  - 敏感信息泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class HuatianOAPOC(BasePOC):
    tags = ["huatian", "oa", "java", "rce", "cms"]
    name = "华天动力 OA 文件上传/RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/OAapp/", "/OAapp/htpages/",
        "/OAapp/login.jsp", "/OAapp/index.jsp",
        "/OAapp/js/", "/OAapp/images/",
    ]

    VULN_PATHS = [
        # 文件上传接口
        ("/OAapp/htpages/upload/uploadFile.jsp", ["upload", "file"], "uploadFile 文件上传"),
        ("/OAapp/servlet/UploadFileServlet", ["upload", "file", "servlet"], "UploadFile Servlet"),
        ("/OAapp/servlet/FileUploadServlet", ["upload", "file"], "FileUpload Servlet"),
        # 敏感接口
        ("/OAapp/htpages/manager/", ["manager", "admin"], "管理后台入口"),
        ("/OAapp/servlet/OAService", ["service", "method", "params"], "OA 服务接口 (反序列化入口)"),
        # 配置文件
        ("/OAapp/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/OAapp/WEB-INF/classes/db.properties", ["jdbc", "password", "driver"], "数据库配置泄露"),
    ]

    HT_INDICATORS = [
        "华天动力", "OAapp",
        "htpages", "huatian",
        "华天动力OA",
        "/OAapp/htpages/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_ht = False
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

            if any(ind.lower() in combined.lower() for ind in self.HT_INDICATORS):
                is_ht = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["HT_", "OAAPP", "HUATIAN"]):
                    is_ht = True
                    break

            if is_ht:
                break

        if not is_ht:
            return None

        self.logger.log("  [Huatian] 检测到华天动力 OA，开始漏洞探测...")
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
            detail_lines = [f"华天动力 OA 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 联系华天动力获取最新安全补丁\n"
                    "2. 删除不需要的 Servlet 上传接口\n"
                    "3. 对 /OAapp/htpages/manager/ 添加认证\n"
                    "4. 禁止直接访问 WEB-INF 目录\n"
                    "5. 配置 WAF 拦截恶意上传请求"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为华天动力 OA，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="华天动力 OA 指纹已确认",
            solution="确认版本后手工验证，联系厂商获取安全补丁",
        ))
        return True
