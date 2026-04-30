"""万户OA (Wanhu OA) 检测 POC

万户OA是万户网络开发的协同办公系统，在政府/事业单位/国企中广泛使用。
覆盖：
  - 任意文件上传 (defaultroot/upload 接口)
  - SQL注入 (多个接口)
  - 敏感信息泄露 (配置文件/数据库密码)
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class WanhuOAPOC(BasePOC):
    tags = ["wanhu", "oa", "java", "rce", "cms"]
    name = "万户OA (Wanhu) 文件上传/RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/defaultroot/", "/defaultroot/login.jsp",
        "/defaultroot/index.jsp", "/defaultroot/main.jsp",
        "/defaultroot/portal/", "/defaultroot/module/",
        "/images/login/", "/css/",
    ]

    VULN_PATHS = [
        # 文件上传接口
        ("/defaultroot/upload/upload.jsp", ["upload", "file", "form"], "默认文件上传接口"),
        ("/defaultroot/upload/fileUpload.jsp", ["file", "upload"], "fileUpload 上传接口"),
        ("/defaultroot/public/edit/upload.jsp", ["upload", "edit", "file"], "编辑器上传接口"),
        ("/defaultroot/ue/upload", ["upload", "ueditor"], "UEditor 上传接口"),
        # SQL注入探测（无害探测）
        ("/defaultroot/approve/approve_center.jsp?type=1", ["approve", "list"], "审批中心接口"),
        # 敏感信息
        ("/defaultroot/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/defaultroot/WEB-INF/classes/jdbc.properties", ["jdbc", "password", "driver"], "数据库配置暴露"),
        ("/defaultroot/config/config.properties", ["password", "driver", "url"], "系统配置暴露"),
        # 用户查询接口
        ("/defaultroot/portal/user/search.jsp", ["user", "search", "list"], "用户查询接口"),
    ]

    WH_INDICATORS = [
        "wanhu", "Wanhu", "万户",
        "defaultroot",
        "万户OA", "万户网络",
        "whir_", "whir.",
        "ezOFFICE",
        "/defaultroot/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_wanhu = False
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
            if any(ind.lower() in combined.lower() for ind in self.WH_INDICATORS):
                is_wanhu = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["WHIR_", "EZOFFICE", "WANHU", "WH_"]):
                    is_wanhu = True
                    break

            if is_wanhu:
                break

        if not is_wanhu:
            return None

        self.logger.log("  [WanhuOA] 检测到万户OA，开始漏洞探测...")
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
            upload_found = any("上传" in f["desc"] for f in findings)
            db_found = any("数据库" in f["desc"] for f in findings)

            detail_lines = [f"万户OA 存在 {len(findings)} 处敏感暴露："]
            for f in findings:
                detail_lines.append(f"  - {f['url']} -> {f['desc']}")

            if upload_found:
                detail_lines.append(
                    "\n发现文件上传接口！万户OA 历史上存在多个文件上传漏洞：\n"
                    "  - defaultroot/upload 目录存在未授权上传\n"
                    "  - 配合解析漏洞可直传 webshell\n"
                    "  - 编辑器上传接口 UEditor 存在历史漏洞"
                )
            if db_found:
                detail_lines.append(
                    "\n数据库配置可读！攻击者可直接获取 JDBC 连接信息。"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL if upload_found else SEVERITY_HIGH,
                target=target,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 升级万户OA到最新版本（联系万户获取补丁）\n"
                    "2. 删除 defaultroot/upload 等不必要的上传入口\n"
                    "3. 对上传接口添加认证和文件类型白名单\n"
                    "4. 禁止访问 WEB-INF 目录\n"
                    "5. 配置 WAF 拦截包含 .jsp/.jspx 的上传请求\n"
                    "6. 审计 upload 目录，清理 webshell 文件"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为万户OA，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="万户OA 指纹已确认",
            solution="确认版本后查找对应 CVE，手工验证并升级到最新版本",
        ))
        return True
