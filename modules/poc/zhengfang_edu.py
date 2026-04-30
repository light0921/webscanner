"""正方教务系统 检测 POC

正方教务系统是国内高校教务管理市场占有率最高的产品（超过70%高校使用），
涵盖学籍/选课/排课/成绩/毕业等功能，存储大量师生敏感信息。
覆盖：
  - SQL注入 (多接口)
  - 任意文件上传
  - 未授权 API 访问
  - 敏感数据泄露
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class ZhengfangPOC(BasePOC):
    tags = ["zhengfang", "edu", "education", "java", "sqli", "rce", "cms"]
    name = "正方教务系统 SQL注入/文件上传"
    severity = SEVERITY_CRITICAL
    category = "SQL注入"

    FINGERPRINT_PATHS = [
        "/", "/jwglxt/", "/jwglxt/login.jsp",
        "/jwglxt/index.jsp", "/jwglxt/xtgl/",
        "/zftal/", "/zftal/login",
    ]

    VULN_PATHS = [
        # SQL注入接口（无害探测）
        ("/jwglxt/xtgl/query/queryKb.jsp", ["query", "kb", "course"], "课表查询接口 (SQLi入口)"),
        ("/jwglxt/xsxk/zzxkyzb_cx.jsp", ["xk", "course"], "选课查询接口 (SQLi入口)"),
        ("/jwglxt/cjcx/cjcx_cx.jsp", ["cj", "score", "grade"], "成绩查询接口 (SQLi入口)"),
        # 文件上传
        ("/jwglxt/upload/", ["upload", "file"], "上传目录探测"),
        ("/jwglxt/xtgl/upload/FileUpload.jsp", ["upload", "file"], "文件上传接口"),
        # 未授权 API
        ("/jwglxt/xtgl/index_initMenu.html", ["menu", "function", "index"], "功能菜单 (未授权)"),
        ("/jwglxt/xsxx/xsxx_list.jsp", ["xsxx", "student", "list"], "学生信息列表"),
        # 敏感信息
        ("/jwglxt/WEB-INF/web.xml", ["<servlet", "web-app"], "WEB-INF/web.xml 暴露"),
        ("/jwglxt/WEB-INF/classes/jdbc.properties", ["jdbc", "password", "url"], "数据库配置泄露"),
    ]

    ZF_INDICATORS = [
        "正方", "zhengfang",
        "jwglxt", "正方教务",
        "正方软件",
        "/jwglxt/xtgl",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_zf = False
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

            if any(ind.lower() in combined.lower() for ind in self.ZF_INDICATORS):
                is_zf = True
                break

            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["JSESSIONID", "ZF_", "JWGLXT"]):
                    is_zf = True
                    break

            if "jwglxt" in text.lower():
                is_zf = True
                break

            if is_zf:
                break

        if not is_zf:
            return None

        self.logger.log("  [Zhengfang] 检测到正方教务系统，开始漏洞探测...")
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
            detail_lines = [f"正方教务系统 存在 {len(findings)} 处漏洞/敏感暴露："]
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
                    "1. 联系正方软件获取最新安全补丁\n"
                    "2. 修复 JSP 页面中的 SQL 注入漏洞\n"
                    "3. 删除不需要的文件上传接口\n"
                    "4. 对查询接口添加严格的参数过滤\n"
                    "5. 禁止直接访问 WEB-INF 目录\n"
                    "6. 对后台所有查询接口添加认证"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为正方教务系统，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="正方教务系统 指纹已确认",
            solution="确认版本后手工验证，联系正方获取安全补丁",
        ))
        return True
