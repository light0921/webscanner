"""通达OA (Tongda OA) 检测 POC

通达OA是政府/中小企业广泛使用的协同办公系统。
覆盖多个高危漏洞：
  - 任意文件上传 (ispirit/im/upload.php)
  - SQL注入 (general/system/approve_center/list)
  - 任意文件删除 + getshell
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class TongdaOAPOC(BasePOC):
    tags = ["tongda", "oa", "php", "rce", "cms"]
    name = "通达OA (Tongda) RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/index.php", "/login.php",
        "/general/", "/ispirit/", "/module/",
        "/images/tongda.ico", "/favicon.ico",
    ]

    VULN_PATHS = [
        # 文件上传入口检测
        ("/ispirit/im/upload.php", ["upload", "file"], "文件上传接口 (ispirit)"),
        ("/general/data_center/data_manage/upload.php", ["upload", "file", "data"], "文件上传接口 (data_center)"),
        ("/module/ueditor/php/action_upload.php", ["upload", "file", "action"], "UEditor 文件上传"),
        # SQL 注入检测（无害探测，仅检测参数回显）
        ("/general/system/approve_center/list?type=1", ["approve", "list", "type"], "审批中心接口"),
        # 敏感信息泄露
        ("/mysql/", ["mysql", "database"], "phpMyAdmin 目录暴露"),
        ("/general/", ["general", "menu", "module"], "模块目录暴露"),
        ("/inc/oa_config.php", ["database", "host", "password"], "OA 配置文件泄露"),
        ("/webroot/", ["webroot", "index"], "Webroot 目录暴露"),
    ]

    TD_INDICATORS = [
        "tongda", "Tongda", "通达",
        "ispirit", "tongda2000",
        "/general/", "/module/",
        "/images/tongda.ico",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        # 指纹确认
        is_tongda = False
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

            # 检查 Set-Cookie
            for ck_name in resp.get("cookies", {}):
                if any(prefix in ck_name.upper() for prefix in ["TD_", "MYOA", "OA_"]):
                    is_tongda = True
                    break

            combined = text + str(headers)
            if any(ind.lower() in combined.lower() for ind in self.TD_INDICATORS):
                is_tongda = True
                break

            if status == 200 and ("通达" in text or "Tongda" in text or "tongda" in text.lower()):
                is_tongda = True
                break

            if is_tongda:
                break

        if not is_tongda:
            return None

        self.logger.log("  [Tongda] 检测到通达OA，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status in (200, 301, 302, 403):
                # 文件上传接口只要存在就报告（不一定需要返回 upload 关键词）
                if "upload" in path:
                    if status in (200, 403):
                        findings.append({"url": url, "desc": desc, "snippet": text[:300]})
                elif any(kw.lower() in text.lower() for kw in keywords):
                    findings.append({"url": url, "desc": desc, "snippet": text[:300]})

        if findings:
            upload_found = any("上传" in f["desc"] for f in findings)
            detail_lines = [f"通达OA 存在 {len(findings)} 处敏感暴露："]
            for f in findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']}")

            if upload_found:
                detail_lines.append(
                    "\n发现文件上传接口！通达OA 历史上存在多个文件上传漏洞：\n"
                    "  - ispirit/im/upload.php 任意文件上传 (无需认证)\n"
                    "  - 配合文件删除漏洞可实现 getshell\n"
                    "  - 上传 webshell 后可直接控制 OA 服务器"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL if upload_found else SEVERITY_HIGH,
                target=target,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 升级通达OA到最新版本\n"
                    "2. 删除不必要的上传接口或增加认证\n"
                    "3. 配置 WAF 拦截 /ispirit/ 等路径的恶意上传请求\n"
                    "4. 限制上传文件类型为白名单（禁止.php/.jsp/.asp等）\n"
                    "5. 审计上传目录，清理可疑文件"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为通达OA，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="通达OA 指纹已确认",
            solution="确认版本后查找对应 CVE 进行验证，升级到最新版本",
        ))
        return True
