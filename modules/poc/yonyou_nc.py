"""用友NC (Yonyou NC) 检测 POC

用友NC是面向大型集团企业的ERP系统，广泛部署于国企/央企。
覆盖 NC Cloud / NC65 / NC57 等多版本的高危漏洞：
  - 反序列化 RCE (多个 CVE)
  - 文件上传 webshell
  - 信息泄露 (配置文件/密码)
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class YonyouNCPOC(BasePOC):
    tags = ["yonyou", "nc", "erp", "java", "rce", "cms"]
    name = "用友NC (Yonyou NC) RCE"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    FINGERPRINT_PATHS = [
        "/", "/index.jsp", "/nc/",
        "/portal/", "/uapws/",
        "/uap/", "/servlet/",
    ]

    VULN_PATHS = [
        # NC Cloud 反序列化接口
        ("/uapws/service/nc.itf.uap.IUserService", ["user", "password", "nc"], "UAP WebService 接口 (反序列化入口)"),
        ("/servlet/~uapws/service", ["uapws", "service", "nc"], "UAP Servlet (反序列化入口)"),
        # 文件上传
        ("/uapim/upload", ["upload", "file"], "UAP 文件上传接口"),
        ("/portal/pt/servlet/servlet/uploadServlet", ["upload", "servlet"], "Portal 文件上传"),
        # 敏感信息
        ("/nc/uapws/", ["uapws", "wsdl", "service"], "UAP WS 服务列表"),
        ("/uapws/service/nc.itf.uap.IUserService?wsdl", ["wsdl", "service", "binding"], "WebService WSDL (接口定义)"),
        # 配置文件泄露
        ("/ierp/bin/prop.xml", ["driver", "jdbc", "password"], "数据库配置文件 prop.xml"),
    ]

    NC_INDICATORS = [
        "yonyou", "Yonyou", "用友", "UFIDA", "ufida",
        "nccloud", "NC Cloud", "NCCloud",
        "/uapws/", "/nc/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        is_nc = False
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

            # Cookie 检测
            for ck in resp.get("cookies", {}):
                if any(p in ck.upper() for p in ["JSESSIONID", "NC_", "UAP_", "ERPSESSION"]):
                    is_nc = True
                    break

            combined = text + str(headers)
            if any(ind.lower() in combined.lower() for ind in self.NC_INDICATORS):
                is_nc = True
                break

            # 检查 Server header
            server = headers.get("Server", "")
            if any(s in server for s in ["NC", "UAP", "Yonyou"]):
                is_nc = True
                break

            if is_nc:
                break

        if not is_nc:
            return None

        self.logger.log("  [YonyouNC] 检测到用友NC，开始漏洞探测...")
        findings = []

        for path, keywords, desc in self.VULN_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url, use_cache=False)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            # wsdl 接口通常返回 200 且包含特定 XML 标签
            if "wsdl" in path:
                if status == 200 and ("<wsdl:" in text or "<definitions" in text or "<message" in text):
                    findings.append({"url": url, "desc": desc, "snippet": text[:400]})
            elif status in (200, 403, 405, 500) and any(kw.lower() in text.lower() for kw in keywords):
                findings.append({"url": url, "desc": desc, "snippet": text[:400]})

        if findings:
            wsdl_found = any("wsdl" in f["desc"].lower() or "webservice" in f["desc"].lower() for f in findings)
            ds_found = any("deserial" in f["desc"] or "反序列化" in f["desc"] for f in findings)

            detail_lines = [f"用友NC 存在 {len(findings)} 处敏感暴露："]
            for f in findings:
                detail_lines.append(f"  - {f['url']} → {f['desc']}")

            if ds_found or wsdl_found:
                detail_lines.append(
                    "\n发现反序列化攻击面！用友NC 历史上存在多个反序列化RCE：\n"
                    "  - NC Cloud 2021.x 反序列化 (CVE-2021-34566)\n"
                    "  - NC 6.5 反序列化 (多个 gadget chain)\n"
                    "  - 通过 UAPWS WebService 接口触发\n"
                    "  - 可配合 ysoserial/JNDI 注入实现 RCE"
                )

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL,
                target=target,
                detail="\n".join(detail_lines),
                evidence=findings[0]["snippet"],
                solution=(
                    "1. 升级用友NC到最新版本（NC Cloud 2021.12+/NC6.5 SP2022+）\n"
                    "2. 对 /uapws/ 路径配置认证访问控制\n"
                    "3. 配置 WAF 规则拦截反序列化 payload (ysoserial/JNDI)\n"
                    "4. 如非必要，关闭 UAP WebService 接口\n"
                    "5. 审计 NC 服务器日志，排查异常请求"
                ),
            ))
            return True

        self.logger.add_result(ScanResult(
            module="漏洞扫描",
            name=f"{self.name}（指纹确认）",
            severity=SEVERITY_HIGH,
            target=target,
            detail="确认目标为用友NC ERP，但未通过无危害探测确认具体漏洞。建议手工验证。",
            evidence="用友NC 指纹已确认",
            solution="确认 NC 版本后查找对应 CVE，升级到最新版本",
        ))
        return True
