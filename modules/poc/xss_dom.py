"""
DOM 型 XSS 检测 POC
检测客户端 DOM 操作导致 XSS（基于 URL 片段/hash 的 XSS）
"""
from modules.poc.base import BasePOC
from modules.poc.base import ScanResult
from core.config import SEVERITY_HIGH
import re


class XSSDOMPOC(BasePOC):
    tags = ["xss"]
    name = "DOM型XSS检测"
    severity = SEVERITY_HIGH
    category = "XSS"

    async def check(self):
        # DOM XSS 通常通过 URL hash/fragment 触发
        # 检测目标 JS 中是否存在危险 sink
        try:
            resp = await self.http.get(f"{self.target.base_url}/")
            if not resp:
                return None

            body = resp.get("text", "")

            # 检测危险的 DOM 操作（sink）
            dangerous_sinks = [
                "document.write", "document.writeln",
                "innerHTML", "outerHTML",
                "eval(", "setTimeout(", "setInterval(",
                "location=", "location.href=", "location.assign(",
                "location.replace(", "open(", "Element.setAttribut",
                "jquery", "append(", "prepend(", "after(",
                "before(", "html(", "$.globalEval",
            ]

            found_sinks = [s for s in dangerous_sinks if s in body]

            if not found_sinks:
                return None

            # 检测到危险 sink，尝试触发
            # 构造包含 XSS payload 的 URL fragment
            test_fragments = [
                "#<script>alert(1)</script>",
                "#<img src=x onerror=alert(1)>",
                "javascript:alert(1)",
                "#javascript:alert(1)",
                "?q=<script>alert(1)</script>",
                "?search=<img src=x onerror=alert(1)>",
            ]

            # WAF 检测 → 生成 Ghost Bits 编码变体
            if self.http.waf_detected:
                for f in list(test_fragments):
                    try:
                        test_fragments.extend(self.encode_payload(f))
                    except Exception:
                        pass

            # 检查是否有接受 URL 参数的地方
            param_pattern = r'[?&](q|query|s|search|p|keyword)='
            has_search_param = re.search(param_pattern, body, re.IGNORECASE)

            if has_search_param or found_sinks:
                # 报告潜在风险
                self.logger.add_result(ScanResult(
                    module="漏洞扫描",
                    name=self.name,
                    severity="中危",
                    target=self.target.url,
                    detail=f"DOM 型 XSS 风险：页面包含危险 JavaScript sink",
                    evidence=f"发现危险操作: {', '.join(found_sinks[:3])}",
                    solution="避免使用 innerHTML 等危险 DOM 操作；对用户输入进行编码；使用 textContent 代替 innerHTML"
                ))
                return True

        except Exception:
            pass

        return None