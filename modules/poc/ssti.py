"""服务器端模板注入(SSTI)检测POC"""

import urllib.parse

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class SSTIPOC(BasePOC):
    tags = ["rce", "ssti"]
    name = "服务器端模板注入(SSTI)"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    # 使用独特的大数运算，结果几乎不可能正常出现在网页中
    UNIQUE_EXPR = "{{999988*999988}}"
    UNIQUE_RESULT = str(999988 * 999988)  # "999976000144"

    # 常见触发SSTI的参数名
    PARAMS = [
        "name", "template", "render", "tpl", "page", "view",
        "content", "file", "view", "fragment", "id", "layout",
        "module", "print", "preview", "format",
    ]

    async def check(self):
        """
        SSTI检测逻辑：
        1. 对每个参数，先发送正常值获取基线响应
        2. 再发送独特表达式 {{999988*999988}}，得到唯一结果 "999976000144"
        3. 该结果几乎不可能自然出现在正常网页中
        4. 多重验证都通过才报漏洞（内容类型变化、响应长度异常、状态码不同）
        """
        # WAF 检测 → 生成 Ghost Bits 编码变体
        expressions = [self.UNIQUE_EXPR]
        if self.http.waf_detected:
            try:
                expressions.extend(self.encode_payload(self.UNIQUE_EXPR))
            except Exception:
                pass

        for param in self.PARAMS:
            # 对该参数发送正常值，获取基线
            baseline_url = f"{self.target.url}?{param}={urllib.parse.quote('normal_value_xyz')}"
            baseline_resp = await self.http.get(baseline_url)
            baseline_text = baseline_resp.get("text", "") if baseline_resp else ""
            baseline_ct = baseline_resp.get("headers", {}).get("content-type", "") if baseline_resp else ""
            baseline_status = baseline_resp.get("status", 200) if baseline_resp else 200

            for expr in expressions:
                # 发送表达式（可能经过 Ghost Bits 编码）
                encoded = urllib.parse.quote(expr)
                test_url = f"{self.target.url}?{param}={encoded}"
                resp = await self.http.get(test_url)
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)
                ct = resp.get("headers", {}).get("content-type", "")

                # 响应与基线高度相似 → 未触发SSTI
                if status == baseline_status and len(text) > 0 and text == baseline_text:
                    continue

                # 严格检测：独特结果必须出现在响应中，且在基线中不存在
                if self.UNIQUE_RESULT in text and self.UNIQUE_RESULT not in baseline_text:
                    # 额外验证1：内容类型异常（如从 text/html 变为 text/plain 或其他）
                    ct_changed = ct != baseline_ct and baseline_ct != ""
                    # 额外验证2：响应长度明显不同（超过基线10%或50字节）
                    len_diff = abs(len(text) - len(baseline_text))
                    len_abnormal = len_diff > max(len(baseline_text) * 0.1, 50)
                    # 额外验证3：状态码不同
                    status_diff = status != baseline_status

                    # 至少满足一个额外验证条件，且独特结果长度>=10（极难误碰）
                    if (ct_changed or len_abnormal or status_diff):
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name=self.name, severity=self.severity,
                            target=test_url,
                            detail=f"参数 {param} 存在SSTI，服务器对模板语法进行了计算（唯一表达式验证）",
                            evidence=f"Payload: {expr}\n"
                                     f"响应包含唯一计算结果: {self.UNIQUE_RESULT}\n"
                                     f"基线长度: {len(baseline_text)}, 响应长度: {len(text)}, 差异: {len_diff}\n"
                                     f"基线Content-Type: {baseline_ct}, 响应Content-Type: {ct}",
                            solution="用户输入绝对不能拼接到模板引擎，严格使用白名单渲染；升级模板框架到最新版本",
                            request_raw=resp.get("request_raw", ""),
                            response_raw=resp.get("response_raw", ""),
                        ))
                        return True

        return None