"""
Host Header 注入/缓存投毒检测 POC
检测目标是否信任 Host 头，可能导致缓存投毒、密码重置中毒等
"""
from modules.poc.base import BasePOC, ScanResult


class HostHeaderInjectionPOC(BasePOC):
    tags = ["host_header"]
    """Host Header 注入/缓存投毒检测"""

    name = "Host头注入"
    severity = "中危"
    description = "检测目标是否不当信任 Host 头，可能导致缓存投毒、密码重置中毒等"

    # 恶意 Host 值
    MALICIOUS_HOSTS = [
        "attacker.com",
        "evil.com",
        "malicious-site.com",
        "localhost.evil.com",
        "127.0.0.1.evil.com",
        # 换行注入 (Host 头 CRLF)
        "evil.com\r\nX-Forwarded-For: 127.0.0.1",
        "evil.com\r\nSet-Cookie: injected=cookie",
        "evil.com\nX-Injected: header",
        # 重复 Host 头
        "first.com, second.com",
    ]

    # 检查响应中是否反射了恶意 Host
    async def check(self):
        """检测 Host 头注入问题"""
        found_any = False

        # 先获取正常响应作为基线
        baseline_resp = await self.http.get(self.target.url)
        baseline_text = baseline_resp.get("text", "") if baseline_resp else ""

        for malicious_host in self.MALICIOUS_HOSTS:
            headers = {"Host": malicious_host}
            resp = await self.http.get(self.target.url, headers=headers)
            if not resp:
                continue

            text = resp.get("text", "")
            resp_headers = resp.get("headers", {})
            # 清理恶意Host中的换行，用于内容匹配
            clean_host = malicious_host.split("\r")[0].split("\n")[0]

            # 检查1: 响应内容中是否包含恶意 Host（严格模式）
            # 必须同时满足：a) 响应包含恶意Host b) 基线响应不包含（排除静态页面碰巧包含）
            # c) 出现在URL/链接/表单action等可控位置，而非普通文本
            if clean_host in text and clean_host not in baseline_text:
                # 进一步验证：检查是否出现在 URL、链接、表单 action 等关键位置
                import re
                # 匹配 href/src/action 中包含恶意 Host 的链接
                link_pattern = re.compile(
                    r'(href|src|action)\s*=\s*["\'][^"\']*' + re.escape(clean_host) + r'[^"\']*["\']',
                    re.IGNORECASE
                )
                # 匹配 JS 中的 location/redirect 包含恶意 Host
                js_pattern = re.compile(
                    r'(location|redirect|url)\s*[=:]\s*["\'][^"\']*' + re.escape(clean_host) + r'[^"\']*["\']',
                    re.IGNORECASE
                )
                if link_pattern.search(text) or js_pattern.search(text):
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name=self.name, severity=self.severity,
                        target=self.target.url,
                        detail=f"Host 头值被反射到页面链接/重定向中（可能被利用）",
                        evidence=f"恶意 Host: {clean_host}\n"
                                 f"响应中存在包含该 Host 的链接或重定向",
                        solution="不要信任 Host 头生成绝对 URL；"
                                 "使用服务器配置中的 ServerName 或绝对 URL；"
                                 "对 Host 头实施白名单校验"
                    ))
                    found_any = True

            # 检查2: 响应头中是否包含恶意 Host (重定向、Cookie 等) - 保持原有逻辑
            location = resp_headers.get("location", "")
            if malicious_host in location:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="高危",
                    target=self.target.url,
                    detail="Host 头值被注入到重定向 URL 中 (可能导致缓存投毒)",
                    evidence=f"恶意 Host: {malicious_host}\n"
                             f"Location: {location}",
                    solution="对 Host 头实施白名单校验；"
                             "使用相对路径进行重定向；"
                             "配置 Web 服务器忽略非法的 Host 头"
                ))
                found_any = True

            # 检查3: Cookie Domain 被 Host 头影响 - 保持原有逻辑
            set_cookie = resp_headers.get("set-cookie", "")
            if malicious_host in set_cookie:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="中危",
                    target=self.target.url,
                    detail="Host 头值影响了 Set-Cookie 的 Domain 属性",
                    evidence=f"恶意 Host: {malicious_host}\n"
                             f"Set-Cookie: {set_cookie}",
                    solution="不要根据 Host 头动态设置 Cookie Domain；"
                             "明确指定 Cookie Domain"
                ))
                found_any = True

            # 检查4: CRLF 注入通过 Host 头 - 保持原有逻辑
            if "\r" in malicious_host or "\n" in malicious_host:
                raw_headers = str(resp_headers)
                if "X-Forwarded-For" in raw_headers or "X-Injected" in raw_headers:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="Host头CRLF注入",
                        severity="高危",
                        target=self.target.url,
                        detail="Host 头存在 CRLF 注入，可注入任意响应头",
                        evidence=f"恶意 Host: {malicious_host}\n"
                                 f"注入的头部出现在响应中",
                        solution="过滤 Host 头中的 CRLF 字符；"
                                 "对 Host 头实施严格格式校验"
                    ))
                    found_any = True

        return found_any if found_any else None