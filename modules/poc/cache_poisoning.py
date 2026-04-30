"""
Web 缓存投毒 (Cache Poisoning) 检测 POC
检测目标是否易受缓存投毒攻击：未keyed头、缓存键处理不当等
"""
from modules.poc.base import BasePOC, ScanResult


class CachePoisoningPOC(BasePOC):
    tags = ["cache_poisoning"]
    """Web 缓存投毒检测"""

    name = "缓存投毒"
    severity = "中危"
    description = "检测目标是否易受 Web 缓存投毒攻击"

    # 可能导致缓存投毒的未 keyed 头
    UNKEYED_HEADERS = [
        "X-Forwarded-Host",
        "X-Forwarded-Scheme",
        "X-Forwarded-Proto",
        "X-Host",
        "X-Forwarded-Server",
        "X-HTTP-Host-Override",
        "X-Original-URL",
        "X-Rewrite-URL",
        "X-Custom-Header",
    ]

    async def check(self):
        """检测缓存投毒漏洞"""
        found_any = False

        # 获取基线响应
        base_resp = await self.http.get(self.target.url)
        if not base_resp:
            return None
        base_text = base_resp.get("text", "")

        # 检测1: X-Forwarded-Host 投毒
        test_host = "attacker-controlled.com"
        headers = {"X-Forwarded-Host": test_host}
        resp = await self.http.get(self.target.url, headers=headers)
        if resp:
            text = resp.get("text", "")
            resp_headers = resp.get("headers", {})

            # 检查响应中是否包含恶意 Host
            if test_host in text:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=self.severity,
                    target=self.target.url,
                    detail="X-Forwarded-Host 头可投毒缓存 (响应内容被污染)",
                    evidence=f"X-Forwarded-Host: {test_host}\n"
                             f"响应包含恶意 Host 值",
                    solution="将 X-Forwarded-Host 加入缓存键 (Cache Key)；"
                             "或完全忽略该头；配置 CDN/代理正确验证 Host"
                ))
                found_any = True

            # 检查重定向是否被污染
            location = resp_headers.get("location", "")
            if test_host in location:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="高危",
                    target=self.target.url,
                    detail="X-Forwarded-Host 头可投毒重定向 (缓存重定向攻击)",
                    evidence=f"X-Forwarded-Host: {test_host}\n"
                             f"Location: {location}",
                    solution="不要使用 X-Forwarded-Host 生成重定向 URL；"
                             "对重定向目标实施白名单校验"
                ))
                found_any = True

        # 检测2: X-Forwarded-Scheme/Proto 投毒 (HTTPS 降级)
        for header_name in ["X-Forwarded-Scheme", "X-Forwarded-Proto"]:
            headers = {header_name: "http"}  # 尝试降级到 HTTP
            resp = await self.http.get(self.target.url, headers=headers)
            if resp:
                text = resp.get("text", "")
                # 检查是否生成了 HTTP 链接
                if 'href="http://' in text or "href='http://" in text:
                    if 'href="https://' in base_text or "https" in self.target.url:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="缓存投毒(HTTPS降级)",
                            severity="中危",
                            target=self.target.url,
                            detail=f"{header_name} 头可投毒导致 HTTPS 降级",
                            evidence=f"{header_name}: http\n"
                                     f"响应包含 HTTP 链接",
                            solution="不要根据 X-Forwarded-Scheme 生成绝对 URL；"
                                     "使用配置中的强制 HTTPS 设置"
                        ))
                        found_any = True

        # 检测3: X-Original-URL / X-Rewrite-URL 绕过 (路径混淆)
        for header_name in ["X-Original-URL", "X-Rewrite-URL"]:
            # 尝试访问被限制的路径
            test_url = self.target.url.rstrip("/") + "/admin"
            headers = {header_name: "/anything"}
            resp = await self.http.get(test_url, headers=headers)
            if resp and resp.get("status", 0) == 200:
                text = resp.get("text", "")
                # 如果返回了不是 /admin 的内容
                if "/admin" not in text[:500] and "login" not in text.lower()[:500]:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="缓存投毒(路径混淆)",
                        severity="高危",
                        target=test_url,
                        detail=f"{header_name} 头可导致路径混淆和访问控制绕过",
                        evidence=f"{header_name}: /anything\n"
                                 f"返回了非预期内容",
                        solution="在缓存键中包含原始请求路径；"
                                 "不要信任 X-Original-URL 等重写头"
                    ))
                    found_any = True

        # 检测4: 未 keyed 的查询参数 (UTF-8  normalization)
        # 某些缓存将 %41 和 A 视为不同键，但源站视为相同
        test_url1 = f"{self.target.url}?%41=test"
        test_url2 = f"{self.target.url}?A=test"
        resp1 = await self.http.get(test_url1)
        resp2 = await self.http.get(test_url2)
        if resp1 and resp2:
            # 如果响应不同，可能存在缓存键差异
            if resp1.get("text", "") != resp2.get("text", ""):
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="缓存键处理差异",
                    severity="信息",
                    target=self.target.url,
                    detail="URL 编码处理可能导致缓存键差异",
                    evidence="%41 和 A 产生了不同响应",
                    solution="确保缓存和源站对 URL 的处理一致；"
                             "规范化所有入站 URL"
                ))

        # 检测5: Vary 头处理
        resp = await self.http.get(self.target.url)
        if resp:
            vary = resp.get("headers", {}).get("vary", "")
            if not vary or vary == "*":
                # 缺少 Vary 头可能导致缓存混淆
                pass  # 信息性

        return found_any if found_any else None