"""
Web 缓存欺骗 (Web Cache Deception) 检测 POC
检测目标是否易受缓存欺骗攻击：敏感页面被缓存并服务于其他用户
"""
from modules.poc.base import BasePOC, ScanResult


class WebCacheDeceptionPOC(BasePOC):
    tags = ["web_cache_deception"]
    """Web 缓存欺骗检测"""

    name = "Web缓存欺骗"
    severity = "中危"
    description = "检测目标是否易受 Web 缓存欺骗攻击"

    # 敏感页面（不应被缓存）
    SENSITIVE_PAGES = [
        "/profile",
        "/account",
        "/account/",
        "/my-account",
        "/dashboard",
        "/dashboard/",
        "/settings",
        "/settings/",
        "/admin",
        "/admin/",
        "/user",
        "/user/profile",
        "/user/settings",
        "/api/user",
        "/api/profile",
        "/orders",
        "/orders/",
        "/ billing",
        "/ billing/",
    ]

    # 缓存欺骗路径变种
    CACHE_DECEPTION_SUFFIXES = [
        ".css",
        ".js",
        ".jpg",
        ".png",
        ".gif",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".svg",
        ".html",
        ".htm",
        ".txt",
        ".xml",
        ".json",
    ]

    async def check(self):
        """检测 Web 缓存欺骗"""
        found_any = False

        for page in self.SENSITIVE_PAGES[:5]:  # 限制数量
            base_url = self.target.url.rstrip("/") + page

            # 获取原始页面
            base_resp = await self.http.get(base_url)
            if not base_resp or base_resp.get("status", 0) not in [200, 301, 302]:
                continue

            base_text = base_resp.get("text", "")
            base_headers = base_resp.get("headers", {})

            # 检查原始页面是否被缓存
            cache_control = base_headers.get("cache-control", "")
            expires = base_headers.get("expires", "")
            pragm = base_headers.get("pragma", "")

            is_cacheable = False
            if cache_control:
                if "max-age=" in cache_control.lower() and "no-store" not in cache_control.lower():
                    is_cacheable = True
                if "public" in cache_control.lower() and "no-store" not in cache_control.lower():
                    is_cacheable = True
            if expires and expires != "0":
                is_cacheable = True

            if is_cacheable and len(base_text) > 100:
                # 敏感页面被缓存，高危
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="高危",
                    target=base_url,
                    detail=f"敏感页面 {page} 可能被缓存 (Cache-Control: {cache_control})",
                    evidence=f"页面: {page}\n"
                             f"Cache-Control: {cache_control}\n"
                             f"Expires: {expires}",
                    solution="为所有敏感/个人页面设置 Cache-Control: no-store, no-cache；"
                             "或使用 Cache-Control: private"
                ))
                found_any = True

            # 测试缓存欺骗：在敏感页面后加静态文件后缀
            for suffix in self.CACHE_DECEPTION_SUFFIXES[:5]:
                test_url = base_url + suffix
                resp = await self.http.get(test_url)
                if not resp:
                    continue

                test_text = resp.get("text", "")
                test_status = resp.get("status", 0)
                test_headers = resp.get("headers", {})

                # 如果响应与原始页面相似，且被缓存了
                if test_status == 200 and len(test_text) > 0:
                    # 简单相似度检查
                    if len(base_text) > 0 and len(test_text) > 0:
                        # 检查是否有大量相同内容
                        common_ratio = self._similarity_ratio(base_text[:500], test_text[:500])
                        if common_ratio > 0.5:
                            test_cache = test_headers.get("cache-control", "")
                            if "max-age=" in test_cache and "no-store" not in test_cache:
                                self.logger.add_result(ScanResult(
                                    module="漏洞扫描", name=self.name, severity="高危",
                                    target=test_url,
                                    detail=f"敏感页面可通过添加后缀被缓存 (缓存欺骗)",
                                    evidence=f"原始页面: {page}\n"
                                             f"欺骗 URL: {test_url}\n"
                                             f"内容相似度: {common_ratio:.0%}\n"
                                             f"Cache-Control: {test_cache}",
                                    solution="配置 Web 服务器根据文件扩展名设置正确的 Cache-Control；"
                                             "禁止缓存动态页面内容；"
                                             "使用 Vary: Cookie 等头防止缓存欺骗"
                                ))
                                found_any = True
                                break

        return found_any if found_any else None

    def _similarity_ratio(self, s1, s2):
        """计算两个字符串的相似度"""
        if not s1 or not s2:
            return 0
        # 简单实现：相同字符数 / 总字符数
        s1_set = set(s1)
        s2_set = set(s2)
        common = s1_set & s2_set
        return len(common) / max(len(s1_set | s2_set), 1)