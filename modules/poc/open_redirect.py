"""开放重定向检测POC"""

import urllib.parse
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_MEDIUM


class OpenRedirectPOC(BasePOC):
    tags = ["open_redirect"]
    name = "开放重定向"
    severity = SEVERITY_MEDIUM
    category = "Web安全漏洞"

    # 常见触发重定向的参数名
    PARAMS = [
        "url", "redirect", "return", "returnTo", "next", "continue",
        "dest", "destination", "redir", "to", "out", "view", "go",
        "target", "rurl", "forward", "callback", "back", "src", "ref",
    ]

    PAYLOADS = [
        "https://google.com",
        "https://www.google.com",
        "http://evil.com",
    ]

    # 外部域名白名单（不算重定向），支持后缀匹配
    SAFE_DOMAINS = {
        "baidu.com", "google.com", "qq.com", "sina.com", "163.com",
        "alibaba.com", "taobao.com", "jd.com", "bilibili.com",
        "weibo.com", "sohu.com", "ifeng.com", "youku.com",
        "iqiyi.com", "douyin.com", "toutiao.com",
    }

    def _is_safe_domain(self, host: str) -> bool:
        """检查host是否在白名单内（支持后缀匹配）"""
        host = host.lower()
        for safe in self.SAFE_DOMAINS:
            if host == safe or host.endswith("." + safe):
                return True
        return False

    def _get_host(self, url: str) -> str:
        """从URL中提取host（小写）"""
        try:
            p = urllib.parse.urlparse(url)
            return p.hostname.lower() if p.hostname else ""
        except Exception:
            return ""

    async def check(self):
        target_host = self._get_host(self.target.url)

        for param in self.get_params(self.PARAMS):
            for payload in self.PAYLOADS:
                test_url = f"{self.target.url}?{param}={urllib.parse.quote(payload)}"
                resp = await self.http.get(test_url, allow_redirects=False)
                if not resp:
                    continue

                headers = resp.get("headers", {})
                location = headers.get("Location", "") or headers.get("location", "")

                if not location:
                    continue

                loc_host = self._get_host(location)

                # 排除空host或内部重定向
                if not loc_host:
                    continue
                if loc_host == target_host:
                    # 同站重定向，不算开放重定向
                    continue

                # host不同 → 可能是外部开放重定向
                # 但需排除常见第三方CDN/资源引用
                if not self._is_safe_domain(loc_host):
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name=self.name, severity=self.severity,
                        target=test_url,
                        detail=f"参数 {param} 存在开放重定向漏洞，重定向到外部域名: {loc_host}",
                        evidence=f"Payload: {payload}\nLocation: {location}",
                        solution="严格校验重定向目标，使用白名单；禁止用户传入完整URL"
                    ))
                    return True

        return None