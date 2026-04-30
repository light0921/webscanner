"""弱口令检测POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH


class WeakPassPOC(BasePOC):
    tags = ["auth", "weak_pass"]
    name = "弱口令/默认凭证"
    severity = SEVERITY_HIGH
    category = "认证漏洞"

    async def check(self):
        login_paths = ["login", "admin/login", "user/login", "signin", "auth/login"]
        common_creds = [
            ("admin", "admin"),
            ("admin", "123456"),
            ("admin", "password"),
            ("admin", "12345678"),
            ("root", "root"),
            ("root", "123456"),
            ("administrator", "administrator"),
            ("test", "test"),
            ("guest", "guest"),
        ]

        for path in login_paths:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if not resp or resp["status"] not in (200, 401, 403):
                continue

            for username, password in common_creds:
                login_resp = await self.http.post(
                    url,
                    data={"username": username, "password": password,
                          "user": username, "pwd": password,
                          "account": username, "pass": password},
                    headers={"Content-Type": "application/x-www-form-urlencoded"}
                )
                if not login_resp:
                    continue
                # 简单判断：重定向到admin/dashboard或包含welcome等
                location = login_resp["headers"].get("Location", "")
                text = login_resp["text"].lower()
                if login_resp["status"] in (301, 302, 307) and ("admin" in location or "dashboard" in location or "home" in location):
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name=self.name, severity=self.severity,
                        target=url,
                        detail=f"登录接口使用弱口令: {username}/{password}",
                        evidence=f"POST 登录后跳转到: {location}",
                        solution="强制使用强密码策略，启用多因素认证，限制登录失败次数"
                    ))
                    return True
                if "welcome" in text or "dashboard" in text or "logout" in text or "管理员" in text:
                    if login_resp["status"] == 200:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name=self.name, severity=self.severity,
                            target=url,
                            detail=f"登录接口可能存在弱口令: {username}/{password}",
                            evidence="响应内容包含登录成功特征",
                            solution="强制使用强密码策略，启用多因素认证"
                        ))
                        return True
        return None