"""身份认证绕过 POC - JWT none算法 + 默认凭证 + 暴力破解"""

import re
import base64
import json
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_CRITICAL


# 常见后台默认凭证
DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "123456"),
    ("admin", "password"),
    ("admin", "12345"),
    ("admin", "admin123"),
    ("admin", "admin@123"),
    ("root", "root"),
    ("root", "123456"),
    ("administrator", "administrator"),
    ("administrator", "123456"),
    ("test", "test"),
    ("guest", "guest"),
    ("user", "user"),
    ("user", "123456"),
]


class AuthBypassPOC(BasePOC):
    tags = ["auth", "auth_bypass"]
    name = "身份认证绕过"
    severity = SEVERITY_CRITICAL
    category = "认证授权漏洞"

    async def check(self):
        # 1. JWT none 算法检测
        await self._check_jwt_none()

        # 2. 默认凭证检测
        await self._check_default_credentials()

    async def _check_jwt_none(self):
        """检测 JWT 是否使用 none 算法"""
        jwt_indicators = ["jwt", "token", "access_token", "id_token"]
        login_paths = [
            "/api/login", "/api/auth", "/auth/login", "/login",
            "/api/user/login", "/api/v1/auth", "/oauth/token",
            "/api/auth/login", "/user/login",
        ]

        for path in login_paths:
            url = self._build_url(path)
            resp = await self.http.post(url, json={"username": "admin", "password": "admin"})
            if not resp:
                resp = await self.http.post(
                    url,
                    data={"username": "admin", "password": "admin"}
                )
            if not resp:
                continue

            # 检查响应中是否包含 JWT token
            text = resp.get("text", "")
            headers = resp.get("headers", {})

            for key, val in headers.items():
                if any(ind in key.lower() for ind in jwt_indicators):
                    jwt = val if isinstance(val, str) else str(val)
                    if len(jwt.split(".")) == 3:
                        # 尝试解码 JWT header
                        try:
                            header_b64 = jwt.split(".")[0]
                            # 补齐 base64 padding
                            padded = header_b64 + "=" * (4 - len(header_b64) % 4)
                            decoded = base64.urlsafe_b64decode(padded).decode()
                            header_data = json.loads(decoded)
                            alg = header_data.get("alg", "")
                            if alg.lower() == "none":
                                self.logger.add_result(ScanResult(
                                    module="漏洞扫描", name="JWT none算法", severity=SEVERITY_CRITICAL,
                                    target=url,
                                    detail=f"JWT Token 使用 'none' 算法，可伪造任意用户身份",
                                    evidence=f"JWT Header: {decoded}",
                                    solution="后端必须验证 JWT 算法为 HS256/RS256，禁止使用 none"
                                ))
                                return True
                        except Exception:
                            pass
            return None

    async def _check_default_credentials(self):
        """检测常见后台默认凭证"""
        login_paths = [
            "/admin/login.php", "/admin/", "/admin/login",
            "/login", "/login.php", "/login.html",
            "/system/login", "/console", "/manager/login",
            "/wp-login.php", "/admin/index.php",
            "/api/login", "/auth/login",
        ]

        for path in login_paths:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if not resp or resp["status"] not in (200, 302, 401, 403):
                continue

            # 确认是登录页
            text = resp.get("text", "")
            if not any(kw in text.lower() for kw in ["password", "login", "username", "user", "账号"]):
                continue

            # 尝试默认凭证
            for username, password in DEFAULT_CREDENTIALS:
                # POST 方式
                resp = await self.http.post(
                    url,
                    data={"username": username, "password": password, "submit": "登录"},
                    allow_redirects=True,
                )
                if not resp:
                    continue
                text2 = resp.get("text", "")

                # 登录成功的特征：重定向到管理页 or 不再是登录页
                if resp["status"] in (200, 302):
                    success = False
                    if resp["history"] and any("/admin" in h or "/manage" in h or "/dashboard" in h for h in resp["history"]):
                        success = True
                    if resp["status"] == 200 and "password" not in text2.lower()[:500] and "login" not in text2.lower()[:200]:
                        success = True
                    if success:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="默认凭证", severity=SEVERITY_CRITICAL,
                            target=url,
                            detail=f"使用默认凭证 [{username}/{password}] 成功登录",
                            evidence=f"POST {url} → HTTP {resp['status']}",
                            solution="立即修改所有默认口令，采用强密码策略"
                        ))
                        return True
        return None