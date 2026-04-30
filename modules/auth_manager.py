"""认证管理器 —— 自动登录、Session 维护、心跳检测"""

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Any, List, Callable
from urllib.parse import urljoin


@dataclass
class AuthConfig:
    """认证配置"""
    login_url: str
    method: str = "POST"                    # POST / GET / PUT
    data: Optional[Dict[str, Any]] = None   # 表单数据 / JSON 数据
    headers: Dict[str, str] = field(default_factory=dict)
    auth_type: str = "form"                 # form / json / basic / digest / bearer / cookie
    username: str = ""
    password: str = ""
    token: str = ""                         # Bearer token

    # 登录成功判定
    success_indicator: Dict[str, Any] = field(default_factory=dict)
    # 如: {"status": 200, "body_contains": "welcome", "header_contains": {"set-cookie": "session"}}

    # 登出判定（用于检测 session 失效）
    logout_indicator: Dict[str, Any] = field(default_factory=dict)
    # 如: {"status": 302, "location_contains": "/login", "body_contains": "请登录"}

    # Session 维护
    session_check_url: str = ""             # 用于检测 session 是否有效的 URL
    session_check_interval: int = 300       # 心跳检测间隔（秒），默认5分钟
    auto_relogin: bool = True               # session 失效时自动重新登录


class AuthManager:
    """
    认证管理器

    职责：
    1. 执行登录（多种认证方式）
    2. 维护 Session 有效性（心跳检测）
    3. Session 失效时自动重新登录
    4. 向 AsyncHTTP 提供认证 headers / cookies
    """

    def __init__(self, http, logger, config: AuthConfig):
        self.http = http          # AsyncHTTP 实例（登录完成后注入 cookies/headers）
        self.logger = logger
        self.config = config
        self._is_logged_in = False
        self._login_lock = asyncio.Lock()
        self._last_login_time = 0.0
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._running = False

    # ========== 公共 API ==========

    async def start(self):
        """启动认证管理：执行登录 + 启动心跳"""
        success = await self.login()
        if success and self.config.session_check_url:
            self._running = True
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    async def stop(self):
        """停止心跳任务"""
        self._running = False
        if self._heartbeat_task:
            self._heartbeat_task.cancel()
            try:
                await self._heartbeat_task
            except asyncio.CancelledError:
                pass

    async def login(self) -> bool:
        """执行登录，返回是否成功"""
        async with self._login_lock:
            return await self._do_login()

    async def ensure_session(self) -> bool:
        """
        确保当前 session 有效。
        如果未登录或已失效，尝试重新登录。
        返回 session 是否有效。
        """
        if self._is_logged_in:
            # 快速检查（如果配置了 check_url）
            if self.config.session_check_url:
                valid = await self._check_session()
                if valid:
                    return True
                # session 失效，尝试重新登录
                if self.config.auto_relogin:
                    self.logger.log("[Auth] Session 已失效，尝试重新登录...")
                    return await self.login()
                return False
            # 没有配置 check_url，假设 session 有效（依赖心跳）
            return True

        # 未登录，尝试登录
        return await self.login()

    def apply_auth_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """
        将认证信息应用到请求 headers 中。
        在 AsyncHTTP.request() 中调用。
        """
        h = dict(headers)
        if self.config.auth_type == "bearer" and self.config.token:
            h["Authorization"] = f"Bearer {self.config.token}"
        elif self.config.auth_type == "basic" and self.config.username:
            import base64
            creds = base64.b64encode(f"{self.config.username}:{self.config.password}".encode()).decode()
            h["Authorization"] = f"Basic {creds}"
        elif self.config.auth_type == "digest":
            # Digest 认证需要请求-响应握手，这里只标记，实际由 AsyncHTTP 处理
            # 简化：Digest 认证暂不支持自动握手，建议使用 basic/bearer
            pass
        # 合并自定义 headers
        for k, v in self.config.headers.items():
            h[k] = v
        return h

    @property
    def is_logged_in(self) -> bool:
        return self._is_logged_in

    # ========== 内部实现 ==========

    async def _do_login(self) -> bool:
        """实际执行登录逻辑"""
        cfg = self.config
        self.logger.log(f"[Auth] 正在登录: {cfg.login_url} (方式: {cfg.auth_type})")

        try:
            if cfg.auth_type in ("form", "json"):
                success = await self._login_form_or_json()
            elif cfg.auth_type == "basic":
                success = await self._login_basic()
            elif cfg.auth_type == "bearer":
                success = await self._login_bearer()
            elif cfg.auth_type == "cookie":
                # Cookie 认证：不需要登录请求，只需设置 cookie
                success = True
            else:
                self.logger.log(f"[Auth] 不支持的认证类型: {cfg.auth_type}")
                return False

            if success:
                self._is_logged_in = True
                self._last_login_time = time.time()
                self.logger.log("[Auth] 登录成功")
            else:
                self._is_logged_in = False
                self.logger.log("[Auth] 登录失败")

            return success

        except Exception as e:
            self.logger.log(f"[Auth] 登录异常: {e}")
            self._is_logged_in = False
            return False

    async def _login_form_or_json(self) -> bool:
        """表单登录或 JSON API 登录"""
        cfg = self.config
        data = cfg.data or {}

        # 如果有 username/password 但 data 中没有，自动填入
        if cfg.username and "username" not in data and "user" not in data:
            # 尝试常见字段名
            for key in ["username", "user", "email", "login", "name", "id"]:
                data[key] = cfg.username
                break
        if cfg.password and "password" not in data and "pass" not in data:
            for key in ["password", "pass", "pwd", "passwd"]:
                data[key] = cfg.password
                break

        headers = dict(cfg.headers)
        if cfg.auth_type == "json":
            headers.setdefault("Content-Type", "application/json")
            resp = await self.http.post(cfg.login_url, json=data, headers=headers)
        else:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            resp = await self.http.post(cfg.login_url, data=data, headers=headers)

        if not resp:
            return False

        return self._check_success(resp)

    async def _login_basic(self) -> bool:
        """Basic 认证 —— 直接访问一个受保护的页面验证"""
        cfg = self.config
        if not cfg.session_check_url:
            # 没有 check_url，默认认为 Basic 认证已经通过 headers 传递
            return True

        headers = {"Authorization": f"Basic {self._encode_basic(cfg.username, cfg.password)}"}
        resp = await self.http.get(cfg.session_check_url, headers=headers)
        if not resp:
            return False
        return self._check_success(resp)

    async def _login_bearer(self) -> bool:
        """Bearer Token 认证 —— 直接验证 token 是否有效"""
        cfg = self.config
        if not cfg.session_check_url:
            return bool(cfg.token)

        headers = {"Authorization": f"Bearer {cfg.token}"}
        resp = await self.http.get(cfg.session_check_url, headers=headers)
        if not resp:
            return False
        return self._check_success(resp)

    def _check_success(self, resp: Dict[str, Any]) -> bool:
        """根据 success_indicator 检查登录/请求是否成功"""
        ind = self.config.success_indicator
        if not ind:
            # 没有配置 indicator，默认 2xx 算成功
            return 200 <= resp.get("status", 0) < 300

        # 检查状态码
        if "status" in ind:
            if resp.get("status") != ind["status"]:
                return False

        # 检查响应体包含内容
        text = resp.get("text", "")
        if "body_contains" in ind:
            contents = ind["body_contains"]
            if isinstance(contents, str):
                contents = [contents]
            for c in contents:
                if c.lower() not in text.lower():
                    return False

        # 检查响应头
        if "header_contains" in ind:
            resp_headers = resp.get("headers", {})
            for h_name, h_val in ind["header_contains"].items():
                h_name_lower = h_name.lower()
                if h_name_lower not in {k.lower(): v for k, v in resp_headers.items()}:
                    return False
                actual = resp_headers.get(h_name_lower, resp_headers.get(h_name, ""))
                if h_val.lower() not in actual.lower():
                    return False

        # 检查响应体不包含内容（排除某些错误页面）
        if "body_not_contains" in ind:
            contents = ind["body_not_contains"]
            if isinstance(contents, str):
                contents = [contents]
            for c in contents:
                if c.lower() in text.lower():
                    return False

        return True

    async def _check_session(self) -> bool:
        """检测当前 session 是否仍然有效"""
        cfg = self.config
        if not cfg.session_check_url:
            return self._is_logged_in

        try:
            resp = await self.http.get(cfg.session_check_url)
            if not resp:
                return False

            # 如果配置了 logout_indicator，先检查是否匹配登出特征
            if cfg.logout_indicator:
                if self._check_logout(resp):
                    return False

            # 检查是否仍然满足 success_indicator
            return self._check_success(resp)
        except Exception:
            return False

    def _check_logout(self, resp: Dict[str, Any]) -> bool:
        """检查响应是否匹配登出特征"""
        ind = self.config.logout_indicator
        if not ind:
            return False

        text = resp.get("text", "")

        if "status" in ind:
            if resp.get("status") != ind["status"]:
                return False

        if "body_contains" in ind:
            contents = ind["body_contains"]
            if isinstance(contents, str):
                contents = [contents]
            for c in contents:
                if c.lower() not in text.lower():
                    return False

        if "location_contains" in ind:
            location = resp.get("headers", {}).get("location", "")
            if ind["location_contains"].lower() not in location.lower():
                return False

        return True

    async def _heartbeat_loop(self):
        """后台心跳检测：定期检查 session 是否有效"""
        while self._running:
            try:
                await asyncio.sleep(self.config.session_check_interval)
                if not self._running:
                    break

                valid = await self._check_session()
                if not valid:
                    self.logger.log("[Auth] Session 心跳检测：已失效")
                    if self.config.auto_relogin:
                        await self.login()
                    else:
                        self._is_logged_in = False
                else:
                    self.logger.log("[Auth] Session 心跳检测：正常")
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    @staticmethod
    def _encode_basic(username: str, password: str) -> str:
        import base64
        return base64.b64encode(f"{username}:{password}".encode()).decode()

    # ========== 配置工厂方法 ==========

    @classmethod
    def from_dict(cls, http, logger, data: Dict[str, Any]) -> "AuthManager":
        """从字典创建 AuthManager"""
        cfg = AuthConfig(
            login_url=data.get("login_url", ""),
            method=data.get("method", "POST"),
            data=data.get("data"),
            headers=data.get("headers", {}),
            auth_type=data.get("auth_type", "form"),
            username=data.get("username", ""),
            password=data.get("password", ""),
            token=data.get("token", ""),
            success_indicator=data.get("success_indicator", {}),
            logout_indicator=data.get("logout_indicator", {}),
            session_check_url=data.get("session_check_url", ""),
            session_check_interval=data.get("session_check_interval", 300),
            auto_relogin=data.get("auto_relogin", True),
        )
        return cls(http, logger, cfg)

    @classmethod
    def from_file(cls, http, logger, filepath: str) -> Optional["AuthManager"]:
        """从 JSON 文件创建 AuthManager"""
        import os
        if not os.path.exists(filepath):
            return None
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            return cls.from_dict(http, logger, data)
        except Exception as e:
            logger.log(f"[Auth] 读取认证配置文件失败: {e}")
            return None
