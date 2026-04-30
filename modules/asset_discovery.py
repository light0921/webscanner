"""资产发现模块 - 目录扫描、API端点发现、敏感文件检测"""

import os
import asyncio
from core.config import DATA_DIR, SEVERITY_LOW, SEVERITY_INFO, SEVERITY_MEDIUM
from utils.logger import ScanResult


class AssetDiscovery:
    def __init__(self, http, target, logger):
        self.http = http
        self.target = target
        self.logger = logger
        self.found = []

    async def run(self):
        await self._dir_bruteforce()
        await self._api_discovery()
        await self._backup_file_check()
        await self._sensitive_file_check()
        await self._high_risk_system_check()

    async def _dir_bruteforce(self):
        wordlist = self._load_wordlist("dirs.txt")
        if not wordlist:
            wordlist = ["admin", "login", "api", "test", "backup", "config",
                        "phpmyadmin", "manager", "upload", "install", "api/v1"]

        tasks = []
        for path in wordlist[:150]:
            url = f"{self.target.base_url}/{path.lstrip('/')}"
            tasks.append(self._check_path(url, path))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, dict) and r.get("found"):
                self.found.append(r)

        if self.found:
            self.logger.set_info(f"{self.target.url}_dirs", [x["url"] for x in self.found])

    async def _check_path(self, url: str, path: str):
        resp = await self.http.get(url, allow_redirects=False)
        if resp and resp["status"] in (200, 201, 204, 301, 302, 401, 403, 407):
            if resp["status"] == 200:
                body_len = len(resp["text"])
                return {"found": True, "url": url, "status": resp["status"], "len": body_len}
            elif resp["status"] in (401, 403, 407):
                self.logger.add_result(ScanResult(
                    module="资产发现", name="敏感目录/接口发现", severity=SEVERITY_LOW,
                    target=url,
                    detail=f"发现路径 {path}，状态码 {resp['status']}（存在访问控制）",
                    evidence=f"HTTP {resp['status']}"
                ))
                return {"found": True, "url": url, "status": resp["status"], "len": 0}
        return {"found": False}

    async def _api_discovery(self):
        api_paths = ["api", "api/v1", "api/v2", "swagger-ui.html", "v2/api-docs",
                     "swagger.json", "api/swagger.json", "doc.html", "api.html",
                     "api-docs", "swagger-ui", "openapi.json", "api/openapi.json"]
        for p in api_paths:
            url = f"{self.target.base_url}/{p}"
            resp = await self.http.get(url)
            if resp and resp["status"] == 200:
                indicators = ["swagger", "openapi", "paths", "definitions", "api", "tags"]
                if any(i in resp["text"].lower() for i in indicators):
                    self.logger.add_result(ScanResult(
                        module="资产发现", name="API文档接口暴露", severity=SEVERITY_LOW,
                        target=url,
                        detail=f"发现API文档接口: {p}",
                        evidence=f"HTTP 200, 内容包含API关键字"
                    ))
                    break

    async def _backup_file_check(self):
        backup_patterns = [
            "/index.php.bak", "/index.jsp.bak", "/index.asp.bak",
            "/web.zip", "/www.zip", "/backup.zip", "/site.zip",
            "/backup.tar.gz", "/www.tar.gz", "/web.tar.gz",
            "/database.sql", "/db.sql", "/backup.sql",
            "/config.php~", "/index.php~", "/.DS_Store",
            "/.idea", "/.vscode", "/.gitattributes",
        ]
        for p in backup_patterns:
            url = f"{self.target.base_url}{p}"
            resp = await self.http.get(url)
            if resp and resp["status"] == 200:
                ct = resp["headers"].get("Content-Type", "").lower()
                body = resp["text"]
                # 判断是否为真实文件而非404页面
                is_backup = False
                if p.endswith((".zip", ".tar.gz", ".rar", ".7z")):
                    if body.startswith("PK") or "application/zip" in ct or "application/octet" in ct:
                        is_backup = True
                elif p.endswith(".sql"):
                    if "create table" in body.lower() or "insert into" in body.lower():
                        is_backup = True
                elif p.endswith(".bak") or p.endswith("~"):
                    if len(body) > 100:
                        is_backup = True
                elif p == "/.DS_Store":
                    if "Bud1" in body[:20]:
                        is_backup = True

                if is_backup:
                    self.logger.add_result(ScanResult(
                        module="资产发现", name="备份/敏感文件泄露", severity=SEVERITY_MEDIUM,
                        target=url,
                        detail=f"发现备份或敏感文件: {p}",
                        evidence=f"Content-Type: {ct}, 大小: {len(body)} bytes"
                    ))

    async def _sensitive_file_check(self):
        sensitive = [
            ("robots.txt", None),
            (".git/config", "[core]"),
            (".env", "="),
            (".svn/entries", "12\n"),
            ("crossdomain.xml", "<cross-domain-policy>"),
            ("sitemap.xml", "<urlset"),
            ("WEB-INF/web.xml", "<web-app"),
            (".htaccess", "RewriteEngine"),
            ("composer.json", '"name":'),
            ("package.json", '"dependencies"'),
        ]
        for p, indicator in sensitive:
            url = f"{self.target.base_url}/{p}"
            resp = await self.http.get(url)
            if resp and resp["status"] == 200:
                text = resp["text"]
                if indicator and indicator not in text:
                    continue

                if p == ".git/config" and "[core]" in text:
                    self.logger.add_result(ScanResult(
                        module="资产发现", name=".git仓库泄露", severity=SEVERITY_MEDIUM,
                        target=url,
                        detail=".git/config 可访问，存在源码泄露风险",
                        evidence=text[:200],
                        solution="禁止访问.git目录，配置nginx/apache重写规则"
                    ))
                elif p == ".env" and "=" in text:
                    self.logger.add_result(ScanResult(
                        module="资产发现", name=".env环境文件泄露", severity=SEVERITY_MEDIUM,
                        target=url,
                        detail=".env 文件可访问，可能泄露数据库密码、API密钥等",
                        evidence=text[:200],
                        solution="禁止访问.env文件，移至Web根目录外"
                    ))
                elif p == "robots.txt":
                    self.logger.add_result(ScanResult(
                        module="资产发现", name="robots.txt", severity=SEVERITY_INFO,
                        target=url,
                        detail="发现robots.txt",
                        evidence=text[:300]
                    ))
                elif p in ("crossdomain.xml", "sitemap.xml"):
                    self.logger.add_result(ScanResult(
                        module="资产发现", name=f"{p} 暴露", severity=SEVERITY_INFO,
                        target=url,
                        detail=f"{p} 文件可访问",
                        evidence=text[:200]
                    ))
                else:
                    self.logger.add_result(ScanResult(
                        module="资产发现", name=f"敏感文件暴露({p})", severity=SEVERITY_LOW,
                        target=url,
                        detail=f"{p} 可能可访问",
                        evidence=text[:200]
                    ))

    async def _high_risk_system_check(self):
        """检测高危系统路径 - 参考FLUX"""
        high_risk = {
            "admin": ["/admin", "/admin/login", "/admin.php", "/admin.jsp"],
            "console": ["/console", "/console/login", "/jmx-console"],
            "manager": ["/manager", "/manager/html", "/manager/status"],
            "OA系统": ["/oa", "/seeyon", "/ecology", "/wui"],
            "ERP系统": ["/erp", "/nc", "/eas"],
        }
        for system_type, paths in high_risk.items():
            for p in paths[:2]:
                url = f"{self.target.base_url}{p}"
                resp = await self.http.get(url)
                if resp and resp["status"] in (200, 401, 403):
                    if resp["status"] == 200:
                        self.logger.add_result(ScanResult(
                            module="资产发现", name=f"高危系统入口({system_type})", severity=SEVERITY_LOW,
                            target=url,
                            detail=f"发现{system_type}管理入口",
                            evidence=f"HTTP {resp['status']}"
                        ))
                    break

    def _load_wordlist(self, filename: str):
        path = os.path.join(DATA_DIR, filename)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return [line.strip() for line in f if line.strip() and not line.startswith("#")]
        return []
