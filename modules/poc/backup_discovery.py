"""敏感文件与备份文件探测POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM


class BackupDiscoveryPOC(BasePOC):
    tags = ["backup", "info_leak"]
    name = "敏感文件/备份文件暴露"
    severity = SEVERITY_HIGH
    category = "信息泄露"

    # 敏感文件路径列表
    PATHS = [
        # 版本控制
        ".git/config", ".git/HEAD", ".git/index",
        ".svn/entries", ".svn/wc.db",
        ".hg/requires", ".hg/store/data",
        # 环境配置
        ".env", ".env.bak", ".env.local", ".env.production", ".env.backup", ".env.save",
        ".config", "config.json", "config.yml", "config.yaml",
        "settings.py", "settings.json", "application.yml",
        # 数据库/备份
        "database.sql", "db.sql", "backup.sql", "dump.sql",
        "data.sql", "schema.sql", "init.sql",
        ".sql", "db.bak", ".bak", ".backup",
        # 压缩包
        "backup.zip", "www.zip", "web.zip", "site.zip", "source.zip", "src.zip",
        "backup.tar.gz", "wwwroot.rar", "website.rar",
        "backup.tar", "backup.rar", "backup.7z",
        # 临时文件
        ".swp", ".swo", ".swn",  # vim swap
        "~", ".DS_Store", "Thumbs.db",
        ".idea/workspace.xml",  # JetBrains IDE
        # API/密钥文件
        "api_keys.json", "credentials.json", "oauth_keys.json",
        ".npmrc", ".yarnrc",
        # 配置文件备份
        "config.php.bak", "config.asp.bak", "web.config.bak",
        "wp-config.php.bak", "database.php.bak",
        "config.bak", "config.old", "config~",
        # 敏感页面
        "robots.txt", "sitemap.xml",
        "server-status", ".htaccess",
        ".gitignore", ".dockerignore",
        # Spring/通用配置
        "application.properties", "application-dev.properties",
        "log4j.properties", "log4j.xml",
        "banner.txt", "actuator/env",
        # 日志文件
        "error.log", "access.log", "debug.log", "app.log",
        # API 文档
        "api/swagger.json", "swagger.json", "api-docs",
        ".well-known/security.txt",
        # PHPInfo
        "phpinfo.php", "info.php",
        # 框架特定
        "artisan", "webpack.mix.js", "package-lock.json",
        "composer.lock", "yarn.lock",
    ]

    # 命中内容特征（确认是真实敏感文件而非404伪装）
    LEAK_INDICATORS = [
        # Git
        "[core]", "repositoryformatversion", "remote \"origin\"",
        # .env
        "APP_KEY", "SECRET", "PASSWORD", "TOKEN", "API_KEY", "DATABASE_URL",
        # SQL dump
        "CREATE TABLE", "INSERT INTO", "DROP TABLE",
        "pg_dump", "mysqldump",
        # 配置文件内容
        "<?xml version", "<configuration>", "<settings>",
        ".jks", "keystore", "privateKey",
        # 日志文件
        "GET /", "POST /", "HTTP/1",
        # PHPInfo
        "phpinfo()", "PHP Version",
        # Swagger/API
        "swagger", "openapi",
    ]

    # 文件签名（Magic Bytes）用于二进制文件验证
    FILE_SIGNATURES = {
        b"PK": "zip",
        b"\x1f\x8b": "gz",
        b"Rar!": "rar",
        b"7zXZ": "xz",
    }

    async def check(self):
        for path in self.PATHS:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if not resp:
                continue
            # 排除404/403
            if resp.get("status") in (404, 403, 400):
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)
            # 排除空响应和错误页面
            if not text or len(text) < 10:
                continue
            # 排除典型登录页/错误页（很多站点所有路径都返回login页面）
            skip_pages = ["login", "signin", "欢迎", "登录", "password", "username"]
            if all(s not in text.lower() for s in skip_pages) is False and len(text) < 200:
                continue

            # 命中敏感内容特征
            leaked = any(ind.lower() in text.lower() for ind in self.LEAK_INDICATORS)
            if leaked:
                # 进一步判断严重程度
                severity = SEVERITY_HIGH
                detail_prefix = "存在敏感信息泄露"
                text_lower = text.lower()
                if any(k in text_lower for k in ["password", "secret", "api_key", "token", "credential"]):
                    severity = SEVERITY_HIGH
                    detail_prefix = "存在凭证/密钥泄露"
                elif any(k in text_lower for k in [".git", "repository", "commit"]):
                    severity = SEVERITY_HIGH
                    detail_prefix = "存在版本库泄露"
                elif "phpinfo()" in text or "PHP Version" in text:
                    detail_prefix = "PHPInfo 页面暴露"

                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=severity,
                    target=url,
                    detail=f"{detail_prefix}，文件: {path}",
                    evidence=text[:200],
                    solution="立即删除或限制访问备份文件、.git目录、.env等敏感文件；生产环境禁止版本控制目录在Web根目录下"
                ))
                return True

            # 二进制文件验证（压缩包等通过 Magic Bytes 判断）
            if path.endswith(('.zip', '.tar', '.gz', '.tgz', '.rar', '.7z')):
                content_bytes = text.encode('utf-8', errors='ignore')[:8]
                for sig, ftype in self.FILE_SIGNATURES.items():
                    if sig in content_bytes:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name=self.name, severity=SEVERITY_HIGH,
                            target=url,
                            detail=f"发现备份压缩包泄露: {path} ({ftype} 格式)",
                            evidence=f"文件签名匹配: {ftype}",
                            solution="立即删除公开的备份文件；配置 Web 服务器禁止访问压缩包"
                        ))
                        return True

        return None