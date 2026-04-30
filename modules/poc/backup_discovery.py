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
        ".env", ".env.bak", ".env.local", ".env.production",
        ".config", "config.json", "config.yml", "config.yaml",
        "settings.py", "settings.json", "application.yml",
        # 数据库/备份
        "database.sql", "db.sql", "backup.sql", "dump.sql",
        "data.sql", "schema.sql", "init.sql",
        ".sql", "db.bak", ".bak", ".backup",
        # 压缩包
        "backup.zip", "www.zip", "web.zip", "site.zip",
        "backup.tar.gz", "wwwroot.rar", "website.rar",
        "backup.tar", "backup.rar", "backup.7z",
        # 临时文件
        ".swp", ".swo", ".swn",  # vim swap
        "~", ".DS_Store", "Thumbs.db",
        ".idea/workspace.xml",  # JetBrains IDE
        # API/密钥文件
        "api_keys.json", "credentials.json", "oauth_keys.json",
        ".npmrc", ".yarnrc",
        # 配置文件
        "config.php.bak", "config.asp.bak", "web.config.bak",
        "wp-config.php.bak", "database.php.bak",
        # 敏感页面
        "robots.txt", "sitemap.xml",  # 有时泄露路径
        "server-status", ".htaccess",
        ".gitignore", ".dockerignore",
        # Spring/通用配置
        "application.properties", "application-dev.properties",
        "log4j.properties", "log4j.xml",
        "banner.txt", "actuator/env",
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
        # 压缩包指纹（压缩包起始魔数）会在text里体现为乱码，但大小>1KB可作为参考
    ]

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
                if any(k in text.lower() for k in ["password", "secret", "api_key", "token", "credential"]):
                    severity = SEVERITY_HIGH
                    detail_prefix = "存在凭证/密钥泄露"
                elif any(k in text.lower() for k in [".git", "repository", "commit"]):
                    severity = SEVERITY_HIGH
                    detail_prefix = "存在版本库泄露"

                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=severity,
                    target=url,
                    detail=f"{detail_prefix}，文件: {path}",
                    evidence=text[:200],
                    solution="立即删除或限制访问备份文件、.git目录、.env等敏感文件；生产环境禁止版本控制目录在Web根目录下"
                ))
                return True

        return None