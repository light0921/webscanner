"""
备份文件/源码泄露检测 POC
检测目标是否暴露了备份文件、源码压缩包、配置文件等敏感文件
"""
import urllib.parse
from modules.poc.base import BasePOC, ScanResult


class BackupFileExposurePOC(BasePOC):
    tags = ["backup", "info_leak"]
    """备份文件、源码压缩包泄露检测"""

    name = "备份文件泄露"
    severity = "中危"
    description = "检测目标是否暴露了备份文件、源码压缩包等敏感文件"

    # 常见备份文件和源码压缩包路径
    SENSITIVE_FILES = [
        # 源码压缩包
        ("/backup.zip", "zip", "ZIP 压缩包"),
        ("/backup.tar", "tar", "TAR 压缩包"),
        ("/backup.tar.gz", "gz", "TAR.GZ 压缩包"),
        ("/backup.tgz", "gz", "TGZ 压缩包"),
        ("/backup.rar", "rar", "RAR 压缩包"),
        ("/source.zip", "zip", "源码 ZIP"),
        ("/src.zip", "zip", "源码 ZIP"),
        ("/code.zip", "zip", "代码 ZIP"),
        ("/web.zip", "zip", "网站源码 ZIP"),
        ("/www.zip", "zip", "WWW 目录 ZIP"),
        ("/site.zip", "zip", "站点 ZIP"),
        ("/project.zip", "zip", "项目 ZIP"),
        ("/repository.zip", "zip", "仓库 ZIP"),
        # 版本控制目录
        ("/.git/config", "git config", "Git 配置"),
        ("/.git/HEAD", "git", "Git HEAD"),
        ("/.svn/entries", "svn", "SVN 条目"),
        ("/.hg/requires", "hg", "Mercurial 仓库"),
        ("/.bzr/README", "bzr", "Bazaar 仓库"),
        # 配置文件备份
        ("/config.bak", "bak", "配置文件备份"),
        ("/config.old", "old", "旧配置文件"),
        ("/config~", "~", "临时配置文件"),
        ("/.env.backup", "backup", ".env 备份"),
        ("/.env.save", "save", ".env 保存"),
        ("/database.php.bak", "bak", "数据库配置备份"),
        ("/wp-config.php.bak", "bak", "WordPress 配置备份"),
        ("/config.php.bak", "bak", "PHP 配置备份"),
        # 日志文件
        ("/error.log", "log", "错误日志"),
        ("/access.log", "log", "访问日志"),
        ("/debug.log", "log", "调试日志"),
        ("/app.log", "log", "应用日志"),
        # API 文档
        ("/api/swagger.json", "swagger", "Swagger API 文档"),
        ("/swagger.json", "swagger", "Swagger 文档"),
        ("/api-docs", "api-docs", "API 文档"),
        ("/.well-known/security.txt", "security", "安全联系信息"),
        # 常见敏感文件
        ("/phpinfo.php", "phpinfo", "PHPInfo 页面"),
        ("/info.php", "phpinfo", "PHP Info"),
        ("/test.php", "test", "测试页面"),
        ("/phpMyAdmin/", "phpmyadmin", "phpMyAdmin"),
        ("/admin/", "admin", "后台目录"),
        ("/administrator/", "admin", "管理员目录"),
        # 框架特定
        ("/artisan", "artisan", "Laravel Artisan"),
        ("/webpack.mix.js", "webpack", "Webpack 配置"),
        ("/package-lock.json", "lock", "NPM 锁定文件"),
        ("/composer.lock", "lock", "Composer 锁定文件"),
        ("/yarn.lock", "lock", "Yarn 锁定文件"),
    ]

    # 文件特征签名 (Magic Bytes)
    FILE_SIGNATURES = {
        "PK": "zip",
        "\x1f\x8b": "gz",
        "Rar!": "rar",
        "7zXZ": "xz",
    }

    async def check(self):
        """检测备份文件和敏感文件泄露"""
        found_any = False

        for path, file_type, desc in self.SENSITIVE_FILES:
            test_url = self.target.url.rstrip("/") + path
            resp = await self.http.get(test_url)
            if not resp:
                continue

            status = resp.get("status", 0)
            text = resp.get("text", "")
            content = resp.get("content", b"")
            ct = resp.get("headers", {}).get("content-type", "")

            # 200 或 301/302 都可能是存在的
            if status not in [200, 301, 302, 304]:
                continue

            # 检查内容特征
            is_sensitive = False
            evidence = ""

            if file_type == "git config":
                is_sensitive = "[core]" in text or "repositoryformatversion" in text
                evidence = "Git 配置文件内容"
            elif file_type == "git":
                is_sensitive = "ref:" in text or "HEAD" in text
                evidence = "Git HEAD 文件"
            elif file_type == "svn":
                is_sensitive = "dir" in text or "file" in text
                evidence = "SVN 条目文件"
            elif file_type == "swagger":
                is_sensitive = "swagger" in text.lower() or "openapi" in text.lower()
                evidence = "Swagger API 文档"
            elif file_type == "phpinfo":
                is_sensitive = "phpinfo()" in text or "PHP Version" in text
                evidence = "PHPInfo 页面暴露"
            elif file_type in ["zip", "tar", "gz", "rar"]:
                # 检查文件头签名
                if content:
                    header = content[:4]
                    for sig, ftype in self.FILE_SIGNATURES.items():
                        if sig.encode() in header or sig in str(header):
                            is_sensitive = True
                            evidence = f"文件签名匹配: {ftype} 格式"
                            break
                    # 检查文件大小 (太大的可能是真实备份)
                    if len(content) > 1024:
                        is_sensitive = True
                        evidence = f"压缩文件大小: {len(content)} 字节"
            elif file_type in ["bak", "old", "~", "backup", "save"]:
                # 备份文件通常包含配置信息
                sensitive_keywords = ["password", "secret", "key", "token", "db_", "api_"]
                text_lower = text.lower()
                for kw in sensitive_keywords:
                    if kw in text_lower:
                        is_sensitive = True
                        evidence = f"备份文件包含敏感关键词: {kw}"
                        break
            elif file_type == "log":
                # 日志文件包含 IP、路径等
                if len(text) > 100 and ("GET " in text or "POST " in text or "HTTP" in text):
                    is_sensitive = True
                    evidence = f"日志文件，包含 {text.count('GET') + text.count('POST')} 条请求"
            elif file_type == "admin":
                # 后台页面通常包含登录表单
                if "login" in text.lower() or "password" in text.lower() or status == 200:
                    is_sensitive = True
                    evidence = "发现后台登录页面"
            else:
                # 通用检查：包含敏感关键词
                sensitive_keywords = [
                    "password", "secret", "api_key", "access_token",
                    "private_key", "BEGIN RSA", "BEGIN OPENSSH"
                ]
                text_lower = text.lower()
                for kw in sensitive_keywords:
                    if kw in text_lower:
                        is_sensitive = True
                        evidence = f"文件包含敏感关键词: {kw}"
                        break

            if is_sensitive:
                # 确定严重等级
                severity = "高危" if file_type in ["git", "svn", "zip", "tar", "gz"] else "中危"
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity=severity,
                    target=test_url,
                    detail=f"发现敏感文件泄露: {path} ({desc})",
                    evidence=f"文件类型: {file_type}\n{evidence}\n"
                             f"状态码: {status}, 内容长度: {len(text)}",
                    solution="立即删除公开的备份文件和版本控制目录；"
                             "配置 Web 服务器禁止访问敏感文件；"
                             "将备份文件存储在 Web 根目录之外"
                ))
                found_any = True

        return found_any if found_any else None