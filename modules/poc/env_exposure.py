"""环境变量/配置文件泄露检测 POC（增强版）

覆盖 Laravel / Django / Node.js / Spring Boot / 通用框架的 .env 和相关配置文件。
多层检测：路径探测 → 内容提取 → 敏感关键词匹配 → 高价值凭证识别。
"""

import re
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM


class EnvFileExposurePOC(BasePOC):
    tags = ["env", "info_leak"]
    name = "环境配置文件泄露"
    severity = SEVERITY_HIGH
    category = "信息泄露"

    # 按框架分类的路径
    CHECK_PATHS = [
        # Laravel
        "/.env", "/.env.example", "/.env.production", "/.env.local",
        "/.env.backup", "/.env.old",
        # Django
        "/.env", "/.env.dev", "/.env.prod", "/env/.env",
        # Node.js / Express
        "/.env", "/.env.development", "/.env.staging",
        # Spring Boot
        "/application.properties", "/application.yml", "/application.yaml",
        "/application-dev.properties", "/application-prod.properties",
        "/bootstrap.properties", "/bootstrap.yml",
        # 通用框架
        "/config/.env", "/config/env", "/conf/.env",
        "/settings/.env", "/secret/.env", "/secrets/.env",
        "/app/.env", "/server/.env", "/www/.env", "/htdocs/.env",
        # 备份和版本控制
        "/.env.bak", "/.env.save", "/.env.template",
        "/.env.swp", "/.env~", "/.env.orig",
        # 云平台
        "/.aws/credentials", "/.aws/config",
        "/.gcp/credentials.json", "/.azure/credentials",
        # 特定工具
        "/.npmrc", "/.yarnrc.yml", "/.docker/config.json",
        "/.terraform/terraform.tfvars",
    ]

    # 高价值关键词（命中=严重）
    CRITICAL_KEYWORDS = [
        "db_password", "database_password", "mysql_password",
        "postgres_password", "mongo_password", "redis_password",
        "api_key", "api_secret", "secret_key", "private_key",
        "aws_access_key_id", "aws_secret_access_key",
        "azure_client_secret", "google_client_secret",
        "jwt_secret", "encryption_key", "app_key",
        "stripe_secret_key", "stripe_publishable_key",
        "sendgrid_api_key", "mailgun_api_key",
        "github_token", "gitlab_token", "bitbucket_token",
        "slack_webhook", "discord_webhook", "telegram_bot_token",
        "access_token", "refresh_token",
    ]

    # 中危关键词
    MEDIUM_KEYWORDS = [
        "db_host", "db_port", "db_name", "database_url",
        "redis_url", "mongodb_url", "rabbitmq_url",
        "smtp_host", "smtp_user", "smtp_password",
        "app_secret", "app_debug", "debug",
        "sentry_dsn", "log_level",
        "api_endpoint", "api_base_url",
        "admin_email", "admin_password",
    ]

    # 值模式（直接提取敏感值，如 API_KEY=AKIA... 模式）
    VALUE_PATTERNS = [
        (re.compile(r'A[KS]IA[0-9A-Z]{16}', re.IGNORECASE), "AWS Access Key"),
        (re.compile(r'sk-[a-zA-Z0-9]{32,}', re.IGNORECASE), "Stripe Secret Key"),
        (re.compile(r'ghp_[a-zA-Z0-9]{36}', re.IGNORECASE), "GitHub Personal Access Token"),
        (re.compile(r'gho_[a-zA-Z0-9]{36}', re.IGNORECASE), "GitHub OAuth Token"),
        (re.compile(r'glpat-[a-zA-Z0-9]{20,}', re.IGNORECASE), "GitLab Personal Access Token"),
        (re.compile(r'xox[bpras]-[a-zA-Z0-9-]{10,}', re.IGNORECASE), "Slack Token"),
        (re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', re.IGNORECASE), "JWT Token"),
        (re.compile(r'AKID[A-Za-z0-9]{13,}', re.IGNORECASE), "Tencent Cloud SecretId"),
    ]

    async def check(self):
        target = self.target.url.rstrip("/")
        found_critical = []  # (path, keyword/value)
        found_medium = []
        found_any = []

        for path in self.CHECK_PATHS:
            test_url = f"{target}{path}"
            resp = await self.http.get(test_url)
            if not resp:
                continue

            status = resp.get("status", 0)
            text = resp.get("text", "")
            ctype = resp.get("headers", {}).get("content-type", "").lower()

            # 200/206 且有实际内容（排除空文件、HTML 错误页）
            if status in (200, 206) and len(text) > 10:
                # 排除 HTML 页面（可能是 404 自定义页面）
                if "text/html" in ctype:
                    if "<html" in text.lower() and "=" not in text:
                        continue
                # 排除 JSON API 响应
                if "application/json" in ctype and "=" not in text:
                    continue

                found_any.append(path)

                # 检查高价值关键词
                text_lower = text.lower()
                for kw in self.CRITICAL_KEYWORDS:
                    if kw in text_lower:
                        # 尝试提取具体值
                        value_match = re.search(
                            rf'{kw}\s*=\s*[\'"]?([^\s\'"\n]+)[\'"]?',
                            text, re.IGNORECASE,
                        )
                        extracted = f" → {value_match.group(1)[:60]}" if value_match else ""
                        found_critical.append((path, kw + extracted))
                        break

                # 检查敏感值模式
                for pattern, label in self.VALUE_PATTERNS:
                    matches = pattern.findall(text)
                    if matches:
                        found_critical.append((path, f"{label}: {matches[0][:50]}"))
                        break

                # 检查中危关键词
                if not found_critical or path not in [p for p, _ in found_critical]:
                    for kw in self.MEDIUM_KEYWORDS:
                        if kw in text_lower:
                            found_medium.append((path, kw))
                            break

        if found_critical:
            unique_paths = set(p for p, _ in found_critical)
            keywords_str = "; ".join(set(kw for _, kw in found_critical)[:10])
            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=f"{self.name}（含敏感凭证！）",
                severity=SEVERITY_CRITICAL,
                target=target,
                detail=(
                    f"发现 {len(found_critical)} 处环境文件泄露，包含敏感凭证！\n"
                    f"泄露路径: {', '.join(unique_paths)}\n"
                    f"建议立即轮换所有泄露的密钥和密码"
                ),
                evidence=f"敏感信息: {keywords_str}",
                solution=(
                    "1. 将 .env 加入 .gitignore，确保不提交到代码仓库\n"
                    "2. Web 服务器配置禁止访问隐藏文件:\n"
                    "   Nginx:  location ~ /\\. { deny all; }\n"
                    "   Apache: <FilesMatch \"^\\.\"> Require all denied </FilesMatch>\n"
                    "3. 立即轮换所有泄露的凭证（API Key、数据库密码等）\n"
                    "4. 使用环境变量注入或 Secret 管理服务（Vault/AWS Secrets Manager）\n"
                    "5. 检查代码仓库历史，确认泄露时间并审计异常访问"
                ),
            ))
            return True

        if found_medium:
            unique_paths = set(p for p, _ in found_medium)
            keywords_str = ", ".join(set(kw for _, kw in found_medium)[:5])
            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=f"{self.name}（含敏感信息）",
                severity=SEVERITY_HIGH,
                target=target,
                detail=f"发现环境配置文件可访问，包含配置信息: {', '.join(unique_paths)}",
                evidence=f"配置关键词: {keywords_str}",
                solution="确认文件内容包含哪些敏感信息，参考上述修复方案，限制外部访问",
            ))
            return True

        if found_any:
            self.logger.add_result(ScanResult(
                module="信息收集",
                name=self.name,
                severity=SEVERITY_MEDIUM,
                target=target,
                detail=f"发现环境配置文件可访问: {', '.join(found_any)}",
                evidence=f"路径: {', '.join(found_any)}",
                solution="确认文件内容是否包含敏感信息，限制外部访问",
            ))
            return True

        return None
