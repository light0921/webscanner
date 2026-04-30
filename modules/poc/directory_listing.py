"""目录遍历（Directory Listing）开启检测 POC"""

import re
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_MEDIUM, SEVERITY_HIGH


class DirectoryListingPOC(BasePOC):
    tags = ["directory_listing", "info_leak"]
    name = "目录浏览（Directory Listing）开启"
    severity = SEVERITY_MEDIUM
    category = "信息泄露"

    # 常见可能开启目录浏览的目录
    PATHS = [
        "",                              # 根目录
        "assets/", "static/", "public/",
        "uploads/", "upload/", "files/", "file/",
        "images/", "img/", "css/", "js/",
        "backup/", "backups/", "bak/",
        "logs/", "log/", "tmp/", "temp/",
        "data/", "database/", "db/",
        "config/", "conf/",
        "admin/", "administrator/",
        "api/", "docs/", "documentation/",
        "src/", "source/", "old/", "test/", "testing/",
        "deprecated/", "archive/", "archives/",
    ]

    # 目录浏览页面特征（Apache / Nginx / IIS），每个特征带权重
    LISTING_KEYWORDS = [
        ("Index of /", 3),                 # Apache，强特征
        ("Directory Listing", 2),            # Nginx / IIS
        ("<title>Index of", 3),            # 通用，强特征
        ("Parent Directory", 2),            # Apache
        ("[To Parent Directory]", 3),       # IIS，强特征
        ("<h1>Index of", 2),              # Nginx
        ("Last modified", 1),               # Apache，弱特征
        ("Size", 1),                        # 目录列表表头，弱特征
        ("<pre>", 1),                       # Apache 风格，弱特征（HTML中常见）
        ("Directory of", 2),                # IIS
    ]

    # 判定为目录浏览所需的最低权重分
    LISTING_THRESHOLD = 5

    def _build_url(self, path: str) -> str:
        """拼接目标URL与路径"""
        base = self.target.url.rstrip("/")
        if not path:
            return base + "/"
        return base + "/" + path

    async def check(self):
        for path in self.PATHS:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if not resp:
                continue
            status = resp.get("status", 0)
            if status != 200:
                continue
            text = resp.get("text", "")
            if not text or len(text) < 50:
                continue

            # 使用权重特征评分，避免单一弱特征误判
            text_lower = text.lower()
            matched_keywords = []
            score = 0
            for kw, weight in self.LISTING_KEYWORDS:
                if kw.lower() in text_lower:
                    matched_keywords.append(kw)
                    score += weight

            # 评分不足 → 不是目录浏览
            if score < self.LISTING_THRESHOLD:
                continue

            # 进一步确认：检查是否有文件列表链接（目录浏览页特有）
            file_links = re.findall(
                r'<a[^>]+href=["\']([^"\']+\.(?:txt|php|html?|jpg|png|pdf|zip|tar\.gz|sql|bak|env|log))["\']',
                text, re.I
            )
            # 若无文件链接，需评分更高才确认（避免普通HTML页误判）
            if not file_links and score < 8:
                continue

            severity = SEVERITY_MEDIUM
            detail = f"目录浏览开启: /{path}"
            if file_links:
                detail += f"，发现 {len(file_links)} 个文件"
                sensitive_exts = [".env", ".sql", ".bak", ".zip", ".tar.gz",
                                 ".log", ".pem", ".key", ".config"]
                if any(ext in " ".join(file_links).lower()
                           for ext in sensitive_exts):
                    severity = SEVERITY_HIGH
                    detail += "（含敏感文件！）"

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=severity,
                target=url,
                detail=detail,
                evidence=f"匹配特征: {'; '.join(matched_keywords)}\n"
                         f"评分: {score}/{self.LISTING_THRESHOLD}\n"
                         f"文件列表: {'; '.join(file_links[:10])}" if file_links else "",
                solution="1. Nginx: 在配置中设置 autoindex off;\n"
                         "2. Apache: 在 .htaccess 或 httpd.conf 中设置 Options -Indexes\n"
                         "3. IIS: 在 IIS 管理器中取消「目录浏览」功能\n"
                         "4. 对所有上传/静态目录配置访问限制"
            ))
            return True

        return None