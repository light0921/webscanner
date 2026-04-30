"""Git 仓库暴露检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_LOW, SEVERITY_INFO


class GitExposurePOC(BasePOC):
    tags = ["git", "info_leak"]
    name = "Git 仓库信息泄露"
    severity = SEVERITY_LOW
    category = "信息泄露"

    CHECK_PATHS = [
        "/.git/",                    # Git 目录
        "/.git/config",              # Git 配置（确认存在）
        "/.git/HEAD",                # Git HEAD 文件
        "/.git/index",               # Git 索引
        "/.git/logs/HEAD",           # 提交日志
        "/.git/refs/heads/main",     # 主分支引用
        "/.git/refs/heads/master",    # 主分支引用（旧版）
    ]

    SENSITIVE_KEYWORDS = [
        "password", "token", "secret", "api_key",
        "aws_", "private_key", "bearer",
    ]

    async def check(self):
        """
        Git 仓库暴露检测

        危害：
        1. 攻击者可下载完整源码
        2. 通过 git log 查看历史提交（可能包含密码/Token）
        3. 通过 git diff 查看未提交的安全修复

        修复：
        1. 在 Web 服务器配置中禁止访问 .git/ 目录
        2. Nginx: location ~ /.git/ { deny all; }
        3. Apache: RedirectMatch 404 /\\.git
        """
        target = self.target.url.rstrip("/")
        found = []
        has_config = False

        for path in self.CHECK_PATHS:
            test_url = f"{target}{path}"
            resp = await self.http.get(test_url)
            if not resp:
                continue

            status = resp.get("status", 0)
            text = resp.get("text", "")
            ctype = resp.get("headers", {}).get("content-type", "")

            # 200 且有内容
            if status == 200 and len(text) > 10:
                # 进一步确认是 Git 文件
                if path.endswith("config"):
                    if "[core]" in text or "repositoryformatversion" in text:
                        has_config = True
                        found.append(f"{path} (Git config，高危！)")
                elif "ref:" in text or "commit" in text.lower() or "git" in ctype.lower():
                    found.append(path)

        if has_config:
            severity = SEVERITY_LOW  # 能下载完整源码，实际危害更大
            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name + "（可下载完整源码！）",
                severity=SEVERITY_LOW,  # 改为 MEDIUM 如果可确认能下载
                target=target,
                detail=f"目标暴露了 .git 目录，且可访问 config 文件",
                evidence="发现的可访问路径: {}\n".format(
                    ", ".join(found[:5])
                ),
                solution="1. Nginx: 在配置中添加 location ~ /\\.git/ {{ deny all; }}\n"
                        "2. Apache: RedirectMatch 404 /\\.git\n"
                        "3. 从 Web 目录中删除 .git 目录\n"
                        "4. 使用 pre-commit hook 防止敏感信息提交"
            ))
            return True
        elif found:
            self.logger.add_result(ScanResult(
                module="信息收集",
                name=self.name,
                severity=SEVERITY_INFO,
                target=target,
                detail=f"目标疑似暴露 .git 目录: {', '.join(found[:3])}",
                evidence="发现路径: {}\n".format(", ".join(found[:5])),
                solution="请人工确认是否为误报，如是则按上述方案修复"
            ))
            return True

        return None