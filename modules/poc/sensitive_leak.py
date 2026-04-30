"""敏感信息泄露检测 - 参考FLUX规则"""

import re
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_CRITICAL


class SensitiveLeakPOC(BasePOC):
    tags = ["info_leak", "sensitive_leak"]
    name = "敏感信息泄露"
    passive = True  # 被动检测：在正常响应内容中搜索敏感信息，不发攻击payload
    severity = SEVERITY_CRITICAL
    category = "信息泄露"

    RULES = [
        # 阿里云 AccessKeyId: 固定以 LTAI 开头，后接20字符
        ("阿里云AccessKey", r"\bLTAI[a-zA-Z0-9]{20,32}\b", SEVERITY_CRITICAL),
        # 阿里云 AccessKeySecret: 约30字符，需同时含大小写+数字，且有上下文提示才报
        ("阿里云SecretKey", r"(?:access.?key.?secret|secret.?key)\s*[:=]\s*[\"']?[a-zA-Z0-9+/=]{28,32}[\"']?", SEVERITY_CRITICAL),
        ("腾讯云SecretId", r"\bAKID[a-zA-Z0-9]{32}\b", SEVERITY_CRITICAL),
        ("AWS Access Key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", SEVERITY_CRITICAL),
        ("Google API Key", r"\bAIza[0-9A-Za-z_-]{35}\b", SEVERITY_CRITICAL),
        ("GitHub Token", r"\bghp_[a-zA-Z0-9]{36}\b", SEVERITY_CRITICAL),
        ("JWT Token", r"eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+", SEVERITY_HIGH),
        ("Bearer Token", r"Bearer\s+[a-zA-Z0-9_\-\.]{20,}", SEVERITY_HIGH),
        ("API Key", r"(?:api[_-]?key|apikey)\s*[=:]\s*[\"']?[a-zA-Z0-9]{16,}", SEVERITY_HIGH),
        ("Slack Token", r"xox[baprs]-[0-9a-zA-Z]{10,48}", SEVERITY_HIGH),
        ("MySQL连接串", r"mysql://[^:]+:[^@]+@[^/]+", SEVERITY_CRITICAL),
        ("Redis连接串", r"redis://:[^@]+@[^:]+:[0-9]+", SEVERITY_CRITICAL),
        ("MongoDB连接串", r"mongodb://[^:]+:[^@]+@[^/]+", SEVERITY_CRITICAL),
        ("PostgreSQL连接串", r"postgresql://[^:]+:[^@]+@[^/]+", SEVERITY_CRITICAL),
        ("硬编码密码", r"(?:password|passwd|pwd)\s*[=:]\s*[\"'][^\"']{6,}[\"']", SEVERITY_HIGH),
        ("私钥文件", r"-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----", SEVERITY_CRITICAL),
        ("AWS凭证", r"aws_access_key_id|aws_secret_access_key", SEVERITY_CRITICAL),
        ("身份证号", r"\b\d{6}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b", SEVERITY_CRITICAL),
        ("手机号", r"\b1[3-9]\d{9}\b", SEVERITY_HIGH),
        # 邮箱：排除常见文件扩展名后缀，减少文件名误报
        ("邮箱地址", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b(?![^<>]{0,20}\.(?:png|jpg|jpeg|gif|svg|ico|css|js|woff|woff2|ttf|eot))", SEVERITY_HIGH),
    ]

    async def check(self):
        resp = await self.http.get(self.target.url)
        if not resp:
            return None

        text = resp["text"]
        found_any = False
        for name, pattern, severity in self.RULES:
            matches = re.findall(pattern, text)
            if matches:
                found_any = True
                evidence = "; ".join(matches[:3])  # 最多显示3个
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=f"{self.name}({name})", severity=severity,
                    target=self.target.url,
                    detail=f"响应内容中检测到 {name}",
                    evidence=evidence,
                    solution="检查前端代码/配置文件泄露，移除硬编码凭证，使用环境变量或密钥管理服务"
                ))
        return found_any