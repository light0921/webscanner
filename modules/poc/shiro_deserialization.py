"""Apache Shiro 反序列化检测 POC"""

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class ShiroDeserializationPOC(BasePOC):
    tags = ["deserialization", "java", "shiro"]
    name = "Apache Shiro 反序列化 RCE (CVE-2016-4437)"
    severity = SEVERITY_CRITICAL
    category = "反序列化漏洞"

    # Shiro 默认 Key（常见）
    DEFAULT_KEYS = [
        # 默认 Key（Base64）
        "kPH+bIxk5D2FAqmdf3EBfOWlG=",
        # 其他常见 Key
        "wGiHplamyXlCboKxNdh3US7X1EniZB1lWwQlK6y",
        "2AvVhdsgUs0FSA3SDFAdag==",
        "4AvVhdsgUs0FSA3SDFAdag==",
        "3AvVhdsgUs0FSA3SDFAdag==",
        "U3VyZ2VQcm94eQxMzE0MTMzNzYzOA==",
        "MTIzNDU2Nzg5MDEyMzQ1Ng==",
    ]

    # Shiro 特征 Cookie 名
    SHIRO_COOKIE = "rememberMe"

    # 探测 Payload（无害的序列化数据，只检测是否有反序列化）
    # 这里只做信息泄露检测（不发送恶意 payload）
    CHECK_PATHS = [
        "/",
        "/login",
        "/login.jsp",
        "/admin",
        "/index",
    ]

    async def check(self):
        """
        Apache Shiro 反序列化漏洞检测

        检测方式：
        1. 检查响应是否包含 rememberMe=deleteMe（确认使用 Shiro）
        2. 发送构造的 rememberMe Cookie，观察响应
        3. 如果返回 rememberMe=deleteMe，说明反序列化失败（有漏洞但 payload 不对）
        4. 如果不返回 rememberMe，可能 Key 正确或存在漏洞

        修复：
        1. 升级 Shiro 到最新版
        2. 更换默认的 AES Key
        3. 配置 rememberMe.manager.cipherKey 为强随机值
        """
        target = self.target.url.rstrip("/")

        uses_shiro = False
        shiro_paths = []

        # 1. 检测是否使用 Shiro（rememberMe cookie）
        for path in self.CHECK_PATHS[:3]:
            test_url = f"{target}{path}"
            resp = await self.http.get(test_url)
            if not resp:
                continue

            headers = resp.get("headers", {})
            set_cookie = headers.get("set-cookie", "")
            cookies_raw = str(headers)

            if "rememberMe" in cookies_raw or "rememberMe" in set_cookie:
                uses_shiro = True
                shiro_paths.append(path)
                # 记录发现的 Shiro 版本（如果有）
                for header_val in headers.values():
                    if "shiro" in header_val.lower():
                        self.logger.log(f"[Shiro] 检测到 Shiro 特征: {header_val}")

        if not uses_shiro:
            # 再检查一次所有响应中是否有 shiro 相关
            resp = await self.http.get(target)
            if resp:
                text = resp.get("text", "").lower()
                if "shiro" in text:
                    uses_shiro = True

        if not uses_shiro:
            return None  # 未使用 Shiro，跳过

        # 2. 尝试检测默认 Key（发送一个空的/错误的 rememberMe）
        # 如果响应包含 rememberMe=deleteMe，说明目标在尝试反序列化
        test_url = target
        resp = await self.http.get(
            test_url,
            cookies={"rememberMe": "AAAA"},  # 无效的 Base64
        )
        if resp:
            set_cookie = resp.get("headers", {}).get("set-cookie", "")
            if "rememberMe=deleteMe" in set_cookie:
                # 确认存在漏洞：目标尝试反序列化我们发送的 Cookie
                self.logger.add_result(ScanResult(
                    module="漏洞扫描",
                    name=self.name,
                    severity=SEVERITY_HIGH,  # 确认为 RCE 需进一步验证
                    target=target,
                    detail="目标使用 Apache Shiro 且存在反序列化漏洞（需验证 Key）",
                    evidence=f"路径: {', '.join(shiro_paths)}\n"
                           f"响应 Set-Cookie 包含 rememberMe=deleteMe，"
                           f"说明目标尝试反序列化 Cookie",
                    solution="1. 升级 Shiro 到最新版（>=1.12.0）\n"
                            "2. 更换 AES Key（配置 rememberMe.manager.cipherKey）\n"
                            "3. 禁用 rememberMe 功能（如不需要）"
                ))
                return True

        # 3. 信息泄露：使用了 Shiro 但未确认漏洞
        self.logger.add_result(ScanResult(
            module="信息收集",
            name="Apache Shiro 框架使用（可能存在反序列化漏洞）",
            severity="medium",
            target=target,
            detail=f"目标使用 Apache Shiro 框架，建议进一步验证反序列化漏洞",
            evidence=f"Shiro 路径: {', '.join(shiro_paths) if shiro_paths else 'unknown'}",
            solution="参考上述修复方案，更换默认 Key 并升级 Shiro"
        ))
        return True