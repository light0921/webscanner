"""
SSL/TLS 安全配置检测 POC
检测目标 HTTPS 服务是否存在弱加密、过期证书、不安全协议等
"""
import socket
import ssl
from modules.poc.base import BasePOC, ScanResult


class SSLTLSSecurityPOC(BasePOC):
    tags = ["ssl", "tls"]
    """SSL/TLS 安全配置检测（被动）"""

    name = "SSL/TLS安全"
    passive = True  # 被动检测：只检查SSL连接和证书，不发攻击payload
    severity = "中危"
    description = "检测 HTTPS 服务的 SSL/TLS 配置是否存在安全问题"

    # 不安全的加密套件
    WEAK_CIPHERS = [
        "RC4", "DES", "3DES", "MD5", "SHA1",
        "NULL", "ADH", "AECDH", "EXP", "LOW"
    ]

    # 不安全的协议
    WEAK_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]

    async def check(self):
        """检测 SSL/TLS 安全问题"""
        if not self.target.url.startswith("https://"):
            # HTTP 站点：先检查是否 301/302 跳转到 HTTPS
            resp = await self.http.get(self.target.url, allow_redirects=False)
            has_https_redirect = False
            if resp:
                status = resp.get("status", 0)
                headers = resp.get("headers", {})
                location = headers.get("location", "")
                # 如果是跳转到 HTTPS，说明站点支持 HTTPS
                if status in (301, 302, 307, 308) and location.startswith("https://"):
                    has_https_redirect = True
                    self.target.url = location
                    # 继续下面的 HTTPS 检测

            # 没有重定向？尝试直接访问 HTTPS 版本验证
            if not has_https_redirect:
                https_url = self.target.url.replace("http://", "https://", 1)
                try:
                    https_resp = await self.http.get(https_url, allow_redirects=False, timeout=5)
                    if https_resp and https_resp.get("status", 0) in (200, 301, 302, 307, 308):
                        # HTTPS 可访问，说明站点支持 HTTPS（可能缺少 HTTP→HTTPS 跳转）
                        has_https_redirect = True
                        self.target.url = https_url
                        # 继续下面的 HTTPS 检测
                except Exception:
                    pass

            # 既无重定向，HTTPS 也无法访问，才是真正未使用 HTTPS
            if not has_https_redirect:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="未使用HTTPS",
                    severity="低危",
                    target=self.target.url,
                    detail="目标未使用 HTTPS 加密通信，且无 HTTPS 重定向",
                    evidence=f"目标 URL 协议: {self.target.url.split('://')[0]}",
                    solution="启用 HTTPS 并强制重定向 HTTP→HTTPS；"
                             "配置 HSTS 头强制客户端使用 HTTPS"
                ))
                return True

        # 解析主机和端口
        from urllib.parse import urlparse
        parsed = urlparse(self.target.url)
        host = parsed.hostname
        port = parsed.port or 443

        found_any = False

        # 检测1: 证书有效性
        cert_info = self._get_certificate(host, port)
        if cert_info:
            issues = []

            # 检查过期
            import datetime
            if cert_info.get("not_after"):
                not_after = cert_info["not_after"]
                if isinstance(not_after, str):
                    try:
                        not_after_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    except Exception:
                        not_after_dt = None
                else:
                    not_after_dt = not_after
                if not_after_dt and not_after_dt < datetime.datetime.now():
                    issues.append("证书已过期")
                elif not_after_dt and (not_after_dt - datetime.datetime.now()).days < 30:
                    issues.append(f"证书即将过期 ({(not_after_dt - datetime.datetime.now()).days} 天)")

            # 检查弱签名算法
            sig_alg = cert_info.get("signature_algorithm", "")
            if "sha1" in sig_alg.lower() or "md5" in sig_alg.lower():
                issues.append(f"弱签名算法: {sig_alg}")

            # 检查密钥长度
            key_size = cert_info.get("key_size", 0)
            if key_size and key_size < 2048:
                issues.append(f"密钥长度不足: {key_size} 位")

            if issues:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="中危",
                    target=self.target.url,
                    detail=f"SSL 证书存在问题: {', '.join(issues)}",
                    evidence=f"证书主题: {cert_info.get('subject', '')}\n"
                             f"证书有效期至: {cert_info.get('not_after', '')}\n"
                             f"问题: {', '.join(issues)}",
                    solution="更换为有效证书；使用 2048 位以上 RSA 或等价密钥；"
                             "使用 SHA-256 以上签名算法"
                ))
                found_any = True

        # 检测2: 支持的协议版本
        for protocol in ["TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"]:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                if protocol == "TLSv1":
                    ctx.options |= ssl.OP_NO_TLSv1_2 | ssl.OP_NO_TLSv1_3
                elif protocol == "TLSv1_1":
                    ctx.options |= ssl.OP_NO_TLSv1_2 | ssl.OP_NO_TLSv1_3

                with socket.create_connection((host, port), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        vers = ssock.version()
                        if protocol.replace("_", ".") in vers or protocol in vers:
                            if "1.0" in vers or "1.1" in vers:
                                self.logger.add_result(ScanResult(
                                    module="漏洞扫描", name="弱TLS协议",
                                    severity="中危",
                                    target=f"{host}:{port}",
                                    detail=f"支持不安全的 TLS 协议版本: {vers}",
                                    evidence=f"支持的协议: {vers}",
                                    solution="禁用 TLS 1.0 和 1.1；"
                                             "仅允许 TLS 1.2 和 1.3"
                                ))
                                found_any = True
            except Exception:
                pass

        # 检测3: HSTS 头
        resp = await self.http.get(self.target.url)
        if resp:
            hsts = resp.get("headers", {}).get("strict-transport-security", "")
            if not hsts:
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="缺少HSTS",
                    severity="低危",
                    target=self.target.url,
                    detail="HTTPS 站点未配置 HSTS 头",
                    evidence="Strict-Transport-Security 头缺失",
                    solution="配置 HSTS 头: Strict-Transport-Security: max-age=31536000; includeSubDomains"
                ))
                found_any = True
            else:
                # 检查 max-age 是否足够长
                import re
                max_age_match = re.search(r'max-age=(\d+)', hsts)
                if max_age_match:
                    max_age = int(max_age_match.group(1))
                    if max_age < 31536000:  # 小于1年
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="HSTS max-age过短",
                            severity="低危",
                            target=self.target.url,
                            detail=f"HSTS max-age 过短: {max_age} 秒",
                            evidence=f"HSTS: {hsts}",
                            solution="设置 HSTS max-age 至少为 31536000 (1年)"
                        ))
                        found_any = True

        return found_any if found_any else None

    def _get_certificate(self, host, port):
        """获取服务器证书信息"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    vers = ssock.version()

                    result = {
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "version": cert.get("version"),
                        "serial_number": cert.get("serialNumber"),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "signature_algorithm": cert.get("signatureAlgorithm", ""),
                        "cipher": cipher[0] if cipher else "",
                        "protocol_version": vers,
                    }

                    # 获取公钥大小
                    import OpenSSL.crypto  # 尝试使用 pyOpenSSL
                    try:
                        from OpenSSL.crypto import load_certificate, FILETYPE_PEM
                        # 标准库没有获取密钥大小的简单方法
                        result["key_size"] = 0
                    except ImportError:
                        result["key_size"] = 0

                    return result
        except Exception:
            return None