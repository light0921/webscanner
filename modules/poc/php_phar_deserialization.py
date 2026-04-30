"""PHP Phar 反序列化检测 POC

检测 PHP 应用中通过 phar:// 协议触发的反序列化漏洞。
PHP 文件操作函数（file_exists、is_file、include 等）在处理 phar://
流时会自动反序列化 phar 文件的元数据，任何文件操作入口都可能成为攻击面。
"""

from typing import Optional
from urllib.parse import urljoin

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH


class PHPPharDeserializationPOC(BasePOC):
    tags = ["php", "deserialization", "rce"]
    name = "PHP Phar 反序列化"
    severity = SEVERITY_CRITICAL
    category = "代码执行漏洞"

    # 常见 PHP 文件操作入口
    UPLOAD_PATHS = [
        "/upload", "/upload.php", "/file/upload",
        "/api/upload", "/avatar/upload",
    ]

    IMAGE_PATHS = [
        "/image/resize", "/thumbnail", "/avatar",
        "/photo", "/img", "/media",
    ]

    FILE_PATHS = [
        "/file", "/download", "/export",
        "/report", "/pdf", "/csv",
    ]

    # 检测 PHP 指纹
    PHP_INDICATORS = [
        "PHP", "php", ".php",
        "X-Powered-By: PHP",
        "PHPSESSID",
        "laravel", "symfony", "yii",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        # 1. 确认目标为 PHP
        is_php = await self._detect_php()
        if not is_php:
            return None

        # 2. 检查 phar:// 协议是否可访问
        phar_findings = []

        # 测试文件上传入口（phar 文件通过文件上传 + phar:// 触发）
        for path in self.UPLOAD_PATHS + self.FILE_PATHS:
            url = urljoin(target, path)
            resp = await self.http.get(url)
            if not resp:
                continue
            text = resp.get("text", "")
            status = resp.get("status", 0)

            if status in (200, 201, 204, 400, 405, 500):
                # 检测是否接受文件上传或文件路径参数
                upload_indicators = [
                    "multipart/form-data", "enctype",
                    "file", "upload", "Upload",
                    "image", "photo",
                    '<input type="file"',
                ]
                if any(ind.lower() in text.lower() for ind in upload_indicators):
                    phar_findings.append({
                        "url": url,
                        "type": "文件上传入口",
                        "note": "可能用于上传 phar 文件",
                    })

        # 3. 检查文件操作参数（phar:// 可通过 URL 参数注入）
        for path in self.FILE_PATHS + self.IMAGE_PATHS:
            url = urljoin(target, path)
            # 测试常见文件路径参数
            for param in ["file", "path", "url", "src", "image", "img"]:
                test_url = f"{url}?{param}=test.txt"
                resp = await self.http.get(test_url)
                if not resp:
                    continue
                text = resp.get("text", "")
                status = resp.get("status", 0)

                # 如果返回了与文件相关的错误，说明参数被处理了
                file_errors = [
                    "No such file", "not found", "failed to open",
                    "fopen", "file_get_contents",
                    "include", "require",
                    "stream", "wrapper",
                    "Warning:", "Fatal error:",
                    "Exception", "error",
                ]
                if status in (200, 500, 404) and any(
                    err.lower() in text.lower() for err in file_errors
                ):
                    phar_findings.append({
                        "url": test_url,
                        "type": "文件操作入口",
                        "param": param,
                        "note": f"参数 {param} 触发文件操作，可能受 phar:// 反序列化影响",
                    })
                    break

        if phar_findings:
            detail_lines = [
                f"目标为 PHP 应用，发现 {len(phar_findings)} 个潜在 Phar 反序列化入口："
            ]
            for f in phar_findings[:10]:
                param_info = f" (参数: {f['param']})" if f.get("param") else ""
                detail_lines.append(f"  - {f['url']}{param_info} → {f['type']}: {f['note']}")

            detail_lines.extend([
                "",
                "Phar 反序列化攻击链:",
                "  1. 攻击者上传/构造一个包含恶意序列化 payload 的 .phar 文件",
                "  2. 通过 phar://相对路径/文件名 触发文件操作函数",
                "  3. PHP 自动反序列化 phar 文件的 metadata，执行任意代码",
                "",
                "受影响的 PHP 函数（任何文件操作都可能触发）:",
                "  file_exists, is_file, is_dir, file_get_contents,",
                "  fopen, include, require, file, stat, readfile,",
                "  copy, rename, unlink, filesize, filemtime 等",
            ])

            self.logger.add_result(ScanResult(
                module="漏洞扫描",
                name=self.name,
                severity=SEVERITY_CRITICAL,
                target=target,
                detail="\n".join(detail_lines),
                evidence=(
                    f"发现入口: {', '.join(f['url'] for f in phar_findings[:5])}"
                ),
                solution=(
                    "1. 升级 PHP 到 8.0+ (phar 反序列化已默认禁用)\n"
                    "2. 在 php.ini 中设置 phar.readonly=On 禁止写入 phar\n"
                    "3. 对所有文件操作函数的路径参数进行过滤，禁止 phar:// 协议\n"
                    "4. 使用 stream_wrapper_unregister('phar') 完全禁用 phar 流\n"
                    "5. 不要对用户可控的文件路径执行文件操作函数\n"
                    "6. 使用白名单限制文件扩展名和路径"
                ),
            ))
            return True

        # 4. 即使没找到明显入口，PHP 应用仍可能存在隐蔽的 phar 反序列化
        # 做基础探测：尝试触发 phar:// 协议访问
        for path in self.FILE_PATHS[:3]:
            url = urljoin(target, path)
            for param in ["file", "path"]:
                resp = await self.http.get(f"{url}?{param}=phar://test.phar/test")
                if not resp:
                    continue
                text = resp.get("text", "")
                if "phar" in text.lower() or "Phar" in text:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描",
                        name=f"{self.name}（phar协议响应）",
                        severity=SEVERITY_HIGH,
                        target=f"{url}?{param}=phar://test.phar/test",
                        detail="phar:// 协议被服务端识别，可能存在 phar 反序列化漏洞",
                        evidence=text[:400],
                        solution="禁用 phar:// 协议或限制文件操作函数输入",
                    ))
                    return True

        return None

    async def _detect_php(self) -> bool:
        """检测目标是否为 PHP 应用"""
        try:
            resp = await self.http.get(self.target.url)
            if not resp:
                return False
            text = resp.get("text", "")
            headers = resp.get("headers", {})

            combined = text
            for k, v in headers.items():
                combined += f" {k}: {v}"

            php_indicators = [
                "php", "PHP", ".php", "PHPSESSID",
                "X-Powered-By: PHP", "laravel", "Laravel",
                "symfony", "Symfony", "yii", "CodeIgniter",
                "WordPress", "wp-content", "wp-includes",
            ]
            return any(ind.lower() in combined.lower() for ind in php_indicators)
        except Exception:
            return False
