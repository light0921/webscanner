"""WebDAV PUT 任意文件上传检测 POC

检测目标是否启用 WebDAV 并允许 PUT/MOVE/MKCOL 方法。
可导致直接上传 webshell，常见于 IIS/Apache/Nginx 错误配置。
"""

import hashlib
import time
from typing import Optional

from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM


class WebDAVUploadPOC(BasePOC):
    tags = ["webdav", "upload", "config"]
    name = "WebDAV PUT 任意文件上传"
    severity = SEVERITY_CRITICAL
    category = "配置错误"

    # 常见 WebDAV 路径
    WEBDAV_PATHS = [
        "/", "/webdav/", "/dav/", "/uploads/",
        "/files/", "/data/", "/remote.php/webdav/",
        "/public/", "/shared/", "/documents/",
    ]

    async def check(self) -> Optional[bool]:
        target = self.target.url.rstrip("/")

        # 1. OPTIONS 探测所有路径
        for dav_path in self.WEBDAV_PATHS:
            url = f"{target}{dav_path}"
            resp = await self.http.options(url)
            if not resp:
                continue

            allow = resp.get("headers", {}).get("Allow", "")
            dav_header = resp.get("headers", {}).get("DAV", "")
            status = resp.get("status", 0)

            # 检查是否支持 WebDAV 方法
            allow_upper = allow.upper()
            has_put = "PUT" in allow_upper
            has_mkcol = "MKCOL" in allow_upper
            has_move = "MOVE" in allow_upper
            has_copy = "COPY" in allow_upper
            has_dav = "1" in dav_header or "2" in dav_header or "3" in dav_header

            if not (has_put or has_mkcol or has_dav):
                continue

            self.logger.log(f"  [WebDAV] 发现 WebDAV 方法: {allow[:100]} @ {dav_path}")

            # 2. 尝试 PUT 上传无害测试文件
            test_content = (
                f"WebScanner WebDAV test file\n"
                f"Timestamp: {time.time()}\n"
                f"Hash: {hashlib.md5(str(time.time()).encode()).hexdigest()[:8]}\n"
                f"This file can be safely deleted.\n"
            )
            test_filename = f"webscanner_test_{hashlib.md5(str(time.time()).encode()).hexdigest()[:6]}.txt"
            test_url = f"{url.rstrip('/')}/{test_filename}"

            put_resp = await self.http.put(
                test_url,
                data=test_content,
                headers={"Content-Type": "text/plain"},
                use_cache=False,
            )

            if not put_resp:
                continue

            put_status = put_resp.get("status", 0)

            # PUT 成功: 200/201/204/207
            if put_status in (200, 201, 204, 207):
                # 3. 验证文件是否真的写入
                verify_resp = await self.http.get(test_url, use_cache=False)
                if verify_resp and verify_resp.get("status") == 200:
                    verify_text = verify_resp.get("text", "")
                    if "WebScanner WebDAV test" in verify_text:
                        # 4. 尝试 DELETE 清理
                        await self.http.delete(test_url, use_cache=False)

                        self.logger.add_result(ScanResult(
                            module="漏洞扫描",
                            name=self.name,
                            severity=SEVERITY_CRITICAL,
                            target=test_url,
                            detail=(
                                f"WebDAV PUT 方法可上传任意文件！\n"
                                f"路径: {dav_path}\n"
                                f"测试文件: {test_filename}\n"
                                f"PUT 状态: {put_status} → GET 验证成功\n"
                                f"攻击者可直接上传 webshell 实现远程代码执行。"
                            ),
                            evidence=(
                                f"PUT {test_url} → HTTP {put_status}\n"
                                f"GET {test_url} → HTTP 200 (内容已验证)\n"
                                f"允许的方法: {allow}\n"
                                f"DAV header: {dav_header}"
                            ),
                            solution=(
                                "1. 禁用不必要的 WebDAV 方法:\n"
                                "   IIS: web.config 中移除 WebDAV 模块\n"
                                "   Apache: <LimitExcept GET POST> Deny from all </LimitExcept>\n"
                                "   Nginx: limit_except GET POST HEAD { deny all; }\n"
                                "2. 如果确实需要 WebDAV，必须配置认证\n"
                                "3. 限制可上传的文件扩展名（禁止 .asp/.php/.jsp 等）\n"
                                "4. 对 WebDAV 目录禁用脚本执行权限"
                            ),
                            request_raw=put_resp.get("request_raw", ""),
                            response_raw=put_resp.get("response_raw", ""),
                        ))
                        return True

                # PUT 返回成功但无法读取（可能写入不同路径）
                self.logger.add_result(ScanResult(
                    module="漏洞扫描",
                    name=f"{self.name}（上传返回成功）",
                    severity=SEVERITY_HIGH,
                    target=test_url,
                    detail=(
                        f"PUT 方法返回 {put_status}，但后续 GET 失败。"
                        f"仍需手工验证是否可上传 webshell。\n"
                        f"允许的方法: {allow}"
                    ),
                    evidence=f"PUT {test_url} → HTTP {put_status}",
                    solution="手工验证文件上传可能性，限制 PUT 方法访问",
                ))
                return True

            # PUT 返回 403/405 — 方法可能存在但被禁用
            if put_status in (403, 405):
                self.logger.add_result(ScanResult(
                    module="信息收集",
                    name=f"{self.name}（方法已禁用）",
                    severity=SEVERITY_MEDIUM,
                    target=url,
                    detail=f"WebDAV 方法在 ALLOW 中声明但 PUT 返回 {put_status}",
                    evidence=f"OPTIONS Allow: {allow}\nPUT → HTTP {put_status}",
                    solution="确认 WebDAV 是否正确禁用，移除 ALLOW 头中的 PUT 声明",
                ))

        return None
