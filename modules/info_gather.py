"""信息收集模块 - 参考FLUX+Yakit指纹库设计"""

import re
import json
import base64
import os
from bs4 import BeautifulSoup
from core.config import SEVERITY_INFO, DATA_DIR
from utils.logger import ScanResult


class InfoGather:
    def __init__(self, http, target, logger):
        self.http = http
        self.target = target
        self.logger = logger
        self.fp_data = self._load_fingerprints()

    def _load_fingerprints(self):
        path = os.path.join(DATA_DIR, "fingerprints.json")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"favicon_hash": {}, "keyword": {"body": {}, "header": {}}}

    async def run(self):
        resp = await self.http.get(self.target.url)
        if not resp:
            self.logger.log(f"  [!] 目标不可达: {self.target.url}")
            return

        self.logger.set_info(f"{self.target.url}_status", resp["status"])
        self.logger.set_info(f"{self.target.url}_server", resp["headers"].get("Server", "Unknown"))
        self.logger.set_info(f"{self.target.url}_title", self._extract_title(resp["text"]))

        await self._fingerprint(resp)
        await self._favicon_fingerprint()
        await self._waf_detect(resp)
        await self._header_leak(resp)
        await self._cms_detect(resp)

    async def run_for_paths(self, urls: List[str]):
        """对爬虫发现的多个路径做轻量级指纹检测（只跑 _fingerprint / _waf_detect / _cms_detect / _header_leak）"""
        for url in urls:
            try:
                resp = await self.http.get(url)
                if not resp:
                    continue
                await self._fingerprint(resp, label=url)
                await self._waf_detect(resp, label=url)
                await self._cms_detect(resp, label=url)
                await self._header_leak(resp, label=url)
            except Exception:
                continue

    def _extract_title(self, html: str) -> str:
        try:
            soup = BeautifulSoup(html, "html.parser")
            title = soup.find("title")
            return title.get_text(strip=True) if title else "N/A"
        except Exception:
            return "N/A"

    async def _favicon_fingerprint(self):
        """favicon hash 指纹识别"""
        favicon_urls = [
            f"{self.target.base_url}/favicon.ico",
            f"{self.target.base_url}/favicon.png",
        ]
        for url in favicon_urls:
            resp = await self.http.get(url)
            if resp and resp["status"] == 200 and len(resp["text"]) > 0:
                favicon_hash = self._mmh3_hash(resp["text"].encode("utf-8", errors="replace"))
                matches = self._match_favicon_hash(favicon_hash)
                if matches:
                    self.logger.set_info(f"{self.target.url}_favicon", matches)
                    self.logger.add_result(ScanResult(
                        module="信息收集", name="Favicon指纹识别", severity=SEVERITY_INFO,
                        target=url,
                        detail=f"favicon hash [{favicon_hash}] 匹配: {', '.join(matches)}",
                    ))
                break

    def _mmh3_hash(self, data: bytes) -> str:
        """计算MurMurHash3 (兼容Shodan/FOFA)"""
        try:
            import mmh3
            return str(mmh3.hash(data))
        except ImportError:
            #  fallback: 用base64前8位做简易标识
            return base64.b64encode(data[:16]).decode()[:12]

    def _match_favicon_hash(self, favicon_hash: str) -> list:
        """从JSON指纹库匹配favicon hash"""
        matches = []
        for name, hashes in self.fp_data.get("favicon_hash", {}).items():
            if favicon_hash in hashes:
                matches.append(name)
        return matches

    async def _fingerprint(self, resp, label: str = None):
        headers = resp["headers"]
        text = resp["text"]
        fingerprints = []
        target_url = label or self.target.url
        info_key = f"{target_url}_fingerprint"

        # 通用指纹 - 参考FLUX分类
        fp_map = {
            "Apache": ("Server", r"Apache[/\d\.]*"),
            "Nginx": ("Server", r"nginx[/\d\.]*"),
            "IIS": ("Server", r"Microsoft-IIS[/\d\.]*"),
            "Tomcat": ("Server", r"Apache-Coyote|Tomcat"),
            "Jetty": ("Server", r"Jetty[/\d\.]*"),
            "PHP": ("X-Powered-By", r"PHP[/\d\.]*"),
            "ASP.NET": ("X-AspNet-Version", r"."),
            "Express.js": ("X-Powered-By", r"Express"),
            "ThinkPHP": (None, r"ThinkPHP|/think|十年磨一剑"),
            "Spring": (None, r"Whitelabel Error Page|spring|Spring Boot"),
            "Django": (None, r"csrfmiddlewaretoken|Django"),
            "Laravel": (None, r"laravel_session|Laravel"),
            "WordPress": (None, r"/wp-content/|/wp-includes/|wp-json"),
            "Drupal": (None, r"Drupal\.settings|/sites/default/files"),
            "Joomla": (None, r"/media/jui|Joomla!"),
            "Discuz": (None, r"discuz|comsenz"),
            "DedeCMS": (None, r"dede_ajax|DedeCMS|power by dede"),
            "Shiro": (None, r"rememberMe|shiro"),
            "Fastjson": (None, r"fastjson|com\.alibaba"),
            "Struts2": (None, r"struts|\.do\?|\.action\?"),
            "WebLogic": ("Server", r"WebLogic|weblogic"),
            "Jboss": ("X-Powered-By", r"JBoss|jboss"),
        }

        for name, (header_key, pattern) in fp_map.items():
            if header_key:
                val = headers.get(header_key, "")
                if re.search(pattern, val, re.I):
                    fingerprints.append(name)
            else:
                if re.search(pattern, text, re.I):
                    fingerprints.append(name)

        if fingerprints:
            # 避免重复记录相同目标+指纹
            existing = self.logger.info_data.get(info_key, [])
            new_fps = [f for f in fingerprints if f not in existing]
            if new_fps:
                self.logger.set_info(info_key, existing + new_fps)
                self.logger.add_result(ScanResult(
                    module="信息收集", name="技术指纹识别", severity=SEVERITY_INFO,
                    target=target_url,
                    detail=f"识别到技术栈: {', '.join(new_fps)}",
                    evidence=f"Server: {headers.get('Server', 'N/A')}"
                ))

    async def _waf_detect(self, resp, label: str = None):
        headers = resp["headers"]
        target_url = label or self.target.url
        waf_signatures = {
            "Cloudflare": ("Server", r"cloudflare|Cloudflare"),
            "阿里云WAF": ("Server", r"AliyunWAF|aliyun|WAF"),
            "腾讯云WAF": (None, r"Tencent\s*WAF|waf\.tencent|X-Tencent-Uin"),
            "安全狗": (None, r"safedog|wangzhanbao|404\.safedog\.cn"),
            "D盾": (None, r"D\-盾|D盾|D_Security"),
            "ModSecurity": (None, r"mod_security|Mod_Security"),
            "玄武盾": (None, r"xuanwudun|XuanWuDun"),
            "安恒明鉴": (None, r"mingjian|dbappwaf"),
            "长亭雷池": (None, r"Chaitin|SafeLine|雷池"),
            "360网站卫士": (None, r"360wzb|360wangzhan"),
        }
        for name, (header_key, pattern) in waf_signatures.items():
            source = headers.get(header_key, "") if header_key else resp["text"]
            if re.search(pattern, source, re.I):
                self.logger.add_result(ScanResult(
                    module="信息收集", name="WAF检测", severity=SEVERITY_INFO,
                    target=target_url,
                    detail=f"检测到 {name} 防护",
                    evidence=f"Header/Body 匹配: {name}"
                ))
                # 通知 HTTP 层启用 WAF 避让策略
                self.http.waf_detected = True
                self.http.adaptive_delay = 2.0  # 立即启用 2 秒延迟
                if not self.http._waf_alerted:
                    print(f"[!] WAF  detected ({name})，启用避让策略: delay=2s")
                    self.http._waf_alerted = True
                break

    async def _header_leak(self, resp, label: str = None):
        sensitive_headers = ["X-Powered-By", "X-AspNet-Version", "X-Generator",
                             "X-Runtime", "Server", "X-Frame-Options",
                             "X-XSS-Protection", "X-Content-Type-Options",
                             "Strict-Transport-Security", "Content-Security-Policy"]
        leaks = []
        missing_security = []
        for h in sensitive_headers:
            val = resp["headers"].get(h)
            if val:
                leaks.append(f"{h}: {val}")
        # 检查缺失的安全头
        security_headers = ["X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security"]
        for h in security_headers:
            if h not in resp["headers"]:
                missing_security.append(h)

        target_url = label or self.target.url
        if leaks:
            self.logger.add_result(ScanResult(
                module="信息收集", name="HTTP响应头信息泄露", severity=SEVERITY_INFO,
                target=target_url,
                detail="响应头包含服务器技术信息" + (f"，缺失安全头: {', '.join(missing_security)}" if missing_security else ""),
                evidence="; ".join(leaks)
            ))

    async def _cms_detect(self, resp, label: str = None):
        """CMS检测 - 合并内置规则+JSON指纹库"""
        target_url = label or self.target.url
        info_key = f"{target_url}_cms"

        # 内置正则规则
        cms_signatures = {
            "WordPress": r"wp-content|wp-includes|wp-json",
            "Drupal": r"Drupal\.settings|/sites/default/files",
            "Joomla": r"/media/jui|Joomla!",
            "Discuz": r"discuz|comsenz",
            "DedeCMS": r"dede_ajax|DedeCMS|power by dede",
            "ThinkPHP": r"ThinkPHP|thinkphp|十年磨一剑",
            "Shiro": r"rememberMe",
            "Spring Boot": r" actuator|/env|/health|Whitelabel",
            "Fastjson": r"fastjson",
            "Struts2": r"struts|\.do\?|\.action\?",
            "WebLogic": r"WebLogic|weblogic",
            "致远OA": r"seeyon|致远互联|M3 Server",
            "泛微OA": r"wui|ecology|泛微|E-cology",
            "通达OA": r"Office Anywhere|tongda|通达OA",
            "用友NC": r"用友|yonyou|NC",
            "金蝶EAS": r"金蝶|Kingdee|EAS",
        }
        detected = []
        for cms, pattern in cms_signatures.items():
            if re.search(pattern, resp["text"], re.I):
                detected.append(cms)

        # JSON指纹库 keyword 检测 (body)
        body_fp = self.fp_data.get("keyword", {}).get("body", {})
        for cms, keywords in body_fp.items():
            if all(kw in resp["text"] for kw in keywords):
                if cms not in detected:
                    detected.append(cms)

        # JSON指纹库 keyword 检测 (header)
        header_fp = self.fp_data.get("keyword", {}).get("header", {})
        headers_str = str(resp["headers"])
        for cms, keywords in header_fp.items():
            if all(kw in headers_str for kw in keywords):
                if cms not in detected:
                    detected.append(cms)

        if detected:
            existing = self.logger.info_data.get(info_key, [])
            new_cms = [c for c in detected if c not in existing]
            if new_cms:
                self.logger.set_info(info_key, existing + new_cms)
                self.logger.add_result(ScanResult(
                    module="信息收集", name="CMS/框架识别", severity=SEVERITY_INFO,
                    target=target_url,
                    detail=f"检测到: {', '.join(new_cms)}",
                ))
