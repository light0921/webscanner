"""扫描引擎"""

import asyncio
import json
import time
from typing import List, Optional
from urllib.parse import urlparse
from core.target import Target, parse_targets
from utils.http import AsyncHTTP
from utils.logger import Logger
from modules.info_gather import InfoGather
from modules.asset_discovery import AssetDiscovery
from modules.vuln_scan import VulnScan
from modules.crawler import Crawler
from modules.subdomain_discovery import SubdomainDiscovery
from modules.oob import OOBServer, OOBClient
from modules.auth_manager import AuthManager


class ScannerEngine:
    def __init__(
        self,
        targets: List[str],
        concurrency: int = 50,
        timeout: int = 10,
        modules: Optional[List[str]] = None,
        proxies: Optional[List[str]] = None,
        retry: int = 2,
        retry_delay: float = 1.0,
        cookies: Optional[dict] = None,
        crawl_depth: int = 3,
        crawl_max_urls: int = 500,
        allow_redirects: bool = True,
        skip_pocs: Optional[List[str]] = None,
        rate_limit: int = 0,
        delay_ms: int = 0,
        verify_ssl: bool = False,
        only_pocs: Optional[List[str]] = None,
        passive_mode: bool = False,
        poc_concurrency: int = 10,
        poc_timeout: int = 30,
        resume_data: Optional[dict] = None,
        progress_file: str = ".webscanner_progress.json",
        oob_enabled: bool = False,
        oob_host: str = "0.0.0.0",
        oob_http_port: int = 8080,
        oob_dns_port: int = 5353,
        oob_domain_suffix: str = "oob.local",
        oob_external_host: Optional[str] = None,
        auth_config: Optional[dict] = None,
        auth_config_file: Optional[str] = None,
        nuclei_templates_dir: Optional[str] = None,
        nuclei_max_templates: int = 0,
    ):
        self.targets = parse_targets(targets)
        self.concurrency = concurrency
        self.timeout = timeout
        self.modules = modules or ["info", "asset", "vuln"]
        self.proxies = proxies or []
        self.retry = retry
        self.retry_delay = retry_delay
        self.cookies = cookies or {}
        self.crawl_depth = crawl_depth
        self.crawl_max_urls = crawl_max_urls
        self.allow_redirects = allow_redirects
        self.skip_pocs = skip_pocs or []
        self.rate_limit = rate_limit
        self.delay_ms = delay_ms
        self.verify_ssl = verify_ssl
        self.only_pocs = only_pocs
        self.passive_mode = passive_mode
        self.poc_concurrency = poc_concurrency
        self.poc_timeout = poc_timeout
        self.nuclei_templates_dir = nuclei_templates_dir
        self.nuclei_max_templates = nuclei_max_templates
        self.logger = Logger()
        self.http: Optional[AsyncHTTP] = None

        # 断点续扫
        self.resume_data = resume_data or {}
        self.progress_file = progress_file
        self._completed_targets: set = set()
        self._save_lock = asyncio.Lock()
        self._started_at = time.strftime("%Y-%m-%dT%H:%M:%S")

        # OOB 反连平台
        self.oob_enabled = oob_enabled
        self.oob_server: Optional[OOBServer] = None
        self.oob_client: Optional[OOBClient] = None
        if self.oob_enabled:
            self.oob_server = OOBServer(
                http_host=oob_host,
                http_port=oob_http_port,
                dns_host=oob_host,
                dns_port=oob_dns_port,
                domain_suffix=oob_domain_suffix,
                external_host=oob_external_host,
            )
            self.oob_client = OOBClient(
                store=self.oob_server.store,
                http_base_url=f"http://{oob_external_host or oob_host}:{oob_http_port}",
                dns_domain_suffix=oob_domain_suffix,
            )

        # 认证配置
        self.auth_config = auth_config
        self.auth_config_file = auth_config_file
        self.auth_manager: Optional[AuthManager] = None

        # 恢复之前的结果和日志（同步，在 __init__ 中完成）
        if self.resume_data:
            for r in self.resume_data.get("results", []):
                from utils.logger import ScanResult
                sr = ScanResult(
                    module=r.get("module", ""),
                    name=r.get("name", ""),
                    severity=r.get("severity", "info"),
                    target=r.get("target", ""),
                    detail=r.get("detail", ""),
                    evidence=r.get("evidence", ""),
                    solution=r.get("solution", ""),
                    request_raw=r.get("request_raw", ""),
                    response_raw=r.get("response_raw", ""),
                )
                self.logger.results.append(sr)
            for log in self.resume_data.get("logs", []):
                self.logger.logs.append(log)
            self.logger.info_data.update(self.resume_data.get("info_data", {}))
            self._completed_targets = set(self.resume_data.get("completed_targets", []))

    async def run(self):
        # ===== 断点续扫：过滤已完成目标 =====
        completed_from_resume = set(self.resume_data.get("completed_targets", []))
        if completed_from_resume:
            original = len(self.targets)
            self.targets = [t for t in self.targets if t.url not in completed_from_resume]
            skipped = original - len(self.targets)
            if skipped > 0:
                self.logger.log(f"[*] 断点续扫: 跳过 {skipped} 个已完成目标")

        total = len(self.targets)
        self.logger.log(f"扫描目标: {total} 个")
        self.logger.log(f"加载模块: {', '.join(self.modules)}")
        self.logger.log("-" * 50)

        # 进度计数器（并发安全）
        self._completed = 0
        self._total = total
        self._progress_lock = asyncio.Lock()

        async def _track(target: "Target"):
            """包装扫描函数，完成后更新进度"""
            try:
                await self._scan_target(target)
            finally:
                async with self._progress_lock:
                    self._completed += 1
                    done = self._completed
                self._completed_targets.add(target.url)
                self.logger.log(f"[进度 {done}/{total}] 完成: {target.url}")

        # 启动 OOB 反连服务（如果启用）
        if self.oob_enabled and self.oob_server:
            try:
                await self.oob_server.start()
                self.logger.log(f"[*] OOB 反连平台已启动: HTTP={self.oob_server.http.external_host}:{self.oob_server.http.port}")
            except Exception as e:
                self.logger.log(f"[!] OOB 服务启动失败: {e}")
                self.oob_enabled = False

        # 启动后台进度保存任务
        progress_task = asyncio.create_task(self._progress_saver())

        try:
            async with AsyncHTTP(
                concurrency=self.concurrency,
                timeout=self.timeout,
                proxies=self.proxies,
                retry=self.retry,
                retry_delay=self.retry_delay,
                cookies=self.cookies,
                allow_redirects=self.allow_redirects,
                rate_limit=self.rate_limit,
                delay_ms=self.delay_ms,
                verify_ssl=self.verify_ssl,
                oob_client=self.oob_client,
                auth_manager=None,  # 先初始化为 None，等 http 创建后再绑定
            ) as self.http:
                # ========== 认证管理：初始化并登录 ==========
                if self.auth_config or self.auth_config_file:
                    if self.auth_config_file:
                        self.auth_manager = AuthManager.from_file(
                            self.http, self.logger, self.auth_config_file
                        )
                    elif self.auth_config:
                        self.auth_manager = AuthManager.from_dict(
                            self.http, self.logger, self.auth_config
                        )
                    if self.auth_manager:
                        self.http.auth = self.auth_manager
                        await self.auth_manager.start()

                tasks = [_track(t) for t in self.targets]
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            progress_task.cancel()
            try:
                await progress_task
            except asyncio.CancelledError:
                pass
            # 最后一次保存 + 清理进度文件
            await self._save_progress(final=True)
            # 停止 OOB 服务
            if self.oob_enabled and self.oob_server:
                try:
                    await self.oob_server.stop()
                    self.logger.log("[*] OOB 反连平台已停止")
                except Exception:
                    pass
            # 停止认证管理器
            if self.auth_manager:
                try:
                    await self.auth_manager.stop()
                    self.logger.log("[*] 认证管理器已停止")
                except Exception:
                    pass

        self.logger.log("-" * 50)
        summary = self.logger.summary()
        self.logger.log(
            f"扫描完成. 结果: 严重{summary['critical']} "
            f"高危{summary['high']} 中危{summary['medium']} "
            f"低危{summary['low']} 信息{summary['info']}"
        )
        return self.logger

    async def _progress_saver(self):
        """后台任务：每 30 秒保存一次进度"""
        while True:
            try:
                await asyncio.sleep(30)
                await self._save_progress()
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _save_progress(self, final: bool = False):
        """序列化当前进度到 JSON 文件"""
        async with self._save_lock:
            data = {
                "started_at": self._started_at,
                "completed_targets": list(self._completed_targets | set(self.resume_data.get("completed_targets", []))),
                "pending_targets": [t.url for t in self.targets if t.url not in self._completed_targets],
                "results": [r.to_dict() for r in self.logger.results],
                "logs": self.logger.logs,
                "info_data": self.logger.info_data,
            }
            try:
                with open(self.progress_file, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                if final and not data["pending_targets"]:
                    # 全部完成，删除进度文件
                    import os
                    if os.path.exists(self.progress_file):
                        os.remove(self.progress_file)
            except Exception:
                pass

    async def _scan_target(self, target: Target):
        self.logger.log(f"[目标] {target.url}")

        # ========== 阶段1：并行启动 subdomain + crawler + info(根URL) + asset ==========
        sub = None
        crawler = None
        info = None
        asset = None

        stage1_tasks = []
        stage1_names = []

        if "subdomain" in self.modules:
            sub = SubdomainDiscovery(self.http, target, self.logger)
            stage1_names.append("subdomain")
            stage1_tasks.append(sub.run())

        if "crawl" in self.modules:
            crawler = Crawler(
                self.http, target, self.logger,
                max_depth=self.crawl_depth,
                max_urls=self.crawl_max_urls,
            )
            stage1_names.append("crawler")
            stage1_tasks.append(crawler.run())

        if "info" in self.modules:
            info = InfoGather(self.http, target, self.logger)
            stage1_names.append("info")
            stage1_tasks.append(info.run())

        if "asset" in self.modules:
            asset = AssetDiscovery(self.http, target, self.logger)
            stage1_names.append("asset")
            stage1_tasks.append(asset.run())

        if stage1_tasks:
            await asyncio.gather(*stage1_tasks, return_exceptions=True)

        # 收集子域名额外 URL
        extra_urls = []
        if sub:
            found_subs = sub.get_found()
            scheme = urlparse(target.url).scheme or "http"
            for sub_url in found_subs:
                extra_urls.append(f"{scheme}://{sub_url}")

        # 收集爬虫额外 URL
        if crawler:
            extra_urls.extend(crawler.get_all_urls())

        # ========== 提取指纹标签，用于 POC 智能匹配 ==========
        fingerprint_tags = []
        if info:
            fp_key = f"{target.url}_fingerprint"
            cms_key = f"{target.url}_cms"
            fingerprint_tags.extend(t.lower() for t in self.logger.info_data.get(fp_key, []))
            fingerprint_tags.extend(t.lower() for t in self.logger.info_data.get(cms_key, []))
            if fingerprint_tags:
                self.logger.log(
                    f"  [指纹匹配] 识别到技术栈: {', '.join(fingerprint_tags)}"
                )

        # ========== 阶段2：并行启动 vuln 主扫描 + 爬虫反哺 + 含参URL扫描 ==========
        stage2_tasks = []

        if "vuln" in self.modules:
            vuln = VulnScan(
                self.http, target, self.logger,
                skip_pocs=self.skip_pocs,
                only_pocs=self.only_pocs,
                passive_mode=self.passive_mode,
                poc_concurrency=self.poc_concurrency,
                poc_timeout=self.poc_timeout,
                fingerprint_tags=fingerprint_tags,
                nuclei_templates_dir=self.nuclei_templates_dir,
                nuclei_max_templates=self.nuclei_max_templates,
            )
            stage2_tasks.append(vuln.run())

        # 爬虫反哺 + 含参URL扫描（被动模式下不跑）
        if not self.passive_mode and crawler:
            crawler_top_paths = self._get_top_paths(crawler.discovered, limit=10)
            if info and crawler_top_paths:
                self.logger.log(
                    f"  [信息收集] 对爬虫发现的 {len(crawler_top_paths)} 个路径做指纹检测"
                )
                stage2_tasks.append(info.run_for_paths(crawler_top_paths))

            urls_with_params = []
            try:
                urls_with_params = crawler.get_urls_with_params()
            except Exception:
                pass

            for url, params in urls_with_params[:30]:  # 限制数量防止过多
                vuln_page = VulnScan(
                    self.http, target, self.logger,
                    skip_pocs=self.skip_pocs,
                    only_pocs=self.only_pocs,
                    passive_mode=self.passive_mode,
                    poc_concurrency=self.poc_concurrency,
                    poc_timeout=self.poc_timeout,
                    fingerprint_tags=fingerprint_tags,
                    attack_url=url,
                    attack_params=params,
                    nuclei_templates_dir=self.nuclei_templates_dir,
                    nuclei_max_templates=self.nuclei_max_templates,
                )
                stage2_tasks.append(vuln_page.run())

        if stage2_tasks:
            await asyncio.gather(*stage2_tasks, return_exceptions=True)

    def _get_top_paths(self, discovered: List[str], limit: int = 10) -> List[str]:
        """从爬虫结果中提取 TOP N 个不同路径（去重域名，按路径多样性排序）"""
        from urllib.parse import urlparse
        seen_paths = set()
        paths = []
        for url in discovered:
            parsed = urlparse(url)
            path = parsed.path.rstrip("/") or "/"
            if path in seen_paths:
                continue
            seen_paths.add(path)
            paths.append(url)
            if len(paths) >= limit:
                break
        return paths
