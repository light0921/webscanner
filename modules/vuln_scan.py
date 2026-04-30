"""漏洞扫描模块 - POC调度器"""

import asyncio
import os
import importlib
import inspect
from typing import List, Optional

from modules.poc.base import BasePOC


def _auto_discover_pocs() -> dict:
    """自动发现 modules/poc/ 目录下所有 BasePOC 子类，构建注册表

    规则：
    - 遍历 modules/poc/*.py（排除 __init__.py）
    - 导入模块，找 BasePOC 的子类（排除 BasePOC 本身）
    - 键名：优先取 cls.poc_id，其次类名去掉 POC 后缀
    - 值：(模块名, 类名)

    以后新增 POC 只需丢一个 .py 文件到 modules/poc/ 即可，无需改注册表。
    """
    registry = {}
    poc_dir = os.path.join(os.path.dirname(__file__), "poc")

    for filename in sorted(os.listdir(poc_dir)):
        if not filename.endswith(".py") or filename.startswith("_"):
            continue

        module_name = filename[:-3]
        try:
            mod = importlib.import_module(f"modules.poc.{module_name}")
            for class_name, cls in inspect.getmembers(mod, inspect.isclass):
                if not issubclass(cls, BasePOC) or cls is BasePOC:
                    continue
                if not hasattr(cls, "name"):
                    continue

                # 键名：优先 poc_id，其次类名去掉 POC 后缀
                key = getattr(cls, "poc_id", None)
                if not key:
                    key = class_name
                    if key.endswith("POC"):
                        key = key[:-3]

                registry[key] = (module_name, class_name)
        except Exception:
            # 导入失败时静默跳过，由 _build_pocs 的日志捕获
            pass

    return registry


# 自动构建注册表 — 以后新增 POC 只需丢文件进去
POC_REGISTRY = _auto_discover_pocs()

# POC 单目标并发默认值（可在配置文件覆盖）
DEFAULT_POC_CONCURRENCY = 10
# POC 单次 check 超时（秒）
DEFAULT_POC_TIMEOUT = 30


class VulnScan:
    def __init__(
        self,
        http,
        target,
        logger,
        skip_pocs: Optional[List[str]] = None,
        only_pocs: Optional[List[str]] = None,
        attack_url: Optional[str] = None,
        attack_params: Optional[dict] = None,
        passive_mode: bool = False,
        poc_concurrency: int = DEFAULT_POC_CONCURRENCY,
        poc_timeout: int = DEFAULT_POC_TIMEOUT,
        fingerprint_tags: Optional[List[str]] = None,
        nuclei_templates_dir: Optional[str] = None,
        nuclei_max_templates: int = 0,
    ):
        self.http = http
        self.target = target
        self.logger = logger
        self.skip_pocs = skip_pocs or []
        self.only_pocs = only_pocs  # None = 全部，列表 = 只跑指定的
        self.attack_url = attack_url
        self.attack_params = attack_params or {}
        self.passive_mode = passive_mode
        self.poc_concurrency = poc_concurrency
        self.poc_timeout = poc_timeout
        self.fingerprint_tags = fingerprint_tags or []
        self.nuclei_templates_dir = nuclei_templates_dir
        self.nuclei_max_templates = nuclei_max_templates
        self.pocs = self._build_pocs()

    def _build_pocs(self):
        pocs = []

        # ========== 1. 加载原生 Python POC ==========
        for name, (module_name, class_name) in POC_REGISTRY.items():
            # only_pocs 过滤：如果指定了 only_pocs，只加载列表中的
            if self.only_pocs is not None and name not in self.only_pocs:
                continue
            if name in self.skip_pocs:
                continue
            try:
                mod = __import__(f"modules.poc.{module_name}", fromlist=[class_name])
                cls = getattr(mod, class_name)
                # 被动模式：只加载 passive=True 的 POC
                if self.passive_mode and not getattr(cls, "passive", False):
                    continue
                # 指纹标签过滤：如果提供了指纹标签，只加载有交集的 POC（tags 为空则默认保留）
                if self.fingerprint_tags:
                    poc_tags = getattr(cls, "tags", [])
                    if poc_tags:
                        if not any(t in self.fingerprint_tags for t in poc_tags):
                            continue
                poc = cls(self.http, self.target, self.logger, attack_params=self.attack_params)
                pocs.append(poc)
            except Exception as e:
                # 记录加载失败的 POC，方便排查
                self.logger.log(f"  [!] POC 加载失败: {name} ({module_name}.py / {class_name}): {e}")

        # ========== 2. 加载 Nuclei 模板 POC ==========
        if self.nuclei_templates_dir and self.nuclei_max_templates > 0:
            try:
                from modules.nuclei_compat import NucleiTemplateRegistry
                registry = NucleiTemplateRegistry(self.nuclei_templates_dir)
                nuclei_pocs = registry.discover(max_templates=self.nuclei_max_templates)

                for tid, cls in nuclei_pocs.items():
                    # only_pocs / skip_pocs 同样作用于 Nuclei 模板
                    if self.only_pocs is not None and tid not in self.only_pocs:
                        continue
                    if tid in self.skip_pocs:
                        continue
                    # 指纹标签过滤
                    if self.fingerprint_tags:
                        poc_tags = getattr(cls, "tags", [])
                        if poc_tags:
                            if not any(t in self.fingerprint_tags for t in poc_tags):
                                continue
                    poc = cls(self.http, self.target, self.logger, attack_params=self.attack_params)
                    pocs.append(poc)
            except Exception as e:
                self.logger.log(f"  [!] Nuclei 模板加载失败: {e}")

        return pocs

    async def run(self):
        label = ""
        if self.attack_url:
            label = f" → {self.attack_url}"
        self.logger.log(
            f"  [漏洞扫描{label}] 加载 {len(self.pocs)} 个POC，"
            f"并发={self.poc_concurrency}，超时={self.poc_timeout}s"
        )

        # ========== 统一发现插入点并注入所有POC ==========
        if not self.passive_mode:
            shared_points = await self._discover_insertion_points()
            for poc in self.pocs:
                poc._insertion_points = shared_points

        sem = asyncio.Semaphore(self.poc_concurrency)

        async def _run_one(poc: BasePOC):
            async with sem:
                try:
                    await asyncio.wait_for(poc.check(), timeout=self.poc_timeout)
                except asyncio.TimeoutError:
                    self.logger.log(f"  [!] POC {poc.name} 超时 ({self.poc_timeout}s)，已跳过")
                except Exception as e:
                    self.logger.log(f"  [!] POC {poc.name} 异常: {e}")

        await asyncio.gather(*[_run_one(p) for p in self.pocs], return_exceptions=True)

    async def _discover_insertion_points(self) -> list:
        """统一为目标发现插入点，减少POC各自探测的重复请求"""
        try:
            from modules.insertion_points import InsertionPointTester
            tester = InsertionPointTester(self.http, self.target, self.logger)
            if self.attack_url and self.attack_params:
                return await tester.discover(
                    url=self.attack_url,
                    attack_params=self.attack_params,
                )
            return await tester.discover(attack_params=self.attack_params)
        except Exception:
            return []
