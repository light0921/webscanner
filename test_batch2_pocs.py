#!/usr/bin/env python3
"""快速测试第二批 40 个新 POC 在 baidu.com 上能否正常加载执行"""

import asyncio
import sys
sys.path.insert(0, '.')

from utils.http import AsyncHTTP
from core.target import Target
from utils.logger import Logger
from modules.vuln_scan import POC_REGISTRY

TARGET_URL = "https://baidu.com"

# 第二批 40 个新 POC（对应截图中的列表）
NEW_POC_KEYS = [
    # 图1 - 通用中间件/服务
    "ElasticsearchUnauth", "RedisUnauth", "NacosUnauth", "MinIOUnauth",
    "ThinkPHPRCE", "WebLogicRCE", "ConfluenceRCE", "SolrUnauth",
    "ActiveMQRCE", "WebDAVUpload",
    # 图2 - 国产OA/ERP/DB
    "SeeyonOA", "TongdaOA", "TongWeb", "YonyouNC", "KingdeeCloud",
    "FineReport", "WanhuOA", "LandrayOA", "SangforVPN", "DamengDB",
    # 图3+4 - 更多国产软件
    "WeaverEOffice", "HongfanOA", "HuatianOA", "WeaverEBridge",
    "YonyouU8Cloud", "YonyouChanjet", "KingdeeEAS", "InspurIgap",
    "KingbaseES", "InforBus", "BESAppServer", "TongLinkQ",
    "OpenBASE", "TRSMAS", "DahanJCMS", "Zhengfang",
    "TianrongxinVPN", "H3CiMC", "YisaitongCDG", "QianxinEDR",
]


async def main():
    logger = Logger()
    target = Target(TARGET_URL)
    ok_count = 0
    err_count = 0
    miss_count = 0
    timeout_count = 0

    async with AsyncHTTP(timeout=8, concurrency=10) as http:
        for key in NEW_POC_KEYS:
            if key not in POC_REGISTRY:
                miss_count += 1
                print(f"  [MISS] {key}: 不在注册表中")
                continue

            mod_name, cls_name = POC_REGISTRY[key]
            try:
                mod = __import__(f"modules.poc.{mod_name}", fromlist=[cls_name])
                cls = getattr(mod, cls_name)
                poc = cls(http, target, logger)
                result = await asyncio.wait_for(poc.check(), timeout=15)
                ok_count += 1
                # result 可能是 None / True / dict，统一处理
                status = "HIT" if result else "SAFE"
                detail = ""
                if isinstance(result, dict):
                    detail = f" -> {result.get('name', 'N/A')}"
                elif result is True:
                    detail = " -> (检测完成/有发现，通过logger记录)"
                print(f"  [{status}] {key}{detail}")
            except asyncio.TimeoutError:
                timeout_count += 1
                print(f"  [TIME] {key}: 超时")
            except Exception as e:
                err_count += 1
                print(f"  [ERR] {key}: {type(e).__name__}: {str(e)[:80]}")

    print(f"\n{'='*60}")
    print(f"总计: {len(NEW_POC_KEYS)} 个 POC")
    print(f"  正常执行: {ok_count} 个")
    print(f"  超时: {timeout_count} 个（目标非该服务，属正常）")
    print(f"  代码错误: {err_count} 个")
    print(f"  未注册: {miss_count} 个")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())
