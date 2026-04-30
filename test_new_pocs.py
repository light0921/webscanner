"""快速验证 4 个新 POC 在 baidu.com 上能正常加载和执行"""

import asyncio
import sys
sys.path.insert(0, ".")

from modules.vuln_scan import POC_REGISTRY
from utils.http import AsyncHTTP
from utils.logger import Logger
from core.target import Target


async def main():
    print("=" * 60)
    print("测试目标: https://baidu.com")
    print("=" * 60)

    logger = Logger()
    target = Target("https://baidu.com")
    poc_names = ["JWTNoneAlgorithm", "DockerAPI", "Ghostcat", "Spring4Shell"]

    async with AsyncHTTP(timeout=8, concurrency=10) as http:
        for name in poc_names:
            print(f"\n>>> [{name}] 开始测试...")
            if name not in POC_REGISTRY:
                print(f"    [ERROR] {name} 未在注册表中找到！")
                continue

            mod_name, cls_name = POC_REGISTRY[name]
            try:
                mod = __import__(f"modules.poc.{mod_name}", fromlist=[cls_name])
                cls = getattr(mod, cls_name)
                poc = cls(http, target, logger)
                result = await poc.check()
                if result:
                    print(f"    [HIT] 发现漏洞！")
                else:
                    print(f"    [OK] 未发现漏洞（符合预期）")
            except Exception as e:
                print(f"    [ERROR] 执行异常: {type(e).__name__}: {e}")

    print("\n" + "=" * 60)
    print("测试完成")
    print("=" * 60)

    # 输出日志中的结果
    if logger.results:
        print(f"\n[日志结果] 共 {len(logger.results)} 条：")
        for r in logger.results:
            print(f"  - [{r.severity}] {r.name}: {r.target}")
    else:
        print("\n[日志结果] 无命中（符合预期，baidu.com 无这些漏洞）")


if __name__ == "__main__":
    asyncio.run(main())
