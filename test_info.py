#!/usr/bin/env python3
"""快速调试：直接测试信息收集模块"""
import asyncio
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.http import AsyncHTTP
from utils.logger import Logger
from core.target import Target
from modules.info_gather import InfoGather

async def main():
    target = Target("http://baidu.com")
    logger = Logger()

    async with AsyncHTTP(concurrency=10, timeout=10) as http:
        print(">>> 开始请求 http://baidu.com ...")
        resp = await http.get(target.url)
        if not resp:
            print("!!! 请求失败，resp 为 None")
            return
        print(f">>> HTTP 状态: {resp['status']}")
        print(f">>> 响应长度: {len(resp['text'])}")
        print(f">>> Server: {resp['headers'].get('Server', 'N/A')}")
        print(f">>> 响应前200字符: {resp['text'][:200]}")

        print("\n>>> 开始信息收集...")
        info = InfoGather(http, target, logger)
        await info.run()

        print(f"\n>>> 信息收集完成，结果数: {len(logger.results)}")
        for r in logger.results:
            print(f"    [{r.severity}] {r.name} -> {r.target}")
        
        print(f"\n>>> info_data: {logger.info_data}")

    print("\n>>> 测试完成")

if __name__ == "__main__":
    asyncio.run(main())
