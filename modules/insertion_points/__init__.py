"""多插入点自动发现模块

为WebScanner提供统一的"插入点"抽象层，自动从HTTP请求的各个位置
发现可注入参数，使POC只需关注payload和判断逻辑。

核心组件:
    - InsertionPoint: 单个可注入位置的统一数据模型
    - InsertionPointExtractor: 从URL/请求/响应中自动提取插入点
    - InsertionPointTester: POC使用的便捷发现和测试接口

使用示例:
    from modules.insertion_points import InsertionPointTester

    tester = InsertionPointTester(http, target, logger)
    points = await tester.discover()

    for point in points:
        resp = await tester.test(point, "<script>alert(1)</script>")
        if resp and "<script>" in resp["text"]:
            # 发现漏洞
            ...
"""

from .models import InsertionPoint
from .extractor import InsertionPointExtractor
from .tester import InsertionPointTester

__all__ = ["InsertionPoint", "InsertionPointExtractor", "InsertionPointTester"]
