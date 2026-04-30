"""越权访问 POC - IDOR（直接对象引用）+ 水平/垂直越权"""

import re
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_CRITICAL


class IDORPOC(BasePOC):
    tags = ["idor"]
    name = "越权访问"
    severity = SEVERITY_HIGH
    category = "认证授权漏洞"

    async def check(self):
        """检测 IDOR：改变参数中的 ID 值，看能否访问他人资源"""
        # 常见 ID 参数名
        id_params = ["id", "uid", "user_id", "member_id", "order_id", "pid",
                      "post_id", "article_id", "book_id", "file_id", "course_id",
                      "card_id", "account_id", "profile_id", "cid"]

        test_urls = [
            f"{self.target.url}?id=1",
            f"{self.target.url}?uid=1",
            f"{self.target.url}?user_id=1",
        ]

        for url in test_urls:
            resp1 = await self.http.get(url)
            if not resp1 or resp1["status"] != 200:
                continue

            text1 = resp1["text"]

            # 提取 ID 参数
            for param in id_params:
                match = re.search(rf"[\?\&]({param})=(\d+)", url)
                if not match:
                    continue
                id_name = match.group(1)
                id_val = int(match.group(2))

                # 尝试 ID + 1（同一用户不同资源 or 越权到其他用户）
                alt_url = url.replace(f"{id_name}={id_val}", f"{id_name}={id_val + 100}")
                resp2 = await self.http.get(alt_url)
                if not resp2 or resp2["status"] != 200:
                    continue

                text2 = resp2["text"]

                # 如果响应相同长度但内容不同，可能是越权
                # 或响应相同且包含敏感信息
                sensitive_patterns = [
                    "手机号", "邮箱", "password", "pwd", "身份证",
                    "银行卡", "信用卡", "cvv", "余额",
                    "订单号", "收货地址", "realname", "真实姓名",
                    "email", "phone", "mobile",
                ]

                # 检查两个响应是否有差异
                if text1 != text2:
                    # 提取可能的敏感信息
                    leaked = []
                    for pat in sensitive_patterns:
                        if pat.lower() in text2.lower() and pat.lower() not in text1.lower():
                            leaked.append(pat)

                    if leaked:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="水平越权",
                            severity=SEVERITY_HIGH,
                            target=alt_url,
                            detail=f"参数 {id_name} 改变后可访问他人资源（ID {id_val} → {id_val+100}）",
                            evidence=f"泄露内容关键词: {', '.join(leaked)}",
                            solution=f"后端需验证用户对 {id_name} 参数对应资源的访问权限"
                        ))
                        return True
                    elif len(text2) > 100 and abs(len(text1) - len(text2)) < 50:
                        # 内容相似但不完全相同，可能是不同用户的同类资源
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="水平越权（疑似）",
                            severity=SEVERITY_HIGH,
                            target=alt_url,
                            detail=f"参数 {id_name} 可遍历，疑似越权访问（ID {id_val} → {id_val+100}）",
                            evidence=f"基线响应长度: {len(text1)}，测试响应长度: {len(text2)}",
                            solution="后端需验证用户对资源的访问权限"
                        ))
                        return True

                # 尝试 ID=0 或负数
                zero_url = url.replace(f"{id_name}={id_val}", f"{id_name}=0")
                resp3 = await self.http.get(zero_url)
                if resp3 and resp3["status"] == 200:
                    text3 = resp3["text"]
                    if text3 != text1 and len(text3) > 50:
                        self.logger.add_result(ScanResult(
                            module="漏洞扫描", name="IDOR整数注入",
                            severity=SEVERITY_HIGH,
                            target=zero_url,
                            detail=f"参数 {id_name}=0 可访问未授权数据",
                            evidence=f"响应长度: {len(text3)}",
                            solution="后端对 ID 参数进行边界校验并验证对象归属"
                        ))
                        return True

        return None