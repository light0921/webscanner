"""速率限制绕过 POC - 短信/邮箱轰炸 + 验证码暴力破解"""

import time
import asyncio
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_MEDIUM, SEVERITY_HIGH


class RateLimitBypassPOC(BasePOC):
    tags = ["rate_limit"]
    name = "速率限制绕过/短信轰炸"
    severity = SEVERITY_MEDIUM
    category = "业务安全漏洞"

    async def check(self):
        """检测短信/邮箱轰炸漏洞"""
        send_paths = [
            "/api/sms/send",
            "/api/sms",
            "/sendSms",
            "/sms/send",
            "/user/sms",
            "/login/sms",
            "/api/sendCode",
            "/api/code/sms",
            "/register/sms",
            "/forget/sms",
            "/send_code",
            "/api/mail/send",
            "/mail/send",
            "/sendEmail",
        ]

        # 先确认发送端点
        endpoint = None
        for path in send_paths:
            url = self._build_url(path)
            resp = await self.http.get(url)
            if resp and resp["status"] in (200, 405):
                endpoint = url
                break

        if not endpoint:
            # 尝试 POST 探测
            for path in send_paths:
                url = self._build_url(path)
                resp = await self.http.post(url, json={"mobile": "13800138000"})
                if resp and resp["status"] in (200, 201, 400, 500):
                    endpoint = url
                    break

        if not endpoint:
            return None

        # 轰炸测试：短时间内发送多次
        count = 0
        responses = []
        phone = "13800138000"

        for i in range(10):
            resp = await self.http.post(
                endpoint,
                json={"phone": phone, "mobile": phone, "tel": phone}.get(
                    self._detect_param(endpoint), phone
                )
            )
            if resp:
                responses.append(resp["status"])
                if resp["status"] in (200, 201):
                    count += 1
            await asyncio.sleep(0.1)

        if count >= 5:
            # 全部或大部分都成功 = 无速率限制
            self.logger.add_result(ScanResult(
                module="漏洞扫描", name="短信/邮箱轰炸",
                severity=SEVERITY_HIGH,
                target=endpoint,
                detail=f"10次请求中 {count} 次成功，发送端点无速率限制，存在短信/邮箱轰炸风险",
                evidence=f"响应码: {responses[:5]}",
                solution="后端实现发送频率限制（如同号码1分钟不超过1次）、图形验证码或Token校验"
            ))
            return True
        elif count >= 2:
            # 部分成功 = 限制宽松
            self.logger.add_result(ScanResult(
                module="漏洞扫描", name="短信/邮箱轰炸（弱限制）",
                severity=SEVERITY_MEDIUM,
                target=endpoint,
                detail=f"10次请求中 {count} 次成功，限制较弱",
                evidence=f"响应码: {responses[:5]}",
                solution="加强速率限制，配合图形验证码"
            ))
        return None

    def _detect_param(self, url: str) -> str:
        """根据 URL 路径判断参数名"""
        if "sms" in url:
            return "mobile"
        if "mail" in url or "email" in url:
            return "email"
        return "phone"


class OTPBruteForcePOC(BasePOC):
    name = "验证码暴力破解"
    severity = SEVERITY_HIGH
    category = "业务安全漏洞"

    async def check(self):
        """检测验证码是否可暴力破解（4-6位数字验证码）"""
        verify_paths = [
            "/api/verify",
            "/verify/sms",
            "/check/code",
            "/login/verify",
            "/api/sms/verify",
            "/reset/verify",
            "/api/check",
        ]

        endpoint = None
        for path in verify_paths:
            url = self._build_url(path)
            resp = await self.http.post(url, json={"code": "123456"})
            if resp and resp["status"] in (200, 400, 401, 404, 405):
                endpoint = url
                break

        if not endpoint:
            return None

        # 探测验证码长度和有效期特征
        # 1. 尝试错误验证码
        resp_err = await self.http.post(endpoint, json={"code": "000000"})
        if not resp_err:
            return None
        text_err = resp_err.get("text", "")

        # 2. 尝试正确验证码（如果接口响应有明显区分）
        resp_ok = await self.http.post(endpoint, json={"code": "123456"})
        if not resp_ok:
            return None
        text_ok = resp_ok.get("text", "")

        # 检查是否只是简单的判断，无账户锁定
        if resp_err["status"] == resp_ok["status"] == 200:
            # 状态码相同，看响应内容区分
            err_indicators = ["错误", "失败", "invalid", "incorrect", "wrong", "expired"]
            ok_indicators = ["成功", "验证通过", "success", "ok", "correct"]

            has_err_ind = any(ind in text_err for ind in err_indicators)
            has_ok_ind = any(ind in text_ok for ind in ok_indicators)

            if has_err_ind != has_ok_ind:
                # 错误码和成功码可区分 = 可暴力破解
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="验证码暴力破解",
                    severity=SEVERITY_HIGH,
                    target=endpoint,
                    detail="验证码端点无可用锁定机制，4-6位数字验证码可暴力破解",
                    evidence=f"错误响应: {text_err[:100]}",
                    solution="后端增加账户锁定机制、验证码有效期限制、失败次数限制，优先使用短信/邮箱+一次性Token"
                ))
                return True

        return None