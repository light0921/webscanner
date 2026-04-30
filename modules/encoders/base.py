"""编码器基类"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List


@dataclass
class EncodedPayload:
    """单个编码变体"""
    raw: str           # 原始payload
    encoded: str       # 编码后payload
    technique: str     # 编码技术名 (jetty_hex / unicode_cast / fullwidth / combo)
    description: str   # 人类可读描述

    def __repr__(self):
        return f"EncodedPayload({self.technique}: {self.raw!r} → {self.encoded!r})"


class BaseEncoder(ABC):
    """编码器抽象基类"""

    name: str = "base"
    description: str = "基础编码器"
    techniques: List[str] = []

    @abstractmethod
    def encode(self, payload: str) -> List[EncodedPayload]:
        """对 payload 应用编码，返回所有变体列表"""
        ...

    def encode_by_technique(self, payload: str, technique: str) -> List[EncodedPayload]:
        """按指定技术编码"""
        return [p for p in self.encode(payload) if p.technique == technique]

    def get_variants(self, payload: str) -> List[str]:
        """快捷方法：只返回编码后的字符串（去重）"""
        seen = set()
        result = []
        for p in self.encode(payload):
            if p.encoded not in seen:
                seen.add(p.encoded)
                result.append(p.encoded)
        return result
