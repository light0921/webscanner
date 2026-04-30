"""编码器模块 — Ghost Bits 等编码绕过技术

自动发现 modules/encoders/*.py 下所有 BaseEncoder 子类。
"""

import os
import importlib
import inspect
from typing import Optional, Dict, List

from modules.encoders.base import BaseEncoder, EncodedPayload


# 编码器注册表
ENCODER_REGISTRY: Dict[str, type] = {}


def _auto_discover_encoders() -> Dict[str, type]:
    """扫描 modules/encoders/*.py，自动注册所有 BaseEncoder 子类"""
    registry = {}
    enc_dir = os.path.dirname(__file__)

    for filename in sorted(os.listdir(enc_dir)):
        if not filename.endswith(".py") or filename.startswith("_"):
            continue
        mod_name = filename[:-3]
        try:
            mod = importlib.import_module(f"modules.encoders.{mod_name}")
            for _class_name, cls in inspect.getmembers(mod, inspect.isclass):
                if not issubclass(cls, BaseEncoder) or cls is BaseEncoder:
                    continue
                if not hasattr(cls, "name"):
                    continue
                registry[cls.name] = cls
        except Exception:
            pass

    return registry


ENCODER_REGISTRY = _auto_discover_encoders()

# 编码器实例缓存
_instances: Dict[str, BaseEncoder] = {}


def get_encoder(name: str = "ghost_bits") -> Optional[BaseEncoder]:
    """获取编码器实例（缓存）"""
    if name not in _instances:
        cls = ENCODER_REGISTRY.get(name)
        if cls is None:
            return None
        _instances[name] = cls()
    return _instances[name]


def list_encoders() -> List[str]:
    """列出所有可用编码器名称"""
    return list(ENCODER_REGISTRY.keys())


def encode(payload: str, encoder_name: str = "ghost_bits") -> List[str]:
    """快捷编码函数"""
    encoder = get_encoder(encoder_name)
    if encoder is None:
        return []
    return encoder.get_variants(payload)


# 路径穿越专用快捷函数 (从 ghost_bits 模块导出)
from modules.encoders.ghost_bits import encode_path_traversal  # noqa: E402
