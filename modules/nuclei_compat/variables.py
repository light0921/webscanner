"""Nuclei 变量替换引擎"""

import re
from typing import Dict
from urllib.parse import urlparse


class VariableResolver:
    """解析和替换 Nuclei 模板中的 {{Variable}} 占位符"""

    # 匹配 {{VariableName}} 或 {{VariableName:default}}
    VAR_PATTERN = re.compile(r"\{\{([a-zA-Z_][a-zA-Z0-9_]*)(?::([^}]*))?\}\}")

    def __init__(self, target_url: str, template_vars: Dict[str, str] = None):
        self.target_url = target_url
        self.template_vars = template_vars or {}
        self._builtins = self._build_builtin_vars(target_url)

    def _build_builtin_vars(self, url: str) -> Dict[str, str]:
        """构建 Nuclei 内置变量"""
        parsed = urlparse(url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or ""
        port = parsed.port
        path = parsed.path or "/"

        # 默认端口处理
        if port is None:
            port = 443 if scheme == "https" else 80

        # RootURL: scheme://host:port (不含路径)
        netloc = parsed.netloc or host
        if parsed.port and (
            (scheme == "http" and parsed.port == 80)
            or (scheme == "https" and parsed.port == 443)
        ):
            netloc = host

        root_url = f"{scheme}://{netloc}"

        # File 和 Dir
        if "/" in path:
            dir_part = path.rsplit("/", 1)[0] + "/"
            file_part = path.rsplit("/", 1)[1]
        else:
            dir_part = "/"
            file_part = path

        return {
            "BaseURL": url,
            "RootURL": root_url,
            "Hostname": parsed.netloc or host,
            "Host": host,
            "Port": str(port),
            "Scheme": scheme,
            "Path": path,
            "File": file_part,
            "Dir": dir_part,
            "DN": host,  # 用于 {{DN}}_session 等
        }

    def resolve(self, text: str, extra_vars: Dict[str, str] = None) -> str:
        """替换文本中的所有变量占位符"""
        vars_map = {**self._builtins, **self.template_vars}
        if extra_vars:
            vars_map.update(extra_vars)

        def _replace(match):
            var_name = match.group(1)
            default_val = match.group(2) or ""
            return vars_map.get(var_name, default_val)

        return self.VAR_PATTERN.sub(_replace, text)

    def resolve_dict(self, data: Dict[str, str], extra_vars: Dict[str, str] = None) -> Dict[str, str]:
        """替换字典中的所有值"""
        return {k: self.resolve(v, extra_vars) for k, v in data.items()}

    def get_required_vars(self, text: str) -> set:
        """提取文本中所有需要的变量名"""
        return set(m.group(1) for m in self.VAR_PATTERN.finditer(text))
