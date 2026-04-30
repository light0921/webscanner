"""GraphQL 内省（Introspection）暴露检测 POC"""

import json
from modules.poc.base import BasePOC
from utils.logger import ScanResult
from core.config import SEVERITY_HIGH, SEVERITY_MEDIUM


class GraphQLIntrospectionPOC(BasePOC):
    tags = ["graphql"]
    name = "GraphQL 内省（Introspection）暴露"
    severity = SEVERITY_HIGH
    category = "信息泄露"

    # GraphQL 常见路径
    PATHS = [
        "graphql", "graphql/", "graphql/batch",
        "api/graphql", "api/graphql/",
        "graphiql", "graphiql/",
        "v1/graphql", "v2/graphql",
        "query", "api/query",
        "gql", "api/gql",
    ]

    INTROSPECTION_QUERY = {
        "query": """
        query IntrospectionQuery {
          __schema {
            queryType { name }
            mutationType { name }
            types { name }
          }
        }
        """
    }

    # 内省响应特征
    INTROSPECTION_KEYWORDS = [
        "__schema", "queryType", "mutationType",
        "types", "kind", "fields", "inputFields",
        "__type", "__typename",
    ]

    async def check(self):
        for path in self.PATHS:
            url = self._build_url(path)

            # POST 方式发送内省查询
            resp = await self.http.post(
                url,
                headers={"Content-Type": "application/json"},
                data=json.dumps(self.INTROSPECTION_QUERY)
            )
            if not resp:
                continue
            status = resp.get("status", 0)
            if status in (404, 403, 401):
                continue
            text = resp.get("text", "")
            if not text or len(text) < 20:
                continue

            # 检查内省响应特征
            text_lower = text.lower()
            matched = [kw for kw in self.INTROSPECTION_KEYWORDS
                       if kw.lower() in text_lower]

            if len(matched) >= 3:
                # 尝试解析出类型名
                type_names = []
                try:
                    data = json.loads(text)
                    schema = data.get("data", {}).get("__schema", {})
                    types = schema.get("types", [])
                    type_names = [t.get("name") for t in types
                                  if t.get("name") and not t.get("name").startswith("__")]
                except Exception:
                    pass

                detail = f"GraphQL 内省接口暴露: /{path}"
                if type_names:
                    detail += f"，发现类型: {', '.join(type_names[:10])}"

                self.logger.add_result(ScanResult(
                    module="漏洞扫描",
                    name=self.name,
                    severity=SEVERITY_HIGH,
                    target=url,
                    detail=detail,
                    evidence=f"匹配关键词: {', '.join(matched)}\n"
                             f"响应长度: {len(text)} 字节",
                    solution="1. 在生产环境中禁用 GraphQL 内省（Introspection）\n"
                             "2. Apollo Server: 设置 introspection: false\n"
                             "3. graphql-js: 使用 disableIntrospection 规则\n"
                             "4. Hasura: 设置 HASURA_GRAPHQL_ENABLE_INTROSPECTION=false\n"
                             "5. 通过 Nginx 拦截包含 __schema 的请求体"
                ))
                return True

            # 也尝试 GET 方式（部分实现支持）
            get_resp = await self.http.get(
                url,
                params={"query": self.INTROSPECTION_QUERY["query"]}
            )
            if get_resp:
                get_text = get_resp.get("text", "").lower()
                matched_get = [kw for kw in self.INTROSPECTION_KEYWORDS
                              if kw.lower() in get_text]
                if len(matched_get) >= 3:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描",
                        name=self.name,
                        severity=SEVERITY_HIGH,
                        target=url,
                        detail=f"GraphQL 内省接口暴露（GET）: /{path}",
                        evidence=f"匹配关键词: {', '.join(matched_get[:5])}",
                        solution="禁用 GraphQL 内省；使用 POST-only 并校验 CSRF Token"
                    ))
                    return True

        return None