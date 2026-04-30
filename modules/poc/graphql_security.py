"""
GraphQL 安全检测 POC
检测 GraphQL 端点是否存在安全问题：内省启用、建议绕过、批量查询DoS等
"""
import json
import urllib.parse
from modules.poc.base import BasePOC, ScanResult


class GraphQLSecurityPOC(BasePOC):
    tags = ["graphql"]
    """GraphQL 安全检测 (增强版，覆盖更多安全问题)"""

    name = "GraphQL安全"
    severity = "中危"
    description = "检测 GraphQL 端点是否存在内省启用、建议绕过、批量查询DoS等安全问题"

    # GraphQL 常见端点
    ENDPOINTS = [
        "/graphql",
        "/graphql/",
        "/api/graphql",
        "/api/graphql/",
        "/v1/graphql",
        "/v2/graphql",
        "/query",
        "/api/query",
        "/gql",
        "/api/gql",
    ]

    # 内省查询 - 用于获取 schema
    INTROSPECTION_QUERY = """
    query IntrospectionQuery {
      __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types { name }
        directives { name }
      }
    }
    """

    # 建议绕过查询
    SUGGESTION_BYPASS = """
    query SuggestionBypass {
      __schema {
        types {
          name
          fields {
            name
          }
        }
      }
    }
    """

    # 批量查询 DoS 测试
    BATCH_QUERY = """
    query Batch1 { __typename }
    query Batch2 { __typename }
    query Batch3 { __typename }
    query Batch4 { __typename }
    query Batch5 { __typename }
    query Batch6 { __typename }
    query Batch7 { __typename }
    query Batch8 { __typename }
    query Batch9 { __typename }
    query Batch10 { __typename }
    """

    async def check(self):
        """检测 GraphQL 安全问题"""
        found_any = False

        for endpoint in self.ENDPOINTS:
            test_url = self.target.url.rstrip("/") + endpoint

            # 检测1: 内省是否启用
            resp = await self._send_graphql_query(test_url, self.INTROSPECTION_QUERY)
            if resp and self._is_introspection_enabled(resp.get("text", "")):
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name=self.name, severity="中危",
                    target=test_url,
                    detail="GraphQL 内省 (Introspection) 在生产环境启用",
                    evidence=f"端点: {endpoint}\n内省查询返回完整 Schema 信息\n"
                             f"响应包含 __schema: {self._has_schema(resp.get('text', ''))}",
                    solution="在生产环境中禁用 GraphQL 内省；"
                             "使用 persisted queries (持久化查询) 替代动态查询；"
                             "通过 API 网关限制查询深度和复杂度"
                ))
                found_any = True

            # 检测2: 建议绕过 (Suggestion Bypass)
            resp = await self._send_graphql_query(test_url, self.SUGGESTION_BYPASS)
            if resp and self._is_introspection_enabled(resp.get("text", "")):
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="GraphQL建议绕过",
                    severity="低危",
                    target=test_url,
                    detail="GraphQL 建议功能可能泄露 Schema 信息",
                    evidence="建议查询返回了类型信息",
                    solution="禁用 GraphQL 建议功能；在生产环境使用白名单查询"
                ))

            # 检测3: 批量查询 DoS
            resp = await self._send_graphql_query(test_url, self.BATCH_QUERY)
            if resp and resp.get("status", 0) == 200:
                # 检查是否处理了所有查询
                text = resp.get("text", "")
                batch_count = text.count("__typename")
                if batch_count >= 5:  # 处理了至少5个批量查询
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="GraphQL批量查询DoS",
                        severity="低危",
                        target=test_url,
                        detail="GraphQL 端点可能受批量查询 DoS 攻击",
                        evidence=f"端点接受了批量查询，返回 {batch_count} 个结果\n"
                                 f"可通过大量批量查询耗尽服务器资源",
                        solution="限制单次请求中的查询数量；"
                                 "实施查询复杂度分析和限制；使用 Rate Limiting"
                    ))

            # 检测4: 查询深度限制
            deep_query = "query DeepQuery { "
            for i in range(15):
                deep_query += "user { "
            deep_query += "id "
            for i in range(15):
                deep_query += "}"
            deep_query += " }"

            resp = await self._send_graphql_query(test_url, deep_query)
            if resp and resp.get("status", 0) == 200:
                # 如果没有被阻止，说明没有深度限制
                if "error" not in resp.get("text", "").lower()[:100]:
                    self.logger.add_result(ScanResult(
                        module="漏洞扫描", name="GraphQL深度限制缺失",
                        severity="低危",
                        target=test_url,
                        detail="GraphQL 端点未限制查询深度，可能受深层查询 DoS 攻击",
                        evidence="15层深度的查询被接受并处理",
                        solution="实施查询深度限制 (建议最大深度 7-10)；"
                                 "使用查询复杂度分析"
                    ))

            # 检测5: GET 请求支持 (可能增加缓存投毒风险)
            get_query = urllib.parse.quote(
                "query { __typename }"
            )
            get_url = f"{test_url}?query={get_query}"
            resp = await self.http.get(get_url)
            if resp and resp.get("status", 0) == 200 and "__typename" in resp.get("text", ""):
                self.logger.add_result(ScanResult(
                    module="漏洞扫描", name="GraphQL GET请求支持",
                    severity="信息",
                    target=test_url,
                    detail="GraphQL 端点支持 GET 请求 (可能增加缓存投毒风险)",
                    evidence="通过 GET 参数发送查询被接受",
                    solution="考虑仅允许 POST 请求；正确配置 Cache-Control 头"
                ))

        return found_any if found_any else None

    async def _send_graphql_query(self, url, query):
        """发送 GraphQL 查询"""
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json"
        }
        payload = json.dumps({"query": query})
        resp = await self.http.post(url, headers=headers, data=payload)
        if not resp and "POST" not in (resp or {}).get("text", ""):
            # 尝试 GET
            resp = await self.http.get(url, headers=headers)
        return resp

    def _is_introspection_enabled(self, text):
        """检查内省是否启用"""
        if not text:
            return False
        text_lower = text.lower()
        return ("__schema" in text_lower or
                "__type" in text_lower or
                "querytype" in text_lower)

    def _has_schema(self, text):
        """检查响应是否包含 schema 信息"""
        try:
            data = json.loads(text)
            return "__schema" in str(data.get("data", {}))
        except Exception:
            return "__schema" in text