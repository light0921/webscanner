"""OOB 反连平台单元测试"""

import asyncio
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.oob import TokenStore, OOBClient, OOBHttpServer


async def test_token_store():
    """测试 Token 存储层"""
    print("=" * 50)
    print("测试 TokenStore")
    print("=" * 50)

    store = TokenStore(default_ttl=5)
    await store.start()

    # 注册 token
    entry = await store.register("test_token_001", ttl=5)
    assert entry.token == "test_token_001"
    assert entry.hit_count == 0
    print("[PASS] 注册 token 成功")

    # 记录回调
    ok = await store.record_callback("test_token_001", "http", "192.168.1.1",
                                       data={"method": "GET"})
    assert ok is True
    print("[PASS] 记录回调成功")

    # 查询
    entry = await store.get("test_token_001")
    assert entry is not None
    assert entry.hit_count == 1
    assert entry.records[0].source_ip == "192.168.1.1"
    print("[PASS] 查询 token 成功，命中1次")

    # 查询不存在的 token
    entry = await store.get("not_exist")
    assert entry is None
    print("[PASS] 查询不存在 token 返回 None")

    # 统计
    stats = await store.stats()
    assert stats["active_tokens"] == 1
    assert stats["total_callbacks"] == 1
    print(f"[PASS] 统计: {stats}")

    # 等待过期
    print("[*] 等待 6 秒测试 TTL 过期...")
    await asyncio.sleep(6)
    entry = await store.get("test_token_001")
    assert entry is None
    print("[PASS] TTL 过期后 token 已清除")

    await store.stop()
    print("[PASS] TokenStore 测试全部通过\n")


async def test_oob_client():
    """测试 OOB 客户端"""
    print("=" * 50)
    print("测试 OOBClient")
    print("=" * 50)

    store = TokenStore()
    await store.start()

    client = OOBClient(
        store=store,
        http_base_url="http://192.168.1.100:8080",
        dns_domain_suffix="oob.test",
    )

    # 生成 token
    token = client.generate_token(prefix="test")
    assert token.startswith("test_")
    print(f"[PASS] 生成 token: {token}")

    # 注册
    entry = await client.register(token, ttl=60)
    assert entry.token == token
    print("[PASS] 注册 token 成功")

    # URL 构造
    http_url = client.get_http_url(token)
    assert token in http_url
    assert http_url.startswith("http://192.168.1.100:8080")
    print(f"[PASS] HTTP URL: {http_url}")

    dns_domain = client.get_dns_domain(token)
    assert token in dns_domain
    assert dns_domain.endswith(".oob.test")
    print(f"[PASS] DNS 域名: {dns_domain}")

    # payload 构造器
    jndi = client.payload_log4j_jndi(token)
    assert "jndi:ldap" in jndi
    print(f"[PASS] Log4j JNDI payload: {jndi}")

    curl = client.payload_cmdi_curl(token)
    assert "curl" in curl
    print(f"[PASS] CMDi curl payload: {curl}")

    # 模拟回调
    await store.record_callback(token, "http", "10.0.0.5")

    # 轮询（应该立即命中）
    result = await client.poll(token, timeout=3, interval=0.5)
    assert result is not None
    assert result.hit_count == 1
    print("[PASS] 轮询成功，命中1次")

    # quick_check
    assert await client.quick_check(token, timeout=1) is True
    print("[PASS] quick_check 返回 True")

    # 获取记录
    records = await client.get_records(token)
    assert len(records) == 1
    assert records[0]["protocol"] == "http"
    print(f"[PASS] 获取记录: {records}")

    await store.stop()
    print("[PASS] OOBClient 测试全部通过\n")


async def test_http_server():
    """测试 HTTP 回调服务"""
    print("=" * 50)
    print("测试 OOBHttpServer")
    print("=" * 50)

    store = TokenStore()
    await store.start()

    # 使用随机端口避免冲突
    import random
    port = random.randint(30000, 40000)

    server = OOBHttpServer(
        host="127.0.0.1", port=port, store=store,
        external_host="127.0.0.1"
    )
    await server.start()

    # 注册 token
    token = "httptest_001"
    await store.register(token, ttl=60)

    callback_url = server.get_callback_url(token)
    print(f"[*] 回调地址: {callback_url}")

    # 使用 aiohttp 发送回调请求
    import aiohttp
    async with aiohttp.ClientSession() as session:
        async with session.get(callback_url) as resp:
            text = await resp.text()
            assert resp.status == 200
            assert text == "OK"
    print("[PASS] 发送 HTTP 回调成功，返回 200 OK")

    # 验证回调已记录
    entry = await store.get(token)
    assert entry is not None
    assert entry.hit_count == 1
    assert entry.records[0].protocol == "http"
    print("[PASS] 回调已记录到 TokenStore")

    # 测试 /api/poll
    async with aiohttp.ClientSession() as session:
        poll_url = f"http://127.0.0.1:{port}/api/poll?token={token}"
        async with session.get(poll_url) as resp:
            data = await resp.json()
            assert data["found"] is True
            assert data["hit_count"] == 1
    print("[PASS] /api/poll 查询成功")

    # 测试 /api/stats
    async with aiohttp.ClientSession() as session:
        stats_url = f"http://127.0.0.1:{port}/api/stats"
        async with session.get(stats_url) as resp:
            data = await resp.json()
            assert data["total_callbacks"] == 1
    print("[PASS] /api/stats 统计成功")

    # 测试不存在的 token
    async with aiohttp.ClientSession() as session:
        bad_url = f"http://127.0.0.1:{port}/c/not_exist_token"
        async with session.get(bad_url) as resp:
            assert resp.status == 404
    print("[PASS] 不存在的 token 返回 404")

    await server.stop()
    await store.stop()
    print("[PASS] OOBHttpServer 测试全部通过\n")


async def test_end_to_end():
    """端到端测试：Client → Server → Poll"""
    print("=" * 50)
    print("端到端测试")
    print("=" * 50)

    store = TokenStore()
    await store.start()

    import random
    port = random.randint(30000, 40000)

    server = OOBHttpServer(
        host="127.0.0.1", port=port, store=store,
        external_host="127.0.0.1"
    )
    await server.start()

    client = OOBClient(
        store=store,
        http_base_url=f"http://127.0.0.1:{port}",
        dns_domain_suffix="oob.local",
    )

    # 1. 生成并注册 token
    token = client.generate_token(prefix="e2e")
    await client.register(token, ttl=60)
    print(f"[*] 注册 token: {token}")

    # 2. 获取回调 URL
    url = client.get_http_url(token)
    print(f"[*] 回调 URL: {url}")

    # 3. 模拟 POC 发送请求后，外部系统回调
    import aiohttp
    async with aiohttp.ClientSession() as session:
        async with session.get(url, headers={"User-Agent": "TestAgent/1.0"}) as resp:
            assert resp.status == 200
    print("[*] 外部回调已发送")

    # 4. POC 轮询等待结果
    result = await client.poll(token, timeout=5, interval=0.5)
    assert result is not None
    assert result.hit_count == 1
    assert result.records[0].source_ip == "127.0.0.1"
    assert "TestAgent" in result.records[0].data.get("user_agent", "")
    print(f"[PASS] 端到端流程成功: {result.hit_count} 次回调")

    await server.stop()
    await store.stop()
    print("[PASS] 端到端测试全部通过\n")


async def main():
    print("\n" + "=" * 50)
    print("WebScanner OOB 反连平台测试")
    print("=" * 50 + "\n")

    await test_token_store()
    await test_oob_client()
    await test_http_server()
    await test_end_to_end()

    print("=" * 50)
    print("全部测试通过!")
    print("=" * 50)


if __name__ == "__main__":
    asyncio.run(main())
