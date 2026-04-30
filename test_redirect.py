import asyncio, aiohttp, ssl
async def test():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    params = ['url', 'redirect', 'return', 'next', 'continue', 'dest', 'forward', 'callback']
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ctx)) as s:
        for p in params:
            async with s.get('http://www.baidu.com/', params={p: 'https://google.com'},
                             allow_redirects=False, timeout=aiohttp.ClientTimeout(total=5)) as r:
                loc = r.headers.get('Location', '')
                text = await r.text()
                has_google_loc = 'google.com' in loc
                has_google_text = 'google.com' in text
                status_match = r.status // 100 == 3 and 'http://' in loc or 'https://' in loc
                print(f"{p}: status={r.status} loc='{loc[:60]}' google_in_loc={has_google_loc} google_in_text={has_google_text} is_redirect={status_match}")
                # Show what would trigger the POC
                if has_google_loc or has_google_text or status_match:
                    print(f"  --> WOULD TRIGGER for param={p}")

asyncio.run(test())
