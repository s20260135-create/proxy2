from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
import httpx
import asyncio

app = FastAPI(title="Tor Onion Gateway")

# Tor 的 SOCKS5 代理地址（本地 Codespace 環境）
TOR_PROXY = "socks5://127.0.0.1:9050"

@app.get("/")
async def index():
    return HTMLResponse("""
    <h2>Tor Onion 中轉工具</h2>
    <p>請在網址後加上 onion 網址，例如：<br>
    <code>/fetch?url=http://exampleonionaddress.onion</code></p>
    """)

@app.get("/fetch")
async def fetch_onion(url: str):
    if not url.endswith(".onion"):
        raise HTTPException(status_code=400, detail="請輸入有效的 .onion 網址")

    try:
        # 使用 httpx 透過 Tor 代理發送請求
        # verify=False 是因為很多 onion 網站沒有有效 SSL 憑證
        async with httpx.AsyncClient(proxy=TOR_PROXY, verify=False, timeout=30.0) as client:
            response = await client.get(url)
            
            # 返回抓取到的內容
            return HTMLResponse(content=response.text)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"抓取失敗: {str(e)}")
