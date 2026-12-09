from html import escape
from html.parser import HTMLParser
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
import httpx
import json
import re
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

app = FastAPI(title="Tor Onion Gateway")

# Tor 的 SOCKS5 代理地址（本地 Codespace 環境）
TOR_PROXY = "socks5://127.0.0.1:9050"
CSS_URL = re.compile(r"url\(\s*(['\"]?)(.*?)\1\s*\)", re.IGNORECASE)
ONION_REQUEST_SHIM = """
<script>
(() => {
  const baseUrl = __BASE_URL__;
  function proxyUrl(input) {
    const rawUrl = input instanceof Request ? input.url : String(input);
    if (rawUrl.startsWith("/fetch?url=")) {
      return rawUrl;
    }
    let target;
    try {
      target = new URL(rawUrl, baseUrl);
    } catch {
      return rawUrl;
    }
    if (
      target.origin === location.origin &&
      target.pathname === "/fetch" &&
      target.searchParams.has("url")
    ) {
      return target.href;
    }
    if (!/^https?:$/.test(target.protocol) || !target.hostname.endsWith(".onion")) {
      return rawUrl;
    }
    return "/fetch?url=" + encodeURIComponent(target.href);
  }

  const originalFetch = window.fetch.bind(window);
  window.fetch = (input, init) => {
    const target = proxyUrl(input);
    if (input instanceof Request && target !== input.url) {
      return originalFetch(new Request(target, input), init);
    }
    if (input instanceof Request) {
      return originalFetch(input, init);
    }
    return originalFetch(target, init);
  };

  const originalOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url, ...args) {
    return originalOpen.call(this, method, proxyUrl(url), ...args);
  };

  const originalWindowOpen = window.open.bind(window);
  window.open = (url, ...args) => originalWindowOpen(proxyUrl(url), ...args);
})();
</script>
"""


def _runtime_script(base_url: str) -> str:
    serialized_url = json.dumps(base_url).replace("<", "\\u003c")
    return ONION_REQUEST_SHIM.replace("__BASE_URL__", serialized_url)


def _proxied_url(value: str, base_url: str) -> str:
    if not value or value.startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
        return value

    target = urljoin(base_url, value)
    parsed = urlparse(target)
    if parsed.scheme in ("http", "https") and (parsed.hostname or "").endswith(".onion"):
        return f"/fetch?url={quote(target, safe='')}"
    return value


def _rewrite_css(css: str, base_url: str) -> str:
    def replace_url(match: re.Match[str]) -> str:
        target = _proxied_url(match.group(2).strip(), base_url)
        return f'url("{target}")'

    return CSS_URL.sub(replace_url, css)


def _rewrite_srcset(value: str, base_url: str) -> str:
    candidates = []
    for candidate in value.split(","):
        parts = candidate.strip().split()
        if parts:
            parts[0] = _proxied_url(parts[0], base_url)
            candidates.append(" ".join(parts))
    return ", ".join(candidates)


class _HTMLRewriter(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=False)
        self.base_url = base_url
        self.output: list[str] = []
        self.in_style = False
        self.runtime_injected = False

    def _render_tag(self, tag: str, attrs: list[tuple[str, str | None]], closing: bool = False) -> str:
        rendered_attrs = []
        has_action = False
        for name, value in attrs:
            if name == "action":
                has_action = True
            if name in ("action", "formaction") and (
                value is None or not value.strip() or value.strip().startswith("#")
            ):
                value = _proxied_url(self.base_url, self.base_url)
            elif value is not None and name in (
                "href",
                "src",
                "poster",
                "srcset",
                "action",
                "formaction",
            ):
                if name == "srcset":
                    value = _rewrite_srcset(value, self.base_url)
                else:
                    value = _proxied_url(value, self.base_url)
            elif value is not None and name == "style":
                value = _rewrite_css(value, self.base_url)
            rendered_attrs.append(
                f" {name}" if value is None else f' {name}="{escape(value, quote=True)}"'
            )
        if tag == "form" and not has_action:
            action = _proxied_url(self.base_url, self.base_url)
            rendered_attrs.append(f' action="{escape(action, quote=True)}"')
        return f"<{tag}{''.join(rendered_attrs)}{' /' if closing else ''}>"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.output.append(self._render_tag(tag, attrs))
        if tag == "form":
            proxy_target = self._form_proxy_target(attrs)
            if proxy_target:
                self.output.append(
                    '<input type="hidden" name="_tor_proxy_target" '
                    f'value="{escape(proxy_target, quote=True)}">'
                )
        if tag == "head" and not self.runtime_injected:
            self.output.append(_runtime_script(self.base_url))
            self.runtime_injected = True
        if tag == "style":
            self.in_style = True

    def _form_proxy_target(self, attrs: list[tuple[str, str | None]]) -> str | None:
        form_method = next(
            (value.lower() for name, value in attrs if name == "method" and value),
            "get",
        )
        if form_method != "get":
            return None

        form_action = next((value for name, value in attrs if name == "action"), None)
        if form_action and not form_action.strip().startswith("#"):
            target = urljoin(self.base_url, form_action)
        else:
            target = self.base_url

        parsed_target = urlparse(target)
        if (
            parsed_target.scheme not in ("http", "https")
            or not (parsed_target.hostname or "").endswith(".onion")
        ):
            return None
        return urlunparse(parsed_target._replace(fragment=""))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.output.append(self._render_tag(tag, attrs, closing=True))

    def handle_endtag(self, tag: str) -> None:
        self.output.append(f"</{tag}>")
        if tag == "style":
            self.in_style = False

    def handle_data(self, data: str) -> None:
        self.output.append(_rewrite_css(data, self.base_url) if self.in_style else data)

    def handle_entityref(self, name: str) -> None:
        self.output.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.output.append(f"&#{name};")

    def handle_comment(self, data: str) -> None:
        self.output.append(f"<!--{data}-->")

    def handle_decl(self, decl: str) -> None:
        self.output.append(f"<!{decl}>")

    def handle_pi(self, data: str) -> None:
        self.output.append(f"<?{data}>")


def _rewrite_html(html: str, base_url: str) -> str:
    parser = _HTMLRewriter(base_url)
    parser.feed(html)
    parser.close()
    rewritten = "".join(parser.output)
    if not parser.runtime_injected:
        runtime = _runtime_script(base_url)
        body_end = rewritten.lower().rfind("</body>")
        if body_end >= 0:
            return f"{rewritten[:body_end]}{runtime}{rewritten[body_end:]}"
        html_tag = re.search(r"<html\b[^>]*>", rewritten, re.IGNORECASE)
        if html_tag:
            return f"{rewritten[:html_tag.end()]}{runtime}{rewritten[html_tag.end():]}"
        return f"{runtime}{rewritten}"
    return rewritten


def _normalize_onion_url(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = f"http://{url}"

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not (parsed.hostname or "").endswith(".onion"):
        raise ValueError("URL must use HTTP(S) and an .onion hostname")
    return parsed.geturl()


def _append_query_params(url: str, params: list[tuple[str, str]]) -> str:
    if not params:
        return url
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True) + params
    return urlunparse(parsed._replace(query=urlencode(query)))


def _upstream_referer(referer: str | None) -> str | None:
    if not referer:
        return None
    parsed = urlparse(referer)
    if parsed.path != "/fetch":
        return None
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    target = params.get("url") or params.get("_tor_proxy_target")
    if not target:
        return None
    try:
        return _normalize_onion_url(target)
    except ValueError:
        return None


@app.get("/")
async def index():
    return await tor_page()


@app.get("/simple")
async def simple_index():
    return HTMLResponse("""
    <!doctype html>
    <html>
      <body>
        <h2>Tor Onion 轉址工具</h2>
        <p><a href="/tor">開啟新版 Tor 入口頁</a></p>
        <form action="/fetch" method="get">
          <label for="url">輸入 Onion 網址：</label>
          <input id="url" name="url" type="text" size="60"
                 placeholder="http://example.onion" required>
          <button type="submit">開啟</button>
        </form>
      </body>
    </html>
    """)


@app.get("/tor")
async def tor_page():
    return HTMLResponse("""
    <!doctype html>
    <html lang="zh-Hant">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Tor Onion Gateway</title>
        <style>
          :root { color-scheme: dark; font-family: system-ui, sans-serif; }
          * { box-sizing: border-box; }
          body {
            min-height: 100vh;
            margin: 0;
            display: grid;
            place-items: center;
            padding: 24px;
            color: #f4f1ff;
            background: radial-gradient(ellipse at top, #302050, #11101a 65%);
          }
          main {
            width: min(100%, 680px);
            padding: clamp(24px, 6vw, 48px);
            border: 1px solid #ffffff24;
            border-radius: 20px;
            background: #171522e8;
            box-shadow: 0 24px 80px #0008;
          }
          .eyebrow { color: #c4a7ff; font-size: .8rem; letter-spacing: .16em; }
          h1 { margin: 12px 0; font-size: clamp(1.8rem, 5vw, 2.7rem); }
          .intro, .hint { color: #c4bfd2; line-height: 1.6; }
          label { display: block; margin: 28px 0 8px; font-weight: 600; }
          .entry { display: flex; gap: 10px; }
          input {
            min-width: 0;
            flex: 1;
            padding: 14px;
            border: 1px solid #625878;
            border-radius: 10px;
            color: inherit;
            background: #100f17;
            font: inherit;
          }
          input:focus { outline: 2px solid #b89aff; outline-offset: 2px; }
          button {
            padding: 0 20px;
            border: 0;
            border-radius: 10px;
            color: #191322;
            background: #c4a7ff;
            font: inherit;
            font-weight: 700;
            cursor: pointer;
          }
          button:hover { background: #d3bdff; }
          .hint { margin-top: 16px; font-size: .9rem; }
          footer { margin-top: 28px; }
          a { color: #c4a7ff; }
          @media (max-width: 520px) {
            .entry { flex-direction: column; }
            button { min-height: 48px; }
          }
        </style>
      </head>
      <body>
        <main>
          <p class="eyebrow">TOR ONION GATEWAY</p>
          <h1>透過 Tor 開啟 Onion 網站</h1>
          <p class="intro">輸入網站的 .onion 網址，透過此閘道送出請求。</p>
          <form action="/fetch" method="get">
            <label for="url">Onion 網址</label>
            <div class="entry">
              <input id="url" name="url" type="text" inputmode="url"
                     autocomplete="url" placeholder="http://example.onion" required>
              <button type="submit">開啟網站</button>
            </div>
          </form>
          <p class="hint">僅支援 HTTP 或 HTTPS 的 .onion 網址。</p>
          <footer><a href="/simple">切換至簡易入口</a></footer>
        </main>
      </body>
    </html>
    """)


@app.api_route(
    "/fetch",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def fetch_onion(
    request: Request,
    url: str | None = None,
    _tor_proxy_target: str | None = None,
):
    target_url = _tor_proxy_target or url
    if not target_url:
        raise HTTPException(status_code=400, detail="缺少要代理的 .onion 網址")

    try:
        url = _normalize_onion_url(target_url)
    except ValueError:
        raise HTTPException(status_code=400, detail="請輸入有效的 .onion 網址")

    method = request.method
    body = await request.body() if method not in ("GET", "HEAD") else None
    headers = {
        name: request.headers[name]
        for name in ("accept", "accept-language", "user-agent")
        if name in request.headers
    }
    if upstream_referer := _upstream_referer(request.headers.get("referer")):
        headers["referer"] = upstream_referer
    if method == "GET":
        form_query = [
            (key, value)
            for key, value in request.query_params.multi_items()
            if key not in ("url", "_tor_proxy_target")
        ]
        url = _append_query_params(url, form_query)
    if content_type := request.headers.get("content-type"):
        headers["content-type"] = content_type

    try:
        # 使用 httpx 透過 Tor 代理發送請求
        # verify=False 是因為很多 onion 網站沒有有效 SSL 憑證
        async with httpx.AsyncClient(proxy=TOR_PROXY, verify=False, timeout=30.0) as client:
            response = await client.request(method, url, content=body, headers=headers)
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if location:
                    try:
                        redirect_url = _normalize_onion_url(
                            urljoin(str(response.url), location)
                        )
                    except ValueError:
                        return Response(
                            content="Blocked redirect to a non-onion address",
                            status_code=502,
                            media_type="text/plain",
                        )
                    return Response(
                        status_code=response.status_code,
                        headers={"location": f"/fetch?url={quote(redirect_url, safe='')}"},
                    )

            content_type = response.headers.get("content-type", "application/octet-stream")
            if content_type.lower().startswith("text/html"):
                content = _rewrite_html(response.text, str(response.url)).encode("utf-8")
                return Response(
                    content=content,
                    status_code=response.status_code,
                    headers={"content-type": "text/html; charset=utf-8"},
                )
            if content_type.lower().startswith("text/css"):
                content = _rewrite_css(response.text, str(response.url)).encode("utf-8")
                return Response(
                    content=content,
                    status_code=response.status_code,
                    headers={"content-type": "text/css; charset=utf-8"},
                )
            return Response(
                content=response.content,
                status_code=response.status_code,
                headers={"content-type": content_type},
            )
    except HTTPException:
        raise
    except (httpx.ProxyError, httpx.ConnectError, httpx.TimeoutException) as e:
        raise HTTPException(status_code=502, detail=f"Tor 代理或目標節點無法連線: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"抓取失敗: {str(e)}")
