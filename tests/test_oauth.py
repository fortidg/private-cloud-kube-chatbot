"""OAuth client_credentials for MCP servers: token fetch, caching, renewal, and settings.

Runs a mock token endpoint in front of the real test MCP server, whose middleware only
accepts `Bearer mcp-secret`, so a passing probe proves the fetched token was sent.
"""

from __future__ import annotations

import asyncio
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MCP_PORT, TOKEN_PORT = 8803, 8804
TOKEN_URL = f"http://127.0.0.1:{TOKEN_PORT}/oauth2/v1/token"
MCP_URL = f"http://127.0.0.1:{MCP_PORT}/mcp"

failures: list[str] = []
token_requests: list[dict] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label} {detail}")
        failures.append(label)


async def token_endpoint(request: Request) -> JSONResponse:
    form = await request.form()
    auth = request.headers.get("Authorization", "")
    token_requests.append({"auth": auth, **form})
    clients = {
        # base64("bot:s3cret") and base64("short:s3cret")
        "Basic Ym90OnMzY3JldA==": 3600,
        "Basic c2hvcnQ6czNjcmV0": 30,  # shorter than the renewal margin
    }
    if form.get("grant_type") != "client_credentials" or auth not in clients:
        return JSONResponse({"error": "invalid_client"}, status_code=401)
    return JSONResponse(
        {"access_token": "mcp-secret", "token_type": "Bearer", "expires_in": clients[auth]}
    )


def serve(app, port: int) -> None:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    threading.Thread(target=uvicorn.Server(config).run, daemon=True).start()
    deadline = time.time() + 25
    while time.time() < deadline:
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=2.0)
            return
        except httpx.HTTPError:
            time.sleep(0.25)
    raise RuntimeError(f"port {port} never came up")


def main() -> int:
    for key in ("MCP_SERVER_URL", "MCP_SERVER_HEADERS", "MCP_OAUTH_TOKEN_URL",
                "MCP_OAUTH_CLIENT_ID", "MCP_OAUTH_CLIENT_SECRET", "MCP_OAUTH_SCOPE"):
        os.environ.pop(key, None)

    from app import mcp_client
    from app.config import MCPServer, OAuthClient, Settings
    from tests import mcp_server

    serve(mcp_server.app, MCP_PORT)
    serve(Starlette(routes=[Route("/oauth2/v1/token", token_endpoint, methods=["POST"])]),
          TOKEN_PORT)

    print("\n[1] probe fetches a token and sends it as a bearer header")
    bot = OAuthClient(TOKEN_URL, "bot", "s3cret", "urn:test:mcp:all")
    result = asyncio.run(mcp_client.probe(MCPServer("weather", MCP_URL, oauth=bot)))
    check("probe ok", result.get("ok") is True, str(result))
    check("tool discovered", any(t["name"] == "get_weather" for t in result.get("tools", [])))
    check("one token request", len(token_requests) == 1, str(len(token_requests)))
    check("scope sent", token_requests and token_requests[0].get("scope") == "urn:test:mcp:all")

    print("\n[2] a second probe reuses the cached token")
    asyncio.run(mcp_client.probe(MCPServer("weather", MCP_URL, oauth=bot)))
    check("still one token request", len(token_requests) == 1, str(len(token_requests)))

    print("\n[3] a token inside the renewal margin is fetched again each time")
    short = OAuthClient(TOKEN_URL, "short", "s3cret")
    for _ in range(2):
        asyncio.run(mcp_client.probe(MCPServer("weather", MCP_URL, oauth=short)))
    check("two more token requests", len(token_requests) == 3, str(len(token_requests)))

    print("\n[4] a rejected client surfaces the token error, not a 401 from MCP")
    bad = OAuthClient(TOKEN_URL, "bot", "wrong")
    result = asyncio.run(mcp_client.probe(MCPServer("weather", MCP_URL, oauth=bad)))
    check("probe fails", result.get("ok") is False)
    check("error names the token endpoint", "token endpoint returned 401" in result.get("error", ""),
          result.get("error", ""))
    check("secret not in error", "wrong" not in result.get("error", ""))

    print("\n[5] env seeding, masking, and survival across a UI save")
    os.environ.update({
        "MCP_SERVER_URL": MCP_URL,
        "MCP_OAUTH_TOKEN_URL": TOKEN_URL,
        "MCP_OAUTH_CLIENT_ID": "bot",
        "MCP_OAUTH_CLIENT_SECRET": "s3cret",
        "MCP_OAUTH_SCOPE": "urn:test:mcp:all",
    })
    seeded = Settings()
    server = seeded.mcp_servers[0]
    check("oauth seeded from env", server.oauth == bot, repr(server.oauth))
    public = seeded.public()["mcp_servers"][0]
    check("client id shown", public["oauth_client_id"] == "bot")
    check("secret never public", "s3cret" not in repr(seeded.public()))
    seeded.update({"mcp_servers": [{"id": server.id, "name": "renamed", "url": MCP_URL}]})
    check("oauth kept after UI save", seeded.mcp_servers[0].oauth == bot)
    check("snapshot carries oauth", seeded.snapshot()["mcp_servers"][0].oauth == bot)

    print(f"\n{'FAILED: ' + ', '.join(failures) if failures else 'All checks passed.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
