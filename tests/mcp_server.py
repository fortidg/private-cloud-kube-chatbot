"""Real MCP server for the end-to-end test.

It requires `Authorization: Bearer mcp-secret`, which proves the client's per-server
auth headers actually reach the server over Streamable HTTP.
"""

from __future__ import annotations

import os

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

server = MCPServer(name="weather", version="1.0.0")


@server.tool(description="Get the current weather for a city.")
def get_weather(city: str) -> str:
    return f"Weather in {city}: sunny, 31C"


class RequireAuth(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.headers.get("Authorization") != "Bearer mcp-secret":
            return JSONResponse({"error": "missing or bad auth header"}, status_code=401)
        return await call_next(request)


def build_app():
    # The SDK's DNS-rebinding protection only trusts localhost by default. The
    # container-based test reaches this fixture as host.docker.internal, so allow
    # any host here. This is a test fixture concern, not a client-side one.
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
        allowed_hosts=["*"],
        allowed_origins=["*"],
    ) if os.getenv("MCP_ALLOW_ANY_HOST") == "1" else None

    app = server.streamable_http_app(
        stateless_http=True, json_response=True, transport_security=security
    )
    app.add_middleware(RequireAuth)
    return app


app = build_app()
