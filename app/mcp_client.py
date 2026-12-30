"""Remote MCP (Streamable HTTP) tool discovery and invocation.

The MCP SDK's `Client` accepts a URL directly, but that path gives no way to attach
auth headers. `_HeaderTransport` wraps the same streamable-HTTP transport with an
httpx client carrying our headers, and satisfies the SDK's Transport protocol
(an async context manager yielding read/write streams).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from .config import MCPServer, OAuthClient

logger = logging.getLogger(__name__)

# MCP tools are namespaced per server so two servers can expose the same tool name.
NAME_SEPARATOR = "__"

CONNECT_TIMEOUT = 15.0
CALL_TIMEOUT = 60.0

# Renew this long before expiry so a token can't lapse in the middle of a chat turn.
TOKEN_EXPIRY_MARGIN = 60.0

# OAuthClient -> (access token, monotonic time it stops being reused)
_tokens: dict[OAuthClient, tuple[str, float]] = {}
_token_lock = asyncio.Lock()


class TokenError(Exception):
    """The OAuth token endpoint refused or failed to issue a token."""


async def _access_token(oauth: OAuthClient) -> str:
    """Return a cached client_credentials token, fetching a new one near expiry."""
    async with _token_lock:
        cached = _tokens.get(oauth)
        if cached and time.monotonic() < cached[1]:
            return cached[0]

        data = {"grant_type": "client_credentials"}
        if oauth.scope:
            data["scope"] = oauth.scope
        async with httpx2.AsyncClient(timeout=CONNECT_TIMEOUT) as http:
            response = await http.post(
                oauth.token_url, data=data, auth=(oauth.client_id, oauth.client_secret)
            )
        if response.status_code != 200:
            # Token endpoints put the reason in the body; it never echoes the secret.
            raise TokenError(f"token endpoint returned {response.status_code}: {response.text[:200]}")
        body = response.json()
        token = body["access_token"]
        lifetime = float(body.get("expires_in", 300))
        _tokens[oauth] = (token, time.monotonic() + max(0.0, lifetime - TOKEN_EXPIRY_MARGIN))
        logger.info("Fetched OAuth token for client %s (expires in %ds)", oauth.client_id, lifetime)
        return token


async def _request_headers(server: MCPServer) -> dict[str, str]:
    """Static headers, plus a fresh bearer token when the server uses OAuth."""
    headers = dict(server.headers)
    if server.oauth:
        headers["Authorization"] = f"Bearer {await _access_token(server.oauth)}"
    return headers


class _HeaderTransport:
    """Streamable-HTTP transport that sends per-server auth headers."""

    def __init__(self, url: str, headers: dict[str, str], timeout: float) -> None:
        self._url = url
        self._headers = headers
        self._timeout = timeout
        self._stack = contextlib.AsyncExitStack()

    async def __aenter__(self):
        http_client = await self._stack.enter_async_context(
            httpx2.AsyncClient(headers=self._headers, timeout=self._timeout, follow_redirects=True)
        )
        return await self._stack.enter_async_context(
            streamable_http_client(self._url, http_client=http_client)
        )

    async def __aexit__(self, *exc_info) -> None:
        await self._stack.__aexit__(*exc_info)


def _qualified_name(server: MCPServer, tool_name: str) -> str:
    # OpenAI caps tool names at 64 chars.
    return f"{server.slug}{NAME_SEPARATOR}{tool_name}"[:64]


def describe_error(exc: BaseException) -> str:
    """Flatten an exception into something actionable.

    The MCP SDK runs transports in anyio task groups, so connection failures surface
    as ExceptionGroups whose own message ("unhandled errors in a TaskGroup") says
    nothing useful. Walk down to the real causes instead.
    """
    leaves: list[str] = []

    def walk(err: BaseException, depth: int = 0) -> None:
        if depth > 6:
            return
        inner = getattr(err, "exceptions", None)
        if inner:
            for sub in inner:
                walk(sub, depth + 1)
            return
        text = str(err).strip()
        leaves.append(f"{type(err).__name__}: {text}" if text else type(err).__name__)

    walk(exc)
    # Deduplicate while preserving order; a fan-out often repeats one cause.
    unique = list(dict.fromkeys(leaves))
    return "; ".join(unique)[:300] or type(exc).__name__


class MCPSessionPool:
    """Holds live connections to the enabled MCP servers for one chat request.

    MCP sessions are stateful per connection, so this is opened and closed around a
    single turn rather than shared across requests.
    """

    def __init__(self, servers: list[MCPServer]) -> None:
        self._servers = [s for s in servers if s.enabled and s.url]
        self._stack = contextlib.AsyncExitStack()
        self._clients: dict[str, Client] = {}
        # Qualified tool name -> (server slug, real tool name)
        self._routes: dict[str, tuple[str, str]] = {}
        self.tools: list[dict[str, Any]] = []
        self.errors: list[dict[str, str]] = []

    async def __aenter__(self) -> "MCPSessionPool":
        for server in self._servers:
            try:
                headers = await _request_headers(server)
                client = await self._stack.enter_async_context(
                    Client(
                        _HeaderTransport(server.url, headers, CONNECT_TIMEOUT),
                        read_timeout_seconds=CALL_TIMEOUT,
                    )
                )
                listed = await client.list_tools()
            except Exception as exc:  # a bad server must not break the chat
                detail = describe_error(exc)
                logger.warning("MCP server %s failed: %s", server.name, detail)
                self.errors.append({"server": server.name, "error": detail})
                continue

            self._clients[server.slug] = client
            for tool in listed.tools:
                qualified = _qualified_name(server, tool.name)
                self._routes[qualified] = (server.slug, tool.name)
                self.tools.append(
                    {
                        "type": "function",
                        "function": {
                            "name": qualified,
                            "description": (tool.description or tool.name)[:1024],
                            "parameters": tool.input_schema
                            or {"type": "object", "properties": {}},
                        },
                    }
                )
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self._stack.__aexit__(*exc_info)

    async def call(self, qualified_name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        """Invoke a tool. Returns (text_for_the_model, is_error)."""
        route = self._routes.get(qualified_name)
        if route is None:
            return f"Unknown tool {qualified_name!r}.", True
        slug, tool_name = route
        client = self._clients.get(slug)
        if client is None:
            return f"MCP server for {qualified_name!r} is not connected.", True

        try:
            result = await client.call_tool(tool_name, arguments)
        except Exception as exc:
            detail = describe_error(exc)
            logger.warning("MCP tool %s failed: %s", qualified_name, detail)
            return f"Tool call failed: {detail}", True

        return _render_result(result), bool(result.is_error)


def _render_result(result: Any) -> str:
    """Flatten an MCP CallToolResult into text the model can read."""
    parts: list[str] = []
    for block in result.content or []:
        text = getattr(block, "text", None)
        if text:
            parts.append(text)
            continue
        # Non-text blocks (images, resources) are summarised rather than inlined.
        parts.append(f"[{getattr(block, 'type', 'content')} block omitted]")

    if not parts and result.structured_content is not None:
        with contextlib.suppress(TypeError, ValueError):
            return json.dumps(result.structured_content)[:20000]

    return ("\n".join(parts) or "(the tool returned no content)")[:20000]


async def probe(server: MCPServer) -> dict[str, Any]:
    """Connect to one server and report its tools, for the UI's Test button."""
    try:
        headers = await _request_headers(server)
        async with Client(
            _HeaderTransport(server.url, headers, CONNECT_TIMEOUT),
            read_timeout_seconds=CONNECT_TIMEOUT,
        ) as client:
            listed = await client.list_tools()
            return {
                "ok": True,
                "tools": [
                    {"name": t.name, "description": (t.description or "")[:200]}
                    for t in listed.tools
                ],
            }
    except Exception as exc:
        detail = describe_error(exc)
        logger.warning("MCP probe of %s failed: %s", server.url, detail)
        return {"ok": False, "error": detail}
