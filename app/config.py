"""In-memory settings store, seeded from the environment at startup.

Settings are deliberately NOT persisted to disk: the pod holds them in memory and
they reset to the env/Secret defaults whenever it restarts.
"""

from __future__ import annotations

import os
import re
import threading
import uuid
from dataclasses import dataclass
from typing import Any

# Sent to the browser in place of a real key, and accepted back on save to mean
# "keep the key you already have". The real key never leaves the pod.
SECRET_PLACEHOLDER = "__unchanged__"

DEFAULT_SYSTEM_PROMPT = "You are a helpful assistant."

_SLUG_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def slugify(name: str) -> str:
    """Reduce a server name to something usable in an OpenAI tool name."""
    return _SLUG_RE.sub("_", name).strip("_")[:24] or "mcp"


@dataclass(frozen=True)
class OAuthClient:
    """OAuth 2.0 client_credentials settings for servers that need a bearer token.

    Static headers can't outlive a token's expiry, so for these servers the token is
    fetched and renewed by mcp_client instead.
    """

    token_url: str
    client_id: str
    client_secret: str
    scope: str = ""


class MCPServer:
    def __init__(
        self,
        name: str,
        url: str,
        headers: dict[str, str] | None = None,
        enabled: bool = True,
        id: str | None = None,
        oauth: OAuthClient | None = None,
    ) -> None:
        self.id = id or uuid.uuid4().hex[:12]
        self.name = name
        self.url = url
        self.headers = headers or {}
        self.enabled = enabled
        self.oauth = oauth

    @property
    def slug(self) -> str:
        return slugify(self.name)

    def public(self) -> dict[str, Any]:
        """Shape sent to the browser: header values and client secrets are masked."""
        return {
            "id": self.id,
            "name": self.name,
            "url": self.url,
            "enabled": self.enabled,
            "header_names": sorted(self.headers),
            "oauth_client_id": self.oauth.client_id if self.oauth else None,
            "slug": self.slug,
        }


class Settings:
    """Mutable process-wide settings guarded by a lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.base_url: str = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")
        self.api_key: str = os.getenv("LLM_API_KEY", "")
        self.model: str = os.getenv("LLM_MODEL", "")
        self.system_prompt: str = os.getenv("SYSTEM_PROMPT", DEFAULT_SYSTEM_PROMPT)
        self.temperature: float = float(os.getenv("LLM_TEMPERATURE", "0.7"))
        self.max_tokens: int = int(os.getenv("LLM_MAX_TOKENS", "4096"))
        # Off only for internal gateways with self-signed certificates. Applies to the
        # LLM endpoint alone; MCP servers are always verified.
        self.verify_tls: bool = os.getenv("LLM_VERIFY_TLS", "true").strip().lower() != "false"
        self.mcp_enabled: bool = os.getenv("MCP_ENABLED", "false").lower() == "true"
        self.mcp_servers: list[MCPServer] = []
        self._seed_mcp_from_env()

    def _seed_mcp_from_env(self) -> None:
        """Seed one server from MCP_SERVER_URL / MCP_SERVER_NAME / MCP_SERVER_HEADERS.

        MCP_SERVER_HEADERS is `Name: value` pairs separated by newlines or commas.
        MCP_OAUTH_TOKEN_URL / _CLIENT_ID / _CLIENT_SECRET / _SCOPE, when all of the
        first three are set, make the server's bearer token self-renewing.
        """
        url = os.getenv("MCP_SERVER_URL", "").strip()
        if not url:
            return
        raw = os.getenv("MCP_SERVER_HEADERS", "")
        headers: dict[str, str] = {}
        for part in re.split(r"[\n,]+", raw):
            if ":" in part:
                key, _, value = part.partition(":")
                if key.strip():
                    headers[key.strip()] = value.strip()
        oauth = None
        token_url = os.getenv("MCP_OAUTH_TOKEN_URL", "").strip()
        client_id = os.getenv("MCP_OAUTH_CLIENT_ID", "").strip()
        client_secret = os.getenv("MCP_OAUTH_CLIENT_SECRET", "").strip()
        if token_url and client_id and client_secret:
            oauth = OAuthClient(
                token_url, client_id, client_secret, os.getenv("MCP_OAUTH_SCOPE", "").strip()
            )
        self.mcp_servers.append(
            MCPServer(
                name=os.getenv("MCP_SERVER_NAME", "mcp"),
                url=url,
                headers=headers,
                enabled=True,
                oauth=oauth,
            )
        )

    def public(self) -> dict[str, Any]:
        """Everything the settings UI needs, with the API key withheld."""
        with self._lock:
            return {
                "base_url": self.base_url,
                "api_key": SECRET_PLACEHOLDER if self.api_key else "",
                "api_key_set": bool(self.api_key),
                "model": self.model,
                "system_prompt": self.system_prompt,
                "temperature": self.temperature,
                "max_tokens": self.max_tokens,
                "verify_tls": self.verify_tls,
                "mcp_enabled": self.mcp_enabled,
                "mcp_servers": [s.public() for s in self.mcp_servers],
            }

    def snapshot(self) -> dict[str, Any]:
        """Internal copy, including the real key, for serving one chat request."""
        with self._lock:
            return {
                "base_url": self.base_url.rstrip("/"),
                "api_key": self.api_key,
                "model": self.model,
                "system_prompt": self.system_prompt,
                "temperature": self.temperature,
                "max_tokens": self.max_tokens,
                "verify_tls": self.verify_tls,
                "mcp_enabled": self.mcp_enabled,
                "mcp_servers": [
                    MCPServer(s.name, s.url, dict(s.headers), s.enabled, s.id, s.oauth)
                    for s in self.mcp_servers
                ],
            }

    def update(self, payload: dict[str, Any]) -> None:
        with self._lock:
            if "base_url" in payload:
                self.base_url = str(payload["base_url"]).strip()
            # A placeholder means "keep the existing key"; an empty string clears it.
            key = payload.get("api_key")
            if key is not None and key != SECRET_PLACEHOLDER:
                self.api_key = str(key).strip()
            if "model" in payload:
                self.model = str(payload["model"]).strip()
            if "system_prompt" in payload:
                self.system_prompt = str(payload["system_prompt"])
            if "temperature" in payload:
                self.temperature = max(0.0, min(2.0, float(payload["temperature"])))
            if "max_tokens" in payload:
                self.max_tokens = max(1, int(payload["max_tokens"]))
            if "verify_tls" in payload:
                self.verify_tls = bool(payload["verify_tls"])
            if "mcp_enabled" in payload:
                self.mcp_enabled = bool(payload["mcp_enabled"])
            if "mcp_servers" in payload:
                self.mcp_servers = self._merge_servers(payload["mcp_servers"])

    def _merge_servers(self, incoming: list[dict[str, Any]]) -> list[MCPServer]:
        """Rebuild the server list, carrying over header values the UI never saw.

        The UI only receives header *names*, so a server sent back without explicit
        headers keeps the values already held for that id. OAuth settings come only
        from the environment and are always carried over.
        """
        existing = {s.id: s for s in self.mcp_servers}
        result: list[MCPServer] = []
        for item in incoming:
            if not str(item.get("url", "")).strip():
                continue
            sid = item.get("id")
            prior = existing.get(sid) if sid else None
            if "headers" in item and isinstance(item["headers"], dict):
                headers = {
                    str(k): str(v) for k, v in item["headers"].items() if str(k).strip()
                }
            else:
                headers = dict(prior.headers) if prior else {}
            result.append(
                MCPServer(
                    name=str(item.get("name") or "mcp").strip(),
                    url=str(item["url"]).strip(),
                    headers=headers,
                    enabled=bool(item.get("enabled", True)),
                    id=sid if prior else None,
                    oauth=prior.oauth if prior else None,
                )
            )
        return result


settings = Settings()
