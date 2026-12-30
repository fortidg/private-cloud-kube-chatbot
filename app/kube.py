"""Minimal read/write access to one Kubernetes Secret, using the pod's ServiceAccount.

Only the user table is stored this way. The LLM settings Secret is deliberately not
writable by the app, so a bug here can never rewrite your API key.

Everything is done over the in-cluster API with httpx rather than pulling in the
full kubernetes client, which is a large dependency for two HTTP calls.
"""

from __future__ import annotations

import base64
import json
import logging
import os
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger("chatbot.kube")

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
TOKEN_PATH = SA_DIR / "token"
CA_PATH = SA_DIR / "ca.crt"
NAMESPACE_PATH = SA_DIR / "namespace"

# The single key inside the Secret holding the JSON user table.
USERS_KEY = "users.json"


class SecretStoreError(RuntimeError):
    """A read or write against the Kubernetes API failed."""


class KubeSecretStore:
    def __init__(self, namespace: str, name: str, api_base: str, ca_path: str | None) -> None:
        self.namespace = namespace
        self.name = name
        self._api_base = api_base.rstrip("/")
        self._verify: Any = ca_path or True
        self._client: httpx.AsyncClient | None = None

    @classmethod
    def from_env(cls) -> KubeSecretStore | None:
        """Build a store from the in-cluster environment, or None if unavailable.

        Returns None when running outside Kubernetes (local development, tests) or
        when USERS_SECRET_NAME is blank, in which case the app keeps the user table
        in memory only and says so at startup.
        """
        name = os.getenv("USERS_SECRET_NAME", "chatbot-users").strip()
        if not name:
            return None

        host = os.getenv("KUBERNETES_SERVICE_HOST", "").strip()
        port = os.getenv("KUBERNETES_SERVICE_PORT", "443").strip() or "443"
        if not host or not TOKEN_PATH.exists():
            return None

        namespace = os.getenv("POD_NAMESPACE", "").strip()
        if not namespace and NAMESPACE_PATH.exists():
            namespace = NAMESPACE_PATH.read_text(encoding="utf-8").strip()
        if not namespace:
            return None

        # Bracket IPv6 literals so the URL stays parseable.
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        ca = str(CA_PATH) if CA_PATH.exists() else None
        return cls(namespace, name, f"https://{host}:{port}", ca)

    def _url(self) -> str:
        return f"{self._api_base}/api/v1/namespaces/{self.namespace}/secrets/{self.name}"

    def _token(self) -> str:
        # Re-read every call: projected ServiceAccount tokens are rotated on disk.
        try:
            return TOKEN_PATH.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SecretStoreError(f"cannot read the ServiceAccount token: {exc}") from exc

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(verify=self._verify, timeout=15.0)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def read_users(self) -> list[dict[str, Any]] | None:
        """Return the decoded user records, or None if the Secret or key is absent."""
        client = await self._http()
        try:
            response = await client.get(
                self._url(), headers={"Authorization": f"Bearer {self._token()}"}
            )
        except httpx.HTTPError as exc:
            raise SecretStoreError(f"GET secret failed: {exc}") from exc

        if response.status_code == 404:
            return None
        if response.status_code == 403:
            raise SecretStoreError(
                "the ServiceAccount is not allowed to read the users Secret "
                "(apply k8s/rbac.yaml)"
            )
        if response.status_code >= 400:
            raise SecretStoreError(
                f"GET secret returned {response.status_code}: {response.text[:200]}"
            )

        raw = (response.json().get("data") or {}).get(USERS_KEY)
        if not raw:
            return None
        try:
            payload = json.loads(base64.b64decode(raw).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise SecretStoreError(f"{USERS_KEY} is not valid JSON: {exc}") from exc
        if not isinstance(payload, list):
            raise SecretStoreError(f"{USERS_KEY} must contain a JSON array")
        return payload

    async def write_users(self, records: list[dict[str, Any]]) -> None:
        """Overwrite the user table. Other keys in the Secret are left alone.

        Uses a merge patch so this only ever touches `users.json`, and falls back to
        creating the Secret if it does not exist yet.
        """
        client = await self._http()
        body = {"stringData": {USERS_KEY: json.dumps(records, indent=2)}}
        headers = {
            "Authorization": f"Bearer {self._token()}",
            "Content-Type": "application/merge-patch+json",
        }
        try:
            response = await client.patch(self._url(), headers=headers, json=body)
            if response.status_code == 404:
                response = await self._create(client, records)
        except httpx.HTTPError as exc:
            raise SecretStoreError(f"PATCH secret failed: {exc}") from exc

        if response.status_code == 403:
            raise SecretStoreError(
                "the ServiceAccount is not allowed to update the users Secret "
                "(apply k8s/rbac.yaml)"
            )
        if response.status_code >= 400:
            raise SecretStoreError(
                f"writing the users Secret returned {response.status_code}: "
                f"{response.text[:200]}"
            )

    async def _create(
        self, client: httpx.AsyncClient, records: list[dict[str, Any]]
    ) -> httpx.Response:
        manifest = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "type": "Opaque",
            "stringData": {USERS_KEY: json.dumps(records, indent=2)},
        }
        return await client.post(
            f"{self._api_base}/api/v1/namespaces/{self.namespace}/secrets",
            headers={
                "Authorization": f"Bearer {self._token()}",
                "Content-Type": "application/json",
            },
            json=manifest,
        )
