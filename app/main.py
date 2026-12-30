"""FastAPI app: chat UI, settings API, user accounts, and the LLM + MCP tool loop."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import URL, Headers

from . import auth, kube, llm, mcp_client
from .config import MCPServer, settings
from .users import ROLE_ADMIN, ROLE_VIEWER, User, UserError, users

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("chatbot")

STATIC_DIR = Path(__file__).parent / "static"

# Cap on LLM round-trips per user message, so a tool-calling loop can't run away.
MAX_TOOL_ROUNDS = 8

# When there are no accounts at all, the app normally refuses every request rather
# than serving itself wide open. Set ALLOW_ANONYMOUS=true for local development.
ALLOW_ANONYMOUS = os.getenv("ALLOW_ANONYMOUS", "false").strip().lower() == "true"

# Stand-in identity used only in anonymous mode.
ANONYMOUS_USER = User("anonymous", ROLE_ADMIN, "")

# Bounce plain HTTP to HTTPS. On by default: it only ever fires when a proxy tells us
# the client used HTTP, so it stays dormant during local development.
REDIRECT_TO_HTTPS = os.getenv("REDIRECT_TO_HTTPS", "true").strip().lower() == "true"

# Never redirected, so the load balancer and kubelet can always reach them.
EXEMPT_PATHS = frozenset({"/healthz", "/readyz"})

_http: httpx.AsyncClient | None = None
# Same as _http but with certificate checks off, for an LLM gateway with a self-signed
# certificate. A separate client rather than a per-request flag because httpx fixes
# TLS verification when the client is built.
_http_insecure: httpx.AsyncClient | None = None
_secret_store: kube.KubeSecretStore | None = None
# Serialises user-table mutations so two concurrent writes can't race to the Secret.
_users_lock = asyncio.Lock()


async def _persist_users() -> str | None:
    """Write the user table to the Secret. Returns an error message, or None on success.

    Failures are reported to the caller rather than raised: the in-memory change has
    already taken effect, so the honest answer is "applied, but it won't survive a
    restart" instead of a misleading 500.
    """
    if _secret_store is None:
        return (
            "Not persisted: no users Secret is configured, so this change is lost on "
            "restart."
        )
    try:
        await _secret_store.write_users(users.records())
    except kube.SecretStoreError as exc:
        logger.error("cannot persist the user table: %s", exc)
        return f"Applied in memory, but saving to the Secret failed: {exc}"
    return None


async def _load_users() -> None:
    """Populate the user table from the Secret, falling back to the env bootstrap."""
    global _secret_store
    _secret_store = kube.KubeSecretStore.from_env()

    if _secret_store is None:
        logger.warning(
            "no users Secret backend (outside Kubernetes or USERS_SECRET_NAME is "
            "empty): accounts are held in memory and reset on restart"
        )
    else:
        try:
            records = await _secret_store.read_users()
        except kube.SecretStoreError as exc:
            logger.error("cannot read the users Secret: %s", exc)
            records = None
        if records:
            # load_records returns True when it had to hash a plaintext password or
            # drop an invalid row, in which case the Secret needs rewriting.
            if await run_in_threadpool(users.load_records, records):
                await _persist_users()
            logger.info("loaded %d account(s) from the users Secret", len(users))

    if not len(users):
        if await run_in_threadpool(users.seed_from_env):
            await _persist_users()

    if not len(users):
        if ALLOW_ANONYMOUS:
            logger.warning(
                "no accounts configured and ALLOW_ANONYMOUS=true: every request is "
                "treated as an admin. Never do this on a reachable endpoint."
            )
        else:
            logger.error(
                "no accounts configured: set APP_PASSWORD (and APP_USERNAME) in the "
                "Secret, or set ALLOW_ANONYMOUS=true for local development"
            )


@contextlib.asynccontextmanager
async def lifespan(_: FastAPI):
    global _http, _http_insecure
    # Long read timeout: streaming responses can pause between tokens.
    timeout = httpx.Timeout(connect=15.0, read=300.0, write=30.0, pool=15.0)
    _http = httpx.AsyncClient(timeout=timeout)
    _http_insecure = httpx.AsyncClient(timeout=timeout, verify=False)
    if not settings.verify_tls:
        logger.warning("LLM_VERIFY_TLS=false: the LLM endpoint's certificate is not verified")
    await _load_users()
    try:
        yield
    finally:
        if _http is not None:
            await _http.aclose()
            _http = None
        if _http_insecure is not None:
            await _http_insecure.aclose()
            _http_insecure = None
        if _secret_store is not None:
            await _secret_store.aclose()


app = FastAPI(title="Kubernetes Chatbot", docs_url=None, redoc_url=None, lifespan=lifespan)
# The GUI must never run from a stale cache. Without this header browsers fall back to
# heuristic caching (roughly a tenth of the file's age) and can keep running the old
# app.js for hours after a deploy, so new controls render but silently do nothing.
# "no-cache" still allows caching; it just forces a cheap ETag revalidation each load.
NO_CACHE = {"Cache-Control": "no-cache"}


class RevalidatedStaticFiles(StaticFiles):
    def file_response(self, *args: Any, **kwargs: Any) -> Response:
        response = super().file_response(*args, **kwargs)
        response.headers.update(NO_CACHE)
        return response


app.mount("/static", RevalidatedStaticFiles(directory=STATIC_DIR), name="static")


# ------------------------------------------------------------------------------ tls


class HTTPSRedirectMiddleware:
    """Send plain-HTTP callers to the HTTPS URL, and set HSTS on secure responses.

    Written as raw ASGI rather than with @app.middleware("http"), which would wrap
    every response in BaseHTTPMiddleware and pump the chat stream through an extra
    memory channel. Token-by-token streaming is the whole point of this app, so the
    response path stays untouched: this only rewrites one header on the way out.

    Health probes are exempt, since kubelet connects to the pod directly with no
    X-Forwarded-Proto at all and redirecting it would fail the probe into a restart
    loop. That same absence is why a missing header never redirects - it means
    nothing is proxying us, i.e. local development.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        proto = auth.forwarded_proto(Headers(scope=scope))

        if REDIRECT_TO_HTTPS and proto == "http" and scope["path"] not in EXEMPT_PATHS:
            # Dropping the port is deliberate: the client reached us on :80, and the
            # HTTPS equivalent is the default :443, not :80.
            target = URL(scope=scope).replace(scheme="https", port=None)
            # 308, not 301: it forbids rewriting the method, so a POST arriving on
            # :80 is replayed as a POST instead of being silently turned into a GET
            # that loses its body. Browsers also cache 301s hard, which makes a
            # misconfiguration stick around long after it is fixed.
            response = Response(status_code=308, headers={"Location": str(target)})
            await response(scope, receive, send)
            return

        if proto != "https":
            await self.app(scope, receive, send)
            return

        async def send_with_hsts(message: dict) -> None:
            if message["type"] == "http.response.start":
                # Only ever sent over HTTPS. On a plain response it is ignored at
                # best, and with a self-signed certificate it would pin clients to a
                # host they cannot reach without a warning. One year, no preload and
                # no includeSubDomains - this is a single host.
                message.setdefault("headers", []).append(
                    (b"strict-transport-security", b"max-age=31536000")
                )
            await send(message)

        await self.app(scope, receive, send_with_hsts)


app.add_middleware(HTTPSRedirectMiddleware)


# ------------------------------------------------------------------------ auth deps


def current_user(request: Request) -> User | None:
    """Resolve the signed-in user from the session cookie, or None."""
    if not len(users):
        return ANONYMOUS_USER if ALLOW_ANONYMOUS else None
    username = auth.sessions.resolve(request.cookies.get(auth.SESSION_COOKIE))
    if username is None:
        return None
    # A session whose account was deleted in the meantime resolves to nothing.
    return users.get(username)


def require_user(request: Request) -> User:
    user = current_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if not user.is_admin:
        raise HTTPException(
            status_code=403, detail="This action requires an administrator account."
        )
    return user


# --------------------------------------------------------------------------- models


class ChatMessage(BaseModel):
    role: str
    content: str = ""


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(default_factory=list)


class MCPServerIn(BaseModel):
    id: str | None = None
    name: str = "mcp"
    url: str
    headers: dict[str, str] | None = None
    enabled: bool = True


class SettingsIn(BaseModel):
    base_url: str | None = None
    api_key: str | None = None
    model: str | None = None
    system_prompt: str | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    verify_tls: bool | None = None
    mcp_enabled: bool | None = None
    mcp_servers: list[MCPServerIn] | None = None


class LoginIn(BaseModel):
    username: str
    password: str


class UserIn(BaseModel):
    username: str
    password: str
    role: str = ROLE_VIEWER


class UserPatch(BaseModel):
    role: str | None = None
    password: str | None = None


class SelfPasswordIn(BaseModel):
    current_password: str
    new_password: str


# ---------------------------------------------------------------------- basic routes


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
async def readyz() -> dict[str, Any]:
    """Ready once an LLM endpoint and model are configured."""
    snap = settings.snapshot()
    configured = bool(snap["base_url"] and snap["model"])
    return {"status": "ok" if configured else "unconfigured", "configured": configured}


def _versioned_shell() -> str:
    """index.html with each asset URL suffixed by a hash of that asset's content.

    no-cache only governs responses that carry it, and a browser may still hold an
    app.js cached before the header existed. A URL that changes with the content can
    never be served from such a cache. Computed once: the files are baked into the
    image, so they cannot change while the process is running.
    """
    html = (STATIC_DIR / "index.html").read_text()
    for name in ("app.js", "style.css"):
        digest = hashlib.sha256((STATIC_DIR / name).read_bytes()).hexdigest()[:12]
        html = html.replace(f"/static/{name}\"", f"/static/{name}?v={digest}\"")
    return html


_SHELL = _versioned_shell()


@app.get("/")
async def index() -> HTMLResponse:
    # The shell is public; it renders a login form until /api/me succeeds.
    return HTMLResponse(_SHELL, headers=NO_CACHE)


# ----------------------------------------------------------------------- auth routes


@app.post("/api/login")
async def login(payload: LoginIn, request: Request, response: Response) -> dict[str, Any]:
    username = str(payload.username or "").strip().lower()
    wait = auth.throttle.locked_for(username)
    if wait:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed attempts. Try again in {wait} seconds.",
        )

    # scrypt is deliberately slow; keep it off the event loop.
    user = await run_in_threadpool(users.authenticate, username, payload.password)
    if user is None:
        auth.throttle.record_failure(username)
        logger.warning("failed login for %r", username)
        # One message for both cases, so this cannot be used to enumerate accounts.
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    auth.throttle.record_success(username)
    auth.set_session_cookie(response, request, auth.sessions.create(user.username))
    logger.info("login: %s (%s)", user.username, user.role)
    return user.public()


@app.post("/api/logout")
async def logout(request: Request, response: Response) -> dict[str, bool]:
    auth.sessions.destroy(request.cookies.get(auth.SESSION_COOKIE))
    auth.clear_session_cookie(response, request)
    return {"ok": True}


@app.get("/api/me")
async def whoami(user: User = Depends(require_user)) -> dict[str, Any]:
    return {
        **user.public(),
        "anonymous": user is ANONYMOUS_USER,
        "accounts_persisted": _secret_store is not None,
    }


@app.post("/api/me/password")
async def change_own_password(
    payload: SelfPasswordIn,
    request: Request,
    response: Response,
    user: User = Depends(require_user),
) -> dict[str, Any]:
    if user is ANONYMOUS_USER:
        raise HTTPException(
            status_code=400, detail="Anonymous mode has no account to change."
        )
    if not await run_in_threadpool(
        users.authenticate, user.username, payload.current_password
    ):
        raise HTTPException(status_code=403, detail="Current password is incorrect.")

    async with _users_lock:
        try:
            await run_in_threadpool(users.set_password, user.username, payload.new_password)
        except UserError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        warning = await _persist_users()

    # Sign out this account's other sessions, then re-issue one for this browser so
    # the user isn't kicked out of the page they're standing on.
    auth.sessions.destroy_user(user.username)
    auth.set_session_cookie(response, request, auth.sessions.create(user.username))
    logger.info("password changed by %s", user.username)
    return {"ok": True, "warning": warning}


# ---------------------------------------------------------------------- user admin


@app.get("/api/users")
async def list_users(_: User = Depends(require_admin)) -> dict[str, Any]:
    return {"users": users.list_public(), "accounts_persisted": _secret_store is not None}


@app.post("/api/users", status_code=201)
async def create_user(
    payload: UserIn, admin: User = Depends(require_admin)
) -> dict[str, Any]:
    async with _users_lock:
        try:
            user = await run_in_threadpool(
                users.add, payload.username, payload.password, payload.role
            )
        except UserError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        warning = await _persist_users()
    logger.info("user %r created by %s", user.username, admin.username)
    return {"user": user.public(), "warning": warning}


@app.patch("/api/users/{username}")
async def update_user(
    username: str, payload: UserPatch, admin: User = Depends(require_admin)
) -> dict[str, Any]:
    if payload.role is None and payload.password is None:
        raise HTTPException(status_code=400, detail="Nothing to change.")

    async with _users_lock:
        try:
            if payload.password is not None:
                await run_in_threadpool(users.set_password, username, payload.password)
            if payload.role is not None:
                await run_in_threadpool(users.set_role, username, payload.role)
        except UserError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        warning = await _persist_users()

    # Either change must invalidate existing sessions: a new password should lock out
    # whoever knew the old one, and a new role must not be masked by a live session.
    revoked = auth.sessions.destroy_user(str(username).strip().lower())
    logger.info(
        "user %r updated by %s (%d session(s) revoked)", username, admin.username, revoked
    )
    user = users.get(username)
    return {"user": user.public() if user else None, "warning": warning}


@app.delete("/api/users/{username}")
async def delete_user(
    username: str, admin: User = Depends(require_admin)
) -> dict[str, Any]:
    name = str(username).strip().lower()
    if name == admin.username:
        raise HTTPException(
            status_code=400, detail="You cannot delete the account you are signed in as."
        )
    async with _users_lock:
        try:
            await run_in_threadpool(users.delete, name)
        except UserError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        warning = await _persist_users()
    auth.sessions.destroy_user(name)
    logger.info("user %r deleted by %s", name, admin.username)
    return {"ok": True, "warning": warning}


# ------------------------------------------------------------------- settings routes


@app.get("/api/settings")
async def get_settings(user: User = Depends(require_user)) -> dict[str, Any]:
    # Viewers may read this. The API key is masked for everyone, admins included.
    return {**settings.public(), "can_edit": user.is_admin}


@app.put("/api/settings")
async def put_settings(
    payload: SettingsIn, admin: User = Depends(require_admin)
) -> dict[str, Any]:
    data = payload.model_dump(exclude_none=True)
    if "mcp_servers" in data:
        data["mcp_servers"] = [
            s.model_dump(exclude_none=True) for s in (payload.mcp_servers or [])
        ]
    was_verifying = settings.verify_tls
    try:
        settings.update(data)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid settings: {exc}") from exc
    logger.info("settings updated by %s", admin.username)
    if was_verifying != settings.verify_tls:
        # Worth a line of its own in the log: it silently weakens every chat request.
        logger.warning(
            "LLM TLS verification turned %s by %s",
            "on" if settings.verify_tls else "OFF", admin.username,
        )
    return {**settings.public(), "can_edit": True}


@app.post("/api/mcp/test")
async def test_mcp(
    payload: MCPServerIn, _: User = Depends(require_admin)
) -> dict[str, Any]:
    """Probe one MCP server and return its tool list."""
    stored = next(
        (s for s in settings.snapshot()["mcp_servers"] if s.id == payload.id), None
    )
    headers = payload.headers
    if headers is None:
        # The UI never sees header values, so fall back to what's already stored.
        headers = dict(stored.headers) if stored else {}
    # OAuth settings never reach the UI either; reuse the stored server's client.
    server = MCPServer(
        payload.name, payload.url, headers, True, payload.id, stored.oauth if stored else None
    )
    return await mcp_client.probe(server)


@app.post("/api/chat")
async def chat(
    request: ChatRequest, user: User = Depends(require_user)
) -> StreamingResponse:
    snap = settings.snapshot()
    if not snap["base_url"] or not snap["model"]:
        raise HTTPException(
            status_code=400,
            detail="Set the LLM base URL and model in Settings before chatting.",
        )
    logger.info("chat request from %s", user.username)
    return StreamingResponse(
        _chat_events(request, snap),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ----------------------------------------------------------------------- chat loop


def _sse(event: dict[str, Any]) -> str:
    return f"data: {json.dumps(event)}\n\n"


async def _chat_events(request: ChatRequest, snap: dict[str, Any]) -> AsyncIterator[str]:
    """Run the LLM turn, executing MCP tool calls until the model stops asking."""
    messages: list[dict[str, Any]] = []
    if snap["system_prompt"].strip():
        messages.append({"role": "system", "content": snap["system_prompt"]})
    messages += [
        {"role": m.role, "content": m.content}
        for m in request.messages
        if m.role in ("user", "assistant") and m.content
    ]

    async with contextlib.AsyncExitStack() as stack:
        tools: list[dict[str, Any]] = []
        pool: mcp_client.MCPSessionPool | None = None

        if snap["mcp_enabled"] and snap["mcp_servers"]:
            pool = await stack.enter_async_context(
                mcp_client.MCPSessionPool(snap["mcp_servers"])
            )
            tools = pool.tools
            for failure in pool.errors:
                yield _sse(
                    {
                        "type": "warning",
                        "message": f"MCP server '{failure['server']}' unavailable: {failure['error']}",
                    }
                )
            if tools:
                yield _sse({"type": "tools", "names": [t["function"]["name"] for t in tools]})

        try:
            for round_index in range(MAX_TOOL_ROUNDS):
                text_parts: list[str] = []
                tool_calls: list[dict[str, Any]] = []

                async for chunk in llm.stream_completion(
                    _http if snap["verify_tls"] else _http_insecure,
                    base_url=snap["base_url"],
                    api_key=snap["api_key"],
                    model=snap["model"],
                    messages=messages,
                    temperature=snap["temperature"],
                    max_tokens=snap["max_tokens"],
                    tools=tools or None,
                ):
                    if "text" in chunk:
                        text_parts.append(chunk["text"])
                        yield _sse({"type": "delta", "text": chunk["text"]})
                    elif "tool_calls" in chunk:
                        tool_calls = chunk["tool_calls"]

                assistant_text = "".join(text_parts)

                if not tool_calls:
                    yield _sse({"type": "done", "content": assistant_text})
                    return

                if pool is None:
                    # The model invented a tool call with no tools offered.
                    yield _sse({"type": "done", "content": assistant_text})
                    return

                # The assistant turn carrying tool_calls must be echoed back verbatim.
                messages.append(
                    {
                        "role": "assistant",
                        "content": assistant_text or None,
                        "tool_calls": tool_calls,
                    }
                )

                for call in tool_calls:
                    name = call["function"]["name"]
                    raw_args = call["function"]["arguments"] or "{}"
                    try:
                        args = json.loads(raw_args)
                        if not isinstance(args, dict):
                            raise ValueError("arguments must be a JSON object")
                    except (json.JSONDecodeError, ValueError) as exc:
                        result_text, is_error = f"Invalid tool arguments: {exc}", True
                    else:
                        yield _sse({"type": "tool_call", "name": name, "arguments": args})
                        result_text, is_error = await pool.call(name, args)

                    yield _sse(
                        {
                            "type": "tool_result",
                            "name": name,
                            "ok": not is_error,
                            "preview": result_text[:600],
                        }
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call["id"],
                            "content": result_text,
                        }
                    )
            else:
                yield _sse(
                    {
                        "type": "error",
                        "message": f"Stopped after {MAX_TOOL_ROUNDS} tool rounds without a final answer.",
                    }
                )
        except llm.LLMError as exc:
            yield _sse({"type": "error", "message": str(exc)})
        except Exception as exc:  # noqa: BLE001 - surface anything else to the user
            logger.exception("chat failed")
            yield _sse({"type": "error", "message": f"Unexpected error: {exc}"})
