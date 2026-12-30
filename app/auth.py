"""Cookie-based sessions and login throttling.

Sessions are held in process memory, not signed cookies: the token is an opaque
random string and all state stays server-side, so logout and "sign out everywhere
after a password change" actually revoke access. The tradeoff is that a pod restart
logs everyone out, which is acceptable for a single-replica deployment.
"""

from __future__ import annotations

import logging
import os
import secrets
import threading
import time
from typing import Any, Mapping

from fastapi import Request, Response

logger = logging.getLogger("chatbot.auth")

SESSION_COOKIE = "chatbot_session"

# Logged-out after this long with no requests.
IDLE_TIMEOUT_SECONDS = int(os.getenv("SESSION_IDLE_TIMEOUT", str(12 * 3600)))
# Hard cap regardless of activity, so a stolen cookie is not valid forever.
ABSOLUTE_TIMEOUT_SECONDS = int(os.getenv("SESSION_MAX_AGE", str(7 * 24 * 3600)))

# Login throttling: after this many consecutive failures for one username, reject
# further attempts for the lockout window. Counted per username, not per IP, because
# a public LoadBalancer sees a single source IP for anything behind NAT.
MAX_FAILED_ATTEMPTS = int(os.getenv("LOGIN_MAX_ATTEMPTS", "8"))
LOCKOUT_SECONDS = int(os.getenv("LOGIN_LOCKOUT_SECONDS", "300"))


class SessionStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def create(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            self._sessions[token] = {
                "username": username,
                "created": now,
                "last_seen": now,
            }
        return token

    def resolve(self, token: str | None) -> str | None:
        """Return the username for a live session, refreshing its idle clock."""
        if not token:
            return None
        now = time.monotonic()
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if self._expired(session, now):
                del self._sessions[token]
                return None
            session["last_seen"] = now
            return str(session["username"])

    def destroy(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def destroy_user(self, username: str) -> int:
        """Revoke every session for one user. Used after a password or role change."""
        with self._lock:
            doomed = [t for t, s in self._sessions.items() if s["username"] == username]
            for token in doomed:
                del self._sessions[token]
        return len(doomed)

    def count(self) -> int:
        with self._lock:
            self._prune(time.monotonic())
            return len(self._sessions)

    @staticmethod
    def _expired(session: dict[str, Any], now: float) -> bool:
        return (
            now - session["last_seen"] > IDLE_TIMEOUT_SECONDS
            or now - session["created"] > ABSOLUTE_TIMEOUT_SECONDS
        )

    def _prune(self, now: float) -> None:
        """Caller must hold the lock."""
        for token in [t for t, s in self._sessions.items() if self._expired(s, now)]:
            del self._sessions[token]


class LoginThrottle:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, dict[str, float]] = {}

    def locked_for(self, username: str) -> int:
        """Seconds remaining in the lockout, or 0 if the account may try again."""
        with self._lock:
            entry = self._failures.get(username)
            if not entry or entry["count"] < MAX_FAILED_ATTEMPTS:
                return 0
            remaining = LOCKOUT_SECONDS - (time.monotonic() - entry["last"])
            if remaining <= 0:
                del self._failures[username]
                return 0
            return int(remaining) + 1

    def record_failure(self, username: str) -> None:
        with self._lock:
            entry = self._failures.setdefault(username, {"count": 0.0, "last": 0.0})
            # A failure after the window has lapsed starts a fresh count.
            if entry["last"] and time.monotonic() - entry["last"] > LOCKOUT_SECONDS:
                entry["count"] = 0.0
            entry["count"] += 1
            entry["last"] = time.monotonic()

    def record_success(self, username: str) -> None:
        with self._lock:
            self._failures.pop(username, None)


sessions = SessionStore()
throttle = LoginThrottle()


def forwarded_proto(headers: Mapping[str, str]) -> str:
    """The scheme the *client* used, which is not the scheme reaching this process.

    With TLS terminated at a load balancer, every request arrives over plain HTTP and
    only this header distinguishes a browser on :443 from one on :80. The left-most
    value wins: each proxy in a chain appends, so the first entry is the client's.

    Lives here so the HTTPS redirect and the cookie's Secure flag read the header the
    same way - the two disagreeing would mean redirecting to HTTPS and then issuing a
    cookie that the redirected request refuses to send back.
    """
    return headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()


def _cookie_is_secure(request: Request) -> bool:
    """Whether to mark the session cookie Secure.

    Honours SESSION_COOKIE_SECURE when set. Otherwise it follows the request scheme,
    including X-Forwarded-Proto from an ingress, because forcing Secure on a plain
    HTTP deployment would silently break login.
    """
    override = os.getenv("SESSION_COOKIE_SECURE", "").strip().lower()
    if override in ("1", "true", "yes"):
        return True
    if override in ("0", "false", "no"):
        return False
    return (forwarded_proto(request.headers) or request.url.scheme) == "https"


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=ABSOLUTE_TIMEOUT_SECONDS,
        httponly=True,
        # Strict is what makes this safe against cross-site request forgery: a
        # request originating from another site carries no cookie at all.
        samesite="strict",
        secure=_cookie_is_secure(request),
        path="/",
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        SESSION_COOKIE,
        httponly=True,
        samesite="strict",
        secure=_cookie_is_secure(request),
        path="/",
    )
