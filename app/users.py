"""User accounts, roles, and password hashing.

The table lives in memory and is persisted to a Kubernetes Secret (see `kube.py`)
so that password changes survive a pod restart. Passwords are never stored or
logged in plaintext; only scrypt hashes are kept.

Two roles:
  admin  - full access, including LLM/MCP settings and user management
  viewer - can chat and read the settings page, but cannot change anything
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
from typing import Any, Iterable

logger = logging.getLogger("chatbot.users")

ROLE_ADMIN = "admin"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_VIEWER)

# scrypt parameters. n=16384/r=8 needs ~16 MiB per hash, which is cheap at login
# rates but expensive to brute-force offline.
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024

MIN_PASSWORD_LENGTH = 12

# Lowercase, starts alphanumeric, 2-32 chars. Kept tight because usernames end up
# in JSON inside a Secret and in log lines.
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{1,31}$")

# Used to burn the same CPU on a missing username as on a real one, so response
# time doesn't reveal which accounts exist.
_DUMMY_HASH: str | None = None


class UserError(ValueError):
    """Invalid input from an operator or the UI. Safe to show to the caller."""


def normalize_username(raw: str) -> str:
    name = str(raw or "").strip().lower()
    if not _USERNAME_RE.match(name):
        raise UserError(
            "Username must be 2-32 characters: lowercase letters, digits, and . _ - @"
        )
    return name


def validate_role(raw: str) -> str:
    role = str(raw or "").strip().lower()
    if role not in ROLES:
        raise UserError(f"Role must be one of: {', '.join(ROLES)}")
    return role


def hash_password(password: str, *, enforce_policy: bool = True) -> str:
    """Return `scrypt$n$r$p$salt$hash`, all base64 for the binary parts.

    `enforce_policy=False` is for operator-supplied passwords arriving from the
    environment or a hand-written Secret. Rejecting those would leave the app with
    no accounts at all, which is a worse outcome than a short password.
    """
    if not isinstance(password, str) or not password:
        raise UserError("Password must not be empty.")
    if enforce_policy and len(password) < MIN_PASSWORD_LENGTH:
        raise UserError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    return "$".join(
        [
            "scrypt",
            str(_SCRYPT_N),
            str(_SCRYPT_R),
            str(_SCRYPT_P),
            base64.b64encode(salt).decode(),
            base64.b64encode(digest).decode(),
        ]
    )


def is_hashed(value: str) -> bool:
    return isinstance(value, str) and value.startswith("scrypt$")


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time check of `password` against an encoded hash."""
    try:
        scheme, n, r, p, salt_b64, hash_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=base64.b64decode(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
            maxmem=_SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError, MemoryError):
        return False
    return secrets.compare_digest(actual, expected)


def _dummy_verify(password: str) -> None:
    """Spend a comparable amount of CPU for an unknown username."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(24))
    verify_password(password, _DUMMY_HASH)


class User:
    def __init__(self, username: str, role: str, password_hash: str) -> None:
        self.username = username
        self.role = role
        self.password_hash = password_hash

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def public(self) -> dict[str, Any]:
        return {"username": self.username, "role": self.role}

    def record(self) -> dict[str, str]:
        """Shape written to the Secret."""
        return {
            "username": self.username,
            "role": self.role,
            "password": self.password_hash,
        }


class UserStore:
    """Process-wide user table guarded by a lock.

    Mutating methods return True when the in-memory table changed, which tells the
    caller whether it needs to persist.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._users: dict[str, User] = {}

    # ---------------------------------------------------------------- loading

    def load_records(self, records: Iterable[dict[str, Any]]) -> bool:
        """Replace the table from Secret contents. True if anything was rewritten.

        A `password` that isn't already a scrypt hash is treated as plaintext and
        hashed on the spot, so an operator can seed accounts by hand with kubectl.
        The return value then signals that the Secret should be rewritten with the
        hashed form.
        """
        users: dict[str, User] = {}
        rehashed = False
        for record in records or []:
            try:
                username = normalize_username(record.get("username", ""))
                role = validate_role(record.get("role", ROLE_VIEWER))
                password = str(record.get("password", ""))
                if not password:
                    raise UserError("missing password")
                if not is_hashed(password):
                    password = hash_password(password, enforce_policy=False)
                    rehashed = True
                    logger.warning(
                        "hashed plaintext password for user %r found in the Secret",
                        username,
                    )
            except UserError as exc:
                logger.warning("skipping invalid user record: %s", exc)
                rehashed = True  # the bad record should not be written back
                continue
            users[username] = User(username, role, password)

        with self._lock:
            self._users = users
        return rehashed

    def seed_from_env(self) -> bool:
        """Create the bootstrap admin from APP_USERNAME/APP_PASSWORD.

        Only used when the users Secret is missing or empty, so it cannot clobber
        an account whose password was changed in the UI.
        """
        username = os.getenv("APP_USERNAME", "admin")
        password = os.getenv("APP_PASSWORD", "")
        if not password:
            return False
        try:
            username = normalize_username(username)
            record = User(
                username, ROLE_ADMIN, hash_password(password, enforce_policy=False)
            )
        except UserError as exc:
            logger.error("cannot seed the bootstrap admin: %s", exc)
            return False
        if len(password) < MIN_PASSWORD_LENGTH:
            logger.warning(
                "APP_PASSWORD is shorter than %d characters; change it in the UI",
                MIN_PASSWORD_LENGTH,
            )
        with self._lock:
            if self._users:
                return False
            self._users = {username: record}
        logger.info("seeded bootstrap admin %r from the environment", username)
        return True

    # ---------------------------------------------------------------- reading

    def __len__(self) -> int:
        with self._lock:
            return len(self._users)

    def get(self, username: str) -> User | None:
        with self._lock:
            return self._users.get(str(username or "").strip().lower())

    def list_public(self) -> list[dict[str, Any]]:
        with self._lock:
            return [u.public() for u in sorted(self._users.values(), key=lambda u: u.username)]

    def records(self) -> list[dict[str, str]]:
        with self._lock:
            return [
                u.record() for u in sorted(self._users.values(), key=lambda u: u.username)
            ]

    def authenticate(self, username: str, password: str) -> User | None:
        user = self.get(username)
        if user is None:
            _dummy_verify(password)
            return None
        if not verify_password(password, user.password_hash):
            return None
        return user

    # --------------------------------------------------------------- mutating

    def add(self, username: str, password: str, role: str) -> User:
        name = normalize_username(username)
        role = validate_role(role)
        password_hash = hash_password(password)
        with self._lock:
            if name in self._users:
                raise UserError(f"User {name!r} already exists.")
            user = User(name, role, password_hash)
            self._users[name] = user
        return user

    def delete(self, username: str) -> None:
        name = str(username or "").strip().lower()
        with self._lock:
            user = self._users.get(name)
            if user is None:
                raise UserError(f"No such user: {name!r}")
            if user.is_admin and self._admin_count() == 1:
                raise UserError("Cannot delete the only admin account.")
            del self._users[name]

    def set_password(self, username: str, password: str) -> None:
        name = str(username or "").strip().lower()
        password_hash = hash_password(password)
        with self._lock:
            user = self._users.get(name)
            if user is None:
                raise UserError(f"No such user: {name!r}")
            user.password_hash = password_hash

    def set_role(self, username: str, role: str) -> None:
        name = str(username or "").strip().lower()
        role = validate_role(role)
        with self._lock:
            user = self._users.get(name)
            if user is None:
                raise UserError(f"No such user: {name!r}")
            # Losing the last admin would leave the app unmanageable until restart.
            if user.is_admin and role != ROLE_ADMIN and self._admin_count() == 1:
                raise UserError("Cannot demote the only admin account.")
            user.role = role

    def _admin_count(self) -> int:
        """Caller must hold the lock."""
        return sum(1 for u in self._users.values() if u.is_admin)


users = UserStore()


if __name__ == "__main__":  # pragma: no cover - operator helper
    # Print a users.json payload for seeding the Secret by hand:
    #   python -m app.users admin:s3cret-password-1 alice:another-password:viewer
    import sys

    records = []
    for arg in sys.argv[1:]:
        parts = arg.split(":")
        name, password = parts[0], parts[1]
        role = parts[2] if len(parts) > 2 else ROLE_VIEWER
        records.append(
            {
                "username": normalize_username(name),
                "role": validate_role(role),
                "password": hash_password(password),
            }
        )
    print(json.dumps(records, indent=2))
