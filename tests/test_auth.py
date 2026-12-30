"""Check sessions, roles, and user management.

Runs against the real app with no Kubernetes available, so the user table is
in-memory and every mutation reports a "not persisted" warning. That path is
exercised here too.
"""
import importlib, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starlette.testclient import TestClient

fails = []
def check(label, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + ("" if cond else f"  {detail}"))
    if not cond: fails.append(label)

ADMIN_PW = "bootstrap-admin-pw-1"
VIEWER_PW = "viewer-password-99"

# Make sure a stale in-cluster env from another test can't point us at a real API.
for key in ("KUBERNETES_SERVICE_HOST", "USERS_SECRET_NAME", "ALLOW_ANONYMOUS"):
    os.environ.pop(key, None)
os.environ["APP_USERNAME"] = "dgooch"
os.environ["APP_PASSWORD"] = ADMIN_PW
# Keep the lockout threshold low enough to test, but not so low it trips other checks.
os.environ["LOGIN_MAX_ATTEMPTS"] = "3"
os.environ["LOGIN_LOCKOUT_SECONDS"] = "60"

import app.main as m
importlib.reload(m)

with TestClient(m.app) as c:
    print("[unauthenticated]")
    check("healthz open for probes", c.get("/healthz").status_code == 200)
    check("readyz open for probes", c.get("/readyz").status_code == 200)
    check("shell HTML served for the login form", c.get("/").status_code == 200)
    check("me -> 401", c.get("/api/me").status_code == 401)
    check("settings -> 401", c.get("/api/settings").status_code == 401)
    check("chat -> 401", c.post("/api/chat", json={"messages": []}).status_code == 401)
    check("users -> 401", c.get("/api/users").status_code == 401)

    print("\n[login]")
    r = c.post("/api/login", json={"username": "dgooch", "password": "wrong"})
    check("wrong password -> 401", r.status_code == 401, str(r.status_code))
    check("no account enumeration", r.json()["detail"] == "Invalid username or password.")
    r = c.post("/api/login", json={"username": "nobody", "password": "wrong"})
    check("unknown user -> same message", r.json()["detail"] == "Invalid username or password.")

    r = c.post("/api/login", json={"username": "dgooch", "password": ADMIN_PW})
    check("bootstrap admin can log in", r.status_code == 200, r.text[:120])
    check("role reported as admin", r.json().get("role") == "admin")
    cookie = r.cookies.get(m.auth.SESSION_COOKIE) or ""
    set_cookie = r.headers.get("set-cookie", "")
    check("session cookie issued", bool(cookie))
    check("cookie is HttpOnly", "httponly" in set_cookie.lower())
    check("cookie is SameSite=Strict", "samesite=strict" in set_cookie.lower())
    check("username case-insensitive", c.post(
        "/api/login", json={"username": "DGooch", "password": ADMIN_PW}).status_code == 200)

    print("\n[admin session]")
    check("me works", c.get("/api/me").status_code == 200)
    check("settings readable", c.get("/api/settings").status_code == 200)
    check("settings can_edit true", c.get("/api/settings").json()["can_edit"] is True)
    check("settings writable", c.put("/api/settings", json={"model": "gpt-4o-mini"}).status_code == 200)
    check("user list visible", c.get("/api/users").status_code == 200)
    check("one account so far", len(c.get("/api/users").json()["users"]) == 1)
    check("reports not persisted", c.get("/api/users").json()["accounts_persisted"] is False)

    print("\n[create accounts]")
    r = c.post("/api/users", json={"username": "alice", "password": VIEWER_PW, "role": "viewer"})
    check("viewer created", r.status_code == 201, r.text[:160])
    check("warns it is not persisted", "not persisted" in (r.json().get("warning") or "").lower())
    r = c.post("/api/users", json={"username": "alice", "password": VIEWER_PW, "role": "viewer"})
    check("duplicate rejected", r.status_code == 400, str(r.status_code))
    r = c.post("/api/users", json={"username": "bob", "password": "short", "role": "viewer"})
    check("short password rejected", r.status_code == 400 and "12 characters" in r.text)
    r = c.post("/api/users", json={"username": "Bad Name!", "password": VIEWER_PW})
    check("invalid username rejected", r.status_code == 400, str(r.status_code))
    r = c.post("/api/users", json={"username": "carol", "password": VIEWER_PW, "role": "wizard"})
    check("invalid role rejected", r.status_code == 400, str(r.status_code))

    print("\n[viewer is read-only]")
    c.post("/api/logout")
    check("logged out -> 401", c.get("/api/me").status_code == 401)
    r = c.post("/api/login", json={"username": "alice", "password": VIEWER_PW})
    check("viewer can log in", r.status_code == 200, r.text[:120])
    check("viewer role reported", r.json().get("role") == "viewer")
    check("viewer can chat (400 = config, not 403)",
          c.post("/api/chat", json={"messages": [{"role": "user", "content": "hi"}]}).status_code != 403)
    check("viewer CAN read settings", c.get("/api/settings").status_code == 200)
    check("viewer can_edit false", c.get("/api/settings").json()["can_edit"] is False)
    check("viewer key still masked", c.get("/api/settings").json()["api_key"] in ("", "__unchanged__"))
    check("viewer CANNOT write settings",
          c.put("/api/settings", json={"model": "evil"}).status_code == 403)
    check("viewer CANNOT probe MCP",
          c.post("/api/mcp/test", json={"url": "http://x/mcp"}).status_code == 403)
    check("viewer CANNOT list users", c.get("/api/users").status_code == 403)
    check("viewer CANNOT create users",
          c.post("/api/users", json={"username": "x1", "password": VIEWER_PW}).status_code == 403)
    check("viewer CANNOT delete users", c.delete("/api/users/dgooch").status_code == 403)
    check("settings unchanged by the viewer",
          c.get("/api/settings").json()["model"] == "gpt-4o-mini")

    print("\n[self-service password change]")
    r = c.post("/api/me/password", json={"current_password": "nope", "new_password": "brand-new-pw-1234"})
    check("wrong current password -> 403", r.status_code == 403, str(r.status_code))
    r = c.post("/api/me/password", json={"current_password": VIEWER_PW, "new_password": "tiny"})
    check("weak new password -> 400", r.status_code == 400, str(r.status_code))
    r = c.post("/api/me/password", json={"current_password": VIEWER_PW, "new_password": "brand-new-pw-1234"})
    check("password changed", r.status_code == 200, r.text[:160])
    check("still signed in afterwards", c.get("/api/me").status_code == 200)
    c.post("/api/logout")
    check("old password rejected",
          c.post("/api/login", json={"username": "alice", "password": VIEWER_PW}).status_code == 401)
    check("new password accepted",
          c.post("/api/login", json={"username": "alice", "password": "brand-new-pw-1234"}).status_code == 200)

    print("\n[admin resets another user's password]")
    c.post("/api/logout")
    c.post("/api/login", json={"username": "dgooch", "password": ADMIN_PW})
    r = c.patch("/api/users/alice", json={"password": "admin-set-this-pw-1"})
    check("admin can set any password", r.status_code == 200, r.text[:160])
    r = c.patch("/api/users/alice", json={})
    check("empty patch -> 400", r.status_code == 400, str(r.status_code))
    r = c.patch("/api/users/ghost", json={"password": "does-not-matter-1"})
    check("unknown user -> 400", r.status_code == 400, str(r.status_code))
    r = c.patch("/api/users/alice", json={"role": "admin"})
    check("admin can promote", r.status_code == 200 and r.json()["user"]["role"] == "admin")
    r = c.patch("/api/users/alice", json={"role": "viewer"})
    check("admin can demote", r.status_code == 200 and r.json()["user"]["role"] == "viewer")

    print("\n[guard rails]")
    check("cannot delete yourself", c.delete("/api/users/dgooch").status_code == 400)
    r = c.patch("/api/users/dgooch", json={"role": "viewer"})
    check("cannot demote the only admin", r.status_code == 400 and "only admin" in r.text)
    check("still an admin after the refusal", c.get("/api/users").status_code == 200)
    # With a second admin present the demotion is allowed.
    c.post("/api/users", json={"username": "root2", "password": "second-admin-pw-1", "role": "admin"})
    check("promoting a second admin unblocks it",
          c.patch("/api/users/root2", json={"role": "viewer"}).status_code == 200)
    check("deleting a viewer works", c.delete("/api/users/root2").status_code == 200)

    print("\n[session revocation]")
    # alice logs in on her own client, then the admin changes her password.
    # Bare TestClient (no `with`): a second lifespan would tear down shared state.
    alice = TestClient(m.app)
    if True:
        alice.post("/api/login", json={"username": "alice", "password": "admin-set-this-pw-1"})
        check("alice signed in", alice.get("/api/me").status_code == 200)
        c.patch("/api/users/alice", json={"password": "rotated-again-pw-1"})
        check("her session was revoked", alice.get("/api/me").status_code == 401)
    alice = TestClient(m.app)
    if True:
        alice.post("/api/login", json={"username": "alice", "password": "rotated-again-pw-1"})
        check("alice signed in again", alice.get("/api/me").status_code == 200)
        c.delete("/api/users/alice")
        check("deleting the account kills the session", alice.get("/api/me").status_code == 401)

    print("\n[login throttling]")
    c.post("/api/users", json={"username": "target", "password": "throttle-me-pw-12"})
    attacker = TestClient(m.app)
    if True:
        codes = [attacker.post("/api/login",
                 json={"username": "target", "password": "guess"}).status_code
                 for _ in range(4)]
        check("failures eventually return 429", 429 in codes, str(codes))
        r = attacker.post("/api/login", json={"username": "target", "password": "throttle-me-pw-12"})
        check("correct password also locked out", r.status_code == 429, str(r.status_code))
        check("other accounts unaffected", attacker.post(
            "/api/login", json={"username": "dgooch", "password": ADMIN_PW}).status_code == 200)

def fresh():
    """Reload the whole chain so the singletons in users/auth are genuinely empty.

    Reloading app.main alone is not enough: it re-binds `users` to the *same*
    UserStore instance, leaving accounts from an earlier phase in place.
    """
    import app.auth, app.users
    importlib.reload(app.users)
    importlib.reload(app.auth)
    importlib.reload(m)
    return m


print("\n[no accounts configured -> closed by default]")
os.environ.pop("APP_PASSWORD", None)
fresh()
with TestClient(m.app) as c:
    check("really zero accounts", len(m.users) == 0, f"{len(m.users)} left over")
    check("no users -> / still serves the shell", c.get("/").status_code == 200)
    check("no users -> API refuses", c.get("/api/settings").status_code == 401)
    check("no users -> chat refuses",
          c.post("/api/chat", json={"messages": []}).status_code == 401)
    check("no users -> login impossible",
          c.post("/api/login", json={"username": "dgooch", "password": ADMIN_PW}).status_code == 401)

print("\n[ALLOW_ANONYMOUS opt-in]")
os.environ["ALLOW_ANONYMOUS"] = "true"
fresh()
with TestClient(m.app) as c:
    check("still zero accounts", len(m.users) == 0, f"{len(m.users)} left over")
    check("anonymous can read settings", c.get("/api/settings").status_code == 200)
    check("anonymous is treated as admin", c.get("/api/me").json()["role"] == "admin")
    check("anonymous flagged as such", c.get("/api/me").json()["anonymous"] is True)
    check("anonymous cannot change a password",
          c.post("/api/me/password",
                 json={"current_password": "x", "new_password": "y-long-enough-12"}).status_code == 400)
os.environ.pop("ALLOW_ANONYMOUS", None)

print("\nFAILURES:", fails if fails else "none")
sys.exit(1 if fails else 0)
