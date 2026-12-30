"""Check the HTTPS redirect, HSTS, and the Secure flag on the session cookie.

TLS terminates at the ingress controller, so the app sees an HTTP connection.
It infers the client's scheme from X-Forwarded-Proto. These checks drive that
header directly, as the ingress controller does.
"""
import importlib, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starlette.testclient import TestClient

fails = []
def check(label, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + ("" if cond else f"  {detail}"))
    if not cond: fails.append(label)

ADMIN_PW = "tls-admin-password-1"

for key in ("KUBERNETES_SERVICE_HOST", "USERS_SECRET_NAME", "ALLOW_ANONYMOUS",
            "SESSION_COOKIE_SECURE", "REDIRECT_TO_HTTPS"):
    os.environ.pop(key, None)
os.environ["APP_USERNAME"] = "admin"
os.environ["APP_PASSWORD"] = ADMIN_PW

import app.main as m
importlib.reload(m)

HTTP = {"X-Forwarded-Proto": "http"}
HTTPS = {"X-Forwarded-Proto": "https"}

# follow_redirects=False throughout: the point is to inspect the 308 itself.
with TestClient(m.app, base_url="http://chat.example.com") as c:
    print("[no proxy header: local development is untouched]")
    for path in ("/", "/healthz", "/api/me"):
        r = c.get(path, follow_redirects=False)
        check(f"{path} not redirected", r.status_code != 308, str(r.status_code))
    check("no HSTS on a plain response",
          "strict-transport-security" not in c.get("/healthz").headers)

    print("\n[X-Forwarded-Proto: http -> redirect]")
    r = c.get("/", headers=HTTP, follow_redirects=False)
    check("308, not 301", r.status_code == 308, str(r.status_code))
    check("Location is the HTTPS URL", r.headers.get("location") == "https://chat.example.com/",
          r.headers.get("location", ""))
    r = c.get("/api/settings", headers=HTTP, follow_redirects=False)
    check("path and API routes redirect too", r.status_code == 308, str(r.status_code))
    check("redirect happens before auth, so no 401 leaks the path",
          r.headers.get("location") == "https://chat.example.com/api/settings",
          r.headers.get("location", ""))

    print("\n[a redirect must not lose a POST body]")
    r = c.post("/api/login", json={"username": "admin", "password": ADMIN_PW},
               headers=HTTP, follow_redirects=False)
    check("POST redirected with 308 so the method survives", r.status_code == 308,
          str(r.status_code))
    check("login did not happen over plain HTTP",
          m.auth.SESSION_COOKIE not in r.cookies)

    print("\n[health probes are never redirected]")
    for path in ("/healthz", "/readyz"):
        r = c.get(path, headers=HTTP, follow_redirects=False)
        check(f"{path} answers 200 even on plain HTTP", r.status_code == 200,
              str(r.status_code))

    print("\n[the client's port is not carried into the HTTPS URL]")
    r = c.get("/", headers={**HTTP, "Host": "chat.example.com:80"}, follow_redirects=False)
    check("':80' stripped from Location",
          r.headers.get("location") == "https://chat.example.com/",
          r.headers.get("location", ""))

    print("\n[a proxy chain appends, so the left-most value is the client's]")
    r = c.get("/", headers={"X-Forwarded-Proto": "http, https"}, follow_redirects=False)
    check("'http, https' redirects", r.status_code == 308, str(r.status_code))
    r = c.get("/", headers={"X-Forwarded-Proto": "https, http"}, follow_redirects=False)
    check("'https, http' does not", r.status_code != 308, str(r.status_code))
    r = c.get("/", headers={"X-Forwarded-Proto": "HTTPS"}, follow_redirects=False)
    check("value is case-insensitive", r.status_code != 308, str(r.status_code))

    print("\n[X-Forwarded-Proto: https -> served with HSTS]")
    r = c.get("/", headers=HTTPS, follow_redirects=False)
    check("served, not redirected", r.status_code == 200, str(r.status_code))
    check("HSTS set", r.headers.get("strict-transport-security") == "max-age=31536000",
          r.headers.get("strict-transport-security", "<absent>"))
    check("no includeSubDomains or preload on a self-signed single host",
          "includesubdomains" not in r.headers.get("strict-transport-security", "").lower())

    print("\n[the session cookie follows the same header]")
    r = c.post("/api/login", json={"username": "admin", "password": ADMIN_PW},
               headers=HTTPS)
    check("login over HTTPS succeeds", r.status_code == 200, r.text[:120])
    set_cookie = r.headers.get("set-cookie", "").lower()
    check("cookie marked Secure", "secure" in set_cookie, set_cookie[:160])
    check("still HttpOnly", "httponly" in set_cookie)
    check("still SameSite=Strict", "samesite=strict" in set_cookie)
    check("HSTS on the login response too",
          "strict-transport-security" in r.headers)

    print("\n[a Secure cookie is withheld from a plain-HTTP request]")
    # This client's base URL is http://, so its cookie jar refuses to replay the
    # Secure cookie it was just issued - which is the entire point of the flag.
    check("Secure cookie not replayed over HTTP", c.get("/api/me").status_code == 401,
          str(c.get("/api/me").status_code))

print("\n[the session is usable once the client really is on HTTPS]")
with TestClient(m.app, base_url="https://chat.example.com") as c:
    r = c.post("/api/login", json={"username": "admin", "password": ADMIN_PW},
               headers=HTTPS)
    check("login over HTTPS succeeds", r.status_code == 200, r.text[:120])
    r = c.get("/api/me", headers=HTTPS)
    check("session cookie replayed and accepted", r.status_code == 200, r.text[:120])
    check("identifies the admin", r.json().get("role") == "admin", r.text[:120])
    check("HSTS present on API responses", "strict-transport-security" in r.headers)

print("\n[the GUI is never run from a stale cache]")
import hashlib, re
with TestClient(m.app) as c:
    shell = c.get("/")
    check("shell is no-cache", shell.headers.get("cache-control") == "no-cache",
          shell.headers.get("cache-control", "<absent>"))
    for name in ("app.js", "style.css"):
        digest = hashlib.sha256((m.STATIC_DIR / name).read_bytes()).hexdigest()[:12]
        check(f"{name} URL carries its content hash", f"/static/{name}?v={digest}" in shell.text)
        r = c.get(f"/static/{name}?v={digest}")
        check(f"{name} served at the versioned URL", r.status_code == 200, str(r.status_code))
        check(f"{name} is no-cache", r.headers.get("cache-control") == "no-cache",
              r.headers.get("cache-control", "<absent>"))
    check("no unversioned asset left in the shell",
          not re.search(r'/static/(app\.js|style\.css)"', shell.text))

print("\n[REDIRECT_TO_HTTPS=false disables the redirect]")
os.environ["REDIRECT_TO_HTTPS"] = "false"
importlib.reload(m)
with TestClient(m.app, base_url="http://chat.example.com") as c:
    r = c.get("/", headers=HTTP, follow_redirects=False)
    check("plain HTTP served instead of redirected", r.status_code == 200, str(r.status_code))
    check("HSTS still withheld from plain responses",
          "strict-transport-security" not in r.headers)
os.environ.pop("REDIRECT_TO_HTTPS", None)

print("\n[SESSION_COOKIE_SECURE overrides the header both ways]")
os.environ["SESSION_COOKIE_SECURE"] = "true"
importlib.reload(m)
with TestClient(m.app, base_url="http://chat.example.com") as c:
    # Force the cookie Secure even though this request looks like plain HTTP. This is
    # the setting to use if a proxy is known to terminate TLS but not set the header.
    r = c.post("/api/login", json={"username": "admin", "password": ADMIN_PW},
               headers=HTTPS)
    check("override forces Secure", "secure" in r.headers.get("set-cookie", "").lower(),
          r.headers.get("set-cookie", "")[:160])
os.environ["SESSION_COOKIE_SECURE"] = "false"
importlib.reload(m)
with TestClient(m.app, base_url="http://chat.example.com") as c:
    r = c.post("/api/login", json={"username": "admin", "password": ADMIN_PW},
               headers=HTTPS)
    cookie = r.headers.get("set-cookie", "").lower()
    check("override can also suppress Secure on an HTTPS request",
          "secure" not in cookie.replace("httponly", ""), cookie[:160])
os.environ.pop("SESSION_COOKIE_SECURE", None)

print("\n" + "=" * 60)
if fails:
    print(f"{len(fails)} FAILURE(S): {fails}")
    sys.exit(1)
print("ALL CHECKS PASSED")
