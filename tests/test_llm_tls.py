"""Check the "Verify TLS certificate" LLM setting against a real self-signed endpoint.

Serves the mock LLM over HTTPS with a freshly generated self-signed certificate, then
chats through the app with verification on (must fail, with a message naming the
setting) and off (must succeed). Run with: .venv/bin/python tests/test_llm_tls.py
"""
import importlib, json, os, subprocess, sys, tempfile, threading, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
import uvicorn
from starlette.testclient import TestClient

fails = []
def check(label, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + ("" if cond else f"  {detail}"))
    if not cond: fails.append(label)

LLM_PORT = 8811
ADMIN_PW = "tls-llm-admin-pw-1"

certdir = tempfile.mkdtemp()
key, crt = os.path.join(certdir, "tls.key"), os.path.join(certdir, "tls.crt")
subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
     "-keyout", key, "-out", crt, "-subj", "/CN=127.0.0.1",
     "-addext", "subjectAltName=IP:127.0.0.1"],
    check=True, capture_output=True,
)

from tests import mock_llm
config = uvicorn.Config(mock_llm.app, host="127.0.0.1", port=LLM_PORT,
                        ssl_keyfile=key, ssl_certfile=crt, log_level="warning")
threading.Thread(target=uvicorn.Server(config).run, daemon=True).start()
deadline = time.time() + 20
while time.time() < deadline:
    try:
        httpx.get(f"https://127.0.0.1:{LLM_PORT}/seen", verify=False, timeout=2); break
    except httpx.HTTPError:
        time.sleep(0.2)

for k in ("KUBERNETES_SERVICE_HOST", "USERS_SECRET_NAME", "ALLOW_ANONYMOUS", "LLM_VERIFY_TLS"):
    os.environ.pop(k, None)
os.environ.update({
    "APP_USERNAME": "admin", "APP_PASSWORD": ADMIN_PW,
    "LLM_BASE_URL": f"https://127.0.0.1:{LLM_PORT}/v1",
    "LLM_API_KEY": "test-key", "LLM_MODEL": "mock-model", "MCP_ENABLED": "false",
})

import app.config, app.main as m
importlib.reload(app.config); importlib.reload(m)


def chat(c):
    events = []
    with c.stream("POST", "/api/chat",
                  json={"messages": [{"role": "user", "content": "hi"}]}) as r:
        for line in r.iter_lines():
            if line.startswith("data:"):
                events.append(json.loads(line[5:]))
    return events


with TestClient(m.app) as c:
    c.post("/api/login", json={"username": "admin", "password": ADMIN_PW})

    print("[default: verification on]")
    s = c.get("/api/settings").json()
    check("verify_tls defaults to true", s.get("verify_tls") is True, str(s.get("verify_tls")))
    events = chat(c)
    err = next((e for e in events if e["type"] == "error"), None)
    check("self-signed endpoint rejected", err is not None, str([e["type"] for e in events]))
    if err:
        check("error says it is a certificate problem", "certificate" in err["message"],
              err["message"][:200])
        check("error names the setting that fixes it",
              "Verify TLS certificate" in err["message"] and "LLM_VERIFY_TLS" in err["message"],
              err["message"][:200])

    print("\n[turned off in Settings]")
    r = c.put("/api/settings", json={"verify_tls": False})
    check("admin can turn it off", r.status_code == 200 and r.json()["verify_tls"] is False,
          r.text[:150])
    events = chat(c)
    kinds = [e["type"] for e in events]
    check("chat succeeds against the self-signed endpoint", "done" in kinds and "error" not in kinds,
          str([e for e in events if e["type"] == "error"])[:200])

    print("\n[omitting the field on save leaves it alone]")
    c.put("/api/settings", json={"model": "mock-model"})
    check("still off after an unrelated save", c.get("/api/settings").json()["verify_tls"] is False)

    print("\n[turned back on]")
    c.put("/api/settings", json={"verify_tls": True})
    check("verification restored", any(e["type"] == "error" for e in chat(c)))

    print("\n[viewers cannot change it]")
    c.post("/api/users", json={"username": "viewer1", "password": "viewer-password-1",
                                "role": "viewer"})
    v = TestClient(m.app)
    v.post("/api/login", json={"username": "viewer1", "password": "viewer-password-1"})
    check("viewer can see the setting", v.get("/api/settings").json().get("verify_tls") is True)
    check("viewer cannot turn it off",
          v.put("/api/settings", json={"verify_tls": False}).status_code == 403)
    check("still on", c.get("/api/settings").json()["verify_tls"] is True)

print("\n[LLM_VERIFY_TLS=false seeds it off]")
os.environ["LLM_VERIFY_TLS"] = "false"
importlib.reload(app.config); importlib.reload(m)
with TestClient(m.app) as c:
    c.post("/api/login", json={"username": "admin", "password": ADMIN_PW})
    check("seeded off from env", c.get("/api/settings").json()["verify_tls"] is False)
    check("chat works from startup", any(e["type"] == "done" for e in chat(c)))
os.environ.pop("LLM_VERIFY_TLS")

print("\n" + "=" * 60)
if fails:
    print(f"{len(fails)} FAILURE(S): {fails}")
    sys.exit(1)
print("ALL CHECKS PASSED")
