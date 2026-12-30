"""Exercise app/kube.py against a stand-in Kubernetes API.

Talks plain HTTP to a local server by building KubeSecretStore directly, which skips
from_env()'s TLS/ServiceAccount discovery. What's under test is the request shaping
and response handling, not httpx's TLS.
"""
import base64, json, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

fails = []
def check(label, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + ("" if cond else f"  {detail}"))
    if not cond: fails.append(label)

SECRET_PATH = "/api/v1/namespaces/chatbot/secrets/chatbot-users"
COLLECTION_PATH = "/api/v1/namespaces/chatbot/secrets"

state = {"exists": False, "data": {}, "requests": [], "force_403": False}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}")

    def _send(self, code, payload):
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        state["requests"].append(("GET", self.path, self.headers.get("Authorization")))
        if state["force_403"]:
            return self._send(403, {"message": "forbidden"})
        if self.path != SECRET_PATH or not state["exists"]:
            return self._send(404, {"message": "not found"})
        encoded = {k: base64.b64encode(v.encode()).decode() for k, v in state["data"].items()}
        self._send(200, {"kind": "Secret", "data": encoded})

    def do_PATCH(self):
        body = self._body()
        state["requests"].append(
            ("PATCH", self.path, self.headers.get("Content-Type"), body)
        )
        if state["force_403"]:
            return self._send(403, {"message": "forbidden"})
        if not state["exists"]:
            return self._send(404, {"message": "not found"})
        # Merge patch semantics: only the supplied keys change.
        state["data"].update(body.get("stringData") or {})
        self._send(200, {"kind": "Secret"})

    def do_POST(self):
        body = self._body()
        state["requests"].append(("POST", self.path, body))
        state["exists"] = True
        state["data"].update(body.get("stringData") or {})
        self._send(201, {"kind": "Secret"})


server = HTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()

import anyio
from app import kube
from app.users import UserStore, is_hashed

# _token() reads from disk; point it at a temp file instead of the pod path.
import tempfile, pathlib
tokenfile = pathlib.Path(tempfile.mkdtemp()) / "token"
tokenfile.write_text("fake-sa-token\n")
kube.TOKEN_PATH = tokenfile

store = kube.KubeSecretStore("chatbot", "chatbot-users", f"http://127.0.0.1:{port}", None)


async def main():
    print("[missing secret]")
    check("absent secret reads as None", await store.read_users() is None)

    print("\n[create on first write]")
    await store.write_users([{"username": "admin", "role": "admin", "password": "scrypt$x"}])
    check("secret was created via POST", any(r[0] == "POST" for r in state["requests"]))
    check("users.json present", kube.USERS_KEY in state["data"])
    check("bearer token sent", state["requests"][0][2] == "Bearer fake-sa-token")

    print("\n[round trip]")
    records = await store.read_users()
    check("reads back one record", isinstance(records, list) and len(records) == 1, str(records))
    check("username survived", records[0]["username"] == "admin")

    print("\n[merge patch leaves other keys alone]")
    state["data"]["unrelated.txt"] = "keep me"
    await store.write_users([
        {"username": "admin", "role": "admin", "password": "scrypt$x"},
        {"username": "alice", "role": "viewer", "password": "scrypt$y"},
    ])
    check("other key untouched", state["data"].get("unrelated.txt") == "keep me")
    check("two records now", len(await store.read_users()) == 2)
    patches = [r for r in state["requests"] if r[0] == "PATCH"]
    check("used merge-patch content type",
          patches and patches[-1][2] == "application/merge-patch+json",
          str(patches[-1][2] if patches else None))
    check("patch body only carries users.json",
          list((patches[-1][3].get("stringData") or {}).keys()) == [kube.USERS_KEY])

    print("\n[malformed contents]")
    state["data"][kube.USERS_KEY] = "{not json"
    try:
        await store.read_users()
        check("invalid JSON raises", False, "no exception")
    except kube.SecretStoreError as exc:
        check("invalid JSON raises SecretStoreError", "not valid JSON" in str(exc), str(exc))
    state["data"][kube.USERS_KEY] = json.dumps({"not": "a list"})
    try:
        await store.read_users()
        check("non-array raises", False, "no exception")
    except kube.SecretStoreError as exc:
        check("non-array raises SecretStoreError", "JSON array" in str(exc), str(exc))

    print("\n[RBAC denied]")
    state["force_403"] = True
    try:
        await store.read_users()
        check("403 on read raises", False, "no exception")
    except kube.SecretStoreError as exc:
        check("403 read mentions rbac.yaml", "rbac.yaml" in str(exc), str(exc))
    try:
        await store.write_users([])
        check("403 on write raises", False, "no exception")
    except kube.SecretStoreError as exc:
        check("403 write mentions rbac.yaml", "rbac.yaml" in str(exc), str(exc))
    state["force_403"] = False

    print("\n[unreachable API]")
    dead = kube.KubeSecretStore("chatbot", "x", "http://127.0.0.1:1", None)
    try:
        await dead.read_users()
        check("connection failure raises", False, "no exception")
    except kube.SecretStoreError as exc:
        check("connection failure raises SecretStoreError", True)
    await dead.aclose()

    print("\n[operator seeds plaintext by hand]")
    # An operator writing the Secret directly can use a plaintext password; the app
    # hashes it on load and reports that the Secret needs rewriting.
    table = UserStore()
    rewrite = table.load_records([
        {"username": "dave", "role": "admin", "password": "plaintext-for-now"},
    ])
    check("load reports a rewrite is needed", rewrite is True)
    check("stored as a hash", is_hashed(table.get("dave").password_hash))
    check("plaintext still authenticates", table.authenticate("dave", "plaintext-for-now") is not None)
    check("wrong password rejected", table.authenticate("dave", "nope") is None)

    print("\n[invalid rows are dropped, not fatal]")
    table = UserStore()
    rewrite = table.load_records([
        {"username": "good", "role": "viewer", "password": "scrypt$n$r$p$c2FsdA==$aGFzaA=="},
        {"username": "NO SPACES", "role": "viewer", "password": "x"},
        {"username": "norole", "role": "pirate", "password": "x"},
        {"username": "nopassword", "role": "viewer"},
    ])
    check("kept the valid row", table.get("good") is not None)
    check("dropped the invalid rows", len(table) == 1, f"{len(table)} rows")
    check("flagged for rewrite", rewrite is True)

    await store.aclose()


anyio.run(main)
server.shutdown()
print("\nFAILURES:", fails if fails else "none")
sys.exit(1 if fails else 0)
