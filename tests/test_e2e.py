"""End-to-end check: settings API, MCP auth + discovery, and the chat tool loop.

Starts the mock LLM, a real MCP server, and the app itself, then drives them over
HTTP the way the browser does. Run with: .venv/bin/python tests/test_e2e.py
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

APP_PORT, LLM_PORT, MCP_PORT = 8800, 8801, 8802

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label} {detail}")
        failures.append(label)


def serve(app, port: int) -> threading.Thread:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    thread = threading.Thread(target=uvicorn.Server(config).run, daemon=True)
    thread.start()
    return thread


def wait_for(url: str, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            httpx.get(url, timeout=2.0)
            return
        except httpx.HTTPError:
            time.sleep(0.25)
    raise RuntimeError(f"{url} never came up")


def read_sse(response: httpx.Response) -> list[dict]:
    events = []
    for line in response.iter_lines():
        line = line.strip()
        if line.startswith("data:"):
            events.append(json.loads(line[5:].strip()))
    return events


def main() -> int:
    # The app reads env at import time, so seed it before importing.
    os.environ["MCP_ENABLED"] = "false"
    os.environ["LLM_BASE_URL"] = f"http://127.0.0.1:{LLM_PORT}/v1"
    # The API now requires a session, so bootstrap an admin to log in as.
    os.environ["APP_USERNAME"] = "e2e-admin"
    os.environ["APP_PASSWORD"] = "e2e-admin-password-1"
    os.environ.pop("KUBERNETES_SERVICE_HOST", None)  # keep the user table in memory

    from app.main import app as chat_app
    from tests import mcp_server, mock_llm

    serve(mock_llm.app, LLM_PORT)
    serve(mcp_server.app, MCP_PORT)
    serve(chat_app, APP_PORT)

    base = f"http://127.0.0.1:{APP_PORT}"
    wait_for(f"{base}/healthz")
    wait_for(f"http://127.0.0.1:{LLM_PORT}/seen")

    client = httpx.Client(base_url=base, timeout=45.0)
    mcp_url = f"http://127.0.0.1:{MCP_PORT}/mcp"

    print("\n[0] sign in as the bootstrap admin")
    check("API closed before login", client.get("/api/settings").status_code == 401)
    r = client.post("/api/login", json={"username": "e2e-admin", "password": "e2e-admin-password-1"})
    check("login succeeds", r.status_code == 200, r.text[:120])
    check("role is admin", r.json().get("role") == "admin")
    # Subsequent requests reuse the session cookie held by this client.

    print("\n[1] settings seeded from env")
    s = client.get("/api/settings").json()
    check("base_url from env", s["base_url"] == f"http://127.0.0.1:{LLM_PORT}/v1", s["base_url"])
    check("no api key set yet", s["api_key_set"] is False)

    print("\n[2] readiness reflects configuration")
    check("unconfigured without a model", client.get("/readyz").json()["configured"] is False)

    print("\n[3] MCP probe rejects a missing auth header")
    r = client.post("/api/mcp/test", json={"name": "weather", "url": mcp_url, "headers": {}}).json()
    check("probe fails without auth", r["ok"] is False, r.get("error", "")[:80])

    print("\n[4] MCP probe succeeds with the auth header")
    r = client.post(
        "/api/mcp/test",
        json={"name": "weather", "url": mcp_url,
              "headers": {"Authorization": "Bearer mcp-secret"}},
    ).json()
    check("probe succeeds with auth", r.get("ok") is True, str(r)[:200])
    if r.get("ok"):
        check("get_weather discovered", any(t["name"] == "get_weather" for t in r["tools"]),
              str(r["tools"]))

    print("\n[5] save settings, including the API key and MCP server")
    saved = client.put("/api/settings", json={
        "base_url": f"http://127.0.0.1:{LLM_PORT}/v1",
        "api_key": "test-key",
        "model": "mock-model",
        "system_prompt": "You are a weather bot.",
        "mcp_enabled": True,
        "mcp_servers": [{
            "name": "weather", "url": mcp_url, "enabled": True,
            "headers": {"Authorization": "Bearer mcp-secret"},
        }],
    }).json()
    check("api key marked set", saved["api_key_set"] is True)
    check("api key not echoed back", saved["api_key"] == "__unchanged__", saved["api_key"])
    check("header names exposed, values not",
          saved["mcp_servers"][0]["header_names"] == ["Authorization"])
    check("no header values in payload", "headers" not in saved["mcp_servers"][0])
    check("configured now", client.get("/readyz").json()["configured"] is True)

    print("\n[6] re-saving without the key or headers preserves them")
    server_id = saved["mcp_servers"][0]["id"]
    again = client.put("/api/settings", json={
        "api_key": "__unchanged__",
        "model": "mock-model",
        "mcp_servers": [{"id": server_id, "name": "weather", "url": mcp_url, "enabled": True}],
    }).json()
    check("key still set", again["api_key_set"] is True)
    check("headers retained", again["mcp_servers"][0]["header_names"] == ["Authorization"])
    probe = client.post("/api/mcp/test", json={"id": server_id, "name": "weather",
                                               "url": mcp_url}).json()
    check("probe works using retained headers", probe.get("ok") is True, str(probe)[:150])

    print("\n[7] chat with an MCP tool round-trip")
    with client.stream("POST", "/api/chat",
                       json={"messages": [{"role": "user", "content": "weather in Phoenix?"}]}) as resp:
        check("chat returns 200", resp.status_code == 200, str(resp.status_code))
        events = read_sse(resp)

    kinds = [e["type"] for e in events]
    print(f"       events: {kinds}")
    check("no error events", "error" not in kinds,
          str([e for e in events if e["type"] == "error"]))
    check("advertised tools", "tools" in kinds)
    check("tool was called", "tool_call" in kinds)
    check("tool returned ok", any(e["type"] == "tool_result" and e["ok"] for e in events),
          str([e for e in events if e["type"] == "tool_result"]))
    check("finished", "done" in kinds)

    tool_call = next((e for e in events if e["type"] == "tool_call"), None)
    if tool_call:
        check("tool name namespaced by server", tool_call["name"] == "weather__get_weather",
              tool_call["name"])
        check("streamed arguments reassembled", tool_call["arguments"] == {"city": "Phoenix"},
              str(tool_call["arguments"]))
    result = next((e for e in events if e["type"] == "tool_result"), None)
    if result:
        check("real MCP output reached the app", "sunny, 31C" in result["preview"],
              result["preview"][:120])
    done = next((e for e in events if e["type"] == "done"), None)
    if done:
        check("final answer assembled", done["content"] == "It is sunny in Phoenix.",
              repr(done["content"]))

    print("\n[8] what the app actually sent the LLM")
    seen = httpx.get(f"http://127.0.0.1:{LLM_PORT}/seen", timeout=10).json()
    check("two LLM calls (tool round-trip)", len(seen) == 2, f"got {len(seen)}")
    if seen:
        first = seen[0]
        check("system prompt sent", first["messages"][0] == {"role": "system",
                                                            "content": "You are a weather bot."})
        check("tools declared in OpenAI shape",
              first["tools"][0]["function"]["name"] == "weather__get_weather")
        check("json schema forwarded",
              "city" in first["tools"][0]["function"]["parameters"].get("properties", {}),
              json.dumps(first["tools"][0]["function"]["parameters"])[:200])
    if len(seen) > 1:
        roles = [m["role"] for m in seen[1]["messages"]]
        check("tool result fed back", roles == ["system", "user", "assistant", "tool"], str(roles))
        check("tool_call_id echoed",
              seen[1]["messages"][3]["tool_call_id"] == seen[1]["messages"][2]["tool_calls"][0]["id"])

    print("\n[9] a bad LLM key surfaces as a chat error")
    client.put("/api/settings", json={"api_key": "wrong-key", "mcp_enabled": False})
    with client.stream("POST", "/api/chat",
                       json={"messages": [{"role": "user", "content": "hi"}]}) as resp:
        events = read_sse(resp)
    err = next((e for e in events if e["type"] == "error"), None)
    check("error event emitted", err is not None, str([e["type"] for e in events]))
    if err:
        check("error mentions the key", "401" in err["message"] and "API key" in err["message"],
              err["message"][:150])

    print("\n[10] unreachable MCP server degrades to a warning, not a failure")
    client.put("/api/settings", json={
        "api_key": "test-key", "mcp_enabled": True,
        "mcp_servers": [{"name": "dead", "url": "http://127.0.0.1:9/mcp", "enabled": True}],
    })
    with client.stream("POST", "/api/chat",
                       json={"messages": [{"role": "user", "content": "hi"}]}) as resp:
        events = read_sse(resp)
    kinds = [e["type"] for e in events]
    check("warning emitted", "warning" in kinds, str(kinds))
    check("chat still completed", "done" in kinds, str(kinds))

    print("\n" + "=" * 60)
    if failures:
        print(f"{len(failures)} FAILURE(S): {failures}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
