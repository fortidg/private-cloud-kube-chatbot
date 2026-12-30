"""Mock OpenAI-compatible endpoint used by the end-to-end test.

Behaviour is driven by the conversation it receives: if it has not yet seen a tool
result and tools were offered, it asks for a tool call; otherwise it answers.
"""

from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

app = FastAPI()

# Every request body the mock has seen, so the test can assert on what was sent.
seen: list[dict] = []


def sse(obj: dict) -> str:
    return f"data: {json.dumps(obj)}\n\n"


@app.post("/v1/chat/completions")
async def completions(request: Request):
    body = await request.json()
    seen.append(body)

    if request.headers.get("Authorization") != "Bearer test-key":
        return JSONResponse({"error": {"message": "bad key"}}, status_code=401)

    tools = body.get("tools") or []
    already_used_tool = any(m.get("role") == "tool" for m in body["messages"])

    async def stream():
        if tools and not already_used_tool:
            name = tools[0]["function"]["name"]
            # Split the name and the arguments across deltas, the way real
            # providers do, to exercise the accumulator.
            yield sse({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "id": "call_1", "type": "function",
                 "function": {"name": name[: len(name) // 2], "arguments": ""}}]}}]})
            yield sse({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"name": name[len(name) // 2:], "arguments": '{"ci'}}]}}]})
            yield sse({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": 'ty": "Phoenix"}'}}]}}]})
            yield sse({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
        else:
            for piece in ["It is ", "sunny ", "in Phoenix."]:
                yield sse({"choices": [{"index": 0, "delta": {"content": piece}}]})
            yield sse({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        yield "data: [DONE]\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream")


@app.get("/seen")
async def get_seen():
    return seen
