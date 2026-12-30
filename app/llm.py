"""Minimal streaming client for any OpenAI-compatible /chat/completions endpoint."""

from __future__ import annotations

import json
import ssl
from typing import Any, AsyncIterator

import httpx


class LLMError(RuntimeError):
    pass


def _endpoint(base_url: str) -> str:
    """Build the completions URL, tolerating a base that already includes the path."""
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


class ToolCallAccumulator:
    """Reassembles streamed tool_call deltas, which arrive split by index."""

    def __init__(self) -> None:
        self._calls: dict[int, dict[str, Any]] = {}

    def add(self, delta: list[dict[str, Any]]) -> None:
        for item in delta:
            index = item.get("index", 0)
            call = self._calls.setdefault(
                index, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
            )
            if item.get("id"):
                call["id"] = item["id"]
            fn = item.get("function") or {}
            if fn.get("name"):
                call["function"]["name"] += fn["name"]
            # Arguments stream in as JSON fragments and must be concatenated.
            if fn.get("arguments"):
                call["function"]["arguments"] += fn["arguments"]

    def result(self) -> list[dict[str, Any]]:
        out = []
        for index in sorted(self._calls):
            call = self._calls[index]
            if call["function"]["name"]:
                # Some servers omit the id; the tool_result must still reference one.
                call["id"] = call["id"] or f"call_{index}"
                out.append(call)
        return out


async def stream_completion(
    client: httpx.AsyncClient,
    *,
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    temperature: float,
    max_tokens: int,
    tools: list[dict[str, Any]] | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Yield {"text": str} chunks, then a final {"tool_calls": [...], "finish_reason": str}."""
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": True,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    accumulator = ToolCallAccumulator()
    finish_reason = None

    try:
        async with client.stream(
            "POST", _endpoint(base_url), json=payload, headers=headers
        ) as response:
            if response.status_code >= 400:
                body = (await response.aread()).decode("utf-8", "replace")
                raise LLMError(_describe_http_error(response.status_code, body))

            async for line in response.aiter_lines():
                line = line.strip()
                if not line or line.startswith(":"):
                    continue
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    event = json.loads(data)
                except json.JSONDecodeError:
                    continue

                # Some gateways report errors inside a 200 stream.
                if isinstance(event.get("error"), dict):
                    raise LLMError(
                        event["error"].get("message") or "the LLM endpoint returned an error"
                    )

                for choice in event.get("choices") or []:
                    delta = choice.get("delta") or {}
                    if delta.get("content"):
                        yield {"text": delta["content"]}
                    if delta.get("tool_calls"):
                        accumulator.add(delta["tool_calls"])
                    if choice.get("finish_reason"):
                        finish_reason = choice["finish_reason"]
    except httpx.HTTPError as exc:
        if _is_cert_failure(exc):
            raise LLMError(
                "the LLM endpoint's TLS certificate could not be verified "
                f"({_root_cause(exc)}). If this is an internal gateway with a "
                "self-signed certificate, turn off \"Verify TLS certificate\" in "
                "Settings or set LLM_VERIFY_TLS=false."
            ) from exc
        raise LLMError(f"could not reach the LLM endpoint: {exc}") from exc

    yield {"tool_calls": accumulator.result(), "finish_reason": finish_reason}


def _describe_http_error(status: int, body: str) -> str:
    """Turn an error body into something a user can act on."""
    detail = body[:400]
    try:
        parsed = json.loads(body)
        if isinstance(parsed.get("error"), dict):
            detail = parsed["error"].get("message", detail)
        elif isinstance(parsed.get("error"), str):
            detail = parsed["error"]
        elif "message" in parsed:
            detail = parsed["message"]
    except (json.JSONDecodeError, AttributeError):
        pass

    hints = {
        401: "check the API key",
        403: "the API key was rejected",
        404: "check the base URL and model name",
    }
    hint = hints.get(status)
    prefix = f"LLM endpoint returned HTTP {status}"
    if hint:
        prefix += f" ({hint})"
    return f"{prefix}: {detail}"


def _root_cause(exc: BaseException) -> BaseException:
    while exc.__cause__ is not None or exc.__context__ is not None:
        exc = exc.__cause__ or exc.__context__
    return exc


def _is_cert_failure(exc: BaseException) -> bool:
    """True when the handshake failed on certificate verification specifically.

    httpx wraps the ssl error in a ConnectError, so walk the chain rather than test
    the outer type. Other TLS failures (protocol mismatch, reset) are not this.
    """
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, ssl.SSLCertVerificationError):
            return True
        if "CERTIFICATE_VERIFY_FAILED" in str(seen):
            return True
        seen = seen.__cause__ or seen.__context__
    return False
