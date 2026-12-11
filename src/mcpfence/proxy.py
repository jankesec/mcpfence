from __future__ import annotations

import json
import time
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .audit import AuditLogger
from .config import Config
from .policy import Policy

JSONRPC_DENIED = -32001


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def create_app(
    config: Config,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    app = FastAPI(title="mcpfence", version="0.1.0")
    policy = Policy(
        allowed_tools=config.server.allowed_tools,
        allowed_hosts=config.server.allowed_hosts,
        block_on_injection=config.server.block_on_injection,
    )
    audit = AuditLogger(config.server.log_path)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "upstream": config.server.upstream_url}

    @app.post("/mcp")
    async def mcp(request: Request) -> Response:
        started = time.perf_counter()
        raw_body = await request.body()
        try:
            body = json.loads(raw_body)
        except json.JSONDecodeError:
            return JSONResponse(_error(None, -32700, "parse error"), status_code=400)

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return JSONResponse(_error(None, -32600, "invalid JSON-RPC request"), status_code=400)

        method = body.get("method")
        request_id = body.get("id")
        tool: str | None = None
        decision = None

        if method == "tools/call":
            params = body.get("params") or {}
            if not isinstance(params, dict):
                return JSONResponse(_error(request_id, -32602, "invalid params"), status_code=200)

            tool = params.get("name")
            if not isinstance(tool, str) or not tool:
                return JSONResponse(
                    _error(request_id, -32602, "tools/call requires params.name"),
                    status_code=200,
                )

            decision = policy.check_tool_call(tool, params.get("arguments") or {})
            if not decision.allowed:
                audit.log(
                    event="blocked",
                    method=method,
                    tool=tool,
                    reason=decision.reason,
                    findings=[finding.as_dict() for finding in decision.findings],
                    request_id=request_id,
                    duration_ms=round((time.perf_counter() - started) * 1000, 3),
                )
                return JSONResponse(_error(request_id, JSONRPC_DENIED, decision.reason))

        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in {"host", "content-length"}
        }
        headers.setdefault("content-type", "application/json")

        try:
            async with httpx.AsyncClient(
                transport=upstream_transport,
                timeout=config.server.timeout_seconds,
            ) as client:
                upstream = await client.post(
                    config.server.upstream_url,
                    content=raw_body,
                    headers=headers,
                )
        except Exception as exc:  # noqa: BLE001 - surface transport failure to the client
            audit.log(
                event="upstream_error",
                method=method,
                tool=tool,
                reason=str(exc),
                request_id=request_id,
                duration_ms=round((time.perf_counter() - started) * 1000, 3),
            )
            return JSONResponse(
                _error(request_id, -32000, f"upstream error: {exc}"),
                status_code=502,
            )

        content = upstream.content
        if method == "tools/list" and upstream.status_code == 200:
            try:
                payload = upstream.json()
                tools = payload.get("result", {}).get("tools")
                if isinstance(tools, list):
                    payload["result"]["tools"] = [
                        item
                        for item in tools
                        if isinstance(item, dict) and item.get("name") in policy.allowed_tools
                    ]
                    content = json.dumps(payload).encode("utf-8")
            except (json.JSONDecodeError, AttributeError):
                pass

        audit.log(
            event="forwarded",
            method=method,
            tool=tool,
            allowed=True,
            status=upstream.status_code,
            findings=[finding.as_dict() for finding in (decision.findings if decision else [])],
            request_id=request_id,
            duration_ms=round((time.perf_counter() - started) * 1000, 3),
        )
        media_type = upstream.headers.get("content-type", "application/json")
        return Response(content=content, status_code=upstream.status_code, media_type=media_type)

    return app
