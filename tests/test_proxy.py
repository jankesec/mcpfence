import json

import httpx
from fastapi.testclient import TestClient

from mcpfence.config import Config, ServerConfig
from mcpfence.proxy import create_app


def make_config(tmp_path, tools=("read_file",), hosts=()) -> Config:
    return Config(
        server=ServerConfig(
            upstream_url="http://upstream.test/mcp",
            log_path=tmp_path / "audit.jsonl",
            allowed_tools=list(tools),
            allowed_hosts=list(hosts),
        )
    )


def test_blocked_tool_never_reaches_upstream(tmp_path) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    app = create_app(make_config(tmp_path), upstream_transport=httpx.MockTransport(handler))
    response = TestClient(app).post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {}},
        },
    )

    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32001
    assert calls == []


def test_allowed_tool_is_forwarded_and_logged(tmp_path) -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 2, "result": {"ok": True}}
        )

    app = create_app(make_config(tmp_path), upstream_transport=httpx.MockTransport(handler))
    response = TestClient(app).post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "README.md"}},
        },
    )

    assert response.status_code == 200
    assert response.json()["result"]["ok"] is True
    assert seen["body"]["params"]["name"] == "read_file"

    records = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert any(record["event"] == "forwarded" for record in records)


def test_tools_list_is_filtered(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "tools": [
                        {"name": "read_file"},
                        {"name": "write_file"},
                    ]
                },
            },
        )

    app = create_app(
        make_config(tmp_path, tools=("read_file",)),
        upstream_transport=httpx.MockTransport(handler),
    )
    response = TestClient(app).post(
        "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
    )

    names = [tool["name"] for tool in response.json()["result"]["tools"]]
    assert names == ["read_file"]
