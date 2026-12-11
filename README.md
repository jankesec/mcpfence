# mcpfence

Local guard for AI-agent tool calls: an allowlist proxy in front of MCP servers
that blocks injection payloads, filters hosts, and logs every call. The
defensive counterpart to [mcpbait](https://github.com/jankesec/mcpbait).

## What v0.1 does

- Sits between an MCP client and one streamable-HTTP MCP server.
- **Fails closed** on tools that are not in `allowed_tools`.
- Scans `tools/call` arguments for injection shapes and blocks them by default.
- Rejects URLs in arguments whose host is not in `allowed_hosts`.
- Filters `tools/list` so the agent only sees allowlisted tools.
- Appends one JSON line per decision to `log_path`.
- Exposes `GET /healthz`.

## What v0.1 does not do

- stdio MCP transport (HTTP only for now).
- Streaming/SSE pass-through (responses are buffered).
- Response scanning (only requests are scanned in v0.1).
- mcpbait signature import (the scanner interface is ready for it).

## Quick start

```bash
uv sync --extra dev
cp config.example.toml config.toml
# edit upstream_url, allowed_tools and allowed_hosts
uv run mcpfence check --config config.toml
uv run mcpfence serve --config config.toml
```

Point the MCP client at `http://127.0.0.1:8765/mcp` instead of the upstream
server. The agent no longer talks to the upstream directly.

## Config

```toml
[server]
host = "127.0.0.1"
port = 8765
upstream_url = "http://127.0.0.1:3000/mcp"
log_path = "~/.mcpfence/audit.jsonl"
block_on_injection = true
timeout_seconds = 30.0
allowed_tools = ["read_file", "search"]
allowed_hosts = ["api.github.com", "*.githubusercontent.com"]
```

`allowed_tools` is required and must not be empty. `allowed_hosts` supports
exact hosts and `*.suffix` wildcards; leave it empty only if you accept that
URL host filtering is disabled.

## Audit log

Each line is one JSON object:

```json
{"ts":"2026-12-11T14:00:00Z","event":"blocked","method":"tools/call","tool":"write_file","reason":"tool 'write_file' is not allowlisted","request_id":1,"duration_ms":0.4}
```

## Development

```bash
uv sync --extra dev
uv run ruff check .
uv run pytest
```

## License

MIT. See `LICENSE`.
