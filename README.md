# mcpfence

[![CI](https://github.com/jankesec/mcpfence/actions/workflows/ci.yml/badge.svg)](https://github.com/jankesec/mcpfence/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-111)](LICENSE)

Local guard for AI-agent tool calls: an allowlist proxy in front of MCP servers that blocks known injection payload classes, filters hosts, and logs every call. The defensive counterpart to [mcpbait](https://github.com/jankesec/mcpbait).

## Quickstart

You need [Bun](https://bun.sh). From a clone of this repository:

```bash
bun install
bun run build
./dist/mcpfence verify
```

`verify` starts a real MCP server that serves the mcpbait payload corpus, first with no fence as a control, then behind mcpfence with every surface in enforce mode. It ends with a line like `10/10 payloads blocked`. The check covers the known payload classes in the corpus; it says nothing about attacks outside them. It opens no network connection.

Wrap a server of your own by writing a policy and putting the fence in front of it:

```bash
cat > policy.json <<'EOF'
{
  "tools": { "read_file": {} },
  "requests": {}
}
EOF
./dist/mcpfence check --policy policy.json
./dist/mcpfence wrap --policy policy.json -- <your server command>
./dist/mcpfence tail -n 20
```

A `tools/call` for a tool that is not in the policy is refused. With no policy file, every call is refused.

## What it checks

Content is scanned in both directions against a table of signatures for known payload classes (instruction overrides, forged system markers, credential and exfiltration requests, encoded variants, and similar). Text is normalized first: Unicode NFKC, zero-width characters removed, and one level of base64 decoded. A signature is plain data, so you can add your own with a `patternFile` entry in the policy and no code change.

| Surface | Default | Behaviour |
|---|---|---|
| Tool descriptions | enforce | The client receives a redacted definition and the log marks the match. |
| Tool results | observe | Passed through and flagged in the log. |
| Tool-call arguments | observe | Forwarded and flagged in the log. |

Blocking a result or an argument is a deliberate choice, made per policy: set `"defaultMode": { "results": "enforce", "arguments": "enforce" }`. Input too large or too deeply nested to scan is reported as a match and never forwarded unchecked in enforce mode.

## Host filter

A tool entry may declare `urlArgs` (argument names that carry a URL) and `hosts` (the hostnames those URLs may name). A call whose URL argument names another host is refused. This is a reachability check on the arguments the call carries. It does not watch the connections a server opens on its own.

## CI gate

`mcpfence gate` runs an mcpbait command in CI, normalizes its JSON report, copies the SARIF file when the command produces one, and exits non-zero when the assessment fails the threshold.

```bash
./dist/mcpfence gate \
  --command 'mcpbait report --json {json} --sarif {sarif} --fail-under {fail_under}' \
  --fail-under 7.5 \
  --fail-on compromised \
  --json-out mcpfence.json \
  --sarif-out mcpfence.sarif
```

Exit codes: `0` pass, `3` the score is under the threshold or a verdict fails, `1` the gate could not run or the command produced no usable report. The command template receives `{json}`, `{sarif}` and `{fail_under}` and must write the mcpbait JSON report to `{json}`. A report with neither a numeric score nor a verdicts object is an error, never a pass.

## Audit log

Every proxied call writes one JSON line: timestamp, server, tool, direction, verdict, latency and a fingerprint of the payload. Each line carries the hash of the previous one, and `mcpfence tail --verify` detects a removed or inserted row. Secret-shaped values are redacted before write; full-content logging is opt-in.

## What the fence does not cover

mcpfence covers only calls that traverse it. What the wrapped server does with its own filesystem, network or credentials is outside the fence. Detection is by known payload classes: a payload that matches none of them is not stopped, so treat the fence as one layer and not as the whole defence.

## Development

Requirements: [Bun](https://bun.sh) 1.3+ and `git`.

```bash
bun install
bun test
bun run build
./dist/mcpfence verify
```

`bun test` runs 120 tests across policy, scanner, transport, audit log, gate, and harness suites. `ISA.md` and `extraction.md` record the design criteria, review history, and known refutations behind the implementation.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for change rules, [`SECURITY.md`](SECURITY.md) for private vulnerability reporting, and [`CHANGELOG.md`](CHANGELOG.md) for releases.

## License

MIT © Sevban Dönmez
