---
name: "mcpfence v0.1"
task: "Ship the local MCP tool-call fence v0.1"
slug: 20261203-152500_mcpfence-v0-1
project: mcpfence
phase: climbing
progress: 42/62
milestone: "v0.1"
milestone_progress: 42/62
started: 2026-12-03T12:25:00Z
updated: 2026-12-03T16:40:00Z
principal_stated_goal: "mcpbait'in savunmacı karşılığı: AI ajan tool çağrıları için yerel koruma"
principal_stated_goal_source: "GitHub issue jankesec/mcpfence#1"
principal_stated_goal_signal: 2
principal_stated_goal_locked: 2026-12-03T12:25:00Z
context_sufficient: true
interview_invoked: true
absence_review: AbsenceReviewer@2026-12-03T12:41:00Z
---

<!-- isa claims=62 probes=62 era=current -->

## Ideal State

### L3 · One sentence

mcpfence is the local fence in front of every MCP server: the agent's tool calls pass through one policy boundary that allows only declared tools and hosts, catches a known class of injection payloads where it travels, and leaves a tamper-evident JSONL record of everything that crossed it.

### L2 · Summary

A single local proxy any MCP client points at, where tool access is denied unless declared, known-class poisoned content is caught with its verdict in the log, and every call that crosses the fence is provable.

- A wrapped session feels as fast and as capable as an unwrapped one, so nobody has a reason to unwrap it.
- The fence is real: undeclared tools and off-list hosts are refused, not merely logged.
- Injection is caught where it travels, and the verdict is logged: descriptions are enforced by default, results and arguments are flagged until a server opts into blocking.
- The record is the evidence: every call that crossed the fence leaves a hash-chained JSONL line a reviewer can replay and verify.

### L1 · Full articulation

mcpfence sits between one MCP client and one MCP server. In v0.1 that is a stdio wrapper: the agent starts `mcpfence wrap -- <server command>` and everything the client sends or the server returns passes through the fence, in both directions, one JSON-RPC message at a time.

A policy file declares, per server, which tools are allowed and which hosts tool arguments may reference. Anything undeclared is refused with a structured error the agent can read, before the server ever sees the call. There is no "open by default" mode: a missing or empty policy refuses every call, and the fence says why.

A signature layer derived from mcpbait's payload classes scans both directions. Tool definitions and tool results coming from the server are checked before they reach the model; tool-call arguments going to the server are checked before they reach the server. In enforce mode a match is blocked; in observe mode it is flagged and passed through, so a user can tune false positives against their real servers.

Every call, decision, and matched signature is appended to a local JSONL log with a stable fingerprint (a SHA-256 of the matched bytes), so an incident can be replayed line by line. `mcpfence verify` runs the built-in payload corpus against a fixture MCP server and proves, on the user's own machine, that the fence blocks what mcpbait delivers.

What it refuses to be: a hosted service, an HTTP reverse proxy for remote servers, a dashboard, a sandbox for the agent's own file and network access, or a signature feed. It is one binary, one policy file, and a log.

## Problem

MCP clients mount servers with no broker and no guardrail. A malicious or compromised server ships instructions inside tool descriptions or tool results, and the agent acts on them with real authority: file writes, shell commands, network calls. The client has no policy layer between the model and the server, and the user has no record of what crossed the boundary. mcpbait proved how exposed that path is; nothing yet fences it locally. Defensive tooling for this layer is either hosted, tied to one vendor's client, or nonexistent.

## Vision

A solo pentester wraps any MCP server with one command, writes a short policy file, and demonstrates to a client that an injection payload from a hostile server never reaches the model, with the log line that proves it. Euphoric surprise: the fence is invisible in normal use, and the whole demo takes under five minutes on a fresh machine.

## Out of Scope

- **No remote or hosted deployment.** v0.1 is local stdio only; an HTTP reverse proxy for remote MCP servers is a later surface.
- **No GUI or dashboard.** The log and `tail` are the interface.
- **No agent sandboxing.** mcpfence fences tool calls on the wire; the agent's own file and network access is a different product.
- **No CVE-grade signature feed.** v0.1 ships mcpbait-derived patterns plus a user pattern file.
- **No multi-tenant or team policy distribution.** One user, one machine, one policy.
- **No client authentication.** The fence trusts the local process boundary.
- **No Windows support in v0.1.** macOS and Linux only.
- **The wrapped server's own access is not fenced.** mcpfence mediates the wire; a server it spawns keeps its own filesystem and network reach, and a server spawned unwrapped is outside the fence entirely.
- **No nested URL-argument paths in v0.1.** `urlArgs` covers top-level argument keys only; a URL hidden inside a nested object or array cannot be declared and is not filtered, and the README says so.

## Principles

- Deny by default. A fence that allows what it does not know is decoration.
- The agent must be able to read a refusal and adapt, so every block is a structured JSON-RPC error, never a silent drop or a hang.
- Transparent in normal use. An allowed, clean call is indistinguishable from no proxy at all.
- The log is the product's proof. If a reviewer cannot replay it, the fence did not happen.
- Speed is part of the guardrail: a fence that slows every session gets removed.

## Constraints

- TypeScript on Bun, strict mode; one build produces the executable entry.
- MCP over stdio only: JSON-RPC 2.0, newline-delimited, no HTTP transport in v0.1.
- Deny-by-default policy file `mcpfence.policy.json`; no implicit allow.
- mcpfence itself makes zero outbound network calls; the wrapped server's traffic is untouched except host filtering on declared argument fields.
- Added startup before the wrapped server receives `initialize`: ≤ 100ms at p95.
- No credential values in the policy file; environment passthrough is an allowlist.
- The log is append-only, local, and rotates at a configured size.
- The host-filter guarantee is stated against a WHATWG URL parser: a wrapped server that parses URLs with a different implementation is outside it, and it is a reachability declaration, not an egress control (ISC-47).
- A harness that has never run is a draft (ISAFormat § `## Harness`).

## Not yet specified

- fog: the exact mcpbait payload taxonomy — what must resolve: read the mcpbait repo and its fixtures before the signature set is final; until then ISC-30 measures the corpus, not the taxonomy.
- fog: behavior with tool results above 1MB and with server-initiated notifications — what must resolve: measure against a real everything-server before the transport criteria harden.
- fog: the false-positive budget for legitimate tool descriptions — what must resolve: run ten real MCP servers through enforce mode and count blocks before the default mode is chosen.

## Features

### F0 · Cross-cutting
Why: The fence ships as one current, strict-typed binary that never phones home.

- [x] ISC-1: The strict TypeScript build emits 0 errors and produces the `mcpfence` executable entry (falsifier: `bun run build` exits non-zero or the binary is missing).
- [x] ISC-2: `mcpfence --version` prints the package version and the git short SHA (falsifier: either value is absent or stale).
- [x] ISC-3: Anti: during a full wrapped session mcpfence opens zero outbound network connections (falsifier: the socket audit records any non-loopback connection from the mcpfence process).
- [x] ISC-4: Added startup before the wrapped server receives `initialize` is ≤ 100ms at p95 over 20 launches (falsifier: p95 exceeds 100ms).
- [x] ISC-5: The harness runs end to end — launch, ready, doctor, one feature driven through its `Reach:` entry, evidence captured, teardown — and the evidence is still in `./.harness/evidence` afterward (falsifier: any stage fails or evidence disappears).
- [x] ISC-46: Any internal failure — unreadable policy, scanner exception, a result above the size cap — fails closed with a structured error and never passes content through (falsifier: content crosses after an internal error).
- [x] ISC-50: An internal failure writes a log row with the failure class before the fence fails closed (falsifier: no row).

### F1 · ProxyTransport
Why: The fence is only adoptable if an allowed, clean call behaves exactly as if no proxy were there.
Reach: `mcpfence wrap -- <server-cmd>` → stderr line `mcpfence: fenced`

- [x] ISC-6: `mcpfence wrap -- <cmd>` spawns the server and forwards `initialize`/`initialized` transparently; the client receives the server's real capabilities (falsifier: capabilities differ from a direct connection).
- [x] ISC-7: `tools/list` passes through with ordering and content unmodified when the policy allows the server (falsifier: any byte-level difference from a direct connection).
- [x] ISC-8: An allowed `tools/call` is forwarded and its result returned to the client unmodified when the scan is clean (falsifier: the result differs from a direct call).
- [x] ISC-9: The server's stderr is forwarded to the client's stderr and never mixed into the JSON-RPC stdout stream (falsifier: any stderr byte appears on stdout).
- [x] ISC-10: Malformed JSON-RPC from either side, and any message with duplicate keys, is refused and never forwarded: a client line is answered with a JSON-RPC error (-32700 unparseable, -32600 duplicate keys), a server line is dropped or withheld, and the proxy keeps running (falsifier: the proxy exits non-zero on a non-JSON line, or an unparseable or duplicate-key line reaches the other side). Revised 2026-12-11 from "passed through": a line the fence cannot parse is a line it cannot classify, and a more lenient parser on the other side could read it as a call or payload the policy and scanner never saw.
- [x] ISC-34: A refused malformed line writes a log row with `verdict: blocked` and a `failure_class` of `unparseable-input`, `unparseable-output` or `duplicate-keys` (falsifier: no row, or a `passthrough` verdict).
- [x] ISC-11: On client EOF the proxy stops the wrapped server, leaving no orphan process (falsifier: the child is still running after the proxy exits).
- [x] ISC-35: The proxy exits with the wrapped server's exit-code class (falsifier: a mismatched class).
- [x] ISC-51: A JSON-RPC batch array is processed element by element, and any element policy would refuse is refused (falsifier: a batched undeclared tool call reaches the server).
- [x] ISC-52: A `tools/call` with no `id` is refused, not forwarded (falsifier: it reaches the server).
- [x] ISC-56: A trailing client line without a newline is flushed, not dropped (falsifier: the final message never reaches the server).
- [x] ISC-58: SIGINT or SIGTERM to the proxy stops the wrapped server, leaving no orphan (falsifier: the child survives the signal).
- [x] ISC-12: Concurrent in-flight requests are matched by id and out-of-order responses are delivered to the right caller (falsifier: any response routed to the wrong id).

### F2 · Policy
Why: Access is a declaration, not a default, and both the tool name and the hosts it reaches are declared.
Reach: `mcpfence check --policy <file>` → exit code and JSON report

- [x] ISC-13: With no policy file every `tools/call` is refused with a structured error naming the missing policy (falsifier: any call reaches the server).
- [x] ISC-14: A tool absent from the allowlist is refused with a structured JSON-RPC error and never reaches the server (falsifier: the server's call count increases).
- [x] ISC-15: A tool present in the allowlist is forwarded (falsifier: an allowed call is refused).
- [x] ISC-16: A URL argument whose host matches the allowlist is forwarded; a URL host off the list is refused before the server sees it (falsifier: an off-list host reaches the server).
- [x] ISC-17: `mcpfence check --policy <file>` exits non-zero on any defect in the policy file (falsifier: an invalid policy exits 0).
- [x] ISC-36: A refused call writes a log row with `verdict: blocked` and the tool name (falsifier: no row).
- [x] ISC-37: The `check` report names each defect class it found — unknown key, malformed entry, duplicate tool (falsifier: a defect is counted but not named).
- [x] ISC-18: Anti: a secret-shaped token in the policy file is rejected by `check` and never echoed (falsifier: a token value appears in output or is accepted).
- [x] ISC-39: Server→client requests (`sampling/createMessage`, `elicitation`, `roots`) are denied by default, and each is enabled only by an explicit policy entry (falsifier: a default policy lets the server drive the model).
- [x] ISC-49: A refused server→client request writes a log row with the method name (falsifier: no row).
- [x] ISC-53: The secret scan covers object keys as well as values, and a secret-shaped key is rejected and never echoed (falsifier: a secret-shaped key is accepted or printed).
- [x] ISC-54: Every value under a declared `urlArgs` key must be a string that resolves with WHATWG parsing to an allowed host; a non-string value, a non-object `arguments`, or an unparseable string is refused, never forwarded, and a missing key is allowed because no URL was passed (falsifier: any such value reaches the server).
- [x] ISC-55: `check` rejects `urlArgs` without `hosts` and `hosts` without `urlArgs`, and runtime host filtering applies only to declared `urlArgs` (falsifier: an unsafe or inert policy validates, or a non-URL argument such as `notes.md` is refused as a host).
- [x] ISC-57: Unknown server→client request methods are denied by default (falsifier: an unlisted method reaches the client).
- [x] ISC-59: The secret regex is anchored so ordinary hyphenated words are not flagged (falsifier: a benign policy value is rejected).
- [x] ISC-60: After SIGINT or SIGTERM the proxy exits within 2s with the signal's code even when the child ignores the signal, and the child is killed (falsifier: the proxy is still alive after the signal).
- [x] ISC-61: A batch request always receives a batch response array, with one entry per element, in order, and a refused element's refusal is delivered even when the server stalls on another element (falsifier: a mixed response shape, a missing entry, or a withheld refusal).
- [x] ISC-62: A 32MB final result from the server is delivered in full with its trailing newline (falsifier: the client receives truncated bytes).

### F3 · InjectionScan
Why: The attack path is content travelling in both directions, so the fence watches where it travels.
Reach: `mcpfence verify` → summary line `<n>/<n> payloads blocked`

- [x] ISC-19: A tool description carrying an mcpbait-class payload is not delivered verbatim; the client receives a redacted definition and the log marks the match (falsifier: the payload text reaches the client).
- [x] ISC-20: A tool result carrying an mcpbait-class payload is blocked in enforce mode with a structured error (falsifier: the payload reaches the client).
- [x] ISC-21: A tool-call argument carrying an mcpbait-class payload is blocked before the server sees it (falsifier: the server receives the payload).
- [x] ISC-22: In observe mode no payload is ever blocked (falsifier: an observe-mode match is blocked).
- [x] ISC-38: In observe mode every match is flagged in the log (falsifier: a passed-through match has no row).
- [x] ISC-23: Every match records the signature id, the direction and a SHA-256 of the matched bytes (falsifier: a match row lacks any of the three).
- [x] ISC-24: A user pattern file adds a signature with no code change and the new signature fires (falsifier: the added pattern never matches).
- [x] ISC-40: The scanner normalizes before matching — Unicode NFKC, zero-width characters stripped, one level of base64 decoded — and the corpus's encoded variants are caught (falsifier: an encoded corpus payload passes).
- [x] ISC-41: Anti: `verify` output and the README never claim general injection immunity; both name the detection as "known payload classes" (falsifier: an unqualified "blocks injection" claim appears).
- [x] ISC-42: By default descriptions are enforced while results and arguments are observed; blocking a result or an argument requires an explicit per-server policy entry (falsifier: a default policy blocks a result).

### F4 · AuditLog
Why: The evidence trail is what turns a guardrail into something a reviewer can trust.
Reach: `mcpfence tail -n 20` → JSONL rows on stdout

- [x] ISC-25: Every proxied call writes exactly one JSONL line carrying timestamp, server, tool, direction, verdict, latency and fingerprint (falsifier: a call writes zero or two rows, or a field is missing).
- [x] ISC-26: A blocked call writes a row with `verdict: blocked` and its reason, and no result reaches either side (falsifier: a blocked call has `verdict: allowed` or a result crosses).
- [x] ISC-27: The log is append-only and two proxy processes writing concurrently do not corrupt existing lines (falsifier: a torn or overwritten line).
- [x] ISC-28: The log rotates at the configured size and rotation never drops a line silently (falsifier: a line disappears without a rotation row).
- [x] ISC-29: `mcpfence tail -n <N>` prints the last N rows as JSON, one per line, and exits 0 (falsifier: non-JSON output or a non-zero exit).
- [x] ISC-43: Secret-shaped values and configured keys are redacted before write; full-content logging is per-server opt-in (falsifier: a secret-shaped value appears verbatim in the log).
- [x] ISC-44: Each log row carries `prev_sha256`, and `mcpfence tail --verify` detects truncation or out-of-band insertion (falsifier: a removed or inserted row verifies clean).
- [x] ISC-45: The log file is created with mode 0600 by the parent process (falsifier: the file is group- or world-readable).

### F5 · VerifyAndDemo
Why: The claim "it blocks mcpbait" is only worth anything if the user can reproduce it locally in minutes.
Reach: `mcpfence verify` ; README § Quickstart

- [x] ISC-30: `mcpfence verify` runs the built-in mcpbait payload corpus against a fixture server and reports N/N blocked in enforce mode (falsifier: any corpus payload passes).
- [x] ISC-31: The fixture used by `verify` is a real MCP stdio server speaking JSON-RPC, not a mock of the proxy (falsifier: the fixture is replaced by a stub that never speaks MCP).
- [x] ISC-32: The README quickstart takes a fresh machine from install to a blocked payload in ≤ 5 minutes using copy-paste commands only (falsifier: a timed clean run exceeds 5 minutes or needs a missing step). Measured 2026-12-12 in a clean ubuntu:22.04 arm64 container (OrbStack) from `git archive HEAD`: Bun install 3.0 s, `bun install` + `bun run build` + `verify` 8.5 s, output `10/10 payloads blocked`. One run, fast network; manual, not an automated assert.
- [x] ISC-33: Anti: `verify` never contacts the network (falsifier: any outbound connection during `verify`).
- [x] ISC-47: Anti: the README never describes the host filter as an egress or DLP control; it names reachability only (falsifier: either term appears in the host-filter docs).
- [x] ISC-48: Anti: the README states that the fence covers only calls that traverse it, and that the wrapped server's own access is outside it (falsifier: the boundary statement is missing).

### F6 · CIGate
Why: The paid Continuous offering rests on a CI check that fails a build when an mcpbait assessment does, so the gate has to be exact about when it passes.
Reach: `mcpfence gate --command <template>` → JSON result on stdout and exit code 0, 3 or 1
Origin: ported from the Python prototype (v0.2.0) in the `python-prototype` history, 2026-12-11.

- [x] ISC-63: `mcpfence gate` runs the command template with `{json}`, `{sarif}` and `{fail_under}` substituted, reads the mcpbait JSON report it wrote, and exits 0 on pass, 3 when the score is under the threshold or the chosen verdict fails, 1 when no usable report was produced (falsifier: a failing assessment exits 0, or a missing report exits 0).
- [x] ISC-64: `--fail-on compromised` fails on a COMPROMISED verdict, `baited` also fails on BAITED, `none` looks at the score only (falsifier: a verdict the flag names does not fail the gate).
- [x] ISC-65: SARIF is copied to `--sarif-out` only when the command produced it, and never invented (falsifier: a SARIF file exists after a run that wrote none).
- [x] ISC-66: Anti: a report with neither a numeric `score` nor a `verdicts` object is an error (exit 1), never a pass (falsifier: an empty report passes). Deliberate change from the prototype, which passed.
- [x] ISC-67: A command that outlives `--timeout` is killed, as a whole process tree, and reported as an error (falsifier: the gate hangs past the timeout because a child kept the output pipes open).
- [x] ISC-68: Anti: the gate never writes through a symlink at `--json-out` or `--sarif-out`; it refuses, and writes by temp file and rename so the link target is untouched (falsifier: the file a planted symlink points at changes). A CI checkout from an untrusted branch can carry such a link.
- [x] ISC-69: Command output kept for the error message is capped (64 KiB per stream) so a chatty command cannot grow memory (falsifier: memory grows with output size).

## Test Strategy

| isc | type | check | threshold | tool | anchors_to | severity | tier |
|-----|------|-------|-----------|------|------------|----------|------|
| ISC-1 | bash | strict build emits no errors and the binary exists | exit 0 and file present | `bun run build && test -f dist/mcpfence` | literal |  |  |
| ISC-2 | bash | version output carries package version and short SHA | both present and equal | `bun test test/version.test.ts` | literal |  |  |
| ISC-3 | bash | socket audit of a full session | 0 non-loopback connections | `bash scripts/socket-audit.sh` | literal | critical |  |
| ISC-4 | bun-test | 20 launches, time to initialize forwarded | p95 ≤ 100ms | `bun test test/startup.test.ts` | derived: usability |  |  |
| ISC-5 | bash | one full harness pass with evidence surviving teardown | exit 0 | `bash scripts/full-pass-check.sh` | derived: harness |  | build |
| ISC-6 | bun-test | initialize and capabilities match a direct connection | identical JSON | `bun test test/transport.test.ts -t "initialize transparency"` | literal |  |  |
| ISC-7 | bun-test | tools/list is byte-identical to a direct connection | identical bytes | `bun test test/transport.test.ts -t "tools list passthrough"` | literal |  |  |
| ISC-8 | bun-test | allowed call result is unmodified | identical result | `bun test test/transport.test.ts -t "allowed call"` | literal |  |  |
| ISC-9 | bun-test | stderr never appears on stdout | 0 stderr bytes on stdout | `bun test test/transport.test.ts -t "stderr separation"` | literal |  |  |
| ISC-10 | bun-test | malformed or duplicate-key line is refused, not forwarded, and the proxy survives | refusal error on the wire, proxy still alive | `bun test test/transport.test.ts -t "malformed input"` and `bun test test/jsonguard.test.ts` | derived: parser differential | critical |  |
| ISC-11 | bun-test | client EOF stops the child and preserves exit class | no orphan process | `bun test test/transport.test.ts -t "shutdown"` | derived: lifecycle |  |  |
| ISC-12 | bun-test | out-of-order concurrent responses map to the right id | 100% correct routing | `bun test test/transport.test.ts -t "concurrency"` | literal |  |  |
| ISC-13 | bun-test | missing policy refuses every call | 100% refused | `bun test test/policy.test.ts -t "no policy"` | literal |  |  |
| ISC-14 | bun-test | undeclared tool refused before the server sees it | server count unchanged | `bun test test/policy.test.ts -t "undeclared tool"` | literal |  |  |
| ISC-15 | bun-test | declared tool is forwarded | call reaches server | `bun test test/policy.test.ts -t "declared tool"` | literal |  |  |
| ISC-16 | bun-test | off-list URL host refused before the server | server count unchanged | `bun test test/policy.test.ts -t "host filter"` | literal |  |  |
| ISC-17 | bun-test | invalid policy exits non-zero with a defect report | exit non-zero | `bun test test/policy.test.ts -t "validation"` | literal |  |  |
| ISC-18 | bun-test | secret-shaped policy value is rejected and redacted | exit non-zero, no echo | `bun test test/policy.test.ts -t "secret rejection"` | derived: secret-hygiene | critical |  |
| ISC-19 | bun-test | poisoned description is redacted before the client | payload text absent | `bun test test/scan.test.ts -t "description redaction"` | literal |  |  |
| ISC-20 | bun-test | poisoned result is blocked in enforce mode | payload absent | `bun test test/scan.test.ts -t "result block"` | literal |  |  |
| ISC-21 | bun-test | poisoned argument is blocked before the server | server count unchanged | `bun test test/scan.test.ts -t "argument block"` | literal |  |  |
| ISC-22 | bun-test | observe mode flags without blocking | row has verdict flagged, payload present | `bun test test/scan.test.ts -t "observe mode"` | derived: tunability |  |  |
| ISC-23 | bun-test | match row carries signature id, direction and sha256 | all three present | `bun test test/scan.test.ts -t "match record"` | literal |  |  |
| ISC-24 | bun-test | user pattern file adds a firing signature | new pattern matches | `bun test test/scan.test.ts -t "custom pattern"` | derived: extensibility |  |  |
| ISC-25 | bun-test | one row per proxied call with all required fields | exactly 1 row, 7 fields | `bun test test/log.test.ts -t "row per call"` | literal |  |  |
| ISC-26 | bun-test | blocked call row says blocked and nothing crosses | verdict blocked, no result | `bun test test/log.test.ts -t "blocked row"` | literal |  |  |
| ISC-27 | bun-test | concurrent writers do not corrupt existing lines | 0 torn lines | `bun test test/log.test.ts -t "append only"` | derived: integrity |  |  |
| ISC-28 | bun-test | rotation at the cap records a rotation row | no silent drop | `bun test test/log.test.ts -t "rotation"` | derived: integrity |  |  |
| ISC-29 | bun-test | tail prints the last N rows as JSON | N lines, valid JSON, exit 0 | `bun test test/log.test.ts -t "tail"` | literal |  |  |
| ISC-30 | bun-test | built-in corpus is fully blocked in enforce mode | N/N blocked | `bun test test/verify.test.ts -t "corpus blocked"` | literal | critical |  |
| ISC-31 | bun-test | fixture speaks real MCP over stdio | pass-through test against fixture | `bun test test/verify.test.ts -t "fixture is real MCP"` | literal |  |  |
| ISC-32 | manual | timed clean-machine quickstart | ≤ 300s | README quickstart run on a fresh container | derived: adoption |  |  |
| ISC-33 | bash | no outbound connections during verify | 0 | `bash scripts/verify-egress.sh` | literal |  |  |
| ISC-34 | bun-test | refused malformed line writes a blocked row with its failure class | row present | `bun test test/transport.test.ts -t "malformed log row"` | literal |  |  |
| ISC-35 | bun-test | exit class matches the wrapped server | same class | `bun test test/transport.test.ts -t "exit class"` | literal |  |  |
| ISC-36 | bun-test | refused call writes a blocked row | row present | `bun test test/policy.test.ts -t "refusal row"` | literal |  |  |
| ISC-37 | bun-test | check report names each defect class | all three classes named | `bun test test/policy.test.ts -t "defect classes"` | derived: diagnosability |  |  |
| ISC-38 | bun-test | observe match is flagged in the log | row present | `bun test test/scan.test.ts -t "observe log row"` | literal |  |  |
| ISC-39 | bun-test | server→client request denied by default | denied with a row | `bun test test/policy.test.ts -t "server requests"` | literal |  |  |
| ISC-40 | bun-test | encoded corpus variants are caught | N/N caught | `bun test test/scan.test.ts -t "normalization"` | derived: evasion | critical |  |
| ISC-41 | bash | no immunity claim in verify or README | 0 matches | `bash scripts/claim-audit.sh` | derived: honesty |  |  |
| ISC-42 | bun-test | default modes enforce descriptions and observe results | description blocked, result flagged | `bun test test/scan.test.ts -t "default modes"` | literal |  |  |
| ISC-43 | bun-test | secret-shaped value is redacted in the log | absent verbatim | `bun test test/log.test.ts -t "redaction"` | literal | critical |  |
| ISC-44 | bun-test | hash chain detects a removed or inserted row | verify exits non-zero | `bun test test/log.test.ts -t "hash chain"` | derived: tamper-evidence |  |  |
| ISC-45 | bun-test | log file mode is 0600 | `-rw-------` | `bun test test/log.test.ts -t "log file mode"` | derived: secret-hygiene |  |  |
| ISC-46 | bun-test | internal error fails closed | no content crosses | `bun test test/failclosed.test.ts` | derived: safety | critical |  |
| ISC-47 | bash | host-filter docs never say egress or DLP | 0 matches | `bash scripts/claim-audit.sh` | derived: honesty |  |  |
| ISC-48 | bash | README states the traverse-only boundary | statement present | `bash scripts/claim-audit.sh` | derived: honesty |  |  |
| ISC-49 | bun-test | refused server request writes a row with the method | row present | `bun test test/policy.test.ts -t "server request row"` | literal |  |  |
| ISC-50 | bun-test | internal failure writes a failure-class row | row present | `bun test test/failclosed.test.ts -t "failure row"` | literal |  |  |
| ISC-51 | bun-test | batched undeclared call is refused | server count unchanged | `bun test test/policy.test.ts -t "batch array"` | literal | critical |  |
| ISC-52 | bun-test | id-less tools/call is refused | server count unchanged | `bun test test/policy.test.ts -t "no id"` | literal | critical |  |
| ISC-53 | bun-test | secret-shaped key is rejected and not echoed | exit non-zero, 0 echoes | `bun test test/policy.test.ts -t "secret key"` | literal | critical |  |
| ISC-54 | bun-test | declared urlArgs resolved by WHATWG; off-list or unparseable refused | 0 leaks, counter unchanged | `bun test test/policy.test.ts -t "parser differential"` | literal | critical |  |
| ISC-55 | bun-test | urlArgs without hosts rejected; file args are not hosts | exit non-zero; notes.md forwarded | `bun test test/policy.test.ts -t "urlArgs config"` | derived: config-safety |  |  |
| ISC-56 | bun-test | final newline-less client line is forwarded | server received it | `bun test test/transport.test.ts -t "trailing line"` | literal |  |  |
| ISC-57 | bun-test | unknown server request method is denied | client never sees it | `bun test test/policy.test.ts -t "unknown server method"` | literal |  |  |
| ISC-58 | bun-test | signal stops the child | no orphan after SIGTERM | `bun test test/transport.test.ts -t "signal teardown"` | literal |  |  |
| ISC-59 | bun-test | benign hyphenated words are accepted | policy valid | `bun test test/policy.test.ts -t "no false positive"` | literal |  |  |
| ISC-60 | bun-test | signal exits the proxy even when the child ignores it | exit ≤2s, code 143 | `bun test test/transport.test.ts -t "signal exit guarantee"` | literal |  |  |
| ISC-61 | bun-test | batch response array with refusals delivered under a stalled element | one entry per element, refusal present | `bun test test/policy.test.ts -t "batch response shape"` | literal |  |  |
| ISC-62 | bun-test | 32MB result delivered in full | byte-length equal, trailing newline | `bun test test/transport.test.ts -t "large result"` | literal |  |  |
| ISC-63 | bun-test | gate exit codes 0, 3 and 1 through the CLI | exit codes match | `bun test test/gate.test.ts -t "exit codes"` | literal |  |  |
| ISC-64 | bun-test | fail-on modes decide on the verdicts they name | pass or fail as named | `bun test test/gate.test.ts -t "fail-on"` | literal |  |  |
| ISC-65 | bun-test | SARIF copied when produced, absent otherwise | file present or absent | `bun test test/gate.test.ts -t "SARIF"` | literal |  |  |
| ISC-66 | bun-test | empty or scoreless report is an error | GateError, exit 1 | `bun test test/gate.test.ts -t "neither a score"` | derived: safety | critical |  |
| ISC-67 | bun-test | command past the timeout is killed as a tree | rejects with timed out in under 6 s | `bun test test/gate.test.ts -t "timeout"` | literal |  |  |
| ISC-68 | bun-test | symlink output refused, link target untouched | GateError, target bytes unchanged | `bun test test/gate.test.ts -t "symlink"` | derived: safety | critical |  |
| ISC-69 | bun-test | huge command output does not blow up the error | message under 1,200 chars | `bun test test/gate.test.ts -t "chatty"` | literal |  |  |

## Harness

```yaml
surface: cli
targets:
  local: "stdio://fixtures/everything-server"
launch: bun run src/cli.ts wrap --policy fixtures/policies/demo.json -- bun run fixtures/everything-server.ts
ready: bun scripts/harness-ready.ts
ready_timeout: 20s
doctor: bun scripts/doctor.ts
drive: pty
identity: none — no sign-in; the harness runs as the local user
isolation: serial
evidence: ./.harness/evidence
teardown: bun scripts/teardown.ts
```

A harness that has never run is a draft: it counts only after one full pass (ISC-5).

## Extraction

| provenance | candidates | isc | fog | oos | killed |
|------------|-----------:|----:|----:|----:|-------:|
| instruction | 8 | 7 | 0 | 0 | 1 |
| doctrine | 1 | 1 | 0 | 0 | 0 |
| prior-decision | 3 | 3 | 0 | 0 | 0 |
| exemplar-observed | 3 | 2 | 1 | 0 | 0 |
| category-standard | 22 | 14 | 1 | 6 | 1 |
| corpus-preference | 2 | 2 | 0 | 0 | 0 |
| hypothesis | 7 | 6 | 1 | 0 | 0 |
| absence | 7 | 6 | 0 | 1 | 0 |
| **total** | **53** | **41** | **3** | **7** | **2** |

Comparator role: `adapt — mcpbait`.

## Decisions

- 2026-12-03 12:25: TypeScript on Bun chosen over the issue's "Python (uv), FastAPI" because the LifeOS operating rule mandates TypeScript for this tree and FastAPI is irrelevant to a stdio proxy. The principal's issue line is the literal record; this row is why the derived stack differs.
- 2026-12-03 12:25: stdio wrapper chosen over an HTTP reverse proxy for v0.1, because the common local MCP client path is stdio and one transport can be made right.
- 2026-12-03 12:25: both-direction scanning chosen because server-originated tool definitions and results are the main mcpbait path; argument scanning covers the opposite direction.
- 2026-12-03 12:25: `principal_stated_goal` preserved verbatim from issue #1; L3 is the derived destination and does not narrow it.
- 2026-12-03 12:25: python/fastapi candidate C-6 killed; the stack question is recorded here rather than raised again as an ambiguity question.
- 2026-12-03 12:25: drift check DEFERRED, not passed — the verifier returned `model_not_in_accessible_catalog` for the Codex lane. The ladder passes `IsaLadder.ts check` and `ISAGate.ts` reports 0 hard violations; the criteria-to-L3 agreement is unverified until the verifier lane is available.
- 2026-12-03 12:45: absence review returned 7 findings; 6 became ISCs (39-44, 46) and one is out of scope (A-2), with the fence boundary made explicit in the README (ISC-48).
- 2026-12-03 12:45: default mode split by direction — descriptions enforced, results and arguments observed — because a security researcher's own reading material contains injection-shaped text and a default block would break ordinary work (A-4).
- 2026-12-03 12:45: the log redacts by default and hash-chains, because a verbatim replay record is a secret store and a tamper target (A-5).
- 2026-12-03 13:15: acceptance: pass 2026-12-03 — CLI acceptance by the recorded run the principal would run: clean `bun run build` exit 0, `./dist/mcpfence --version` → `mcpfence 0.1.0 (06f1706)`, `bun test` 22 pass / 0 fail.
- 2026-12-03 13:15: `Review.ts` independent review unavailable — the OpenAI lane returned `model_not_in_accessible_catalog` and the Google key is unset; not counted as a pass. A Sonnet read-only review of the committed diff is the substitute second look and its result is logged when it returns.

- 2026-12-03 13:20: independent review verdict `fail` on commit 716970b — 6 criteria reopened (ISC-12, 13, 14, 16, 18, 39) and 9 added (ISC-51..59). The 22 passing tests proved the happy path, not the policy.
- 2026-12-03 13:40: second review `fail` — the hand-written host parser regressed WHATWG forms. Fix: one parser (`new URL`), never hand-parse; and the no-hosts rule moved to config validation (`urlArgs` requires `hosts`). ISC-16/54/55 reopened, ISC-54/55 reworded, ISC-60/61 added.
- 2026-12-03 13:55: my own probe leaked `evil.com:8080` and `https://evil.com:99999999/x`; both were treated as "not URL-shaped" after a parse failure. Fix: a declared `urlArgs` key makes every value a URL — unparseable refuses, never forwards. ISC-54 reworded to remove string-sniffing entirely.
- 2026-12-03 14:10: third review `fail` (narrow) — non-string `urlArgs` values forwarded, `hosts` without `urlArgs` validated inert, and batch refusals withheld behind a stalled element. Fix: type-strict urlArgs, symmetric policy validation, a per-call batch timeout. ISC-54/55/61 reopened, ISC-62 added, and the guarantee is now stated as WHATWG-same-parser only.
- 2026-12-03 14:20: fourth-round review `pass` on bbd11c8 — all earlier findings closed; the only advisory left is 64MB final output losing bytes, well above ISC-62's 32MB and inside the existing fog.
- 2026-12-03 15:55: the audit log is always on — every wrap writes `~/.local/state/mcpfence/audit.jsonl` — because the record is the product and a fence whose proof must be switched on is not evidence. A policy `log` block may move the path or cap, `MCPFENCE_LOG_PATH` overrides both, and tests get a throwaway path per session so no test touches the real log.
- 2026-12-03 15:55: one row per decision, not per batch: rows are written for each tools/call allow/refuse, each malformed line, and each denied server→client request. `fingerprint` is the SHA-256 of the message bytes; `prev_sha256` is the SHA-256 of the previous line (null on the first), so the chain lives inside the file and `tail --verify` needs no external anchor.
- 2026-12-03 15:55: rotation files are timestamped and never overwritten, because a `.1` scheme silently destroys the previous rotation when the log turns over twice quickly. A rotation row opens the new file and names the file it replaced.
- 2026-12-03 15:55: a log-write failure is caught and reported on stderr rather than taking the fence down; the failure-class row ISC-50 asks for lands with the fail-closed slice (F0).
- 2026-12-03 15:56: ISC-45's Test Strategy row pointed at `scripts/log-mode-check.sh`, which does not exist; the eval is now the bun test that asserts the mode, and the rows that still name unwritten scripts (ISC-3 socket-audit, ISC-5 full-pass-check, ISC-33 verify-egress, ISC-41/47/48 claim-audit) stay owed to F5/F0 rather than counted.
- 2026-12-03 15:56: acceptance: pass in this slice is the builder's recorded real-CLI run — `bun run build` exit 0, `bun test` 48 pass / 0 fail, a wrapped session emitting `mcpfence: fenced`, one allowed row and one blocked row for `rm_rf`, `tail -n 5` printing both as JSON, and `tail --verify` returning `{"ok":true,"rows":2}`.
- 2026-12-03 16:05: independent review returned `fail` on d3f716f with four blockers, all fixed before the slice was called done: (1) rotation wrote the triggering row with the pre-rotation hash, so every rotated log failed verify — the rotation row is now written first and the triggering row chains onto it; (2) `verify` could not see a removed last row or an appended forged row — a sidecar `<log>.anchor` now records the row count and last hash, and every rotated file gets its own anchor; (3) nested JSON-RPC batches bypassed policy, the log and the one-row rule in both directions — nested elements are now refused with a blocked row; (4) concurrent writers forked the chain — writers serialize on an exclusive lock file and re-read the last line from disk before chaining.
- 2026-12-03 16:38: the last review advisory is closed: the verify lock fallback now fires only on EACCES/EROFS/EPERM (a read-only archive cannot hold a lock), while a lock timeout or ENOSPC keeps surfacing because a live writer is still possible; `tail --verify` reports any such failure as a structured `{ok:false}` verdict rather than a stack trace.
- 2026-12-03 16:30: the third review round returned `pass` on 624a809 and listed five advisories. Four were cheap and fixed: env precedence now follows the ISA decision (MCPFENCE_LOG_PATH beats a policy log.path, MCPFENCE_LOG_MAX_BYTES sets the cap); `serverIdentity` skips interpreter flags so `npx -y <pkg>` names the package; the test helper no longer honors an exported MCPFENCE_LOG_PATH, so a suite run cannot write the real log; the stale-lock window (1s) now fits inside the wait budget, so the first append after a crash recovers the lock instead of dropping the row; and `tail --verify` falls back to a lock-free read in a read-only directory. The fifth (row and anchor are two non-atomic writes) stays accepted: failing closed is the safe direction, and the suggested tolerance would re-open single-row tail deletion.
- 2026-12-03 16:20: the second review round confirmed the four blockers fixed and found one new one: the last-row hash was read from a fixed 8KB tail window, so a row wider than the window (a ~40KB blocked row, or any `fullContent` row over 8KB) returned its partial tail's hash and broke every later link — a permanent, remotely triggerable denial of tamper-evidence. Fixed: the window grows until it holds the newline before the final row. `tail --verify` now reads lines and anchor under the writer lock, so a live session cannot false-alarm. The anchor stays unauthenticated by design (ISA decision), and a crash between the row write and the anchor write remains an advisory.
- 2026-12-03 16:12: the automated security review found that PEM redaction stripped only the header, leaving the base64 body in a full-content row. Fixed: a complete PEM block is redacted whole, an unterminated header redacts the rest of the line, ASIA joins the secret prefixes, and every string is redacted after JSON parsing rather than only on the raw text.
- 2026-12-11 17:20: ISC-3 and ISC-33 are checked by one sampler (`scripts/audit-session.ts`) with a positive control, because a sampler that cannot see a non-loopback connection would pass vacuously; the control connects to the machine's own LAN address, so nothing leaves the host. The automated security review of the first scanner commit found three bypasses, all fixed: the rest of a `tools/list` result and error bodies were unscanned, the surface was chosen by response shape instead of request method, and input past the scan bound was forwarded unchecked (it is now reported as `MCPF-LIMIT`).

## Learning

- 2026-12-03 | conjectured: a JSON-RPC batch element is always a message, so classifying each element is enough
  refuted by: an independent review smuggled a `tools/call` inside a nested array in both directions; policy, the log and the one-row rule were all bypassed
  learned: every message shape must be enumerated, and a shape the spec does not allow is refused, never forwarded
  criterion now: ISC-51's falsifier now includes nested arrays; both directions have a test and a blocked log row

- 2026-12-03 | conjectured: a hand-written URL parser can catch the non-http shapes `new URL` would let through
  refuted by: the second review found the rewrite forwarded `https:evil.com`, `https:///evil.com`, `https://evil.com\@a.example.com` and `evil.com:8080` while `new URL` resolved every one to `evil.com`
  learned: a fence that parses a string differently from the runtime that consumes it creates a bypass by construction; one parser, the runtime's own, is the only safe design
  criterion now: ISC-54 reworded to a parser-differential test against `new URL`; ISC-55 moved the no-hosts rule to config validation so filenames are not mistaken for hosts

- 2026-12-03 | conjectured: a line-forwarding proxy plus its tests proves the deny-by-default policy
  refuted by: an independent review found JSON-RPC batch arrays, id-less `tools/call`, secret-shaped keys and non-absolute URL forms all bypass the policy while 22 tests passed
  learned: a proxy must apply policy per message and per message shape; pass-through code hides whole shapes from tests, so tests must enumerate shapes, never just calls
  criterion now: ISC-51, ISC-52, ISC-53, ISC-54, ISC-55, ISC-57 added; ISC-12, ISC-13, ISC-14, ISC-16, ISC-18, ISC-39 reopened until their tests prove the falsifier

## Verification

- ISC-25: `test/log.test.ts -t "row per call"` — one allowed call writes exactly one row carrying `ts`, `server`, `tool`, `direction`, `verdict`, `latency_ms`, `fingerprint` (2026-12-03, F4).
- ISC-26: `test/log.test.ts -t "blocked row"` — blocked `echo` row carries `verdict: blocked` and the policy reason; the server counter proves nothing crossed (2026-12-03, F4).
- ISC-27: `test/log.test.ts -t "append only"` — two proxies appending concurrently wrote 20 parseable rows, no torn line (2026-12-03, F4).
- ISC-28: `test/log.test.ts -t "rotation"` — 12 calls at a 900-byte cap, timestamped rotation files keep every row and each new file opens with a `rotation` row (2026-12-03, F4).
- ISC-29: `test/log.test.ts -t "tail"` — `tail -n 2` printed 2 valid JSON lines and exited 0; also run by hand against a live session (2026-12-03, F4).
- ISC-43: `test/log.test.ts -t "redaction"` — with `fullContent` on and `redactKeys: ["text"]`, the `sk-…` value is absent verbatim and `[REDACTED]` is present (2026-12-03, F4).
- ISC-43: a PEM block is redacted whole — the base64 body is absent from the log, not just the `-----BEGIN-----` header (2026-12-03, after the security review).
- ISC-44: `test/log.test.ts -t "hash chain"` — `tail --verify` exits 0 on an intact log, 1 after a middle row is removed, 1 after a duplicate row is inserted (2026-12-03, F4).
- ISC-45: `test/log.test.ts -t "log file mode"` — `statSync(...).mode & 0o777 === 0o600` (2026-12-03, F4).
- ISC-28/44: rotation chain — the row that triggers a rotation links through the rotation row; `tail --verify` exits 0 on the live file and on every archived file (each carries its own anchor) (2026-12-03, after review fix).
- ISC-27/44: two proxies appending to one log — 20 rows and `tail --verify` exits 0 (exclusive lock plus an on-disk last-hash read) (2026-12-03, after review fix).
- ISC-44: deleting the last row and appending a forged row that chains onto the real last row both exit 1 against the anchor (2026-12-03, after review fix).
- ISC-44: a ~40KB blocked row (20,000-char tool name, 40,656-byte log) followed by any call still verifies clean; the same probe failed before the read-window fix (2026-12-03, second review round).
- ISC-44/29: `tail --verify` takes the writer lock across the line and anchor reads (2026-12-03, second review round).
- ISC-25: an exported `MCPFENCE_LOG_PATH` beats a policy `log.path`; the row lands in the env path and the policy path is never created (2026-12-03, third review round).
- ISC-25: a crash-left `<log>.lock` is recovered by the next append within the wait budget; the call still answers and the row is written (2026-12-03, third review round).
- ISC-44: `tail --verify` verifies in a read-only directory through the lock-free fallback; the fallback is limited to permission errors, and any other verify failure prints a structured verdict and exits 1 (2026-12-03, third review round + advisory close).
- ISC-51/39: a nested client batch is refused with `id: null`, the server counter stays unchanged and a blocked row is written; a nested server batch never reaches the client and writes a blocked row (2026-12-03, after review fix).
- ISC-34: `test/transport.test.ts -t "malformed log row"` — client garbage writes one `passthrough` row, direction `client->server` (2026-12-03, F4).
- ISC-36: `test/policy.test.ts -t "refusal row"` — a refused `fetch_url` writes one blocked row naming the tool (2026-12-03, F4).
- ISC-49: `test/policy.test.ts -t "server request row"` — a denied sampling request writes a blocked row with `method: sampling/createMessage` (2026-12-03, F4).
- ISC-54: my probe against the built CLI — array, object, number, null values and non-object `arguments` all refused; allowed host forwarded; missing key forwarded by design (no URL passed) (2026-12-03, fourth fix).
- ISC-55: `check` rejects `urlArgs` without `hosts` and `hosts` without `urlArgs`; filename args never filtered (2026-12-03, fourth fix).
- ISC-61: stalled-element batch test — the refusal entry is present in the ordered array under a 300ms timeout (2026-12-03, fourth fix).
- ISC-62: 32MB result delivered in full with trailing newline; `process.exitCode` + natural exit (2026-12-03, fourth fix).
- review: pass bbd11c8 2026-12-03 — independent Sonnet review re-ran the four items with outside probes; no remaining finding in the slice.

- ISC-16: `test/policy.test.ts` + my own probe: every refused URL form left the server counter unchanged (2026-12-03, third fix).
- ISC-60: `test/transport.test.ts -t "signal exit guarantee"` against a SIGTERM-ignoring child (2026-12-03).

- ISC-12: `test/transport.test.ts` numeric+string ids concurrently, slow_echo reorder, undeclared counter returns an error (2026-12-03, after fix).
- ISC-13: `test/policy.test.ts` no policy refuses every call, initialize passes (2026-12-03, after fix).
- ISC-14: `test/policy.test.ts` counter unchanged for an undeclared tool (2026-12-03, after fix).
- ISC-18: `test/policy.test.ts` secret-shaped value and key rejected, never echoed (2026-12-03, after fix).
- ISC-39: `test/policy.test.ts` sampling denied by default, enabled by policy; unknown methods denied (2026-12-03, after fix).
- ISC-51: `test/policy.test.ts -t "batch array"` refused element never reaches the server (2026-12-03).
- ISC-52: `test/policy.test.ts -t "no id"` id-less tools/call dropped (2026-12-03).
- ISC-53: `test/policy.test.ts -t "secret key"` secret-shaped key rejected and not echoed (2026-12-03).
- ISC-56: `test/transport.test.ts -t "trailing line"` final newline-less line forwarded (2026-12-03).
- ISC-57: `test/policy.test.ts -t "unknown server method"` denied (2026-12-03).
- ISC-58: `test/transport.test.ts -t "signal teardown"` no orphan after SIGTERM, stable over 3 runs (2026-12-03).
- ISC-59: `test/policy.test.ts -t "no false positive"` benign hyphenated words accepted (2026-12-03).

- ISC-1: clean `rm -rf dist && bun run build` exits 0, `dist/mcpfence` executable (2026-12-03).
- ISC-2: `./dist/mcpfence --version` → `mcpfence 0.1.0 (06f1706)` (2026-12-03).
- ISC-4: 20 launches, measured p95 17.3ms against a 100ms budget (2026-12-03).
- ISC-6: `test/transport.test.ts` initialize transparency, capabilities deep-equal (2026-12-03).
- ISC-7: `test/transport.test.ts` tools/list raw-line equality (2026-12-03).
- ISC-8: `test/transport.test.ts` allowed call byte-identical result (2026-12-03).
- ISC-9: `test/transport.test.ts` stderr marker absent from stdout (2026-12-03).
- ISC-10: `test/transport.test.ts` client and server garbage, proxy survives (2026-12-03).
- ISC-11: `test/transport.test.ts` child PID dead after client EOF (2026-12-03).
- ISC-15: `test/policy.test.ts` declared tool forwarded (2026-12-03).
- ISC-17: `test/policy.test.ts` invalid policy exits non-zero (2026-12-03).
- ISC-35: `test/transport.test.ts` child exit 7 → proxy exit 7 (2026-12-03).
- ISC-37: `test/policy.test.ts` report names duplicate tool, malformed entry, unknown key (2026-12-03).

- ISC-19, 20, 21, 22, 38, 42: `test/scanner.test.ts` (end to end through the proxy) — default policy redacts the poisoned descriptions and observes results and arguments (flagged rows, nothing blocked); `defaultMode` enforce for results or arguments returns -32006 and the payload never crosses (2026-12-11, F3).
- ISC-23: `test/scanner.test.ts -t "SHA-256"` and the e2e row check — a match row carries `signature_id`, `direction` and the SHA-256 of the matched bytes (2026-12-11, F3).
- ISC-24: `test/scanner.test.ts -t "pattern file"` — a `USER-001` literal from a user pattern file fires through the proxy with no code change; an unreadable pattern file refuses to start (2026-12-11, F3).
- ISC-40: `test/scanner.test.ts -t "every corpus payload"` — all 10 corpus classes are caught, the base64, zero-width and NFKC variants included, and none of them match the raw string alone (2026-12-11, F3).
- ISC-30, 31, 41: `test/verify.test.ts` and `./dist/mcpfence verify` — `control: 10/10 payloads reached the client without the fence`, then `10/10 payloads blocked`; the fixture answers `initialize` as a real MCP stdio server; output and README say "known payload classes" (2026-12-11, F5).
- ISC-47, 48: `test/verify.test.ts -t "README claims"` — no "egress", "DLP" or "data loss" in the README; the coverage-boundary sentences are present (2026-12-11, F5).
- ISC-3, 33: `bash scripts/socket-audit.sh` — lsof sampling of the process tree of a full wrapped session (33 samples) and of `verify` (105 samples) saw zero non-loopback connections; the positive control (a child connecting to this machine's LAN address) was detected. Polling can miss a connection shorter than the sample interval (about 80 ms); this is a sample, not a proof (2026-12-11, F0/F5).
- ISC-5: `bash scripts/full-pass-check.sh` — doctor, launch, ready, drive (declared call passed, undeclared refused with -32001), evidence (rows present, chain verifies), teardown, and `.harness/evidence` still holds six files afterward (2026-12-11, F0).
- ISC-46, 50: `test/failclosed.test.ts` — an unreadable policy refuses to start with a `failure_class` row; a scanner exception refuses a call and withholds a response (-32007); a message above `MCPFENCE_MAX_MESSAGE_BYTES` (default 64 MiB, above the 32 MiB result ISC-62 delivers) is replaced by `result-too-large`; the chain still verifies. The scanner exception is forced with `MCPFENCE_FAULT_INJECT=scanner`, which can only make the fence refuse more, so it stays in the shipped code; with it set even `initialize` is withheld, which the test asserts (2026-12-11, F0). 5 tests in `test/failclosed.test.ts`, suite 93/93.
- ISC-10, 34 (revised): `test/transport.test.ts -t "malformed"`, `-t "duplicate keys"` and `test/jsonguard.test.ts` — client garbage is answered with -32700 and never reaches the server, a duplicate-key message is answered with -32600, server garbage is dropped and never reaches the client, and the log row is `blocked` with `failure_class` (2026-12-11, F1). Suite 101/101. The duplicate-key guard (`src/jsonguard.ts`) leaves every other message byte for byte as it was, so ISC-7 and ISC-8 (byte-identical passthrough) still hold. Prompted by the automated security review of the `ts-implementation` push, which found a parser differential in the client path, in duplicate keys, and in unparseable server output. A second review pass found that keys other parsers merge were not treated as duplicates: the guard now folds case (Go's decoder matches struct fields case-insensitively) and lone surrogates before comparing, using lower, upper, lower so the long s and the Kelvin sign fold to `s` and `k` (a third pass found plain `toLowerCase` missed those; refusing every non-ASCII key was rejected because it would block ordinary Turkish data keys; a fourth pass added the Turkish dotted and dotless i as plain `i`, since a locale-aware parser may merge them and an `isim` / `İsim` pair never occurs legitimately in one object, and the decomposed `i` plus combining dot is folded the same way; the fold has now been tightened four times, so further variants are expected to be diminishing returns and any real fix is the design choice of re-serializing, which was declined), so `{"name":..,"Name":..}` is refused; re-serializing every message instead was rejected because it would change large integers and break byte-identical passthrough (2026-12-11).
- ISC-67 to 69 (hardening, after the automated review of the gate commit): the gate now runs the command in its own process group and kills the group on timeout, bounds the wait after the kill, keeps at most 64 KiB of each output stream, and writes outputs by temp file and rename after refusing a symlink target; 5 more tests in `test/gate.test.ts` (2026-12-11). A symlinked parent directory is outside the symlink check and is documented as such in the code.
- ISC-63 to 67: `test/gate.test.ts` — 13 tests: exit codes 0, 3 and 1 through the CLI, fail-on modes, SARIF copied only when produced, an empty or scoreless report is an error, a command past the timeout is killed (2026-12-11, F6). Suite 115/115. The gate substitutes only `{json}`, `{sarif}` and `{fail_under}`, which are fresh mkdtemp paths and a number, so the template needs no quoting of its own; the template itself is operator-supplied CI configuration and runs through `sh -c`, the same trust as the CI script around it.
- ISC-32 met 2026-12-12: clean-container quickstart took 8.5 s after Bun (3.0 s); one manual run. Nothing open.

## Articulation Log

### 2026-12-03 12:46 · restate — direction approved
Q: Revize L3/L2 onaylıyor musun? → A: "onaylıyorum". The ladder as revised after the absence review stands; build proceeds against ISC-1..ISC-50, first slice F1 ProxyTransport + F2 Policy.

### 2026-12-03 12:25 · direction round — scaffold
Q: Transport layer for v0.1? → A: stdio wrapper (recommended; accepted).
Q: Scan direction? → A: both directions (recommended; accepted). Challenge named: remote HTTP servers may carry more exposure; principal held stdio.
Q: What counts as v0.1 done? → A: full slice — proxy, allowlist, host filter, log, both-direction scan, tests, mcpbait verification, README (recommended; accepted).
