role: adapt — mcpbait (the principal's own offensive MCP tool): v0.1 adapts its payload classes into defensive signatures and never its attack surface.

# mcpfence v0.1 — extraction manifest

Candidates for the mcpfence v0.1 ideal state, with exactly one disposition each. Generated during Scaffold on 2026-12-03 from GitHub issue jankesec/mcpfence#1, the principal's direction round answers, and category priors for MCP and JSON-RPC tooling.

| id | provenance | derivation | evidence | disposition | rationale |
|----|------------|------------|----------|-------------|-----------|
| C-1 | instruction | quoted | issue #1: "Ajanlar MCP sunucularına doğrudan değil, mcpfence proxy'si üzerinden bağlanır" | ISC-6 | the proxy is the product |
| C-2 | instruction | quoted | issue #1: "Tool allowlist" | ISC-14 | core policy surface |
| C-3 | instruction | quoted | issue #1: "host filter" | ISC-16 | second policy axis |
| C-4 | instruction | quoted | issue #1: "Prompt-injection yükü taraması (mcpbait imzalarıyla doğrulanır)" | ISC-30 | the demo and the proof |
| C-5 | instruction | quoted | issue #1: "Her çağrının yerel JSONL kaydı" | ISC-25 | the evidence trail |
| C-6 | instruction | quoted | issue #1: "Python (uv), FastAPI" | killed | superseded: the LifeOS operating rule requires TypeScript for this tree, and FastAPI is irrelevant to a stdio proxy (recorded in Decisions) |
| C-7 | instruction | quoted | issue #1: "mcpbait'in savunmacı karşılığı" | ISC-19 | defines the signature family |
| C-8 | instruction | quoted | issue #1: "AI ajan tool çağrıları için yerel koruma" | ISC-3 | "local" is load-bearing: zero egress |
| C-9 | doctrine | entailed | TELOS P0 + N0 (MCP is the next attack surface) | ISC-19 | the mission this serves |
| C-10 | prior-decision | quoted | direction round 2026-12-03: stdio wrapper, not HTTP proxy | ISC-6 | v0.1 transport is settled |
| C-11 | prior-decision | quoted | direction round 2026-12-03: scan both directions | ISC-19 | server-side content is the attack path |
| C-12 | prior-decision | quoted | direction round 2026-12-03: full slice for v0.1 | ISC-30 | verify is part of v0.1, not v0.2 |
| C-13 | exemplar-observed | observed | mcpbait (model-prior; repo not inspected) | ISC-21 | argument-side payloads are the class to catch |
| C-14 | exemplar-observed | observed | mcpbait (model-prior; repo not inspected) | ISC-30 | replay its corpus as the acceptance test |
| C-15 | exemplar-observed | observed | mcpbait (model-prior; repo not inspected) | fog | exact payload taxonomy is only known after the repo is read |
| C-16 | category-standard | hypothesized | model-prior: JSON-RPC 2.0 id matching | ISC-12 | concurrent in-flight calls must not cross |
| C-17 | category-standard | hypothesized | model-prior: stdio stream separation | ISC-9 | stderr must never corrupt the protocol stream |
| C-18 | category-standard | hypothesized | model-prior: process lifecycle | ISC-11 | the proxy must exit like the server it wrapped |
| C-19 | category-standard | hypothesized | model-prior: config validation | ISC-17 | a bad policy file must fail loudly, before it guards nothing |
| C-20 | category-standard | hypothesized | model-prior: log rotation | ISC-28 | an unbounded log is a disk bomb |
| C-21 | category-standard | hypothesized | model-prior: large results / streaming | fog | behavior above 1MB and with notifications is unknown until measured |
| C-22 | category-standard | hypothesized | model-prior: platform support | oos | Windows support is beyond v0.1 (macOS + Linux) |
| C-23 | category-standard | hypothesized | model-prior: structured errors | ISC-14 | the agent must be able to read a refusal |
| C-24 | category-standard | hypothesized | model-prior: startup budget | ISC-4 | a fence that slows every session gets removed |
| C-25 | category-standard | hypothesized | model-prior: malformed input | ISC-10 | a proxy must not crash on garbage |
| C-26 | corpus-preference | entailed | LifeOS operating rule: TypeScript on Bun | ISC-1 | stack is mandated |
| C-27 | corpus-preference | entailed | PROJECTS.md convention: one repo, one ISA | ISC-5 | the ISA lives in the repo |
| C-28 | hypothesis | hypothesized | design inference | ISC-22 | observe mode is how a user tunes false positives |
| C-29 | hypothesis | hypothesized | design inference | ISC-24 | a pattern file keeps v0.1 from shipping a signature feed |
| C-30 | hypothesis | hypothesized | design inference | ISC-29 | tail is the smallest usable log reader |
| C-31 | hypothesis | hypothesized | design inference | ISC-32 | the quickstart is the adoption surface |
| C-32 | hypothesis | hypothesized | design inference | ISC-19 | redacted definitions beat a hard failure for list-shaped traffic |
| C-33 | hypothesis | hypothesized | design inference | ISC-23 | a fingerprint is what makes a log replayable |
| C-34 | hypothesis | hypothesized | design inference | fog | false-positive budget for legitimate tool descriptions is unknown until real servers run |
| C-35 | category-standard | hypothesized | model-prior: identity and trust | oos | authenticating the client to the proxy is beyond v0.1 |
| C-36 | category-standard | hypothesized | model-prior: deployment | oos | a hosted or team-shared fence is beyond v0.1 |
| C-37 | category-standard | hypothesized | model-prior: UI | oos | a dashboard is not the product |
| C-38 | category-standard | hypothesized | model-prior: sandboxing | oos | fencing the agent's file and network access is a different product |
| C-39 | category-standard | hypothesized | model-prior: signature feeds | oos | a CVE-grade feed is v0.2+; v0.1 ships a pattern file |
| C-40 | category-standard | hypothesized | model-prior: packaging | killed | systemd/launchd service packaging is premature for a wrapper |
| C-41 | category-standard | hypothesized | model-prior: version reporting | ISC-2 | a security tool must report which build it is |
| C-42 | category-standard | hypothesized | model-prior: list passthrough | ISC-7 | a tool list is the agent's map; it must not drift |
| C-43 | category-standard | hypothesized | model-prior: result fidelity | ISC-8 | an allowed result must be the server's own |
| C-44 | category-standard | hypothesized | model-prior: blocked-call accounting | ISC-26 | a block that leaves no trace cannot be audited |
| C-45 | category-standard | hypothesized | model-prior: append-only file semantics | ISC-27 | two sessions must not shred one log |
| C-46 | category-standard | hypothesized | model-prior: fixture fidelity | ISC-31 | a mock fixture would prove the mock, not the fence |
| A-1 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | ISC-40 | a signature blocklist tuned only to public payloads reports a false clean; normalization + honest claim are both owed (also ISC-41) |
| A-2 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | oos | the wrapped server's own filesystem and network access, and a server spawned unwrapped, are beyond the fence's vision; ISC-48 makes the boundary explicit in docs |
| A-3 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | ISC-47 | a host allowlist is reachability, not egress control; the claim must never say otherwise |
| A-4 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | ISC-42 | detection cannot be both silent-stop and transparent; the mode split by direction is the resolution |
| A-5 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | ISC-43 | a verbatim log leaks secrets and cannot be scrubbed; redaction by default plus hash-chaining (ISC-44) and file mode (ISC-45) |
| A-6 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | ISC-39 | server→client requests drive the model outside every scanned call path; descriptions already covered at list time (ISC-19) |
| A-7 | absence | hypothesized | AbsenceReviewer@2026-12-03T12:41:00Z | ISC-46 | fail-open on an internal error is a silent bypass that still reports healthy; the fence fails closed |
