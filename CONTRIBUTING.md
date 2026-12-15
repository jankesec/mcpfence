# Contributing to mcpfence

mcpfence is a security control, so contributions are judged by one question: does the change make the fence fail closed more often without breaking ordinary MCP traffic?

## Development setup

Requirements: [Bun](https://bun.sh) 1.3+ and `git`.

```bash
bun install
bun test
bun run build
./dist/mcpfence verify
```

- `bun test` runs the unit, transport, policy, scanner, log, gate, and harness tests. It uses only local fixtures and loopback sockets.
- `bun run build` type-checks with `tsc --noEmit` and builds `dist/mcpfence`.
- `./dist/mcpfence verify` runs the built-in control/guarded verification over the local corpus.

## Project map

| Path | Purpose |
| :--- | :--- |
| `src/proxy.ts`, `src/transport.ts` | MCP proxy core over stdio and streamable HTTP |
| `src/policy.ts` | Policy parsing, allowlists, host rules, secret-shaped value checks |
| `src/scanner.ts`, `src/signatures.ts` | Payload signatures and normalization |
| `src/jsonguard.ts` | Strict JSON handling and duplicate-key rejection |
| `src/audit.ts` | Hash-chained audit log and redaction |
| `src/gate.ts` | CI gate for mcpbait reports |
| `test/` | Tests and local fixtures (no network targets) |
| `scripts/` | Build, verify, and local harness scripts |

`ISA.md` and `extraction.md` document the design criteria, review history, and known refutations behind this implementation. Update them when a change adds or invalidates a criterion.

## Rules for changes

- **Fail closed.** If content cannot be scanned, parsed, or validated, it must not be forwarded unchecked in enforce mode. Add a test for the failing path.
- **Never echo secrets.** Secret-shaped values and keys must be rejected or redacted before they reach policy output, logs, or errors.
- **Test bypasses with fixtures.** A security fix needs a regression test that fails before the fix. Use synthetic canary values and loopback listeners; never real credentials or external targets.
- **Keep the corpus honest.** Signature matches cover known payload classes only. Do not describe a passing `verify` as general injection immunity.
- **Respect the policy schema.** A new policy field needs a validation rule, a clear default, and a test for the invalid shape.
- **No new runtime dependencies without a strong reason.** The runtime is Bun with TypeScript; dev dependencies need justification in the PR.

## Pull requests

- Keep a PR focused on one change or one class of bypass.
- Run `bun test`, `bun run build`, and `./dist/mcpfence verify` before opening it.
- Add a `CHANGELOG.md` entry under `Unreleased` for user-visible changes.
- Describe the threat model and the evidence: what was tested, what was observed, and what remains out of scope.
- Do not include real secrets, private paths, customer data, or unredacted session logs in commits, fixtures, or screenshots.

## Reporting security issues

See [`SECURITY.md`](SECURITY.md). Do not open a public issue for an unpatched vulnerability.
