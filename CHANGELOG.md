# Changelog

All notable changes to mcpfence are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-12

### Added

- TypeScript implementation of the local MCP guard: a proxy for stdio and streamable HTTP transports.
- Policy-driven tool allowlist, URL argument host filter, and payload signature scanning for known injection classes.
- Normalization of scanned text (Unicode NFKC, zero-width removal, bounded base64 decoding).
- Strict JSON guard that rejects malformed JSON and duplicate keys instead of passing them through.
- Hash-chained audit log with default secret redaction and `mcpfence tail --verify`.
- `mcpfence verify` control/guarded verification over the local mcpbait payload corpus.
- `mcpfence gate` for mcpbait CI reports with JSON and SARIF outputs and documented exit codes.
- Hardening for symlinked outputs, orphaned children, socket checks, and fail-closed internal errors.
- Public documentation set: `SECURITY.md`, `CONTRIBUTING.md`, CI workflow, and license text.

### Changed

- The TypeScript line is the `main` implementation. The earlier Python prototype remains available on the `python-prototype` branch and the `v0.1.0` and `v0.2.0` tags.

## Earlier releases

- `v0.2.0` — Python prototype with CI gate for mcpbait reports.
- `v0.1.0` — Python prototype allowlist proxy with injection scanning and append-only logging.
