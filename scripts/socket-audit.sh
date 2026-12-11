#!/usr/bin/env bash
# ISC-3: a full wrapped session opens zero non-loopback connections.
set -euo pipefail
cd "$(dirname "$0")/.."
exec bun scripts/audit-session.ts
