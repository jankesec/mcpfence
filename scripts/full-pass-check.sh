#!/usr/bin/env bash
# ISC-5: one full harness pass with evidence surviving teardown.
set -euo pipefail
cd "$(dirname "$0")/.."
exec bun scripts/full-pass.ts
