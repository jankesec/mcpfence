import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { homedir } from "node:os";

export type Verdict = "allowed" | "blocked" | "flagged" | "passthrough" | "rotation";
export type Direction = "client->server" | "server->client" | "internal";

export interface LogRow {
  ts: string;
  server: string;
  tool: string | null;
  method: string | null;
  direction: Direction;
  verdict: Verdict;
  latency_ms: number;
  fingerprint: string;
  prev_sha256: string | null;
  reason?: string;
  content?: string;
}

export interface LogConfig {
  path: string;
  maxBytes: number;
  fullContent: boolean;
  redactKeys: string[];
}

export const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;

export function defaultLogPath(): string {
  const override = process.env.MCPFENCE_LOG_PATH;
  if (override !== undefined && override.length > 0) return override;
  return join(homedir(), ".local", "state", "mcpfence", "audit.jsonl");
}

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// Same secret shapes the policy checker rejects: the log must never hold one
// verbatim, because the record is meant to be shared with a reviewer.
const SECRET_RE = /(^|[^_A-Za-z0-9])(sk|ghp|gho|xox[bap]|AKIA)[_A-Za-z0-9-]{16,}/g;
const PEM_RE = /-----BEGIN [A-Z0-9 ]*-----/gi;

export function redact(text: string): string {
  return text
    .replace(SECRET_RE, (_match, prefix: string) => `${prefix}[REDACTED]`)
    .replace(PEM_RE, "[REDACTED]");
}

/**
 * The append-only JSONL record. One line per message that crosses the fence;
 * each line carries the SHA-256 of the previous line (`prev_sha256`), so a
 * removed or inserted row breaks the chain and `tail --verify` names it.
 */
export class AuditLog {
  private cfg: LogConfig;
  private lastHash: string | null = null;
  private opened = false;

  constructor(config: Partial<LogConfig> = {}) {
    this.cfg = {
      path: config.path ?? defaultLogPath(),
      maxBytes: config.maxBytes ?? DEFAULT_MAX_BYTES,
      fullContent: config.fullContent ?? false,
      redactKeys: config.redactKeys ?? [],
    };
  }

  get path(): string {
    return this.cfg.path;
  }

  append(fields: {
    server: string;
    tool: string | null;
    method: string | null;
    direction: Direction;
    verdict: Verdict;
    latencyMs: number;
    payload: string;
    reason?: string;
    raw?: string;
  }): void {
    this.ensureOpen();
    const row: LogRow = {
      ts: new Date().toISOString(),
      server: fields.server,
      tool: fields.tool === null ? null : redact(fields.tool),
      method: fields.method === null ? null : redact(fields.method),
      direction: fields.direction,
      verdict: fields.verdict,
      latency_ms: Math.round(Math.max(0, fields.latencyMs) * 1000) / 1000,
      fingerprint: sha256(fields.payload),
      prev_sha256: this.lastHash,
    };
    if (fields.reason !== undefined) row.reason = redact(fields.reason);
    if (this.cfg.fullContent && fields.raw !== undefined) {
      row.content = redact(this.scrubKeys(fields.raw));
    }
    this.writeRow(row);
  }

  // Arguments under a configured key are replaced before the line is written,
  // so full-content logging can never store one verbatim.
  private scrubKeys(raw: string): string {
    if (this.cfg.redactKeys.length === 0) return raw;
    try {
      const msg = JSON.parse(raw) as unknown;
      if (msg === null || typeof msg !== "object" || Array.isArray(msg)) return raw;
      const params = (msg as Record<string, unknown>).params;
      if (params === null || typeof params !== "object" || Array.isArray(params)) return raw;
      const args = (params as Record<string, unknown>).arguments;
      if (args === null || typeof args !== "object" || Array.isArray(args)) return raw;
      const a = args as Record<string, unknown>;
      for (const key of this.cfg.redactKeys) {
        if (key in a) a[key] = "[REDACTED]";
      }
      return JSON.stringify(msg);
    } catch {
      return raw; // not JSON; the secret regex still runs on the raw text
    }
  }

  private ensureOpen(): void {
    if (this.opened) return;
    mkdirSync(dirname(this.cfg.path), { recursive: true, mode: 0o700 });
    const existed = existsSync(this.cfg.path);
    const fd = openSync(this.cfg.path, "a", 0o600);
    closeSync(fd);
    if (existed) this.lastHash = this.lastRowHash();
    this.opened = true;
  }

  private lastRowHash(): string | null {
    try {
      const lines = readFileSync(this.cfg.path, "utf8")
        .split("\n")
        .filter((l) => l.trim().length > 0);
      const last = lines[lines.length - 1];
      return last === undefined ? null : sha256(last);
    } catch {
      return null;
    }
  }

  private writeRow(row: LogRow): void {
    const line = JSON.stringify(row);
    this.rotateIfNeeded(line.length + 1);
    const fd = openSync(this.cfg.path, "a", 0o600);
    try {
      writeSync(fd, line + "\n");
    } finally {
      closeSync(fd);
    }
    this.lastHash = sha256(line);
  }

  // Rotation never drops a line silently: the new file opens with a rotation
  // row that links back to the last hash of the file it replaced.
  private rotateIfNeeded(incomingBytes: number): void {
    let size = 0;
    try {
      size = statSync(this.cfg.path).size;
    } catch {
      return;
    }
    if (size === 0 || size + incomingBytes <= this.cfg.maxBytes) return;

    // A never-overwritten name: an earlier rotation file is never destroyed by
    // the next one, so no line leaves the record without a rotation row.
    let rotated = `${this.cfg.path}.${Date.now()}`;
    for (let n = 1; existsSync(rotated); n++) rotated = `${this.cfg.path}.${Date.now()}.${n}`;
    renameSync(this.cfg.path, rotated);

    const rotationRow: LogRow = {
      ts: new Date().toISOString(),
      server: "mcpfence",
      tool: null,
      method: null,
      direction: "internal",
      verdict: "rotation",
      latency_ms: 0,
      fingerprint: sha256("rotation"),
      prev_sha256: this.lastHash,
      reason: `rotated ${size} bytes to ${basename(rotated)}`,
    };
    const line = JSON.stringify(rotationRow);
    const fd = openSync(this.cfg.path, "a", 0o600);
    try {
      writeSync(fd, line + "\n");
    } finally {
      closeSync(fd);
    }
    this.lastHash = sha256(line);
  }
}

export interface VerifyResult {
  ok: boolean;
  rows: number;
  error?: string;
}

export function readLogLines(path: string): string[] {
  try {
    return readFileSync(path, "utf8").split("\n");
  } catch {
    return [];
  }
}

/**
 * Recomputes the hash chain. A first row that is not a rotation row and points
 * at a predecessor means rows were removed from the front; a row whose
 * `prev_sha256` does not match the line before it means a row was inserted or
 * removed mid-file.
 */
export function verifyLog(lines: string[]): VerifyResult {
  const clean = lines.filter((l) => l.trim().length > 0);
  for (let i = 0; i < clean.length; i++) {
    const line = clean[i]!;
    let row: LogRow;
    try {
      row = JSON.parse(line) as LogRow;
    } catch {
      return { ok: false, rows: clean.length, error: `row ${i + 1} is not JSON` };
    }
    if (i === 0) {
      if (row.prev_sha256 !== null && row.verdict !== "rotation") {
        return { ok: false, rows: clean.length, error: "first row points at a missing predecessor (truncated)" };
      }
      continue;
    }
    if (row.prev_sha256 !== sha256(clean[i - 1]!)) {
      return { ok: false, rows: clean.length, error: `row ${i + 1} does not link to row ${i} (inserted or removed)` };
    }
  }
  return { ok: true, rows: clean.length };
}
