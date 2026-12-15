import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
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
  /** Injection-scan matches (ISC-23): signature id, direction, SHA-256 of the matched bytes. */
  matches?: { signature_id: string; direction: Direction; sha256: string }[];
  /** Set when an internal failure made the fence fail closed (ISC-50): the class of the failure. */
  failure_class?: string;
}

export interface LogConfig {
  path: string;
  maxBytes: number;
  fullContent: boolean;
  redactKeys: string[];
}

export const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
// A live writer holds the lock for microseconds, so a lock older than a second
// is a crash leftover. The wait budget must exceed the stale window or the
// first append after a crash cannot recover it in time.
const STALE_LOCK_MS = 1000;
const LOCK_TIMEOUT_MS = STALE_LOCK_MS + 1000;

export function defaultLogPath(): string {
  const override = process.env.MCPFENCE_LOG_PATH;
  if (override !== undefined && override.length > 0) return override;
  return join(homedir(), ".local", "state", "mcpfence", "audit.jsonl");
}

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// Same secret shapes the policy checker rejects: the log must never hold one
// verbatim, because the record is meant to be shared with a reviewer. A PEM
// block is redacted whole — its body is the secret, not its header — and an
// unterminated header redacts the rest of the line so a missing END cannot
// leak the key material.
const SECRET_RE = /(^|[^_A-Za-z0-9])(sk|ghp|gho|xox[bap]|AKIA|ASIA)[_A-Za-z0-9-]{16,}/g;
const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*-----[\s\S]*?-----END [A-Z0-9 ]*-----/gi;
const PEM_OPEN_RE = /-----BEGIN [A-Z0-9 ]*-----[\s\S]*/gi;

export function redact(text: string): string {
  return text
    .replace(PEM_BLOCK_RE, "[REDACTED]")
    .replace(PEM_OPEN_RE, "[REDACTED]")
    .replace(SECRET_RE, (_match, prefix: string) => `${prefix}[REDACTED]`);
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function acquireLockFile(lockPath: string): () => void {
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  while (true) {
    try {
      const fd = openSync(lockPath, "wx", 0o600);
      closeSync(fd);
      return () => {
        try {
          unlinkSync(lockPath);
        } catch {
          /* already gone */
        }
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > STALE_LOCK_MS) {
          unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue; // the holder released between the open and the stat
      }
      if (Date.now() > deadline) throw new Error(`audit log lock timeout: ${lockPath}`);
      sleepSync(5);
    }
  }
}

function withLogLock<T>(logPath: string, fn: () => T): T {
  mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 });
  const release = acquireLockFile(`${logPath}.lock`);
  try {
    return fn();
  } finally {
    release();
  }
}

/**
 * The append-only JSONL record. One line per message that crosses the fence;
 * each line carries the SHA-256 of the previous line (`prev_sha256`), so a
 * removed or inserted row breaks the chain. A sidecar `<log>.anchor` holds the
 * row count and the hash of the last line, so deleting the tail or appending a
 * forged row is caught too.
 *
 * Writers serialize through an exclusive lock file and re-read the last line
 * under it, so two proxy processes sharing one log produce one unbroken chain.
 */
export class AuditLog {
  private cfg: LogConfig;

  constructor(config: Partial<LogConfig> = {}) {
    // Precedence is env > policy > default, exactly as the ISA decision says:
    // the environment is the operator's final word on where the record lands.
    const envPath = process.env.MCPFENCE_LOG_PATH;
    const envMax = Number(process.env.MCPFENCE_LOG_MAX_BYTES);
    this.cfg = {
      path: envPath !== undefined && envPath.length > 0 ? envPath : (config.path ?? defaultLogPath()),
      maxBytes:
        Number.isFinite(envMax) && envMax > 0 ? envMax : (config.maxBytes ?? DEFAULT_MAX_BYTES),
      fullContent: config.fullContent ?? false,
      redactKeys: config.redactKeys ?? [],
    };
  }

  get path(): string {
    return this.cfg.path;
  }

  get anchorPath(): string {
    return `${this.cfg.path}.anchor`;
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
    matches?: { signatureId: string; sha256: string }[];
    failureClass?: string;
  }): void {
    withLogLock(this.cfg.path, () => {
      this.rotateIfNeeded();
      const row: LogRow = {
        ts: new Date().toISOString(),
        server: fields.server,
        tool: fields.tool === null ? null : redact(fields.tool),
        method: fields.method === null ? null : redact(fields.method),
        direction: fields.direction,
        verdict: fields.verdict,
        latency_ms: Math.round(Math.max(0, fields.latencyMs) * 1000) / 1000,
        fingerprint: sha256(fields.payload),
        prev_sha256: this.readLastLineHash(),
      };
      if (fields.reason !== undefined) row.reason = redact(fields.reason);
      if (fields.failureClass !== undefined) row.failure_class = fields.failureClass;
      if (fields.matches !== undefined && fields.matches.length > 0) {
        row.matches = fields.matches.map((m) => ({
          signature_id: m.signatureId,
          direction: fields.direction,
          sha256: m.sha256,
        }));
      }
      if (this.cfg.fullContent && fields.raw !== undefined) {
        row.content = redact(this.scrubKeys(fields.raw));
      }
      this.writeRow(row);
    });
  }

  // Every string in the message is redacted after parsing, and a configured
  // argument key is replaced outright, so full-content logging can never
  // store a secret verbatim even when it is nested.
  private scrubKeys(raw: string): string {
    try {
      return JSON.stringify(this.redactDeep(JSON.parse(raw) as unknown));
    } catch {
      return raw; // not JSON; the secret regex still runs on the raw text
    }
  }

  private redactDeep(v: unknown): unknown {
    if (typeof v === "string") return redact(v);
    if (Array.isArray(v)) return v.map((e) => this.redactDeep(e));
    if (v !== null && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, e] of Object.entries(v as Record<string, unknown>)) {
        out[redact(k)] = this.cfg.redactKeys.includes(k) ? "[REDACTED]" : this.redactDeep(e);
      }
      return out;
    }
    return v;
  }

  private writeRow(row: LogRow): void {
    const line = JSON.stringify(row);
    const fd = openSync(this.cfg.path, "a", 0o600);
    try {
      writeSync(fd, line + "\n");
    } finally {
      closeSync(fd);
    }
    this.writeAnchor("append", sha256(line));
  }

  // Rotation never drops a line silently: the new file opens with a rotation
  // row that links back to the last hash of the file it replaced. The rotation
  // file gets a timestamped, never-overwritten name.
  private rotateIfNeeded(): void {
    let size = 0;
    try {
      size = statSync(this.cfg.path).size;
    } catch {
      return;
    }
    if (size === 0 || size < this.cfg.maxBytes) return;

    let rotated = `${this.cfg.path}.${Date.now()}`;
    for (let n = 1; existsSync(rotated); n++) rotated = `${this.cfg.path}.${Date.now()}.${n}`;
    const previousHash = this.readLastLineHash();
    const previousAnchor = this.readAnchorFile();
    renameSync(this.cfg.path, rotated);
    // The archived file carries its own anchor so a reviewer can verify it
    // after it has left the live path.
    if (previousAnchor !== null) {
      writeFileSync(`${rotated}.anchor`, JSON.stringify(previousAnchor), { mode: 0o600 });
    }

    const rotationRow: LogRow = {
      ts: new Date().toISOString(),
      server: "mcpfence",
      tool: null,
      method: null,
      direction: "internal",
      verdict: "rotation",
      latency_ms: 0,
      fingerprint: sha256("rotation"),
      prev_sha256: previousHash,
      reason: `rotated ${size} bytes to ${basename(rotated)}`,
    };
    const line = JSON.stringify(rotationRow);
    const fd = openSync(this.cfg.path, "a", 0o600);
    try {
      writeSync(fd, line + "\n");
    } finally {
      closeSync(fd);
    }
    // The anchor starts a fresh count for the new file.
    this.writeAnchor("reset", sha256(line));
  }

  private readAnchorFile(): Anchor | null {
    try {
      return JSON.parse(readFileSync(this.anchorPath, "utf8")) as Anchor;
    } catch {
      return null;
    }
  }

  private writeAnchor(mode: "append" | "reset", lastSha: string): void {
    let rows = 0;
    if (mode === "append") {
      rows = this.readAnchorFile()?.rows ?? 0;
    }
    writeFileSync(this.anchorPath, JSON.stringify({ rows: mode === "append" ? rows + 1 : 1, last_sha256: lastSha }), {
      mode: 0o600,
    });
  }

  // The last complete line's hash, read under the writer lock so a concurrent
  // writer's row is always seen.
  private readLastLineHash(): string | null {
    let size = 0;
    try {
      size = statSync(this.cfg.path).size;
    } catch {
      return null;
    }
    if (size === 0) return null;

    const fd = openSync(this.cfg.path, "r");
    try {
      let chunk = 8192;
      while (true) {
        const len = Math.min(chunk, size);
        const buf = Buffer.alloc(len);
        readSync(fd, buf, 0, len, size - len);
        const text = buf.toString("utf8");
        // The tail chunk is only trustworthy once it holds the newline that
        // ends the previous row: two newlines means the final row is whole,
        // even when that row is far larger than the first window.
        const newlines = (text.match(/\n/g) ?? []).length;
        if (len === size || newlines >= 2) {
          const lines = text.split("\n").filter((l) => l.trim().length > 0);
          const last = lines[lines.length - 1];
          return last === undefined ? null : sha256(last);
        }
        chunk *= 4;
      }
    } finally {
      closeSync(fd);
    }
  }
}

export interface Anchor {
  rows?: number;
  last_sha256?: string;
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

export function readAnchor(path: string): Anchor | null {
  try {
    return JSON.parse(readFileSync(`${path}.anchor`, "utf8")) as Anchor;
  } catch {
    return null;
  }
}

/**
 * Verify a log file under the writer lock, so a live session appending between
 * the line read and the anchor read cannot produce a false alarm.
 */
export function verifyLogFile(path: string): VerifyResult {
  if (!existsSync(path)) return { ok: false, rows: 0, error: "log not found" };
  const read = (): VerifyResult =>
    verifyLog(
      readLogLines(path).filter((l) => l.trim().length > 0),
      readAnchor(path),
    );
  // Only a permission error means "this location cannot hold a lock" — the
  // read-only archive case. A timeout or a full disk keeps a live writer
  // possible, so it surfaces to the caller instead of a silent lock-free read.
  try {
    return withLogLock(path, read);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EACCES" || code === "EROFS" || code === "EPERM") return read();
    throw err;
  }
}

/**
 * Recomputes the hash chain and checks the tail against the anchor. A first
 * row that is not a rotation row and points at a predecessor means rows were
 * removed from the front; a row whose `prev_sha256` does not match the line
 * before it means a row was inserted or removed mid-file; a row count or last
 * hash that differs from the anchor means the tail was truncated or extended.
 */
export function verifyLog(lines: string[], anchor: Anchor | null): VerifyResult {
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

  if (anchor === null) {
    return { ok: false, rows: clean.length, error: "anchor missing; the tail cannot be proven" };
  }
  if (anchor.rows !== clean.length) {
    return { ok: false, rows: clean.length, error: `row count ${clean.length} differs from the anchor's ${anchor.rows} (tail removed or appended)` };
  }
  const last = clean[clean.length - 1];
  if (last === undefined || sha256(last) !== anchor.last_sha256) {
    return { ok: false, rows: clean.length, error: "last row does not match the anchor (tail removed or appended)" };
  }
  return { ok: true, rows: clean.length };
}
