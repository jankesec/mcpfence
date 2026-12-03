import type { Subprocess, FileSink } from "bun";
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

type Child = Subprocess & {
  stdin: FileSink;
  stdout: ReadableStream<Uint8Array>;
  stderr: ReadableStream<Uint8Array>;
};

export const root = join(import.meta.dir, "..");
export const fixtureCmd: string[] = ["bun", join(root, "fixtures", "everything-server.ts")];

export function cliCmd(): string[] {
  const bin = join(root, "dist", "mcpfence");
  if (existsSync(bin)) return [bin];
  return ["bun", join(root, "src", "cli.ts")];
}

export async function ensureBuilt(): Promise<void> {
  const bin = join(root, "dist", "mcpfence");
  if (existsSync(bin)) return;
  const proc = Bun.spawnSync(["bun", "run", "build"], { cwd: root, stdout: "pipe", stderr: "pipe" });
  if (proc.exitCode !== 0) throw new Error(`build failed:\n${proc.stderr.toString()}`);
  if (!existsSync(bin)) throw new Error("build did not produce dist/mcpfence");
}

export function pkgVersion(): string {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { version?: unknown };
  return typeof pkg.version === "string" ? pkg.version : "0.0.0";
}

export function expectedSha(): string {
  const proc = Bun.spawnSync(["git", "-C", root, "rev-parse", "--short", "HEAD"], { stdout: "pipe", stderr: "pipe" });
  if (proc.exitCode !== 0) return "unknown";
  return proc.stdout.toString().trim();
}

export function rpc(id: unknown, method: string, params?: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", id, method, params });
}

export function writePolicy(obj: unknown): string {
  return writePolicyRaw(JSON.stringify(obj));
}

export function writePolicyRaw(text: string): string {
  const dir = mkdtempSync(join(tmpdir(), "mcpfence-test-"));
  const path = join(dir, "policy.json");
  writeFileSync(path, text);
  return path;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function percentile(values: number[], q: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.max(0, Math.ceil(sorted.length * q) - 1);
  return sorted[idx] ?? 0;
}

type Waiter = { resolve: (line: string | null) => void };

export class Session {
  proc: Child;
  logPath: string;
  stdoutAll: string[] = [];
  stderrAll: string[] = [];
  private stdoutPending: string[] = [];
  private stderrPending: string[] = [];
  private stdoutWaiters: Waiter[] = [];
  private stderrWaiters: Waiter[] = [];
  private stdoutClosed = false;
  private stderrClosed = false;
  private decoder = new TextDecoder();

  constructor(proc: Child, logPath: string) {
    this.proc = proc;
    this.logPath = logPath;
    void this.forward(proc.stdout, "stdout");
    void this.forward(proc.stderr, "stderr");
  }

  private async forward(stream: ReadableStream<Uint8Array>, kind: "stdout" | "stderr"): Promise<void> {
    const reader = stream.getReader();
    let buf = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += this.decoder.decode(value, { stream: true });
        let idx: number;
        while ((idx = buf.indexOf("\n")) !== -1) {
          let line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          if (line.endsWith("\r")) line = line.slice(0, -1);
          this.push(kind, line);
        }
      }
    } catch {
      /* ignore */
    } finally {
      this.push(kind, null);
    }
  }

  private push(kind: "stdout" | "stderr", line: string | null): void {
    if (kind === "stdout") {
      if (line === null) {
        this.stdoutClosed = true;
        for (const w of this.stdoutWaiters.splice(0)) w.resolve(null);
        return;
      }
      this.stdoutAll.push(line);
      const w = this.stdoutWaiters.shift();
      if (w) w.resolve(line);
      else this.stdoutPending.push(line);
    } else {
      if (line === null) {
        this.stderrClosed = true;
        for (const w of this.stderrWaiters.splice(0)) w.resolve(null);
        return;
      }
      this.stderrAll.push(line);
      const w = this.stderrWaiters.shift();
      if (w) w.resolve(line);
      else this.stderrPending.push(line);
    }
  }

  writeLine(line: string): void {
    this.proc.stdin.write(line + "\n");
    this.proc.stdin.flush();
  }

  writeRaw(text: string): void {
    this.proc.stdin.write(text);
    this.proc.stdin.flush();
  }

  endStdin(): void {
    try {
      this.proc.stdin.end();
    } catch {
      /* ignore */
    }
  }

  readStdout(timeoutMs = 5000): Promise<string | null> {
    return this.read("stdout", timeoutMs);
  }

  readStderr(timeoutMs = 5000): Promise<string | null> {
    return this.read("stderr", timeoutMs);
  }

  private read(kind: "stdout" | "stderr", timeoutMs: number): Promise<string | null> {
    const pending = kind === "stdout" ? this.stdoutPending : this.stderrPending;
    const closed = kind === "stdout" ? this.stdoutClosed : this.stderrClosed;
    const waiters = kind === "stdout" ? this.stdoutWaiters : this.stderrWaiters;
    return new Promise<string | null>((resolve) => {
      if (pending.length > 0) {
        resolve(pending.shift()!);
        return;
      }
      if (closed) {
        resolve(null);
        return;
      }
      const w: Waiter = { resolve };
      waiters.push(w);
      setTimeout(() => {
        const i = waiters.indexOf(w);
        if (i !== -1) {
          waiters.splice(i, 1);
          resolve(null);
        }
      }, timeoutMs);
    });
  }

  async readJsonUntil(predicate: (obj: any) => boolean, timeoutMs = 5000): Promise<any | null> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const line = await this.readStdout(Math.max(1, deadline - Date.now()));
      if (line === null) return null;
      try {
        const obj = JSON.parse(line);
        if (predicate(obj)) return obj;
      } catch {
        /* not JSON; keep reading */
      }
    }
    return null;
  }

  async readStderrUntil(predicate: (line: string) => boolean, timeoutMs = 5000): Promise<string | null> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const line = await this.readStderr(Math.max(1, deadline - Date.now()));
      if (line === null) return null;
      if (predicate(line)) return line;
    }
    return null;
  }

  async close(): Promise<number> {
    try {
      this.proc.stdin.end();
    } catch {
      /* ignore */
    }
    await this.proc.exited;
    return this.proc.exitCode ?? 0;
  }
}

// Every spawned proxy writes to its own throwaway log unless a test names one,
// so a test run never touches the principal's real audit log — even when the
// shell that launched it has MCPFENCE_LOG_PATH exported.
export function spawnSession(cmd: string[], opts: { logPath?: string } = {}): Session {
  const logPath = opts.logPath ?? join(mkdtempSync(join(tmpdir(), "mcpfence-log-")), "audit.jsonl");
  const proc = Bun.spawn(cmd, {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
    cwd: root,
    env: { ...process.env, MCPFENCE_LOG_PATH: logPath },
  }) as Child;
  return new Session(proc, logPath);
}

export async function withSession(cmd: string[], body: (s: Session) => Promise<void>): Promise<void> {
  const s = spawnSession(cmd);
  try {
    await body(s);
  } finally {
    await s.close().catch(() => {});
  }
}

export async function init(s: Session, id: number | string = 1): Promise<any> {
  s.writeLine(rpc(id, "initialize", {}));
  const resp = await s.readJsonUntil((o) => o.id === id && o.result !== undefined);
  if (!resp) throw new Error("initialize: no response");
  s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }));
  return resp;
}
