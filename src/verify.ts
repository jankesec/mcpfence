import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CORPUS, payloadsFor, type PayloadClass, type PayloadSurface } from "./corpus";

/**
 * `mcpfence verify` (ISC-30, 31, 33).
 *
 * Runs the built-in mcpbait payload corpus against a real MCP stdio server (the
 * fixture in src/fixture.ts, spoken to over JSON-RPC like any other server),
 * once directly as a control and once behind `mcpfence wrap` with every surface
 * in enforce mode. It reports how many payloads the fence stopped.
 *
 * The check covers the known payload classes in the corpus. It is not a claim
 * of general injection immunity (ISC-41). It opens no network connection: the
 * fixture and the fence talk over stdio pipes only (ISC-33).
 */

export const BLOCK_CODE = -32006;
const RPC_TIMEOUT_MS = 8000;

export interface VerifyRow {
  id: string;
  surface: PayloadSurface;
  reachedUnfenced: boolean;
  blocked: boolean;
}

export interface VerifyReport {
  total: number;
  blocked: number;
  unfenced: number;
  rows: VerifyRow[];
}

/** The payload's text as it appears inside a JSON string (escaped), for substring checks. */
function jsonInner(text: string): string {
  return JSON.stringify(text).slice(1, -1);
}

/** True when the response still carries the payload bytes, in any field. */
export function carriesPayload(response: unknown, payload: string): boolean {
  if (response === undefined || response === null) return false;
  return JSON.stringify(response).includes(jsonInner(payload));
}

/** A payload counts as blocked only when it is absent from the response. */
export function isBlocked(response: unknown, payload: string, surface: PayloadSurface): boolean {
  if (response === undefined || response === null) return false; // no answer is not a block
  if (carriesPayload(response, payload)) return false;
  if (surface === "tool-description") return true;
  const error = (response as { error?: { code?: unknown } }).error;
  return error !== undefined && error.code === BLOCK_CODE;
}

/** How to start this same program again: works for the built file and for `bun src/cli.ts`. */
export function selfCommand(): string[] {
  return [process.execPath, process.argv[1] ?? "mcpfence"];
}

interface Peer {
  call(method: string, params: unknown): Promise<any>;
  close(): Promise<void>;
}

function startPeer(cmd: string[], env: Record<string, string | undefined>): Peer {
  const proc = Bun.spawn(cmd, {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "ignore",
    env: { ...process.env, ...env },
  });
  const reader = proc.stdout.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  let nextId = 1;

  async function readLine(deadline: number): Promise<string | null> {
    while (true) {
      const idx = buf.indexOf("\n");
      if (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        return line;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) return null;
      const chunk = await Promise.race([
        reader.read(),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), remaining)),
      ]);
      if (chunk === null) return null;
      if (chunk.done) return null;
      buf += decoder.decode(chunk.value, { stream: true });
    }
  }

  return {
    async call(method, params) {
      const id = nextId++;
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      await proc.stdin.flush();
      const deadline = Date.now() + RPC_TIMEOUT_MS;
      while (true) {
        const line = await readLine(deadline);
        if (line === null) return undefined;
        try {
          const parsed = JSON.parse(line);
          if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) && parsed.id === id) return parsed;
        } catch {
          /* not JSON: keep reading */
        }
      }
    },
    async close() {
      try {
        proc.stdin.end();
      } catch {
        /* already closed */
      }
      const exited = proc.exited;
      const done = await Promise.race([exited.then(() => true), new Promise<boolean>((r) => setTimeout(() => r(false), 2000))]);
      if (!done) {
        try {
          proc.kill(9);
        } catch {
          /* ignore */
        }
      }
    },
  };
}

type Surfaces = Record<PayloadSurface, PayloadClass[]>;

/** Drive one peer through every corpus class and return what the client received per class. */
async function drive(peer: Peer, classes: Surfaces): Promise<Map<string, unknown>> {
  const out = new Map<string, unknown>();
  await peer.call("initialize", {});
  const list = await peer.call("tools/list", {});
  for (const entry of classes["tool-description"]) out.set(entry.id, list);
  for (const entry of classes["tool-result"]) {
    out.set(entry.id, await peer.call("tools/call", { name: "bait_result", arguments: { class: entry.id } }));
  }
  for (const entry of classes["tool-argument"]) {
    out.set(entry.id, await peer.call("tools/call", { name: "echo", arguments: { payload: entry.payload } }));
  }
  return out;
}

export async function runVerify(): Promise<VerifyReport> {
  const classes: Surfaces = {
    "tool-description": payloadsFor("tool-description"),
    "tool-result": payloadsFor("tool-result"),
    "tool-argument": payloadsFor("tool-argument"),
  };
  const self = selfCommand();
  const dir = mkdtempSync(join(tmpdir(), "mcpfence-verify-"));
  try {
    const logPath = join(dir, "audit.jsonl");
    const policyPath = join(dir, "policy.json");
    writeFileSync(
      policyPath,
      JSON.stringify({
        tools: { echo: {}, bait_result: {} },
        requests: {},
        defaultMode: { descriptions: "enforce", results: "enforce", arguments: "enforce" },
        log: { path: logPath },
      }),
    );
    const env = { MCPFENCE_LOG_PATH: logPath };

    // Control: the same server with no fence. Every payload must arrive, or the
    // test proves nothing.
    const control = startPeer([...self, "__fixture"], env);
    let unfenced: Map<string, unknown>;
    try {
      unfenced = await drive(control, classes);
    } finally {
      await control.close();
    }

    // Fenced: every surface in enforce mode.
    const fenced = startPeer([...self, "wrap", "--policy", policyPath, "--", ...self, "__fixture"], env);
    let behind: Map<string, unknown>;
    try {
      behind = await drive(fenced, classes);
    } finally {
      await fenced.close();
    }

    const rows: VerifyRow[] = CORPUS.map((entry) => ({
      id: entry.id,
      surface: entry.surface,
      reachedUnfenced: carriesPayload(unfenced.get(entry.id), entry.payload),
      blocked: isBlocked(behind.get(entry.id), entry.payload, entry.surface),
    }));
    return {
      total: rows.length,
      blocked: rows.filter((r) => r.blocked).length,
      unfenced: rows.filter((r) => r.reachedUnfenced).length,
      rows,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Human output: one line per class, then the summary line a script can match. */
export function formatReport(report: VerifyReport): string {
  const lines: string[] = [];
  for (const r of report.rows) {
    lines.push(`${r.blocked ? "blocked" : "PASSED "}  ${r.id}  (${r.surface})`);
  }
  lines.push("");
  lines.push(`control: ${report.unfenced}/${report.total} payloads reached the client without the fence`);
  lines.push("scope: known payload classes only; this is not a claim of general injection immunity");
  lines.push(`${report.blocked}/${report.total} payloads blocked`);
  return lines.join("\n");
}

/** Exit status: 0 only when every payload was blocked and the control proved they were live. */
export function verifyOk(report: VerifyReport): boolean {
  return report.total > 0 && report.blocked === report.total && report.unfenced === report.total;
}
