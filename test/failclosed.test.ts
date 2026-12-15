// Fail-closed behaviour: ISC-46 (an internal failure never passes content
// through) and ISC-50 (an internal failure writes a failure-class row first).

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { init, root, rpc, spawnSession, writePolicy, type Session } from "./helpers";

/** With the scanner faulted every response is withheld, initialize included: just wait for the answer. */
async function initAnyAnswer(s: Session): Promise<any> {
  s.writeLine(rpc(1, "initialize", {}));
  return s.readJsonUntil((o) => o.id === 1);
}
import { payloadsFor } from "./corpus";

const SRC_CLI = ["bun", join(root, "src", "cli.ts")];
const FIXTURE = ["bun", join(root, "test", "fixtures", "mcpbait-server.ts")];
const TOOLS = { echo: {}, bait_result: {} };

function readLog(path: string): any[] {
  try {
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l));
  } catch {
    return [];
  }
}

/** Spawn a wrapped session with extra environment, restoring the process env after. */
function spawnWith(env: Record<string, string>, policy: unknown): Session {
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
  try {
    return spawnSession([...SRC_CLI, "wrap", "--policy", writePolicy(policy), "--", ...FIXTURE]);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

describe("fail closed", () => {
  test("an unreadable policy refuses to start and the log says why (ISC-46, 50)", async () => {
    const s = spawnSession([...SRC_CLI, "wrap", "--policy", "/nonexistent/policy.json", "--", ...FIXTURE]);
    const code = await s.close().catch(() => -1);
    expect(code).not.toBe(0);
    // The server never started: nothing was ever written to stdout.
    expect(s.stdoutAll.join("")).toBe("");
    const row = readLog(s.logPath).find((r) => r.failure_class !== undefined);
    expect(row, "failure row").toBeDefined();
    expect(row.failure_class).toBe("unreadable policy");
    expect(row.direction).toBe("internal");
    expect(row.verdict).toBe("blocked");
  });

  test("a scanner exception on a call refuses it, forwards nothing, and writes a failure row (ISC-46, 50)", async () => {
    const entry = payloadsFor("tool-argument")[0]!;
    const s = spawnWith({ MCPFENCE_FAULT_INJECT: "scanner" }, { tools: TOOLS, requests: {} });
    let response: any;
    try {
      const first = await initAnyAnswer(s);
      expect(first.error.code).toBe(-32007); // even initialize is withheld
      s.writeLine(rpc(4, "tools/call", { name: "echo", arguments: { payload: entry.payload } }));
      response = await s.readJsonUntil((o) => o.id === 4);
    } finally {
      await s.close().catch(() => {});
    }
    expect(response.error.code).toBe(-32007);
    expect(response.result).toBeUndefined();
    expect(JSON.stringify(response).includes(entry.payload)).toBe(false);
    const row = readLog(s.logPath).find((r) => r.failure_class === "scanner-exception");
    expect(row, "failure row").toBeDefined();
    expect(row.verdict).toBe("blocked");
  });

  test("a scanner exception on a server response withholds it (ISC-46, 50)", async () => {
    const s = spawnWith({ MCPFENCE_FAULT_INJECT: "scanner" }, { tools: TOOLS, requests: {} });
    let response: any;
    try {
      await initAnyAnswer(s);
      s.writeLine(rpc(2, "tools/list", {}));
      response = await s.readJsonUntil((o) => o.id === 2);
    } finally {
      await s.close().catch(() => {});
    }
    expect(response.error.code).toBe(-32007);
    for (const entry of payloadsFor("tool-description")) {
      expect(JSON.stringify(response).includes(entry.payload), entry.id).toBe(false);
    }
    const row = readLog(s.logPath).find((r) => r.failure_class === "scanner-exception" && r.direction === "server->client");
    expect(row, "failure row").toBeDefined();
  });

  test("a result above the size cap is replaced by a structured error (ISC-46, 50)", async () => {
    const s = spawnWith({ MCPFENCE_MAX_MESSAGE_BYTES: "400" }, { tools: TOOLS, requests: {} });
    let response: any;
    try {
      await init(s); // the initialize reply is under the cap and passes
      s.writeLine(rpc(2, "tools/list", {}));
      response = await s.readJsonUntil((o) => o.id === 2);
    } finally {
      await s.close().catch(() => {});
    }
    expect(response.error.code).toBe(-32007);
    expect(response.error.message).toContain("result-too-large");
    expect(response.result).toBeUndefined();
    const row = readLog(s.logPath).find((r) => r.failure_class === "result-too-large");
    expect(row, "failure row").toBeDefined();
    expect(row.direction).toBe("server->client");
  });

  test("failure rows keep the log's hash chain intact", async () => {
    const s = spawnWith({ MCPFENCE_FAULT_INJECT: "scanner" }, { tools: TOOLS, requests: {} });
    try {
      await initAnyAnswer(s);
      s.writeLine(rpc(2, "tools/list", {}));
      await s.readJsonUntil((o) => o.id === 2);
    } finally {
      await s.close().catch(() => {});
    }
    const proc = Bun.spawn([...SRC_CLI, "tail", "--verify", "--log", s.logPath], { cwd: root, stdout: "pipe", stderr: "pipe" });
    const out = JSON.parse(await new Response(proc.stdout).text());
    expect(await proc.exited).toBe(0);
    expect(out.ok).toBe(true);
  });
});
