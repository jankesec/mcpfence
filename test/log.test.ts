import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cliCmd, fixtureCmd, init, rpc, spawnSession, writePolicy } from "./helpers";

function wrap(policyPath?: string): string[] {
  return policyPath === undefined
    ? [...cliCmd(), "wrap", "--", ...fixtureCmd]
    : [...cliCmd(), "wrap", "--policy", policyPath, "--", ...fixtureCmd];
}

function readRows(path: string): any[] {
  let text = "";
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return [];
  }
  return text
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l));
}

function tail(args: string[]) {
  return Bun.spawnSync([...cliCmd(), "tail", ...args], { stdout: "pipe", stderr: "pipe" });
}

describe("audit log", () => {
  test("row per call: exactly one JSONL line with the seven required fields (ISC-25)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      s.writeLine(rpc(5, "tools/call", { name: "echo", arguments: { text: "hi" } }));
      const resp = await s.readJsonUntil((o) => o.id === 5);
      expect(resp.result.content[0].text).toBe("hi");
    } finally {
      await s.close();
    }
    const calls = readRows(s.logPath).filter((r) => r.method === "tools/call");
    expect(calls.length).toBe(1);
    for (const field of ["ts", "server", "tool", "direction", "verdict", "latency_ms", "fingerprint"]) {
      expect(calls[0][field]).toBeDefined();
    }
    expect(calls[0].verdict).toBe("allowed");
    expect(calls[0].tool).toBe("echo");
    expect(calls[0].direction).toBe("client->server");
  });

  test("blocked row: blocked call names its reason and nothing crosses (ISC-26)", async () => {
    const policy = writePolicy({ tools: { counter: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      s.writeLine(rpc(7, "tools/call", { name: "echo", arguments: { text: "nope" } }));
      const blocked = await s.readJsonUntil((o) => o.id === 7);
      expect(blocked.error).toBeDefined();

      s.writeLine(rpc(8, "tools/call", { name: "counter", arguments: {} }));
      const counter = await s.readJsonUntil((o) => o.id === 8);
      expect(Number(counter.result.content[0].text)).toBe(1);
    } finally {
      await s.close();
    }
    const blocked = readRows(s.logPath).filter((r) => r.verdict === "blocked");
    expect(blocked.length).toBe(1);
    expect(blocked[0].tool).toBe("echo");
    expect(String(blocked[0].reason)).toContain("not allowed");
  });

  test("append only: concurrent writers never tear a line (ISC-27)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const logPath = join(mkdtempSync(join(tmpdir(), "mcpfence-shared-")), "audit.jsonl");
    const a = spawnSession(wrap(policy), { logPath });
    const b = spawnSession(wrap(policy), { logPath });
    try {
      await Promise.all([init(a), init(b)]);
      for (let i = 0; i < 10; i++) {
        a.writeLine(rpc(100 + i, "tools/call", { name: "echo", arguments: { text: `a${i}` } }));
        b.writeLine(rpc(200 + i, "tools/call", { name: "echo", arguments: { text: `b${i}` } }));
      }
      await a.readJsonUntil((o) => o.id === 109);
      await b.readJsonUntil((o) => o.id === 209);
    } finally {
      await a.close();
      await b.close();
    }
    // readRows throws on any torn line.
    const rows = readRows(logPath);
    expect(rows.length).toBe(20);
  });

  test("rotation: rotation row, no silent drop (ISC-28)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {}, log: { maxBytes: 900 } });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      for (let i = 0; i < 12; i++) {
        s.writeLine(rpc(300 + i, "tools/call", { name: "echo", arguments: { text: `x${i}` } }));
      }
      await s.readJsonUntil((o) => o.id === 311);
    } finally {
      await s.close();
    }

    const dir = join(s.logPath, "..");
    const rotated = readdirSync(dir).filter((f) => f.startsWith("audit.jsonl."));
    expect(rotated.length).toBeGreaterThanOrEqual(1);

    const all = [...rotated.map((f) => readRows(join(dir, f))), readRows(s.logPath)].flat();
    expect(all.filter((r) => r.method === "tools/call").length).toBe(12);
    expect(all.filter((r) => r.verdict === "rotation").length).toBeGreaterThanOrEqual(1);
    expect(readRows(s.logPath)[0].verdict).toBe("rotation");
  });

  test("tail: prints the last N rows as JSON and exits 0 (ISC-29)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      for (let i = 0; i < 3; i++) {
        s.writeLine(rpc(400 + i, "tools/call", { name: "echo", arguments: { text: `t${i}` } }));
      }
      await s.readJsonUntil((o) => o.id === 402);
    } finally {
      await s.close();
    }

    const proc = tail(["-n", "2", "--log", s.logPath]);
    expect(proc.exitCode).toBe(0);
    const out = proc.stdout.toString().trim().split("\n");
    expect(out.length).toBe(2);
    for (const line of out) expect(() => JSON.parse(line)).not.toThrow();
  });

  test("redaction: a secret-shaped value is never logged verbatim (ISC-43)", async () => {
    const secret = "sk-" + "abcdefghijklmnopqrstuvwx".repeat(1) + "123456";
    const policy = writePolicy({
      tools: { echo: {} },
      requests: {},
      log: { fullContent: true, redactKeys: ["text"] },
    });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      s.writeLine(rpc(500, "tools/call", { name: "echo", arguments: { text: secret, keep: "visible" } }));
      await s.readJsonUntil((o) => o.id === 500);
    } finally {
      await s.close();
    }
    const text = readFileSync(s.logPath, "utf8");
    expect(text).not.toContain("abcdefghijklmnopqrstuvwx");
    const row = readRows(s.logPath)[0];
    expect(String(row.content)).toContain("[REDACTED]");
    expect(String(row.content)).toContain("visible");
  });

  test("hash chain: tail --verify detects a removed or inserted row (ISC-44)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      for (let i = 0; i < 3; i++) {
        s.writeLine(rpc(600 + i, "tools/call", { name: "echo", arguments: { text: `h${i}` } }));
      }
      await s.readJsonUntil((o) => o.id === 602);
    } finally {
      await s.close();
    }
    const path = s.logPath;
    const lines = readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0);

    expect(tail(["--verify", "--log", path]).exitCode).toBe(0);

    // Remove a middle row.
    writeFileSync(path, [lines[0], ...lines.slice(2)].join("\n") + "\n");
    expect(tail(["--verify", "--log", path]).exitCode).toBe(1);

    // Insert a row in the middle.
    writeFileSync(path, [lines[0], lines[1], lines[1], ...lines.slice(2)].join("\n") + "\n");
    expect(tail(["--verify", "--log", path]).exitCode).toBe(1);
  });

  test("log file mode is 0600 (ISC-45)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      s.writeLine(rpc(700, "tools/call", { name: "echo", arguments: { text: "mode" } }));
      await s.readJsonUntil((o) => o.id === 700);
    } finally {
      await s.close();
    }
    expect(existsSync(s.logPath)).toBe(true);
    expect(statSync(s.logPath).mode & 0o777).toBe(0o600);
  });
});
