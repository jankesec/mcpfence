import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { cliCmd, fixtureCmd, init, rpc, spawnSession, writePolicy } from "./helpers";
import { sha256 } from "../src/audit";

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
    // Two writers, one shared file: the writers serialize, so the chain holds.
    expect(tail(["--verify", "--log", logPath]).exitCode).toBe(0);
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
    const rotated = readdirSync(dir).filter((f) => f.startsWith("audit.jsonl.") && !f.endsWith(".anchor"));
    expect(rotated.length).toBeGreaterThanOrEqual(1);

    const all = [...rotated.map((f) => readRows(join(dir, f))), readRows(s.logPath)].flat();
    expect(all.filter((r) => r.method === "tools/call").length).toBe(12);
    expect(all.filter((r) => r.verdict === "rotation").length).toBeGreaterThanOrEqual(1);
    expect(readRows(s.logPath)[0].verdict).toBe("rotation");
    // The row that triggered a rotation chains onto the rotation row, and
    // every archived file stays verifiable through its own anchor.
    expect(tail(["--verify", "--log", s.logPath]).exitCode).toBe(0);
    for (const f of rotated) {
      expect(tail(["--verify", "--log", join(dir, f)]).exitCode).toBe(0);
    }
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

  test("redaction: a PEM block is removed whole, not just its header (ISC-43)", async () => {
    const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretbody1234\n-----END RSA PRIVATE KEY-----";
    const policy = writePolicy({ tools: { echo: {} }, requests: {}, log: { fullContent: true } });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      s.writeLine(rpc(550, "tools/call", { name: "echo", arguments: { text: pem } }));
      await s.readJsonUntil((o) => o.id === 550);
    } finally {
      await s.close();
    }
    const text = readFileSync(s.logPath, "utf8");
    expect(text).not.toContain("secretbody1234");
    expect(text).toContain("[REDACTED]");
  });

  test("long row: a row past the read window still chains (ISC-44)", async () => {
    const policy = writePolicy({ tools: { counter: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      // A ~40KB blocked row: the tool name is embedded in both `tool` and
      // `reason`, far past the 8KB read window.
      s.writeLine(rpc(800, "tools/call", { name: "Z".repeat(20000), arguments: {} }));
      await s.readJsonUntil((o) => o.id === 800);
      s.writeLine(rpc(801, "tools/call", { name: "counter", arguments: {} }));
      await s.readJsonUntil((o) => o.id === 801);
    } finally {
      await s.close();
    }
    expect(readRows(s.logPath).length).toBe(2);
    expect(tail(["--verify", "--log", s.logPath]).exitCode).toBe(0);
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
    const intact = lines.join("\n") + "\n";

    expect(tail(["--verify", "--log", path]).exitCode).toBe(0);

    // Remove a middle row.
    writeFileSync(path, [lines[0], ...lines.slice(2)].join("\n") + "\n");
    expect(tail(["--verify", "--log", path]).exitCode).toBe(1);

    // Insert a row in the middle.
    writeFileSync(path, [lines[0], lines[1], lines[1], ...lines.slice(2)].join("\n") + "\n");
    expect(tail(["--verify", "--log", path]).exitCode).toBe(1);

    // Remove the last row: the anchor's count no longer matches.
    writeFileSync(path, lines.slice(0, -1).join("\n") + "\n");
    expect(tail(["--verify", "--log", path]).exitCode).toBe(1);

    // Append a forged row that chains onto the real last row: the anchor's
    // count still gives it away.
    const forged = JSON.stringify({
      ts: new Date().toISOString(),
      server: "forged",
      tool: "echo",
      method: "tools/call",
      direction: "client->server",
      verdict: "allowed",
      latency_ms: 0,
      fingerprint: sha256("forged"),
      prev_sha256: sha256(lines[lines.length - 1]!),
    });
    writeFileSync(path, intact + forged + "\n");
    expect(tail(["--verify", "--log", path]).exitCode).toBe(1);
  });

  test("env overrides a policy log path (ISC-25)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcpfence-env-"));
    const envPath = join(dir, "env.jsonl");
    const policyPath = join(dir, "policy.jsonl");
    const policy = writePolicy({ tools: { echo: {} }, requests: {}, log: { path: policyPath } });
    const s = spawnSession(wrap(policy), { logPath: envPath });
    try {
      await init(s);
      s.writeLine(rpc(750, "tools/call", { name: "echo", arguments: { text: "env" } }));
      await s.readJsonUntil((o) => o.id === 750);
    } finally {
      await s.close();
    }
    expect(readRows(envPath).length).toBe(1);
    expect(existsSync(policyPath)).toBe(false);
  });

  test("crash-left lock: the next append recovers instead of dropping the row (ISC-25)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const dir = mkdtempSync(join(tmpdir(), "mcpfence-lock-"));
    const logPath = join(dir, "audit.jsonl");
    writeFileSync(`${logPath}.lock`, ""); // a crashed writer's leftover
    const s = spawnSession(wrap(policy), { logPath });
    try {
      await init(s);
      s.writeLine(rpc(760, "tools/call", { name: "echo", arguments: { text: "x" } }));
      const resp = await s.readJsonUntil((o) => o.id === 760);
      expect(resp.result).toBeDefined();
    } finally {
      await s.close();
    }
    expect(readRows(logPath).length).toBe(1);
  });

  test("verify works in a read-only directory (ISC-44)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession(wrap(policy));
    try {
      await init(s);
      s.writeLine(rpc(770, "tools/call", { name: "echo", arguments: { text: "ro" } }));
      await s.readJsonUntil((o) => o.id === 770);
    } finally {
      await s.close();
    }
    const dir = dirname(s.logPath);
    chmodSync(dir, 0o500);
    try {
      expect(tail(["--verify", "--log", s.logPath]).exitCode).toBe(0);
    } finally {
      chmodSync(dir, 0o700);
    }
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
