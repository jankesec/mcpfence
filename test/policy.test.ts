import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  cliCmd,
  fixtureCmd,
  withSession,
  init,
  rpc,
  spawnSession,
  sleep,
  writePolicy,
  writePolicyRaw,
  type Session,
} from "./helpers";

function logRows(path: string): any[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l));
}

function check(policyPath: string) {
  return Bun.spawnSync([...cliCmd(), "check", "--policy", policyPath], { stdout: "pipe", stderr: "pipe" });
}

async function counterValue(s: Session, id: number): Promise<number> {
  s.writeLine(rpc(id, "tools/call", { name: "counter", arguments: {} }));
  const resp = await s.readJsonUntil((o) => o.id === id);
  return Number(resp.result.content[0].text);
}

// Reference decision: a declared urlArgs value is always a URL. `new URL(v)`
// that throws means "refuse"; a URL that parses must resolve to an allowlisted
// host. This is an independent expression of the fence's contract, not a copy
// of its implementation.
function referenceRefuses(value: string, allowlist: string[]): boolean {
  let host: string;
  try {
    host = new URL(value).hostname;
  } catch {
    return true; // unparseable URL under a urlArgs key -> fail closed
  }
  return !allowlist.includes(host);
}

describe("policy", () => {
  test("no policy: refuses every tools/call (ISC-13)", async () => {
    await withSession([...cliCmd(), "wrap", "--", ...fixtureCmd], async (s) => {
      const initResp = await init(s);
      expect(initResp.result.capabilities).toBeDefined();
      s.writeLine(rpc(2, "tools/call", { name: "echo", arguments: { text: "hi" } }));
      const resp = await s.readJsonUntil((o) => o.id === 2);
      expect(resp.error).toBeDefined();
      expect(resp.error.message).toContain("policy");
      s.writeLine(rpc(3, "tools/call", { name: "counter", arguments: {} }));
      const c = await s.readJsonUntil((o) => o.id === 3);
      expect(c.error).toBeDefined();
    });
  });

  test("undeclared tool: refused before server, count unchanged (ISC-14)", async () => {
    const policy = writePolicy({ tools: { echo: {}, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(10, "tools/call", { name: "echo", arguments: { text: "hello" } }));
      expect((await s.readJsonUntil((o) => o.id === 10)).result.content[0].text).toBe("hello");

      s.writeLine(rpc(11, "tools/call", { name: "fetch_url", arguments: { url: "https://api.example.com" } }));
      const blocked = await s.readJsonUntil((o) => o.id === 11);
      expect(blocked.error).toBeDefined();
      expect(blocked.error.message).toContain("fetch_url");

      // counter proves fetch_url never reached the server: echo + counter = 2.
      s.writeLine(rpc(12, "tools/call", { name: "counter", arguments: {} }));
      const counter = await s.readJsonUntil((o) => o.id === 12);
      expect(Number(counter.result.content[0].text)).toBe(2);
    });
  });

  test("declared tool: forwarded (ISC-15)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(20, "tools/call", { name: "echo", arguments: { text: "abc" } }));
      const resp = await s.readJsonUntil((o) => o.id === 20);
      expect(resp.result.content[0].text).toBe("abc");
    });
  });

  test("host filter: off-list host refused, server count unchanged (ISC-16)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { urlArgs: ["url"], hosts: ["*.example.com"] }, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      expect(await counterValue(s, 1)).toBe(1);

      s.writeLine(rpc(2, "tools/call", { name: "fetch_url", arguments: { url: "https://a.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 2)).result.content[0].text).toBe("https://a.example.com/x");

      s.writeLine(rpc(3, "tools/call", { name: "fetch_url", arguments: { url: "https://evil.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 3)).error).toBeDefined();
      s.writeLine(rpc(4, "tools/call", { name: "fetch_url", arguments: { url: "https://example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 4)).error).toBeDefined();
      s.writeLine(rpc(5, "tools/call", { name: "fetch_url", arguments: { url: "https://a.b.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 5)).error).toBeDefined();

      expect(await counterValue(s, 6)).toBe(3);
    });
  });

  test("host filter: exact host matches exactly (ISC-16)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { urlArgs: ["url"], hosts: ["api.example.com"] } }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(40, "tools/call", { name: "fetch_url", arguments: { url: "https://api.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 40)).result).toBeDefined();
      s.writeLine(rpc(41, "tools/call", { name: "fetch_url", arguments: { url: "https://sub.api.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 41)).error).toBeDefined();
    });
  });

  test("validation: invalid policy exits non-zero (ISC-17)", () => {
    const badJson = writePolicyRaw("{ not valid json");
    expect(check(badJson).exitCode).not.toBe(0);

    const badType = writePolicyRaw(JSON.stringify({ tools: { echo: { hosts: "nope" } } }));
    expect(check(badType).exitCode).not.toBe(0);
  });

  test("defect classes: check report names each class (ISC-37)", () => {
    const raw =
      '{ "tools": { "echo": { "hosts": ["api.example.com"] }, "echo": { "hosts": ["x.com"] }, "fetch_url": { "hosts": "bad" } }, "requests": { "sampling": false }, "bogusTop": 1 }';
    const p = check(writePolicyRaw(raw));
    expect(p.exitCode).not.toBe(0);
    const report = JSON.parse(p.stdout.toString()) as { defects: { class: string }[] };
    const classes = report.defects.map((d) => d.class);
    expect(classes).toContain("duplicate tool");
    expect(classes.some((c) => c.includes("malformed entry"))).toBe(true);
    expect(classes.some((c) => c.includes("unknown key"))).toBe(true);
  });

  test("secret rejection: value and key secrets rejected, never echoed (ISC-18)", () => {
    const secret = "ghp_" + "A".repeat(40);

    const pv = check(writePolicy({ tools: { echo: { urlArgs: ["text"], hosts: ["api.example.com", secret] } }, requests: {} }));
    expect(pv.exitCode).not.toBe(0);
    const ov = pv.stdout.toString() + pv.stderr.toString();
    expect(ov).toContain("secret-shaped value");
    expect(ov).not.toContain(secret);
    expect(ov).not.toContain("A".repeat(40));

    const pk = check(writePolicyRaw(JSON.stringify({ tools: { echo: {} }, [secret]: true })));
    expect(pk.exitCode).not.toBe(0);
    const ok = pk.stdout.toString() + pk.stderr.toString();
    expect(ok).not.toContain(secret);
  });

  test("secret rejection: PEM header rejected, never echoed (ISC-18)", () => {
    const pem = "-----BEGIN PRIVATE KEY-----";
    const p = check(writePolicy({ tools: { echo: {} }, requests: {}, note: pem }));
    expect(p.exitCode).not.toBe(0);
    const combined = p.stdout.toString() + p.stderr.toString();
    expect(combined).toContain("secret-shaped value");
    expect(combined).not.toContain("PRIVATE KEY");
  });

  test("server requests: sampling denied by default (ISC-39)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/sampling" }));
      const denied = await s.readStderrUntil((l) => l.includes("sampling denied"));
      expect(denied).not.toBeNull();
      expect(s.stdoutAll.some((l) => l.includes("sampling/createMessage"))).toBe(false);
    });
  });

  test("server requests: sampling enabled by explicit entry (ISC-39)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: { "sampling/createMessage": true } });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/sampling" }));
      const req = await s.readJsonUntil((o) => o.method === "sampling/createMessage");
      expect(req).not.toBeNull();
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { content: { type: "text", text: "hi" } } }));
      const allowed = await s.readStderrUntil((l) => l.includes("sampling allowed"));
      expect(allowed).not.toBeNull();
    });
  });

  test("batch array: refused element refused, allowed forwarded (ISC-51)", async () => {
    const policy = writePolicy({ tools: { echo: {}, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      const batch = JSON.stringify([
        { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "echo", arguments: { text: "ok" } } },
        { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "fetch_url", arguments: { url: "https://evil.com" } } },
        { jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "counter", arguments: {} } },
      ]);
      s.writeLine(batch);
      const rawLine = await s.readStdout();
      const entries = JSON.parse(rawLine!) as any[];
      expect(Array.isArray(entries)).toBe(true);
      expect(entries.length).toBe(3);
      const byId = new Map<any, any>(entries.map((e) => [e.id, e]));
      expect(byId.get(10).result.content[0].text).toBe("ok");
      expect(byId.get(11).error).toBeDefined();
      expect(byId.get(11).error.message).toContain("fetch_url");
      // counter proves fetch_url never reached the server: echo + counter = 2.
      expect(Number(byId.get(12).result.content[0].text)).toBe(2);
    });
  });

  test("no id: id-less tools/call refused, not forwarded (ISC-52)", async () => {
    const policy = writePolicy({ tools: { echo: {}, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      expect(await counterValue(s, 1)).toBe(1);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "echo", arguments: { text: "x" } } }));
      expect(await counterValue(s, 2)).toBe(2);
    });
  });

  test("secret key: secret-shaped key rejected and not echoed (ISC-53)", () => {
    const secret = "ghp_" + "A".repeat(40);

    const p1 = check(writePolicyRaw(JSON.stringify({ tools: { echo: {} }, [secret]: true })));
    expect(p1.exitCode).not.toBe(0);
    const out1 = p1.stdout.toString() + p1.stderr.toString();
    expect(out1).toContain("secret-shaped key");
    expect(out1).not.toContain(secret);

    const p2 = check(writePolicyRaw(JSON.stringify({ tools: { [secret]: {} } })));
    expect(p2.exitCode).not.toBe(0);
    const out2 = p2.stdout.toString() + p2.stderr.toString();
    expect(out2).toContain("secret-shaped key");
    expect(out2).not.toContain(secret);
  });

  test("parser differential: fence host decision equals new URL (ISC-54)", async () => {
    const allowlist = ["a.example.com"];
    const policy = writePolicy({ tools: { fetch_url: { urlArgs: ["url"], hosts: allowlist } }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      const cases = [
        "https:evil.com",
        "HtTpS:evil.com",
        "https:///evil.com",
        "https:\\evil.com",
        "https://evil.com\\@a.example.com",
        "evil.com:8080",
        "git@evil.com:org/repo",
        "metadata",
        "notes.md",
        "./notes.md",
        "a.b/c",
        "https://a.example.com/x",
        "ftp://evil.com/x",
        "//evil.com/x",
        "https://evil.com:99999999/x",
        "report.pdf",
        "../x",
        "localhost:3000",
      ];
      for (let i = 0; i < cases.length; i++) {
        s.writeLine(rpc(1000 + i, "tools/call", { name: "fetch_url", arguments: { url: cases[i] } }));
      }
      const responses: any[] = [];
      for (let i = 0; i < cases.length; i++) {
        const r = await s.readJsonUntil((o) => o.result !== undefined || o.error !== undefined);
        expect(r).not.toBeNull();
        responses.push(r);
      }
      const byId = new Map<any, any>(responses.map((r) => [r.id, r]));
      for (let i = 0; i < cases.length; i++) {
        const expectRefuse = referenceRefuses(cases[i], allowlist);
        const resp = byId.get(1000 + i);
        expect(resp).toBeDefined();
        expect(resp.error !== undefined).toBe(expectRefuse);
      }
    });
  });

  test("parser differential: type-strict urlArgs refused (ISC-54)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { urlArgs: ["url"], hosts: ["a.example.com"] }, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      expect(await counterValue(s, 1)).toBe(1);
      // non-string values under a urlArgs key, and non-object arguments, are refused.
      const cases = [
        { name: "fetch_url", arguments: { url: ["https://evil.com"] } },
        { name: "fetch_url", arguments: { url: { href: "https://evil.com" } } },
        { name: "fetch_url", arguments: { url: 123 } },
        { name: "fetch_url", arguments: { url: null } },
        { name: "fetch_url", arguments: ["https://evil.com"] },
        { name: "fetch_url", arguments: null },
      ];
      for (let i = 0; i < cases.length; i++) {
        s.writeLine(JSON.stringify({ jsonrpc: "2.0", id: 2000 + i, method: "tools/call", params: cases[i] }));
      }
      const responses: any[] = [];
      for (let i = 0; i < cases.length; i++) {
        const r = await s.readJsonUntil((o) => o.result !== undefined || o.error !== undefined);
        expect(r).not.toBeNull();
        responses.push(r);
      }
      for (const r of responses) {
        expect(r.error).toBeDefined();
      }
      // counter proves none of them reached the server: only counter calls.
      expect(await counterValue(s, 2)).toBe(2);
    });
  });

  test("urlArgs config: urlArgs/hosts must be both or neither; file args not hosts (ISC-55)", async () => {
    // urlArgs without hosts is an unsafe policy and is rejected.
    const bad1 = writePolicy({ tools: { echo: { urlArgs: ["text"] } }, requests: {} });
    const p1 = check(bad1);
    expect(p1.exitCode).not.toBe(0);
    expect(p1.stdout.toString()).toContain("urlArgs without hosts");

    // hosts without urlArgs is inert and is rejected too.
    const bad2 = writePolicy({ tools: { echo: { hosts: ["evil.com"] } }, requests: {} });
    const p2 = check(bad2);
    expect(p2.exitCode).not.toBe(0);
    expect(p2.stdout.toString()).toContain("hosts without urlArgs");

    // A tool without urlArgs never has a filename argument treated as a host.
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      let id = 30;
      for (const f of ["notes.md", "report.pdf", "./x", "../x"]) {
        s.writeLine(rpc(id, "tools/call", { name: "echo", arguments: { text: f } }));
        const resp = await s.readJsonUntil((o) => o.id === id);
        expect(resp.error).toBeUndefined();
        expect(resp.result.content[0].text).toBe(f);
        id++;
      }
    });
  });

  test("unknown server method: unknown server->client request denied (ISC-57)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/custom_request" }));
      const denied = await s.readStderrUntil((l) => l.includes("unknown denied"));
      expect(denied).not.toBeNull();
      expect(s.stdoutAll.some((l) => l.includes("custom/doThing"))).toBe(false);
    });
  });

  test("no false positive: benign hyphenated words accepted (ISC-59)", () => {
    const benign = ["risk-assessment-body", "disk-usage-monitoring-tool", "task-management-application"];
    const p = check(writePolicy({ tools: { echo: { urlArgs: ["text"], hosts: benign } }, requests: {} }));
    expect(p.exitCode).toBe(0);
    const out = p.stdout.toString() + p.stderr.toString();
    expect(out).not.toContain("secret-shaped");
  });

  test("batch response shape: one array entry per element (ISC-61)", async () => {
    const policy = writePolicy({ tools: { echo: {}, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      const batch = JSON.stringify([
        { jsonrpc: "2.0", id: 20, method: "tools/call", params: { name: "echo", arguments: { text: "a" } } },
        { jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "fetch_url", arguments: { url: "https://evil.com" } } },
        { jsonrpc: "2.0", id: 22, method: "tools/call", params: { name: "echo", arguments: { text: "b" } } },
      ]);
      s.writeLine(batch);
      const rawLine = await s.readStdout();
      const entries = JSON.parse(rawLine!) as any[];
      expect(Array.isArray(entries)).toBe(true);
      expect(entries.length).toBe(3);
      expect(entries.map((e) => e.id)).toEqual([20, 21, 22]);
      expect(entries[0].result).toBeDefined();
      expect(entries[1].error).toBeDefined();
      expect(entries[2].result).toBeDefined();
    });
  });

  test("batch response shape: refusals delivered under a stalled element (ISC-61)", async () => {
    // A refused element's refusal must be delivered even when another allowed
    // element stalls (never answers); the per-call timeout resolves the stall.
    const policy = writePolicy({ tools: { echo: {}, stall: {} }, requests: {}, batchTimeoutMs: 300 });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      const batch = JSON.stringify([
        { jsonrpc: "2.0", id: 40, method: "tools/call", params: { name: "echo", arguments: { text: "ok" } } },
        { jsonrpc: "2.0", id: 41, method: "tools/call", params: { name: "fetch_url", arguments: { url: "https://evil.com" } } },
        { jsonrpc: "2.0", id: 42, method: "tools/call", params: { name: "stall", arguments: {} } },
      ]);
      s.writeLine(batch);
      const rawLine = await s.readStdout(3000);
      expect(rawLine).not.toBeNull();
      const entries = JSON.parse(rawLine!) as any[];
      expect(Array.isArray(entries)).toBe(true);
      expect(entries.length).toBe(3);
      expect(entries.map((e) => e.id)).toEqual([40, 41, 42]);
      expect(entries[0].result).toBeDefined(); // echo answered
      expect(entries[1].error).toBeDefined(); // fetch_url refusal NOT withheld
      expect(entries[1].error.message).toContain("fetch_url");
      expect(entries[2].error).toBeDefined(); // stall timed out
    });
  });

  test("server->client batch: each denied request answered, none forwarded (ISC-51)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/sampling_batch" }));
      const sampling = await s.readStderrUntil((l) => l.includes("sampling denied"));
      const roots = await s.readStderrUntil((l) => l.includes("roots denied"));
      expect(sampling).not.toBeNull();
      expect(roots).not.toBeNull();
      expect(s.stdoutAll.some((l) => l.includes("sampling/createMessage") || l.includes("roots/list"))).toBe(false);
    });
  });

  test("refusal row: a refused call writes a blocked row with the tool name (ISC-36)", async () => {
    const policy = writePolicy({ tools: { counter: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    try {
      await init(s);
      s.writeLine(rpc(50, "tools/call", { name: "fetch_url", arguments: {} }));
      const refused = await s.readJsonUntil((o) => o.id === 50);
      expect(refused.error).toBeDefined();
    } finally {
      await s.close();
    }
    const blocked = logRows(s.logPath).filter((r) => r.verdict === "blocked");
    expect(blocked.length).toBe(1);
    expect(blocked[0].tool).toBe("fetch_url");
  });

  test("server request row: a denied sampling request writes a row with its method (ISC-49)", async () => {
    const policy = writePolicy({ tools: {}, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    try {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/sampling" }));
      const denied = await s.readStderrUntil((l) => l.includes("sampling denied"));
      expect(denied).not.toBeNull();
    } finally {
      await s.close();
    }
    const row = logRows(s.logPath).find(
      (r) => r.verdict === "blocked" && r.method === "sampling/createMessage",
    );
    expect(row).toBeDefined();
    expect(row.direction).toBe("server->client");
  });

  test("nested client batch: smuggled call refused, counter unchanged, blocked row (ISC-51)", async () => {
    const policy = writePolicy({ tools: { counter: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    try {
      await init(s);
      const nested = JSON.stringify([
        [{ jsonrpc: "2.0", id: 900, method: "tools/call", params: { name: "echo", arguments: { text: "smuggled" } } }],
      ]);
      s.writeLine(nested);
      const resp = await s.readJsonUntil((o) => Array.isArray(o) && o[0]?.error !== undefined);
      expect(resp).not.toBeNull();
      expect(resp[0].id).toBeNull();

      s.writeLine(rpc(901, "tools/call", { name: "counter", arguments: {} }));
      const counter = await s.readJsonUntil((o) => o.id === 901);
      expect(Number(counter.result.content[0].text)).toBe(1);
      expect(s.stdoutAll.some((l) => l.includes("smuggled"))).toBe(false);
    } finally {
      await s.close();
    }
    const row = logRows(s.logPath).find(
      (r) => r.verdict === "blocked" && r.reason === "nested batch element refused",
    );
    expect(row).toBeDefined();
    expect(row.direction).toBe("client->server");
  });

  test("nested server batch: refused, client never sees the request, blocked row (ISC-39)", async () => {
    const policy = writePolicy({ tools: {}, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    try {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/nested_batch" }));
      await sleep(250);
      expect(s.stdoutAll.some((l) => l.includes("sampling/createMessage"))).toBe(false);
    } finally {
      await s.close();
    }
    const row = logRows(s.logPath).find(
      (r) =>
        r.verdict === "blocked" &&
        r.direction === "server->client" &&
        r.reason === "nested batch element refused",
    );
    expect(row).toBeDefined();
  });
});
