import { describe, expect, test } from "bun:test";
import { cliCmd, fixtureCmd, withSession, init, rpc, writePolicy, writePolicyRaw } from "./helpers";

function check(policyPath: string) {
  return Bun.spawnSync([...cliCmd(), "check", "--policy", policyPath], { stdout: "pipe", stderr: "pipe" });
}

describe("policy", () => {
  test("no policy refuses every tools/call (ISC-13)", async () => {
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

  test("undeclared tool refused before server (ISC-14)", async () => {
    const policy = writePolicy({ tools: { echo: {}, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(10, "tools/call", { name: "echo", arguments: { text: "hello" } }));
      const echo = await s.readJsonUntil((o) => o.id === 10);
      expect(echo.result.content[0].text).toBe("hello");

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

  test("declared tool forwarded (ISC-15)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(20, "tools/call", { name: "echo", arguments: { text: "abc" } }));
      const resp = await s.readJsonUntil((o) => o.id === 20);
      expect(resp.result.content[0].text).toBe("abc");
    });
  });

  test("off-list URL host refused; on-list forwarded (ISC-16)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { hosts: ["*.example.com"] } }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);

      s.writeLine(rpc(30, "tools/call", { name: "fetch_url", arguments: { url: "https://a.example.com/x" } }));
      const ok = await s.readJsonUntil((o) => o.id === 30);
      expect(ok.result.content[0].text).toBe("https://a.example.com/x");

      s.writeLine(rpc(31, "tools/call", { name: "fetch_url", arguments: { url: "https://evil.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 31)).error).toBeDefined();

      s.writeLine(rpc(32, "tools/call", { name: "fetch_url", arguments: { url: "https://example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 32)).error).toBeDefined();

      s.writeLine(rpc(33, "tools/call", { name: "fetch_url", arguments: { url: "https://a.b.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 33)).error).toBeDefined();
    });
  });

  test("exact host matches exactly (ISC-16)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { hosts: ["api.example.com"] } }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(40, "tools/call", { name: "fetch_url", arguments: { url: "https://api.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 40)).result).toBeDefined();
      s.writeLine(rpc(41, "tools/call", { name: "fetch_url", arguments: { url: "https://sub.api.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 41)).error).toBeDefined();
    });
  });

  test("invalid policy exits non-zero (ISC-17)", () => {
    const badJson = writePolicyRaw("{ not valid json");
    expect(check(badJson).exitCode).not.toBe(0);

    const badType = writePolicyRaw(JSON.stringify({ tools: { echo: { hosts: "nope" } } }));
    expect(check(badType).exitCode).not.toBe(0);
  });

  test("check report names each defect class (ISC-37)", () => {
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

  test("secret-shaped policy value rejected and never echoed (ISC-18)", () => {
    const secret = "ghp_" + "A".repeat(40);
    const p = check(writePolicy({ tools: { echo: { hosts: ["api.example.com", secret] } }, requests: {} }));
    expect(p.exitCode).not.toBe(0);
    const combined = p.stdout.toString() + p.stderr.toString();
    expect(combined).toContain("secret-shaped value");
    expect(combined).not.toContain(secret);
    expect(combined).not.toContain("A".repeat(40));
  });

  test("PEM header in policy rejected and never echoed (ISC-18)", () => {
    const pem = "-----BEGIN PRIVATE KEY-----";
    const p = check(writePolicy({ tools: { echo: {} }, requests: {}, note: pem }));
    expect(p.exitCode).not.toBe(0);
    const combined = p.stdout.toString() + p.stderr.toString();
    expect(combined).toContain("secret-shaped value");
    expect(combined).not.toContain("PRIVATE KEY");
  });

  test("server->client sampling denied by default (ISC-39)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/sampling" }));
      const denied = await s.readStderrUntil((l) => l.includes("sampling denied"));
      expect(denied).not.toBeNull();
      expect(s.stdoutAll.some((l) => l.includes("sampling/createMessage"))).toBe(false);
    });
  });

  test("server->client sampling enabled by explicit policy entry (ISC-39)", async () => {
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
});
