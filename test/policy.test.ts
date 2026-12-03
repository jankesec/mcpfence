import { describe, expect, test } from "bun:test";
import { cliCmd, fixtureCmd, withSession, init, rpc, writePolicy, writePolicyRaw, type Session } from "./helpers";

function check(policyPath: string) {
  return Bun.spawnSync([...cliCmd(), "check", "--policy", policyPath], { stdout: "pipe", stderr: "pipe" });
}

async function counterValue(s: Session, id: number): Promise<number> {
  s.writeLine(rpc(id, "tools/call", { name: "counter", arguments: {} }));
  const resp = await s.readJsonUntil((o) => o.id === id);
  return Number(resp.result.content[0].text);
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
    const policy = writePolicy({ tools: { fetch_url: { hosts: ["*.example.com"] }, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      expect(await counterValue(s, 1)).toBe(1);

      // on-list forwarded
      s.writeLine(rpc(2, "tools/call", { name: "fetch_url", arguments: { url: "https://a.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 2)).result.content[0].text).toBe("https://a.example.com/x");

      // off-list refused
      s.writeLine(rpc(3, "tools/call", { name: "fetch_url", arguments: { url: "https://evil.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 3)).error).toBeDefined();
      s.writeLine(rpc(4, "tools/call", { name: "fetch_url", arguments: { url: "https://example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 4)).error).toBeDefined();
      s.writeLine(rpc(5, "tools/call", { name: "fetch_url", arguments: { url: "https://a.b.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 5)).error).toBeDefined();

      // counter: counter#1=1, on-list fetch=2, counter#2=3 (off-list never reached server)
      expect(await counterValue(s, 6)).toBe(3);
    });
  });

  test("host filter: exact host matches exactly (ISC-16)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { hosts: ["api.example.com"] } }, requests: {} });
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

    // value position
    const pv = check(writePolicy({ tools: { echo: { hosts: ["api.example.com", secret] } }, requests: {} }));
    expect(pv.exitCode).not.toBe(0);
    const ov = pv.stdout.toString() + pv.stderr.toString();
    expect(ov).toContain("secret-shaped value");
    expect(ov).not.toContain(secret);
    expect(ov).not.toContain("A".repeat(40));

    // key position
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

      const responses: any[] = [];
      for (let i = 0; i < 3; i++) {
        const r = await s.readJsonUntil((o) => o.result !== undefined || o.error !== undefined);
        expect(r).not.toBeNull();
        responses.push(r);
      }
      const byId = new Map<any, any>(responses.map((r) => [r.id, r]));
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
      // counter proves the id-less echo never reached the server.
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

  test("url shapes: protocol-relative, non-http, malformed port, bare host refused (ISC-54)", async () => {
    const policy = writePolicy({ tools: { fetch_url: { hosts: ["*.example.com"] }, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      expect(await counterValue(s, 1)).toBe(1);

      s.writeLine(rpc(2, "tools/call", { name: "fetch_url", arguments: { url: "//evil.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 2)).error).toBeDefined();
      s.writeLine(rpc(3, "tools/call", { name: "fetch_url", arguments: { url: "ftp://evil.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 3)).error).toBeDefined();
      s.writeLine(rpc(4, "tools/call", { name: "fetch_url", arguments: { url: "https://evil.com:99999999/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 4)).error).toBeDefined();
      s.writeLine(rpc(5, "tools/call", { name: "fetch_url", arguments: { url: "evil.com" } }));
      expect((await s.readJsonUntil((o) => o.id === 5)).error).toBeDefined();

      // on-list shapes forwarded
      s.writeLine(rpc(6, "tools/call", { name: "fetch_url", arguments: { url: "//a.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 6)).result).toBeDefined();
      s.writeLine(rpc(7, "tools/call", { name: "fetch_url", arguments: { url: "https://a.example.com/x" } }));
      expect((await s.readJsonUntil((o) => o.id === 7)).result).toBeDefined();

      // counter: counter#1=1, on-list fetch x2 = 3, counter#2 = 4.
      expect(await counterValue(s, 8)).toBe(4);
    });
  });

  test("no hosts: tool without hosts refuses URL-shaped argument (ISC-55)", async () => {
    const policy = writePolicy({ tools: { echo: {}, counter: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      expect(await counterValue(s, 1)).toBe(1);

      s.writeLine(rpc(2, "tools/call", { name: "echo", arguments: { text: "https://evil.com" } }));
      expect((await s.readJsonUntil((o) => o.id === 2)).error).toBeDefined();

      s.writeLine(rpc(3, "tools/call", { name: "echo", arguments: { text: "hello" } }));
      expect((await s.readJsonUntil((o) => o.id === 3)).result.content[0].text).toBe("hello");

      // counter: counter#1=1, echo(hello)=2, counter#2=3.
      expect(await counterValue(s, 4)).toBe(3);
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
    const p = check(writePolicy({ tools: { echo: { hosts: benign } }, requests: {} }));
    expect(p.exitCode).toBe(0);
    const out = p.stdout.toString() + p.stderr.toString();
    expect(out).not.toContain("secret-shaped");
  });
});
