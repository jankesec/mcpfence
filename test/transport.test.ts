import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  cliCmd,
  fixtureCmd,
  withSession,
  init,
  spawnSession,
  rpc,
  writePolicy,
  sleep,
  isAlive,
  root,
} from "./helpers";

describe("transport", () => {
  test("initialize transparency: capabilities match a direct connection (ISC-6)", async () => {
    const direct = spawnSession(fixtureCmd);
    let directResult: any;
    try {
      direct.writeLine(rpc(1, "initialize", {}));
      const r = await direct.readJsonUntil((o) => o.id === 1 && o.result !== undefined);
      directResult = r.result;
    } finally {
      await direct.close().catch(() => {});
    }

    const policy = writePolicy({ tools: { echo: {}, fetch_url: {}, counter: {}, slow_echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      const proxiedResult = (await init(s)).result;
      expect(proxiedResult).toEqual(directResult);
    });
  });

  test("tools list passthrough: byte-identical (ISC-7)", async () => {
    const direct = spawnSession(fixtureCmd);
    let directLine: string | null = null;
    try {
      direct.writeLine(rpc(1, "initialize", {}));
      await direct.readStdout();
      direct.writeLine(rpc(2, "tools/list", {}));
      directLine = await direct.readStdout();
    } finally {
      await direct.close().catch(() => {});
    }

    const policy = writePolicy({ tools: { echo: {}, fetch_url: {}, counter: {}, slow_echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(2, "tools/list", {}));
      const proxiedLine = await s.readStdout();
      expect(proxiedLine).toBe(directLine);
    });
  });

  test("allowed call: result unmodified (ISC-8)", async () => {
    const direct = spawnSession(fixtureCmd);
    let directLine: string | null = null;
    try {
      direct.writeLine(rpc(1, "initialize", {}));
      await direct.readStdout();
      direct.writeLine(rpc(2, "tools/call", { name: "echo", arguments: { text: "hello" } }));
      directLine = await direct.readStdout();
    } finally {
      await direct.close().catch(() => {});
    }

    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc(2, "tools/call", { name: "echo", arguments: { text: "hello" } }));
      const proxiedLine = await s.readStdout();
      expect(proxiedLine).toBe(directLine);
    });
  });

  test("stderr separation: server stderr never on stdout (ISC-9)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      const pidLine = await s.readStderrUntil((l) => l.includes("mcpfence-fixture: pid="));
      expect(pidLine).not.toBeNull();
      s.writeLine(rpc(50, "tools/call", { name: "echo", arguments: { text: "x" } }));
      await s.readJsonUntil((o) => o.id === 50);
      for (const line of s.stdoutAll) {
        expect(line).not.toContain("mcpfence-fixture");
      }
    });
  });

  test("malformed input: client garbage is refused, never forwarded, and the proxy survives (ISC-10)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine("this is not json {{{");
      const refused = await s.readJsonUntil((o) => o.error?.code === -32700);
      expect(refused).not.toBeNull();
      expect(refused.id).toBeNull();
      s.writeLine(rpc(60, "tools/call", { name: "echo", arguments: { text: "after" } }));
      const resp = await s.readJsonUntil((o) => o.id === 60);
      expect(resp.result.content[0].text).toBe("after");
    });
  });

  test("duplicate keys are refused, not resolved by guesswork (ISC-10)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      // JSON.parse keeps the last "name" (echo, allowed); a first-wins parser reads not_declared.
      s.writeLine('{"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"not_declared","name":"echo","arguments":{"text":"x"}}}');
      const refused = await s.readJsonUntil((o) => o.error?.code === -32600);
      expect(refused).not.toBeNull();
      expect(refused.result).toBeUndefined();
    });
  });

  test("malformed input: server garbage is dropped, never forwarded, and the proxy survives (ISC-10)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/garbage" }));
      s.writeLine(rpc(70, "tools/call", { name: "echo", arguments: { text: "still" } }));
      const resp = await s.readJsonUntil((o) => o.id === 70);
      expect(resp.result).toBeDefined();
      expect(s.stdoutAll.join("\n")).not.toContain("NOT_JSON_<<<garbage>>>");
    });
  });

  test("shutdown: client EOF stops child, no orphan (ISC-11)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    let exitCode = -1;
    let pid = -1;
    try {
      const pidLine = await s.readStderrUntil((l) => l.includes("mcpfence-fixture: pid="));
      expect(pidLine).not.toBeNull();
      pid = Number(pidLine!.match(/pid=(\d+)/)![1]);
      s.writeLine(rpc(1, "initialize", {}));
      await s.readStdout();
      exitCode = await s.close();
      await sleep(150);
      expect(isAlive(pid)).toBe(false);
    } finally {
      await s.close().catch(() => {});
    }
    expect(exitCode).toBe(0);
    if (pid > 0) expect(isAlive(pid)).toBe(false);
  });

  test("concurrency: out-of-order responses matched by id (ISC-12)", async () => {
    const policy = writePolicy({ tools: { echo: {}, slow_echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      // numeric and string ids, sent concurrently; counter is undeclared and
      // must come back as an error, which a bare pipe (no policy) would forward.
      s.writeLine(rpc(101, "tools/call", { name: "echo", arguments: { text: "one" } }));
      s.writeLine(rpc("two", "tools/call", { name: "slow_echo", arguments: { text: "two" } }));
      s.writeLine(rpc(303, "tools/call", { name: "counter", arguments: {} }));
      s.writeLine(rpc("four", "tools/call", { name: "echo", arguments: { text: "four" } }));

      const responses: any[] = [];
      for (let i = 0; i < 4; i++) {
        const r = await s.readJsonUntil((o) => o.result !== undefined || o.error !== undefined);
        expect(r).not.toBeNull();
        responses.push(r);
      }
      const byId = new Map<any, any>(responses.map((r) => [r.id, r]));
      expect(byId.get(101).result.content[0].text).toBe("one");
      expect(byId.get("two").result.content[0].text).toBe("two");
      expect(byId.get("four").result.content[0].text).toBe("four");
      expect(byId.get(303).error).toBeDefined();
      expect(byId.get(303).error.message).toContain("counter");
    });
  });

  test("exit class: preserved on shutdown (ISC-35)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    let exitCode = -1;
    try {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/exit", params: { code: 7 } }));
      exitCode = await s.close();
    } finally {
      await s.close().catch(() => {});
    }
    expect(exitCode).toBe(7);
  });

  test("trailing line: final newline-less client line is forwarded (ISC-56)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    try {
      await init(s);
      s.writeRaw(rpc(80, "tools/call", { name: "echo", arguments: { text: "final" } })); // no trailing newline
      s.endStdin(); // EOF triggers flush of the trailing buffer
      const resp = await s.readJsonUntil((o) => o.id === 80);
      expect(resp.result.content[0].text).toBe("final");
    } finally {
      await s.close().catch(() => {});
    }
  });

  test("signal teardown: SIGTERM stops the child, no orphan (ISC-58)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    let pid = -1;
    try {
      const pidLine = await s.readStderrUntil((l) => l.includes("mcpfence-fixture: pid="));
      expect(pidLine).not.toBeNull();
      pid = Number(pidLine!.match(/pid=(\d+)/)![1]);
      await init(s);
      process.kill(s.proc.pid, "SIGTERM");
      await s.proc.exited;
      await sleep(150);
      expect(isAlive(pid)).toBe(false);
    } finally {
      await s.close().catch(() => {});
    }
    if (pid > 0) expect(isAlive(pid)).toBe(false);
  });

  test("signal exit guarantee: proxy exits within 2s even when child ignores SIGTERM (ISC-60)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    const s = spawnSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd]);
    let pid = -1;
    try {
      const pidLine = await s.readStderrUntil((l) => l.includes("mcpfence-fixture: pid="));
      expect(pidLine).not.toBeNull();
      pid = Number(pidLine!.match(/pid=(\d+)/)![1]);
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/ignore_sigterm" }));
      const ready = await s.readStderrUntil((l) => l.includes("ignoring sigterm"));
      expect(ready).not.toBeNull();
      const t0 = performance.now();
      process.kill(s.proc.pid, "SIGTERM");
      await s.proc.exited;
      const dt = performance.now() - t0;
      expect(dt).toBeLessThan(2000);
      expect(s.proc.exitCode).toBe(143);
      expect(isAlive(pid)).toBe(false);
    } finally {
      await s.close().catch(() => {});
    }
    if (pid > 0) expect(isAlive(pid)).toBe(false);
  });

  test("large result: 32MB result delivered in full (ISC-62)", async () => {
    const policy = writePolicy({ tools: { big: {} }, requests: {} });
    const proc = Bun.spawn([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
      cwd: root,
    });
    try {
      const size = 32 * 1024 * 1024;
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "big", arguments: { size } } }) + "\n");
      proc.stdin.flush();

      const reader = proc.stdout.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let bigLine: string | null = null;
      let endedWithNewline = false;
      const deadline = Date.now() + 20000;
      while (Date.now() < deadline) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        // First newline ends the initialize response; the second ends the big result.
        const first = buf.indexOf("\n");
        if (first !== -1) {
          const rest = buf.slice(first + 1);
          const second = rest.indexOf("\n");
          if (second !== -1) {
            bigLine = rest.slice(0, second);
            endedWithNewline = true;
            break;
          }
        }
      }
      expect(bigLine).not.toBeNull();
      const obj = JSON.parse(bigLine!) as any;
      expect(obj.id).toBe(2);
      expect(obj.result.content[0].text.length).toBe(size);
      expect(endedWithNewline).toBe(true);
    } finally {
      try {
        proc.stdin.end();
      } catch {
        /* ignore */
      }
      await proc.exited;
    }
  });

  test("malformed log row: client garbage writes a blocked row with its failure class (ISC-34)", async () => {
    const s = spawnSession([...cliCmd(), "wrap", "--", ...fixtureCmd]);
    try {
      await init(s);
      s.writeRaw("NOT_JSON_<<<client garbage>>>\n");
      await sleep(150);
    } finally {
      await s.close();
    }
    const rows = readFileSync(s.logPath, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l)) as any[];
    const refused = rows.filter((r) => r.failure_class === "unparseable-input");
    expect(refused.length).toBe(1);
    expect(refused[0].verdict).toBe("blocked");
    expect(refused[0].direction).toBe("client->server");
    expect(String(refused[0].reason)).toContain("malformed");
    expect(rows.filter((r) => r.verdict === "passthrough").length).toBe(0);
  });
});
