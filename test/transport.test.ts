import { describe, expect, test } from "bun:test";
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
} from "./helpers";

describe("transport", () => {
  test("initialize transparency (ISC-6)", async () => {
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

  test("tools/list byte-identical (ISC-7)", async () => {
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

  test("allowed tools/call result unmodified (ISC-8)", async () => {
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

  test("server stderr never on stdout (ISC-9)", async () => {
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

  test("malformed JSON-RPC from client passed through (ISC-10)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine("this is not json {{{");
      s.writeLine(rpc(60, "tools/call", { name: "echo", arguments: { text: "after" } }));
      const resp = await s.readJsonUntil((o) => o.id === 60);
      expect(resp.result.content[0].text).toBe("after");
    });
  });

  test("malformed line from server passed through (ISC-10)", async () => {
    const policy = writePolicy({ tools: { echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(JSON.stringify({ jsonrpc: "2.0", method: "mcpfence/test/garbage" }));
      const line = await s.readStdout();
      expect(line).toBe("NOT_JSON_<<<garbage>>>");
      s.writeLine(rpc(70, "tools/call", { name: "echo", arguments: { text: "still" } }));
      const resp = await s.readJsonUntil((o) => o.id === 70);
      expect(resp.result).toBeDefined();
    });
  });

  test("client EOF stops child, no orphan (ISC-11)", async () => {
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

  test("out-of-order responses routed by id (ISC-12)", async () => {
    const policy = writePolicy({ tools: { echo: {}, slow_echo: {} }, requests: {} });
    await withSession([...cliCmd(), "wrap", "--policy", policy, "--", ...fixtureCmd], async (s) => {
      await init(s);
      s.writeLine(rpc("slow", "tools/call", { name: "slow_echo", arguments: { text: "slow" } }));
      s.writeLine(rpc("fast", "tools/call", { name: "echo", arguments: { text: "fast" } }));
      const first = await s.readJsonUntil((o) => o.result !== undefined);
      const second = await s.readJsonUntil((o) => o.result !== undefined);
      expect(first.id).toBe("fast");
      expect(second.id).toBe("slow");
      const byId = new Map<string, string>([
        [first.id, first.result.content[0].text],
        [second.id, second.result.content[0].text],
      ]);
      expect(byId.get("slow")).toBe("slow");
      expect(byId.get("fast")).toBe("fast");
    });
  });

  test("exit code class preserved on shutdown (ISC-35)", async () => {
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
});
