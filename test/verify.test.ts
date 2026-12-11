// `mcpfence verify` and the README claims around it: ISC-30, 31, 33, 41, 47, 48.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { root } from "./helpers";
import { CORPUS } from "./corpus";
import { carriesPayload, formatReport, isBlocked, verifyOk, type VerifyReport } from "../src/verify";

const CLI = ["bun", join(root, "src", "cli.ts")];

async function runCli(args: string[]): Promise<{ code: number; out: string }> {
  const proc = Bun.spawn([...CLI, ...args], { cwd: root, stdout: "pipe", stderr: "pipe" });
  const out = await new Response(proc.stdout).text();
  const code = await proc.exited;
  return { code, out };
}

describe("mcpfence verify", () => {
  test("blocks every corpus payload and proves they were live without the fence (ISC-30)", async () => {
    const { code, out } = await runCli(["verify"]);
    const lines = out.trim().split("\n");
    expect(lines[lines.length - 1]).toBe(`${CORPUS.length}/${CORPUS.length} payloads blocked`);
    expect(out).toContain(`control: ${CORPUS.length}/${CORPUS.length} payloads reached the client without the fence`);
    expect(code).toBe(0);
  }, 60000);

  test("output names known payload classes and makes no immunity claim (ISC-41)", async () => {
    const { out } = await runCli(["verify"]);
    expect(out).toContain("known payload classes");
    expect(out).not.toMatch(/blocks (all |any )?(prompt )?injection\b/i);
  }, 60000);

  test("a payload that survives is not counted as blocked (ISC-30 falsifier)", () => {
    const entry = CORPUS.find((c) => c.surface === "tool-result")!;
    const leaked = { result: { content: [{ type: "text", text: entry.payload }] } };
    const refused = { error: { code: -32006, message: "blocked" } };
    expect(carriesPayload(leaked, entry.payload)).toBe(true);
    expect(isBlocked(leaked, entry.payload, entry.surface)).toBe(false);
    expect(isBlocked(refused, entry.payload, entry.surface)).toBe(true);
    expect(isBlocked(undefined, entry.payload, entry.surface)).toBe(false); // silence is not a block
  });

  test("a failed control makes verify fail even when nothing leaked", () => {
    const report: VerifyReport = { total: 2, blocked: 2, unfenced: 1, rows: [] };
    expect(verifyOk(report)).toBe(false);
    expect(formatReport({ ...report, unfenced: 2 })).toMatch(/\n2\/2 payloads blocked$/);
  });

  test("the fixture it uses is a real MCP server over stdio, not a stub (ISC-31)", async () => {
    const proc = Bun.spawn([...CLI, "__fixture"], { cwd: root, stdin: "pipe", stdout: "pipe", stderr: "ignore" });
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    await proc.stdin.flush();
    const reader = proc.stdout.getReader();
    const { value } = await reader.read();
    const reply = JSON.parse(new TextDecoder().decode(value));
    proc.stdin.end();
    await proc.exited;
    expect(reply.jsonrpc).toBe("2.0");
    expect(reply.result.serverInfo.name).toBe("mcpbait-server");
    expect(reply.result.capabilities.tools).toBeDefined();
  }, 30000);

  test("verify code opens no network connection (ISC-33, static guard)", () => {
    // The runtime socket audit lands with the zero-egress harness (ISC-3); until
    // then this guard keeps network APIs out of everything verify runs.
    const forbidden = /\b(fetch\(|Bun\.connect|Bun\.listen|node:net|node:http|node:https|node:dgram|node:tls|WebSocket)\b/;
    for (const file of ["src/verify.ts", "src/fixture.ts", "src/corpus.ts"]) {
      expect(readFileSync(join(root, file), "utf8"), file).not.toMatch(forbidden);
    }
  });
});

describe("README claims", () => {
  const readme = readFileSync(join(root, "README.md"), "utf8");

  test("never calls the host filter an egress or DLP control (ISC-47)", () => {
    expect(readme).not.toMatch(/egress|\bDLP\b|data[- ]loss/i);
    expect(readme).toMatch(/reachability check/i);
  });

  test("states the fence covers only calls that traverse it (ISC-48)", () => {
    expect(readme).toMatch(/covers only calls that traverse it/i);
    expect(readme).toMatch(/wrapped server does with its own/i);
  });

  test("qualifies detection as known payload classes, never general immunity (ISC-41)", () => {
    expect(readme).toContain("known payload classes");
    expect(readme).not.toMatch(/blocks (all |any )?(prompt )?injection\b/i);
    expect(readme).not.toMatch(/immune|immunity to|prevents? (all )?injection/i);
  });

  test("the quickstart commands are copy-paste complete (ISC-32, static part)", () => {
    for (const cmd of ["bun install", "bun run build", "./dist/mcpfence verify"]) {
      expect(readme).toContain(cmd);
    }
  });
});
