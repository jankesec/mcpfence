import { describe, expect, test, beforeAll } from "bun:test";
import { join } from "node:path";
import { ensureBuilt, fixtureCmd, root, percentile } from "./helpers";

const proxyCmd = [join(root, "dist", "mcpfence"), "wrap", "--", ...fixtureCmd];

async function measureInitialize(cmd: string[]): Promise<number> {
  const t0 = performance.now();
  const proc = Bun.spawn(cmd, { stdin: "pipe", stdout: "pipe", stderr: "pipe", cwd: root });
  try {
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    proc.stdin.flush();
  } catch {
    /* ignore */
  }
  const reader = proc.stderr.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  const deadline = Date.now() + 5000;
  try {
    while (Date.now() < deadline) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      if (buf.includes("received initialize")) break;
    }
  } finally {
    try {
      reader.cancel();
    } catch {
      /* ignore */
    }
  }
  const t1 = performance.now();
  try {
    proc.stdin.end();
  } catch {
    /* ignore */
  }
  await proc.exited;
  return t1 - t0;
}

describe("startup", () => {
  beforeAll(async () => {
    await ensureBuilt();
  });

  test("added startup p95 <= 100ms (ISC-4)", async () => {
    const n = 20;
    const proxied: number[] = [];
    const direct: number[] = [];
    for (let i = 0; i < n; i++) {
      proxied.push(await measureInitialize(proxyCmd));
      direct.push(await measureInitialize(fixtureCmd));
    }
    const deltas = proxied.map((p, i) => p - direct[i]);
    const p95 = percentile(deltas, 0.95);
    expect(p95).toBeLessThanOrEqual(100);
  }, 60000);
});
