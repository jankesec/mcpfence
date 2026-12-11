// ISC-3 (socket audit) and ISC-5 (full harness pass), run as the scripts the
// ISA names. Both are slow-ish and real: they spawn the fence and its server.

import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { root } from "./helpers";

async function sh(script: string): Promise<{ code: number; out: string; err: string }> {
  const p = Bun.spawn(["bash", join(root, "scripts", script)], { cwd: root, stdout: "pipe", stderr: "pipe" });
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  return { code, out, err };
}

describe("harness scripts", () => {
  test("socket audit: a full wrapped session and verify open zero non-loopback connections (ISC-3, 33)", async () => {
    const { code, out } = await sh("socket-audit.sh");
    const report = JSON.parse(out);
    expect(report.control, "the sampler must prove it can see a non-loopback connection").not.toBe("missed");
    expect(report.nonLoopbackConnections).toEqual([]);
    expect(report.verify.nonLoopbackConnections).toEqual([]);
    expect(code).toBe(0);
  }, 120000);

  test("full pass: every stage passes and the evidence outlives teardown (ISC-5)", async () => {
    const { code, err } = await sh("full-pass-check.sh");
    expect(err).not.toContain("FAIL");
    expect(code).toBe(0);
    const summary = JSON.parse(readFileSync(join(root, ".harness", "evidence", "summary.json"), "utf8"));
    expect(summary.ok).toBe(true);
    expect(summary.stages.map((s: { stage: string }) => s.stage)).toEqual([
      "doctor", "launch", "ready", "drive", "evidence", "teardown", "evidence survives teardown",
    ]);
    expect(existsSync(join(root, ".harness", "evidence", "tail.jsonl"))).toBe(true);
  }, 120000);
});
