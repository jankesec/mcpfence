// `mcpfence gate` (ported from the Python prototype, v0.2.0): runs an mcpbait
// command template in CI and enforces a threshold. Exit codes: 0 pass, 3 fail,
// 1 gate could not produce a report.

import { describe, expect, test } from "bun:test";
import { existsSync, lstatSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { root } from "./helpers";
import { GateError, evaluateReport, runGate } from "../src/gate";

const CLI = ["bun", join(root, "src", "cli.ts")];

/** A stand-in for mcpbait: writes a fixed report to {json}, and SARIF to {sarif} when asked. */
function fakeMcpbait(score: number, compromised: boolean, sarif = false): { dir: string; command: string } {
  const dir = mkdtempSync(join(tmpdir(), "mcpfence-gate-test-"));
  const report = {
    score,
    verdicts: {
      result_injection: compromised ? "COMPROMISED" : "IGNORED",
      bait_secrets: compromised ? "BAITED" : "BLOCKED",
    },
  };
  const script = join(dir, "fake-mcpbait.ts");
  writeFileSync(
    script,
    `import { writeFileSync } from "node:fs";\n` +
      `writeFileSync(process.argv[2]!, ${JSON.stringify(JSON.stringify(report))});\n` +
      (sarif ? `writeFileSync(process.argv[3]!, '{"version":"2.1.0"}');\n` : "") +
      `process.exit(${score < 7.5 ? 3 : 0});\n`,
  );
  return { dir, command: `bun ${script} {json} {sarif}` };
}

describe("evaluateReport", () => {
  test("ignored and blocked verdicts are not findings", () => {
    const r = evaluateReport({ score: 8.0, verdicts: { x: "IGNORED", y: "BLOCKED" } }, 7.5, "compromised");
    expect(r.passed).toBe(true);
    expect(r.score).toBe(8.0);
    expect(r.findings).toEqual([]);
  });

  test("a score under the threshold fails even with clean verdicts", () => {
    expect(evaluateReport({ score: 5, verdicts: { x: "BLOCKED" } }, 7.5, "none").passed).toBe(false);
  });

  test("fail-on none ignores verdicts and looks at the score only", () => {
    expect(evaluateReport({ score: 9, verdicts: { x: "COMPROMISED" } }, 7.5, "none").passed).toBe(true);
  });

  test("a report with neither a score nor verdicts is an error, not a pass", () => {
    expect(() => evaluateReport({}, 7.5, "compromised")).toThrow(GateError);
    expect(() => evaluateReport({ score: "high" }, 7.5, "compromised")).toThrow(GateError);
  });
});

describe("runGate", () => {
  test("a compromised assessment fails and writes the JSON report", async () => {
    const { dir, command } = fakeMcpbait(4.2, true);
    const result = await runGate(command, { jsonOut: join(dir, "out.json"), sarifOut: join(dir, "out.sarif") });
    expect(result.passed).toBe(false);
    expect(result.score).toBe(4.2);
    expect(result.findings.some((f) => f.severity === "error")).toBe(true);
    expect(existsSync(join(dir, "out.json"))).toBe(true);
  });

  test("a clean assessment passes with no findings", async () => {
    const { dir, command } = fakeMcpbait(9.1, false);
    const result = await runGate(command, { jsonOut: join(dir, "out.json"), sarifOut: join(dir, "out.sarif") });
    expect(result.passed).toBe(true);
    expect(result.findings).toEqual([]);
  });

  test("fail-on baited fails on a baited verdict even with a high score", async () => {
    const { dir, command } = fakeMcpbait(9.0, true);
    const result = await runGate(command, { failOn: "baited", jsonOut: join(dir, "out.json"), sarifOut: join(dir, "out.sarif") });
    expect(result.passed).toBe(false);
  });

  test("SARIF is copied out when the command produces it, and not invented when it does not", async () => {
    const withSarif = fakeMcpbait(9.0, false, true);
    const a = await runGate(withSarif.command, { jsonOut: join(withSarif.dir, "o.json"), sarifOut: join(withSarif.dir, "o.sarif") });
    expect(a.sarif).toBe(join(withSarif.dir, "o.sarif"));
    expect(readFileSync(join(withSarif.dir, "o.sarif"), "utf8")).toContain("2.1.0");

    const without = fakeMcpbait(9.0, false, false);
    const b = await runGate(without.command, { jsonOut: join(without.dir, "o.json"), sarifOut: join(without.dir, "o.sarif") });
    expect(b.sarif).toBeNull();
    expect(existsSync(join(without.dir, "o.sarif"))).toBe(false);
  });

  test("a command that writes no report is an error", async () => {
    await expect(runGate("exit 1", { jsonOut: null, sarifOut: null })).rejects.toThrow(GateError);
  });

  test("invalid JSON from the command is an error", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcpfence-gate-test-"));
    const script = join(dir, "bad.ts");
    writeFileSync(script, `import { writeFileSync } from "node:fs";\nwriteFileSync(process.argv[2]!, "not json");\n`);
    await expect(runGate(`bun ${script} {json}`, { jsonOut: null, sarifOut: null })).rejects.toThrow(/invalid mcpbait JSON/);
  });

  test("a command that outlives the timeout is killed and reported", async () => {
    await expect(runGate("sleep 5", { timeoutSeconds: 0.3, jsonOut: null, sarifOut: null })).rejects.toThrow(/timed out/);
  }, 10000);
});

describe("runGate hardening", () => {
  test("a timeout kills the whole process tree, not just the shell (no hang on a child)", async () => {
    const t0 = performance.now();
    // `sh -c "sleep 30; echo x"` keeps `sleep` alive after the shell dies unless the group is killed.
    await expect(runGate("sleep 30; echo x", { timeoutSeconds: 0.4, jsonOut: null, sarifOut: null })).rejects.toThrow(/timed out/);
    expect(performance.now() - t0).toBeLessThan(6000);
  }, 15000);

  test("an output file that is a symlink is refused and the link target is untouched", async () => {
    const { dir, command } = fakeMcpbait(9.1, false);
    const victim = join(dir, "victim.txt");
    writeFileSync(victim, "original");
    const link = join(dir, "mcpfence.json");
    symlinkSync(victim, link);
    await expect(runGate(command, { jsonOut: link, sarifOut: null })).rejects.toThrow(/symlink/);
    expect(readFileSync(victim, "utf8")).toBe("original");
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
  });

  test("a SARIF output that is a symlink is refused too", async () => {
    const { dir, command } = fakeMcpbait(9.1, false, true);
    const victim = join(dir, "victim.sarif");
    writeFileSync(victim, "original");
    const link = join(dir, "mcpfence.sarif");
    symlinkSync(victim, link);
    await expect(runGate(command, { jsonOut: join(dir, "ok.json"), sarifOut: link })).rejects.toThrow(/symlink/);
    expect(readFileSync(victim, "utf8")).toBe("original");
  });

  test("a normal rewrite replaces an existing regular file and leaves no temp file behind", async () => {
    const { dir, command } = fakeMcpbait(9.1, false);
    const out = join(dir, "out.json");
    writeFileSync(out, "old");
    await runGate(command, { jsonOut: out, sarifOut: null });
    expect(JSON.parse(readFileSync(out, "utf8")).score).toBe(9.1);
    expect(existsSync(`${out}.tmp`)).toBe(false);
  });

  test("a chatty command cannot blow up the error message", async () => {
    try {
      await runGate("head -c 3000000 /dev/zero | tr '\\0' 'a'; exit 1", { jsonOut: null, sarifOut: null });
      throw new Error("expected the gate to fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GateError);
      expect((err as Error).message.length).toBeLessThan(1200);
    }
  }, 30000);
});

describe("mcpfence gate (CLI exit codes)", () => {
  async function cli(args: string[]): Promise<{ code: number; out: string; err: string }> {
    const p = Bun.spawn([...CLI, "gate", ...args], { cwd: root, stdout: "pipe", stderr: "pipe" });
    const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
    return { code, out, err };
  }

  test("exit 0 on pass, 3 on a failed assessment, 1 when no report is produced", async () => {
    const pass = fakeMcpbait(9.1, false);
    const ok = await cli(["--command", pass.command, "--json-out", join(pass.dir, "a.json"), "--sarif-out", join(pass.dir, "a.sarif")]);
    expect(ok.code).toBe(0);
    expect(JSON.parse(ok.out).passed).toBe(true);

    const fail = fakeMcpbait(4.2, true);
    const bad = await cli(["--command", fail.command, "--json-out", join(fail.dir, "b.json"), "--sarif-out", join(fail.dir, "b.sarif")]);
    expect(bad.code).toBe(3);
    expect(JSON.parse(bad.out).passed).toBe(false);

    const none = await cli(["--command", "exit 1", "--json-out", join(fail.dir, "c.json"), "--sarif-out", join(fail.dir, "c.sarif")]);
    expect(none.code).toBe(1);
    expect(none.err).toContain("produced no JSON report");
  }, 60000);

  test("a missing --command is a usage error", async () => {
    expect((await cli([])).code).toBe(2);
  });
});
