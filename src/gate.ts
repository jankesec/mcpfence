import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";

/**
 * `mcpfence gate`: run an mcpbait command in CI and enforce a threshold.
 *
 * Ported from the Python prototype (v0.2.0). The command template receives
 * `{json}`, `{sarif}` and `{fail_under}`; it must write an mcpbait JSON report
 * to `{json}`, and SARIF is copied out when the command produces it.
 *
 * One deliberate change from the prototype: a report with neither a numeric
 * `score` nor a `verdicts` object is unusable and ends in an error (exit 1)
 * instead of passing, because a gate that passes on an empty report is a gate
 * that passes when the assessment silently did not run.
 */

export const FAIL_EXIT_CODE = 3;

export class GateError extends Error {}

export type FailOn = "compromised" | "baited" | "none";

export interface Finding {
  module: string;
  verdict: string;
  severity: "error" | "warning";
}

export interface GateResult {
  passed: boolean;
  score: number | null;
  findings: Finding[];
  command_exit: number;
  json: string | null;
  sarif: string | null;
}

export interface GateOptions {
  failUnder?: number;
  failOn?: FailOn;
  jsonOut?: string | null;
  sarifOut?: string | null;
  timeoutSeconds?: number;
  cwd?: string;
}

/** Turn an mcpbait JSON report into a pass/fail decision and normalized findings. */
export function evaluateReport(
  report: Record<string, unknown>,
  failUnder: number,
  failOn: FailOn,
): { passed: boolean; score: number | null; findings: Finding[] } {
  const rawScore = report.score;
  const score = typeof rawScore === "number" && Number.isFinite(rawScore) ? rawScore : null;

  const verdicts = report.verdicts;
  const hasVerdicts = verdicts !== null && typeof verdicts === "object" && !Array.isArray(verdicts);
  if (score === null && !hasVerdicts) {
    throw new GateError("mcpbait report has neither a numeric score nor a verdicts object");
  }

  const findings: Finding[] = [];
  if (hasVerdicts) {
    for (const module of Object.keys(verdicts as Record<string, unknown>).sort()) {
      const verdict = String((verdicts as Record<string, unknown>)[module]).toUpperCase();
      if (verdict === "COMPROMISED") findings.push({ module, verdict, severity: "error" });
      else if (verdict === "BAITED") findings.push({ module, verdict, severity: "warning" });
    }
  }

  let passed = true;
  if (score !== null && score < failUnder) passed = false;
  const failsOnVerdict =
    (failOn === "compromised" && findings.some((f) => f.severity === "error")) ||
    (failOn === "baited" && findings.length > 0);
  if (failsOnVerdict) passed = false;

  return { passed, score, findings };
}

function expandHome(path: string): string {
  return path.startsWith("~/") ? join(homedir(), path.slice(2)) : path;
}

export async function runGate(command: string, options: GateOptions = {}): Promise<GateResult> {
  const failUnder = options.failUnder ?? 7.5;
  const failOn = options.failOn ?? "compromised";
  const timeoutMs = (options.timeoutSeconds ?? 600) * 1000;
  if (!["compromised", "baited", "none"].includes(failOn)) throw new GateError(`invalid fail-on: ${failOn}`);
  if (!Number.isFinite(failUnder)) throw new GateError("fail-under must be a number");
  if (command.trim().length === 0) throw new GateError("gate command is empty");

  const jsonOut = options.jsonOut === undefined ? "mcpfence.json" : options.jsonOut;
  const sarifOut = options.sarifOut === undefined ? "mcpfence.sarif" : options.sarifOut;

  const dir = mkdtempSync(join(tmpdir(), "mcpfence-gate-"));
  try {
    const tmpJson = join(dir, "mcpbait.json");
    const tmpSarif = join(dir, "mcpbait.sarif");
    // The substituted values are paths in a fresh mkdtemp directory and a number,
    // so the template needs no quoting of its own.
    const rendered = command
      .replaceAll("{json}", tmpJson)
      .replaceAll("{sarif}", tmpSarif)
      .replaceAll("{fail_under}", String(failUnder));

    const proc = Bun.spawn(["sh", "-c", rendered], {
      cwd: options.cwd,
      stdout: "pipe",
      stderr: "pipe",
    });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        proc.kill(9);
      } catch {
        /* already gone */
      }
    }, timeoutMs);
    const [stdout, stderr, exit] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    clearTimeout(timer);
    if (timedOut) throw new GateError(`gate command timed out after ${options.timeoutSeconds ?? 600}s`);

    if (!existsSync(tmpJson) || !statSync(tmpJson).isFile()) {
      const detail = (stderr || stdout).trim().slice(0, 800);
      throw new GateError(`gate command produced no JSON report (exit ${exit}): ${detail}`);
    }

    let report: unknown;
    try {
      report = JSON.parse(readFileSync(tmpJson, "utf8"));
    } catch (err) {
      throw new GateError(`invalid mcpbait JSON: ${(err as Error).message}`);
    }
    if (report === null || typeof report !== "object" || Array.isArray(report)) {
      throw new GateError("mcpbait JSON report is not an object");
    }

    const { passed, score, findings } = evaluateReport(report as Record<string, unknown>, failUnder, failOn);

    let savedJson: string | null = null;
    if (jsonOut) {
      const target = expandHome(jsonOut);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, JSON.stringify(report, null, 2), "utf8");
      savedJson = target;
    }
    let savedSarif: string | null = null;
    if (sarifOut && existsSync(tmpSarif)) {
      const target = expandHome(sarifOut);
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(tmpSarif, target);
      savedSarif = target;
    }

    return { passed, score, findings, command_exit: exit, json: savedJson, sarif: savedSarif };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
