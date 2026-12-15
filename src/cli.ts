import { runProxy } from "./proxy";
import { loadPolicyFile, type Policy } from "./policy";
import { AuditLog, defaultLogPath, readLogLines, verifyLogFile } from "./audit";
import { version, gitSha } from "./version";
import { formatReport, runVerify, verifyOk } from "./verify";
import { FAIL_EXIT_CODE, GateError, runGate, type FailOn } from "./gate";
import { runFixtureServer } from "./fixture";

const HELP = `mcpfence — local MCP tool-call fence

Usage:
  mcpfence wrap [--policy <file>] -- <server command...>
  mcpfence check --policy <file>
  mcpfence tail [-n <N>] [--log <file>] [--verify]
  mcpfence verify
  mcpfence gate --command <template> [--fail-under <n>] [--fail-on compromised|baited|none]
                [--json-out <file>] [--sarif-out <file>] [--timeout <seconds>]
  mcpfence --version
`;

function optionValue(args: string[], flag: string): string | null {
  const i = args.indexOf(flag);
  if (i === -1 || i + 1 >= args.length) return null;
  return args[i + 1] ?? null;
}

function runCheck(args: string[]): number {
  const policyPath = optionValue(args, "--policy");
  if (!policyPath) {
    process.stderr.write("mcpfence: check requires --policy <file>\n");
    return 2;
  }
  const { defects } = loadPolicyFile(policyPath);
  const report = { ok: defects.length === 0, defects };
  process.stdout.write(JSON.stringify(report) + "\n");
  return defects.length === 0 ? 0 : 1;
}

function runTail(args: string[]): number {
  const raw = optionValue(args, "-n") ?? optionValue(args, "--lines") ?? "20";
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n <= 0) {
    process.stderr.write(`mcpfence: tail requires a positive -n <N>\n`);
    return 2;
  }
  const logPath = optionValue(args, "--log") ?? defaultLogPath();
  const lines = readLogLines(logPath).filter((l) => l.trim().length > 0);

  if (args.includes("--verify")) {
    let result: { ok: boolean; rows: number; error?: string };
    try {
      result = verifyLogFile(logPath);
    } catch (err) {
      // A failure to even read the record is a verdict, not a stack trace.
      result = { ok: false, rows: 0, error: `verify failed: ${(err as Error).message}` };
    }
    process.stdout.write(JSON.stringify(result) + "\n");
    return result.ok ? 0 : 1;
  }

  for (const line of lines.slice(-n)) process.stdout.write(line + "\n");
  return 0;
}

async function runWrap(args: string[]): Promise<number> {
  const sep = args.indexOf("--");
  const opts = sep === -1 ? args : args.slice(0, sep);
  const cmd = sep === -1 ? [] : args.slice(sep + 1);
  if (cmd.length === 0) {
    process.stderr.write("mcpfence: wrap requires a server command after --\n");
    return 2;
  }

  const policyPath = optionValue(opts, "--policy");
  let policy: Policy | null = null;
  if (policyPath) {
    const { policy: p, defects } = loadPolicyFile(policyPath);
    if (defects.length > 0 || p === null) {
      process.stderr.write(JSON.stringify({ ok: false, defects }) + "\n");
      // The fence refuses to start, and the log says why (ISC-46, 50). A log
      // failure must not change the outcome: the exit code is already a refusal.
      try {
        new AuditLog().append({
          server: cmd[0] ?? "server",
          tool: null,
          method: null,
          direction: "internal",
          verdict: "blocked",
          latencyMs: 0,
          payload: policyPath,
          reason: `policy failed to load; the server was not started (${defects.length} defect${defects.length === 1 ? "" : "s"})`,
          failureClass: defects[0]?.class ?? "unreadable policy",
        });
      } catch {
        /* keep the refusal */
      }
      return 2;
    }
    policy = p;
  }

  try {
    return await runProxy({ policy, cmd });
  } catch (err) {
    process.stderr.write(`mcpfence: failed to start server: ${(err as Error).message}\n`);
    return 127;
  }
}

async function runGateCommand(args: string[]): Promise<number> {
  const command = optionValue(args, "--command");
  if (!command) {
    process.stderr.write("mcpfence: gate requires --command <template>\n");
    return 2;
  }
  const num = (flag: string, fallback: number): number => {
    const raw = optionValue(args, flag);
    return raw === null ? fallback : Number(raw);
  };
  try {
    const result = await runGate(command, {
      failUnder: num("--fail-under", 7.5),
      failOn: (optionValue(args, "--fail-on") ?? "compromised") as FailOn,
      jsonOut: optionValue(args, "--json-out") ?? "mcpfence.json",
      sarifOut: optionValue(args, "--sarif-out") ?? "mcpfence.sarif",
      timeoutSeconds: num("--timeout", 600),
    });
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    return result.passed ? 0 : FAIL_EXIT_CODE;
  } catch (err) {
    process.stderr.write(`mcpfence gate: ${(err as Error).message}\n`);
    return err instanceof GateError ? 1 : 2;
  }
}

async function runVerifyCommand(): Promise<number> {
  try {
    const report = await runVerify();
    process.stdout.write(formatReport(report) + "\n");
    return verifyOk(report) ? 0 : 1;
  } catch (err) {
    process.stderr.write(`mcpfence: verify failed: ${(err as Error).message}\n`);
    return 2;
  }
}

function dispatch(argv: string[]): number | Promise<number> {
  const args = argv.slice(2);
  if (args.length === 0) {
    process.stderr.write(HELP);
    return 1;
  }
  const cmd = args[0];
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    process.stdout.write(`mcpfence ${version()} (${gitSha()})\n`);
    return 0;
  }
  if (cmd === "--help" || cmd === "-h" || cmd === "help") {
    process.stdout.write(HELP);
    return 0;
  }
  if (cmd === "check") return runCheck(args.slice(1));
  if (cmd === "tail") return runTail(args.slice(1));
  if (cmd === "wrap") return runWrap(args.slice(1));
  if (cmd === "verify") return runVerifyCommand();
  if (cmd === "gate") return runGateCommand(args.slice(1));
  // Internal: the fixture server `verify` starts. Not part of the public surface.
  if (cmd === "__fixture") return runFixtureServer().then(() => 0);

  process.stderr.write(`mcpfence: unknown command "${cmd}"\n\n${HELP}`);
  return 2;
}

// Natural exit via process.exitCode (not process.exit) so Bun flushes every
// pending stdout write — including a large final result — before the process
// exits. The event loop then drains on its own.
const result = dispatch(process.argv);
if (result instanceof Promise) {
  void result.then((code) => {
    process.exitCode = code;
  });
} else {
  process.exitCode = result;
}
