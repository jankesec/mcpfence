import { runProxy } from "./proxy";
import { loadPolicyFile, type Policy } from "./policy";
import { version, gitSha } from "./version";

const HELP = `mcpfence — local MCP tool-call fence

Usage:
  mcpfence wrap [--policy <file>] -- <server command...>
  mcpfence check --policy <file>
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
  if (cmd === "wrap") return runWrap(args.slice(1));

  process.stderr.write(`mcpfence: unknown command "${cmd}"\n\n${HELP}`);
  return 2;
}

const result = dispatch(process.argv);
if (result instanceof Promise) {
  void result.then((code) => exit(code));
} else {
  void exit(result);
}

// Flush process.stdout before process.exit so a large final result is not
// truncated: Bun writes to a pipe synchronously, so the drain wait is a no-op
// unless the stream is actually backed up.
async function exit(code: number): Promise<void> {
  const s = process.stdout as unknown as {
    writableNeedDrain?: boolean;
    once?: (event: string, cb: () => void) => void;
  };
  if (s.writableNeedDrain && typeof s.once === "function") {
    await new Promise<void>((resolve) => s.once!("drain", () => resolve()));
  }
  process.exit(code);
}
