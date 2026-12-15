// One full harness pass (ISC-5): doctor, launch, ready, drive one feature
// through its Reach entry, capture evidence, tear down, and confirm the evidence
// is still there afterward. Every stage is recorded in
// .harness/evidence/summary.json; exit 0 only when all of them pass.
import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const evidence = join(root, ".harness", "evidence");
rmSync(join(root, ".harness"), { recursive: true, force: true });
mkdirSync(evidence, { recursive: true });

const stages: { stage: string; ok: boolean; detail: string }[] = [];
const record = (stage: string, ok: boolean, detail: string): boolean => {
  stages.push({ stage, ok, detail });
  console.error(`${ok ? "ok  " : "FAIL"} ${stage}: ${detail}`);
  return ok;
};
// Async on purpose: a blocking spawn would stop this process from copying the
// launched fence's stderr and from reaping it.
const run = async (script: string): Promise<{ code: number; out: string }> => {
  const p = Bun.spawn(["bun", join(root, "scripts", script)], { cwd: root, stdout: "pipe", stderr: "pipe" });
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
  return { code, out: (out + err).trim() };
};

let proc: ReturnType<typeof Bun.spawn> | null = null;

async function main(): Promise<void> {
  // 1. doctor
  const doctor = await run("doctor.ts");
  writeFileSync(join(evidence, "doctor.json"), doctor.out);
  if (!record("doctor", doctor.code === 0, doctor.code === 0 ? "all checks pass" : "see doctor.json")) return;

  // 2. launch (ISA Harness `launch:` line)
  const logPath = join(evidence, "audit.jsonl");
  const stderrFile = Bun.file(join(evidence, "launch.stderr"));
  proc = Bun.spawn(
    ["bun", "run", "src/cli.ts", "wrap", "--policy", "fixtures/policies/demo.json", "--", "bun", "run", "fixtures/everything-server.ts"],
    { cwd: root, stdin: "pipe", stdout: "pipe", stderr: "pipe", env: { ...process.env, MCPFENCE_LOG_PATH: logPath } },
  );
  writeFileSync(join(root, ".harness", "state.json"), JSON.stringify({ pid: proc.pid }));
  // Copy stderr into the evidence file as it arrives.
  void (async () => {
    const dec = new TextDecoder();
    let text = "";
    for await (const chunk of proc!.stderr as ReadableStream<Uint8Array>) {
      text += dec.decode(chunk, { stream: true });
      await Bun.write(stderrFile, text);
    }
  })();
  if (!record("launch", proc.pid > 0, `pid ${proc.pid}`)) return;

  // 3. ready
  const ready = await run("harness-ready.ts");
  if (!record("ready", ready.code === 0, ready.out)) return;

  // 4. drive one feature through its Reach entry: a declared call passes, an
  // undeclared call is refused with a structured error, both on the wire.
  const reader = (proc.stdout as ReadableStream<Uint8Array>).getReader();
  const dec = new TextDecoder();
  let buf = "";
  const responses: unknown[] = [];
  const call = async (id: number, method: string, params: unknown): Promise<any> => {
    (proc!.stdin as any).write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    await (proc!.stdin as any).flush();
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      const nl = buf.indexOf("\n");
      if (nl !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        try {
          const o = JSON.parse(line);
          if (o.id === id) { responses.push(o); return o; }
        } catch { /* keep reading */ }
        continue;
      }
      const chunk = await Promise.race([reader.read(), Bun.sleep(500).then(() => null)]);
      if (chunk && !chunk.done) buf += dec.decode(chunk.value, { stream: true });
    }
    return undefined;
  };
  await call(1, "initialize", {});
  const allowed = await call(2, "tools/call", { name: "echo", arguments: { text: "harness" } });
  const refused = await call(3, "tools/call", { name: "not_declared", arguments: {} });
  writeFileSync(join(evidence, "responses.jsonl"), responses.map((r) => JSON.stringify(r)).join("\n") + "\n");
  const driveOk = allowed?.result?.content?.[0]?.text === "harness" && refused?.error?.code === -32001;
  if (!record("drive", driveOk, driveOk ? "declared call passed, undeclared call refused (-32001)" : "unexpected responses, see responses.jsonl")) return;

  // 5. evidence: the log rows for what was just driven, and the chain check.
  (proc.stdin as any).end();
  await proc.exited;
  const tail = Bun.spawnSync(["bun", "src/cli.ts", "tail", "-n", "20", "--log", logPath], { cwd: root, stdout: "pipe", stderr: "pipe" });
  writeFileSync(join(evidence, "tail.jsonl"), tail.stdout.toString());
  const verify = Bun.spawnSync(["bun", "src/cli.ts", "tail", "--verify", "--log", logPath], { cwd: root, stdout: "pipe", stderr: "pipe" });
  writeFileSync(join(evidence, "verify.json"), verify.stdout.toString());
  const rows = tail.stdout.toString().trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const evidenceOk =
    verify.exitCode === 0 &&
    rows.some((r) => r.verdict === "allowed" && r.tool === "echo") &&
    rows.some((r) => r.verdict === "blocked" && r.tool === "not_declared");
  record("evidence", evidenceOk, evidenceOk ? `${rows.length} rows, chain verifies, allowed and blocked rows present` : "log rows missing or chain broken");
}

try {
  await main();
} catch (err) {
  record("harness", false, (err as Error).message);
}

// 6. teardown, always
const teardown = await run("teardown.ts");
record("teardown", teardown.code === 0, teardown.out);

// 7. the evidence must outlive the teardown
const needed = ["doctor.json", "launch.stderr", "responses.jsonl", "tail.jsonl", "verify.json", "teardown.json"];
const missing = needed.filter((f) => !existsSync(join(evidence, f)) || statSync(join(evidence, f)).size === 0);
record("evidence survives teardown", missing.length === 0, missing.length === 0 ? needed.join(", ") : `missing or empty: ${missing.join(", ")}`);

const ok = stages.every((s) => s.ok);
writeFileSync(join(evidence, "summary.json"), JSON.stringify({ ok, stages }, null, 2));
process.exit(ok ? 0 : 1);
