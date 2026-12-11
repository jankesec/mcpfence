// Harness teardown (ISA Harness section): stops the launched fence and its child
// processes. It never touches .harness/evidence, which must survive (ISC-5).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const statePath = join(root, ".harness", "state.json");
if (!existsSync(statePath)) {
  console.log(JSON.stringify({ ok: true, note: "nothing to tear down" }));
  process.exit(0);
}
const { pid } = JSON.parse(readFileSync(statePath, "utf8")) as { pid: number };

function tree(rootPid: number): number[] {
  const rows = Bun.spawnSync(["ps", "-A", "-o", "pid=,ppid="], { stdout: "pipe" }).stdout.toString().trim().split("\n").map((l) => l.trim().split(/\s+/).map(Number));
  const kids = new Map<number, number[]>();
  for (const [p, pp] of rows) if (p !== undefined && pp !== undefined) kids.set(pp, [...(kids.get(pp) ?? []), p]);
  const out = [rootPid];
  for (let i = 0; i < out.length; i++) out.push(...(kids.get(out[i]!) ?? []));
  return out;
}
// A zombie (state Z) has exited and only waits to be reaped: it counts as gone.
const alive = (p: number): boolean => {
  const st = Bun.spawnSync(["ps", "-o", "stat=", "-p", String(p)], { stdout: "pipe", stderr: "ignore" }).stdout.toString().trim();
  return st.length > 0 && !st.startsWith("Z");
};

const pids = tree(pid);
for (const p of pids.reverse()) { try { process.kill(p, "SIGTERM"); } catch { /* already gone */ } }
await Bun.sleep(500);
for (const p of pids) if (alive(p)) { try { process.kill(p, "SIGKILL"); } catch { /* gone */ } }
await Bun.sleep(100);
const leftovers = pids.filter(alive);
const report = { ok: leftovers.length === 0, stopped: pids.length - leftovers.length, leftovers };
writeFileSync(join(root, ".harness", "evidence", "teardown.json"), JSON.stringify(report, null, 2));
console.log(JSON.stringify(report));
process.exit(report.ok ? 0 : 1);
