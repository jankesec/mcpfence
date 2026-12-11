// Harness doctor (ISA Harness section): checks the pieces a harness pass needs
// before anything is launched. Prints one JSON report; exit 0 only when every
// check passes.
import { accessSync, constants, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const checks: { name: string; ok: boolean; detail: string }[] = [];
const add = (name: string, ok: boolean, detail: string): void => void checks.push({ name, ok, detail });

add("bun", typeof Bun.version === "string", `bun ${Bun.version}`);
for (const f of ["src/cli.ts", "fixtures/everything-server.ts", "fixtures/policies/demo.json"]) {
  add(f, existsSync(join(root, f)), existsSync(join(root, f)) ? "present" : "missing");
}
const check = Bun.spawnSync(["bun", join(root, "src", "cli.ts"), "check", "--policy", join(root, "fixtures", "policies", "demo.json")], { stdout: "pipe", stderr: "pipe" });
add("demo policy loads", check.exitCode === 0, check.stdout.toString().trim());
try {
  mkdirSync(join(root, ".harness", "evidence"), { recursive: true });
  accessSync(join(root, ".harness", "evidence"), constants.W_OK);
  add("evidence dir writable", true, ".harness/evidence");
} catch (err) {
  add("evidence dir writable", false, (err as Error).message);
}

const ok = checks.every((c) => c.ok);
console.log(JSON.stringify({ ok, checks }, null, 2));
process.exit(ok ? 0 : 1);
