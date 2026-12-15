// Harness ready probe (ISA Harness section): waits until the launched fence has
// printed its `mcpfence: fenced` line on stderr. Exit 0 when ready, 1 on timeout.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const stderrPath = join(root, ".harness", "evidence", "launch.stderr");
const timeoutMs = Number(process.env.HARNESS_READY_TIMEOUT_MS ?? 20000);
const deadline = Date.now() + timeoutMs;

while (Date.now() < deadline) {
  if (existsSync(stderrPath) && readFileSync(stderrPath, "utf8").includes("mcpfence: fenced")) {
    console.log("ready");
    process.exit(0);
  }
  await Bun.sleep(100);
}
console.error(`not ready after ${timeoutMs}ms`);
process.exit(1);
