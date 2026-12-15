import { describe, expect, test, beforeAll } from "bun:test";
import { join } from "node:path";
import { ensureBuilt, pkgVersion, expectedSha, root } from "./helpers";

describe("version", () => {
  beforeAll(async () => {
    await ensureBuilt();
  });

  test("--version prints package version and git short SHA (ISC-2)", () => {
    const bin = join(root, "dist", "mcpfence");
    const proc = Bun.spawnSync([bin, "--version"], { stdout: "pipe", stderr: "pipe" });
    expect(proc.exitCode).toBe(0);
    const out = proc.stdout.toString().trim();
    expect(out).toContain(pkgVersion());
    expect(out).toContain(expectedSha());
  });
});
