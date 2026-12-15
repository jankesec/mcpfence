import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

// The project root is the nearest ancestor directory (starting from the module
// or the running entry) that contains a package.json. Walking from the module
// directory works both in source (`src/`) and in the bundled executable
// (`dist/`).
function projectRoot(): string {
  const starts = [import.meta.dir];
  if (typeof Bun !== "undefined" && Bun.main) starts.push(dirname(Bun.main));
  starts.push(process.cwd());
  for (const start of starts) {
    let dir = start;
    for (let i = 0; i < 10; i++) {
      if (existsSync(join(dir, "package.json"))) return dir;
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return process.cwd();
}

export function version(): string {
  try {
    const pkg = JSON.parse(readFileSync(join(projectRoot(), "package.json"), "utf8")) as {
      version?: unknown;
    };
    if (typeof pkg.version === "string" && pkg.version.length > 0) return pkg.version;
  } catch {
    /* fall through */
  }
  return "0.0.0";
}

export function gitSha(): string {
  try {
    const proc = Bun.spawnSync(["git", "-C", projectRoot(), "rev-parse", "--short", "HEAD"], {
      stdout: "pipe",
      stderr: "pipe",
    });
    if (proc.exitCode === 0) {
      const out = proc.stdout.toString().trim();
      if (out.length > 0) return out;
    }
  } catch {
    /* fall through */
  }
  return "unknown";
}
