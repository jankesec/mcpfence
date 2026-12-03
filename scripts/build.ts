import { existsSync, writeFileSync, chmodSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const distDir = join(root, "dist");
const binPath = join(distDir, "mcpfence");

const result = await Bun.build({
  entrypoints: [join(root, "src", "cli.ts")],
  outdir: distDir,
  target: "bun",
  minify: false,
});

if (!result.success) {
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}

const out = result.outputs[0];
if (!out) {
  console.error("build produced no output");
  process.exit(1);
}

let code = await out.text();
const shebang = "#!/usr/bin/env bun\n";
if (!code.startsWith("#!")) code = shebang + code;

mkdirSync(distDir, { recursive: true });
writeFileSync(binPath, code);
chmodSync(binPath, 0o755);

// Bun.build wrote an intermediate cli.js next to our executable; remove it so
// dist/ holds exactly the entry.
const intermediate = join(distDir, "cli.js");
if (existsSync(intermediate)) rmSync(intermediate);

console.error(`built ${binPath}`);
