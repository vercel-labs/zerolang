/**
 * pnpm can restore a package's files without their executable bit, which leaves
 * scriptc's bundled TypeScript helper (`tsc-ts`) unrunnable and makes builds fail
 * with `SC3004 TypeScript server startup: Permission denied` (observed on pnpm 11
 * after a fresh install in a new worktree).
 *
 * This restores the bit on the helpers scriptc has to exec. It is idempotent and
 * silent when the bit is already set.
 */
import { chmodSync, existsSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const root = join(process.cwd(), "node_modules", ".pnpm");
const exact = ["tsc-ts", "scriptc.exe"];
const prefixes = ["scriptc-comptime-", "scriptc-llvm-"];

function walk(dir, depth) {
  if (depth > 8) {
    return;
  }
  let entries = [];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const entry of entries) {
    const path = join(dir, entry);
    let isDirectory = false;
    try {
      isDirectory = statSync(path).isDirectory();
    } catch {
      continue;
    }
    if (isDirectory) {
      walk(path, depth + 1);
      continue;
    }
    let matched = exact.indexOf(entry) >= 0;
    for (const prefix of prefixes) {
      if (entry.startsWith(prefix) && entry.indexOf(".") < 0) {
        matched = true;
      }
    }
    if (!matched) {
      continue;
    }
    try {
      const mode = statSync(path).mode;
      if ((mode & 0o111) === 0) {
        chmodSync(path, mode | 0o755);
        process.stdout.write("fixed executable bit: " + path + "\n");
      }
    } catch {
      // A read-only store is not fatal here: the build reports the real problem.
    }
  }
}

if (existsSync(root)) {
  walk(root, 0);
}
