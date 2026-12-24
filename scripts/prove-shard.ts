/**
 * Run the live-proof suite in shards.
 *
 * The suite is one `node --test` run over every proof file, and the whole run has grown past the
 * twenty-five minutes a CI job is given. Sharding keeps each job inside that budget without
 * touching the budget itself: the files are listed once, in a stable order, and each shard runs
 * its own share. With one shard this is exactly the command it replaced.
 *
 * Usage: node scripts/prove-shard.ts [--shard N] [--shards M] [--list]
 *
 * `--shard` and `--shards` come from PROVE_SHARD and PROVE_SHARDS when the flags are absent, so a
 * workflow only has to set the two variables. `--list` prints the files this shard would run,
 * which is what test/prove-shard.test.ts uses to prove the shards do not overlap and together
 * hold every file.
 */
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { ROOT } from "../test/harness.ts";

/**
 * Every file the live-proof job runs, in one stable order: the proof files, the side-channel
 * files, the independent checker, and the transfer proofs. Sorted, so a new file lands in a
 * predictable shard and no two shards ever run the same one.
 */
export function proveFiles(root: string = ROOT): string[] {
  const experimental = join(root, "test", "experimental");
  const names: string[] = readdirSync(experimental)
    .filter((name) => name.endsWith(".test.ts"))
    .filter(
      (name) =>
        name.startsWith("prove") ||
        name.startsWith("side-channel") ||
        name === "independent-proof-check.test.ts",
    )
    .map((name) => "test/experimental/" + name);
  names.push("test/ir-transfer-proofs.test.ts");
  return names.sort();
}

/** The files shard `shard` of `shards` runs, counting from one. */
export function shardOf(files: readonly string[], shard: number, shards: number): string[] {
  if (!Number.isInteger(shard) || !Number.isInteger(shards) || shards < 1 || shard < 1 || shard > shards) {
    throw new Error(`shard ${String(shard)} of ${String(shards)} is not a shard`);
  }
  return files.filter((_, index) => index % shards === shard - 1);
}

/** A whole number from 1, or the fallback when the value is absent or empty. */
function wholeCount(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined || value.trim() === "") return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1) throw new Error(`${name} must be a whole number from 1`);
  return parsed;
}

function main(argv: readonly string[]): number {
  const flag = (name: string): string | undefined => {
    const at = argv.indexOf(name);
    return at === -1 ? undefined : argv[at + 1];
  };
  const shard = wholeCount(flag("--shard") ?? process.env.PROVE_SHARD, 1, "shard");
  const shards = wholeCount(flag("--shards") ?? process.env.PROVE_SHARDS, 1, "shards");
  const files = shardOf(proveFiles(), shard, shards);
  if (argv.includes("--list")) {
    for (const file of files) process.stdout.write(file + "\n");
    return 0;
  }
  if (files.length === 0) {
    /* An empty shard would look like a pass while proving nothing, so it fails instead. */
    process.stderr.write(`prove shard ${String(shard)} of ${String(shards)} has no files\n`);
    return 1;
  }
  process.stderr.write(`prove shard ${String(shard)} of ${String(shards)}: ${String(files.length)} files\n`);
  const result = spawnSync(process.execPath, ["--test", "--test-concurrency=1", ...files], { stdio: "inherit" });
  return result.status === null ? 1 : result.status;
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exit(main(process.argv.slice(2)));
}
