/**
 * Builds the standalone C reference LRAT checker (`native/lrat-check.c`) for `kernel_checked`
 * or generates a pinned `zerolang-hol-checker-lock-v1` lockfile for an externally compiled
 * HOL4/CakeML `cake_lpr` / `cake_lsr` executable (`mechanized_certified`).
 *
 * Usage:
 *   node scripts/build-hol-check.ts --mode native-ref --out <bin> --lock-out <lock.json> [--fragment <id>]
 *   node scripts/build-hol-check.ts --mode hol4-lock --binary <bin> --basis-ffi <c> \
 *     --backend cake_lpr --hol4-commit <40-hex> --cakeml-commit <40-hex> --lock-out <lock.json> [--fragment <id>]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import {
  getCertifiedFragmentSpec,
  X64_SCALAR_LEAF_V1_ID,
} from "../src/verify/certified-fragments.ts";
import { HOL_CHECKER_LOCK_SCHEMA, type HolCheckerLockfile } from "../src/verify/mechanized-cert.ts";

function sha256File(path: string): string {
  return "sha256:" + createHash("sha256").update(readFileSync(path)).digest("hex");
}

function argValue(args: readonly string[], flag: string): string | null {
  for (let i = 0; i < args.length - 1; i++) {
    if (args[i] === flag) return args[i + 1]!;
  }
  return null;
}

function main(): void {
  const args = process.argv.slice(2);
  const mode = argValue(args, "--mode") ?? "native-ref";
  const lockOut = argValue(args, "--lock-out");
  if (lockOut === null) {
    process.stderr.write("error: --lock-out <path> is required\n");
    process.exit(2);
  }
  const fragmentId = argValue(args, "--fragment") ?? X64_SCALAR_LEAF_V1_ID;
  const fragmentSpec = getCertifiedFragmentSpec(fragmentId);
  if (fragmentSpec === null) {
    process.stderr.write(`error: unsupported --fragment '${fragmentId}'\n`);
    process.exit(2);
  }

  if (mode === "native-ref") {
    const outBin = argValue(args, "--out");
    if (outBin === null) {
      process.stderr.write("error: --out <binary-path> is required for --mode native-ref\n");
      process.exit(2);
    }
    const srcPath = resolve(join(import.meta.dirname, "..", "native", "lrat-check.c"));
    mkdirSync(dirname(resolve(outBin)), { recursive: true });
    const cc = spawnSync(
      "clang",
      ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", srcPath, "-o", outBin],
      { encoding: "utf8" },
    );
    if (cc.status !== 0) {
      process.stderr.write(`clang failed:\n${cc.stderr}\n`);
      process.exit(1);
    }
    chmodSync(outBin, 0o755);
    const lock: HolCheckerLockfile = {
      schema: HOL_CHECKER_LOCK_SCHEMA,
      checker_id: "zero-lrat-c-ref-v1",
      checker_origin: "unproved_native",
      backend: "lrat_c_ref",
      fragment_id: fragmentSpec.id,
      theory_digest: fragmentSpec.theoryDigest,
      binary_sha256: sha256File(outBin),
      basis_ffi_sha256: sha256File(srcPath),
      hol4_commit: null,
      cakeml_commit: null,
    };
    mkdirSync(dirname(resolve(lockOut)), { recursive: true });
    writeFileSync(lockOut, JSON.stringify(lock, null, 2) + "\n", "utf8");
    process.stdout.write(JSON.stringify({ ok: true, outBin, lockOut, lock }) + "\n");
    return;
  }

  if (mode === "hol4-lock") {
    const binPath = argValue(args, "--binary");
    const basisFfi = argValue(args, "--basis-ffi");
    const backend = argValue(args, "--backend");
    const hol4Commit = argValue(args, "--hol4-commit");
    const cakemlCommit = argValue(args, "--cakeml-commit");
    const checkerId = argValue(args, "--checker-id") ?? "zero-hol-check-v1";
    if (
      binPath === null ||
      basisFfi === null ||
      (backend !== "cake_lpr" && backend !== "cake_lsr") ||
      hol4Commit === null ||
      cakemlCommit === null
    ) {
      process.stderr.write(
        "error: --binary, --basis-ffi, --backend (cake_lpr|cake_lsr), --hol4-commit, and --cakeml-commit are required\n",
      );
      process.exit(2);
    }
    const lock: HolCheckerLockfile = {
      schema: HOL_CHECKER_LOCK_SCHEMA,
      checker_id: checkerId,
      checker_origin: "hol4_cakeml_compiled",
      backend,
      fragment_id: fragmentSpec.id,
      theory_digest: fragmentSpec.theoryDigest,
      binary_sha256: sha256File(binPath),
      basis_ffi_sha256: sha256File(basisFfi),
      hol4_commit: hol4Commit,
      cakeml_commit: cakemlCommit,
    };
    mkdirSync(dirname(resolve(lockOut)), { recursive: true });
    writeFileSync(lockOut, JSON.stringify(lock, null, 2) + "\n", "utf8");
    process.stdout.write(JSON.stringify({ ok: true, lockOut, lock }) + "\n");
    return;
  }

  process.stderr.write(`error: unsupported --mode '${mode}'\n`);
  process.exit(2);
}

main();
