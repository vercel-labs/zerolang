import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P1A_ARM64_BUNDLES = [
  { id: "cli-arm64/opt_classify", dir: "catalog/cli/opt_classify@0.0.0/arm64", hex: "src/aarch64/opt_classify.hex", bytes: 72, minCases: 10 },
  { id: "cli-arm64/opt_split_eq", dir: "catalog/cli/opt_split_eq@0.0.0/arm64", hex: "src/aarch64/opt_split_eq.hex", bytes: 48, minCases: 8 },
  { id: "cli-arm64/opt_short_has", dir: "catalog/cli/opt_short_has@0.0.0/arm64", hex: "src/aarch64/opt_short_has.hex", bytes: 84, minCases: 11 },
  { id: "cli-arm64/env_split_eq", dir: "catalog/cli/env_split_eq@0.0.0/arm64", hex: "src/aarch64/env_split_eq.hex", bytes: 120, minCases: 9 },
  { id: "cli-arm64/exit_status_from_err", dir: "catalog/cli/exit_status_from_err@0.0.0/arm64", hex: "src/aarch64/exit_status_from_err.hex", bytes: 84, minCases: 12 },
  { id: "str-arm64/ascii_trim_left", dir: "catalog/str/ascii_trim_left@0.0.0/arm64", hex: "src/aarch64/ascii_trim_left.hex", bytes: 52, minCases: 8 },
  { id: "str-arm64/ascii_trim_right", dir: "catalog/str/ascii_trim_right@0.0.0/arm64", hex: "src/aarch64/ascii_trim_right.hex", bytes: 60, minCases: 7 },
  { id: "str-arm64/ascii_is_ident", dir: "catalog/str/ascii_is_ident@0.0.0/arm64", hex: "src/aarch64/ascii_is_ident.hex", bytes: 124, minCases: 12 },
  { id: "path-arm64/basename_off", dir: "catalog/path/basename_off@0.0.0/arm64", hex: "src/aarch64/basename_off.hex", bytes: 76, minCases: 10 },
  { id: "path-arm64/dirname_len", dir: "catalog/path/dirname_len@0.0.0/arm64", hex: "src/aarch64/dirname_len.hex", bytes: 116, minCases: 10 },
  { id: "path-arm64/ext_off", dir: "catalog/path/ext_off@0.0.0/arm64", hex: "src/aarch64/ext_off.hex", bytes: 84, minCases: 10 },
  { id: "path-arm64/has_dotdot", dir: "catalog/path/has_dotdot@0.0.0/arm64", hex: "src/aarch64/has_dotdot.hex", bytes: 104, minCases: 11 },
] as const;

test("Parity Wave P1a: all 12 AArch64 cli/str/path bundles validate, verify, execute all v2 public cases, and fail closed on tamper", () => {
  for (const b of P1A_ARM64_BUNDLES) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    const vRep = JSON.parse(ver.stdout) as { ok: boolean; cases?: { executed: number; failed: number; skipped: number } };
    assert.equal(vRep.ok, true);
    assert.equal(vRep.cases?.failed, 0, `${b.id} failed cases`);
    assert.equal(vRep.cases?.skipped, 0, `${b.id} skipped cases`);
    assert.ok((vRep.cases?.executed ?? 0) >= b.minCases, `${b.id} executed=${String(vRep.cases?.executed)}`);

    const hexRel = join(b.dir, "code.hex");
    const fmt = runCli(["fmt", "--target", "linux-aarch64", "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", "linux-aarch64", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const parsed = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.equal(parsed.bytes.length, b.bytes);

    const intentText = readCatalogIntentForArch(join(ROOT, b.dir));
    assert.doesNotMatch(
      intentText,
      /\b(rdi|rsi|rdx|rcx|rax|edi|esi)\b/,
      `${b.id} intent.md must document AArch64 registers, not x86-64 registers`,
    );
  }

  // Tamper check
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p1a-tamper-"));
  try {
    const copyDir = join(tmp, "opt_classify@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/cli/opt_classify@0.0.0/arm64"), copyDir);
    const hexPath = join(copyDir, "src/aarch64/opt_classify.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P1a: all 12 AArch64 cli/str/path bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P1A_ARM64_BUNDLES) {
    const pr = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--profile",
      "zerolang-leaf-arm64-v1",
      "--hex",
      join(b.dir, "code.hex"),
      "--contract",
      b.dir,
      "--spec",
      join(b.dir, "spec.json"),
      "--hints",
      join(b.dir, "proof/aarch64/proof.json"),
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
    const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
    assert.equal(rep.ok, true, `${b.id} not ok`);
    assert.equal(rep.verdict, "PROVED", `${b.id} verdict=${rep.verdict}`);
  }
});

test("Parity Wave P1a: cross-arch catalog search and target-aware catalog show fallback resolve AArch64 routines", () => {
  for (const [q, expected] of [
    ["getopt", "cli-arm64/opt_split_eq@0.0.0"],
    ["getenv", "cli-arm64/env_split_eq@0.0.0"],
    ["errno", "cli-arm64/exit_status_from_err@0.0.0"],
    ["trim", "str-arm64/ascii_trim_left@0.0.0"],
    ["basename", "path-arm64/basename_off@0.0.0"],
    ["dirname", "path-arm64/dirname_len@0.0.0"],
    ["extname", "path-arm64/ext_off@0.0.0"],
    ["dotdot", "path-arm64/has_dotdot@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-aarch64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }

  // Target-aware fallback: asking for x86-64 id with --target linux-aarch64 resolves the -arm64 counterpart.
  const showArm = runCli(["catalog", "show", "--id", "cli/opt_classify", "--target", "linux-aarch64", "--compact"]);
  assert.equal(showArm.status, 0, `show fallback: ${showArm.stdout}${showArm.stderr}`);
  const showRep = JSON.parse(showArm.stdout) as { ok: boolean; id: string; target: string };
  assert.equal(showRep.ok, true);
  assert.equal(showRep.id, "cli-arm64/opt_classify@0.0.0");
  assert.equal(showRep.target, "linux-aarch64");

  // Negative: nonexistent routine with --target linux-aarch64 still fails closed with not-found.
  const missing = runCli(["catalog", "show", "--id", "cli/does_not_exist", "--target", "linux-aarch64", "--compact"]);
  assert.equal(missing.status, 1);
  assert.equal((JSON.parse(missing.stdout) as { code: string }).code, "not-found");
});
