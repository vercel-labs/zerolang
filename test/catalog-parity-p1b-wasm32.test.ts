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

const P1B_WASM32_BUNDLES = [
  { id: "cli-wasm/opt_classify", dir: "catalog/cli/opt_classify@0.0.0/wasm32", hex: "src/wasm32/opt_classify.hex", func: "opt_classify", minCases: 10, proved: true },
  { id: "cli-wasm/opt_short_has", dir: "catalog/cli/opt_short_has@0.0.0/wasm32", hex: "src/wasm32/opt_short_has.hex", func: "opt_short_has", minCases: 11, proved: false },
  { id: "cli-wasm/env_split_eq", dir: "catalog/cli/env_split_eq@0.0.0/wasm32", hex: "src/wasm32/env_split_eq.hex", func: "env_split_eq", minCases: 9, proved: false },
  { id: "cli-wasm/exit_status_from_err", dir: "catalog/cli/exit_status_from_err@0.0.0/wasm32", hex: "src/wasm32/exit_status_from_err.hex", func: "exit_status_from_err", minCases: 12, proved: true },
  { id: "str-wasm/ascii_trim_left", dir: "catalog/str/ascii_trim_left@0.0.0/wasm32", hex: "src/wasm32/ascii_trim_left.hex", func: "ascii_trim_left", minCases: 8, proved: false },
  { id: "str-wasm/ascii_trim_right", dir: "catalog/str/ascii_trim_right@0.0.0/wasm32", hex: "src/wasm32/ascii_trim_right.hex", func: "ascii_trim_right", minCases: 7, proved: false },
  { id: "str-wasm/ascii_is_ident", dir: "catalog/str/ascii_is_ident@0.0.0/wasm32", hex: "src/wasm32/ascii_is_ident.hex", func: "ascii_is_ident", minCases: 12, proved: false },
  { id: "path-wasm/basename_off", dir: "catalog/path/basename_off@0.0.0/wasm32", hex: "src/wasm32/basename_off.hex", func: "basename_off", minCases: 10, proved: false },
  { id: "path-wasm/dirname_len", dir: "catalog/path/dirname_len@0.0.0/wasm32", hex: "src/wasm32/dirname_len.hex", func: "dirname_len", minCases: 10, proved: false },
  { id: "path-wasm/ext_off", dir: "catalog/path/ext_off@0.0.0/wasm32", hex: "src/wasm32/ext_off.hex", func: "ext_off", minCases: 10, proved: false },
  { id: "path-wasm/has_dotdot", dir: "catalog/path/has_dotdot@0.0.0/wasm32", hex: "src/wasm32/has_dotdot.hex", func: "has_dotdot", minCases: 11, proved: false },
] as const;

test("Parity Wave P1b: all 11 wasm32 cli/str/path bundles validate, verify, execute all interpreter cases, and fail closed on tamper", () => {
  for (const b of P1B_WASM32_BUNDLES) {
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
    const fmt = runCli(["fmt", "--target", "wasm32-core", "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", "wasm32-core", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const wVal = runCli(["validate-wasm", "--file", hexRel, "--json"]);
    assert.equal(wVal.status, 0, `${b.id} validate-wasm: ${wVal.stdout}${wVal.stderr}`);
    assert.equal((JSON.parse(wVal.stdout) as { ok: boolean }).ok, true);

    const intentText = readCatalogIntentForArch(join(ROOT, b.dir));
    assert.doesNotMatch(
      intentText,
      /\b(rdi|rsi|rdx|rcx|rax|edi|esi|x0|x1|x2)\b/,
      `${b.id} intent.md must document WebAssembly ABI, not native registers`,
    );
  }

  // Tamper refusal
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p1b-tamper-"));
  try {
    const copyDir = join(tmp, "opt_classify@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/cli/opt_classify@0.0.0/wasm32"), copyDir);
    const hexPath = join(copyDir, "src/wasm32/opt_classify.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P1b: Tier P2 wasm32 cli bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p1b-prove-"));
  try {
    for (const b of P1B_WASM32_BUNDLES) {
      if (!b.proved) continue;
      const parsed = parseHexInput(readFileSync(join(ROOT, b.dir, "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      if (!parsed.ok) continue;
      const wasmPath = join(tmp, `${b.func}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const pr = runCli([
        "--experimental=prove",
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wasmPath,
        "--func",
        b.func,
        "--spec",
        join(b.dir, "spec.json"),
        "--hints",
        join(b.dir, "proof/wasm32/proof.json"),
        "--solver",
        "z3",
        "--no-cache",
      ]);
      assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
      const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
      assert.equal(rep.ok, true);
      assert.equal(rep.verdict, "PROVED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P1b: catalog search resolves Rosetta aliases for wasm32 cli/str/path routines", () => {
  for (const [q, expected] of [
    ["getenv", "cli-wasm/env_split_eq@0.0.0"],
    ["errno", "cli-wasm/exit_status_from_err@0.0.0"],
    ["trim", "str-wasm/ascii_trim_left@0.0.0"],
    ["ident", "str-wasm/ascii_is_ident@0.0.0"],
    ["basename", "path-wasm/basename_off@0.0.0"],
    ["dirname", "path-wasm/dirname_len@0.0.0"],
    ["extname", "path-wasm/ext_off@0.0.0"],
    ["dotdot", "path-wasm/has_dotdot@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "wasm32-core", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }
});
