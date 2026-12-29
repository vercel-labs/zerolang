/**
 * Regression coverage for the tightened `zerolang-spec-v1` path routine specs on
 * `linux-x86_64` (`catalog/path/*`) and `linux-aarch64` (`catalog/path-arm64/*`).
 *
 * Verifies via the `zero --experimental=prove` CLI (`spec-check` and `spec-eval`):
 *  - Every x86-64 and AArch64 path bundle shares an identical portable `spec.json`.
 *  - All 41 public cases per architecture plus boundary cases (`../a`, `/.a`, `/..`,
 *    `//a/b`, `a/b//c/`, etc.) satisfy `spec-eval`.
 *  - Every alternative integer output in `[-1, 0..len+1]` on every public case
 *    (including all 63 previously permitted wrong answers per architecture, such as
 *    `../a` -> 0 for `has_dotdot`) plus wrong boundary answers is rejected with
 *    `ensures-failed`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveBundleFileOnDisk } from "../../src/catalog/layout.ts";
import { ROOT, runCli } from "../harness.ts";

type PublicCase = {
  readonly name: string;
  readonly buffers: Readonly<Record<string, string>>;
  readonly params: { readonly len: number };
  readonly returns: Readonly<Record<string, number>>;
};

type PublicCasesFile = {
  readonly cases: readonly PublicCase[];
};

type SpecEvalCase = {
  readonly name: string;
  readonly inputs: { readonly path_hex: string; readonly len: number };
  readonly expected: Readonly<Record<string, number | string>>;
};

type SpecEvalReport = {
  readonly ok: boolean;
  readonly code: string;
  readonly target: string;
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly cases: readonly { readonly name: string; readonly ok: boolean; readonly code: string }[];
};

type PathBundle = {
  readonly routine: "basename_off" | "dirname_len" | "ext_off" | "has_dotdot";
  readonly target: "linux-x86_64" | "linux-aarch64";
  readonly dir: string;
  readonly retName: string;
  readonly expectedPublicCases: number;
};

type EdgeInput = {
  readonly label: string;
  readonly path: string;
  readonly expected: number;
  readonly wrong: readonly number[];
};

const PATH_SPECS: readonly PathBundle[] = [
  { routine: "basename_off", target: "linux-x86_64", dir: "catalog/path/x86_64/basename_off@0.0.0", retName: "offset", expectedPublicCases: 10 },
  { routine: "dirname_len", target: "linux-x86_64", dir: "catalog/path/x86_64/dirname_len@0.0.0", retName: "dir_len", expectedPublicCases: 10 },
  { routine: "ext_off", target: "linux-x86_64", dir: "catalog/path/x86_64/ext_off@0.0.0", retName: "offset", expectedPublicCases: 10 },
  { routine: "has_dotdot", target: "linux-x86_64", dir: "catalog/path/x86_64/has_dotdot@0.0.0", retName: "has_dotdot", expectedPublicCases: 11 },
  { routine: "basename_off", target: "linux-aarch64", dir: "catalog/path/arm64/basename_off@0.0.0", retName: "offset", expectedPublicCases: 10 },
  { routine: "dirname_len", target: "linux-aarch64", dir: "catalog/path/arm64/dirname_len@0.0.0", retName: "dir_len", expectedPublicCases: 10 },
  { routine: "ext_off", target: "linux-aarch64", dir: "catalog/path/arm64/ext_off@0.0.0", retName: "offset", expectedPublicCases: 10 },
  { routine: "has_dotdot", target: "linux-aarch64", dir: "catalog/path/arm64/has_dotdot@0.0.0", retName: "has_dotdot", expectedPublicCases: 11 },
];

const EDGE_INPUTS: Readonly<Record<PathBundle["routine"], readonly EdgeInput[]>> = {
  has_dotdot: [
    { label: "leading_dotdot_edge", path: "../a", expected: 1, wrong: [0] },
    { label: "root_dotdot_tail", path: "/..", expected: 1, wrong: [0] },
    { label: "bare_dotdot_edge", path: "..", expected: 1, wrong: [0] },
    { label: "prefix_dotdot_edge", path: "..a", expected: 0, wrong: [1] },
    { label: "suffix_dotdot_edge", path: "a..", expected: 0, wrong: [1] },
    { label: "triple_dot_mid", path: "a/.../b", expected: 0, wrong: [1] },
  ],
  ext_off: [
    { label: "root_dotfile", path: "/.a", expected: -1, wrong: [1] },
    { label: "root_dotdot_ext", path: "/..", expected: 2, wrong: [-1, 1] },
    { label: "bare_dotdot_ext", path: "..", expected: 1, wrong: [-1, 0] },
    { label: "dotfile_multi_dot", path: ".a.b", expected: 2, wrong: [-1, 0] },
    { label: "nested_dotfile_edge", path: "/a/.env", expected: -1, wrong: [3] },
    { label: "double_ext_edge", path: "a.tar.gz", expected: 5, wrong: [-1, 1] },
  ],
  basename_off: [
    { label: "double_leading_slash", path: "//a/b", expected: 4, wrong: [0, 2, 3] },
    { label: "multi_slash_trailing", path: "/a//b///c////", expected: 8, wrong: [0, 1, 4, 7] },
    { label: "bare_trailing_slashes", path: "foo///", expected: 0, wrong: [1, 3, 6] },
    { label: "all_slashes", path: "///", expected: 0, wrong: [1, 2, 3] },
  ],
  dirname_len: [
    { label: "double_leading_slash", path: "//a/b", expected: 3, wrong: [0, 1, 2, 4, 5] },
    { label: "interior_multi_slash", path: "a/b//c/", expected: 3, wrong: [0, 1, 2, 4, 5, 6, 7] },
    { label: "multi_root_child", path: "///a///", expected: 1, wrong: [0, 2, 3, 4] },
    { label: "bare_trailing_slashes", path: "foo///", expected: 0, wrong: [1, 3, 6] },
  ],
};

const U64_NEG1 = "0xffffffffffffffff";

function toSpecScalar(n: number): number | string {
  return n < 0 ? U64_NEG1 : n;
}

function buildWrongCandidates(expected: number, len: number): number[] {
  const seen = new Set<number>([-1, 0, 1, 2]);
  for (let k = 0; k <= len + 1; k++) seen.add(k);
  seen.delete(expected);
  return Array.from(seen).sort((a, b) => a - b);
}

test("catalog path specs: x86-64 and AArch64 share identical portable spec.json and pass spec-check", () => {
  for (const routine of ["basename_off", "dirname_len", "ext_off", "has_dotdot"] as const) {
    const x64Spec = resolveBundleFileOnDisk(join(ROOT, `catalog/path/x86_64/${routine}@0.0.0`), "spec.json");
    const armSpec = resolveBundleFileOnDisk(join(ROOT, `catalog/path/arm64/${routine}@0.0.0`), "spec.json");
    assert.ok(x64Spec !== null, `missing x86_64 spec.json for ${routine}`);
    assert.ok(armSpec !== null, `missing arm64 spec.json for ${routine}`);
    const x64Text = readFileSync(x64Spec.path, "utf8");
    const armText = readFileSync(armSpec.path, "utf8");
    assert.equal(armText, x64Text, `${routine} spec.json diverged between x86-64 and AArch64`);
  }

  for (const b of PATH_SPECS) {
    const specFile = resolveBundleFileOnDisk(join(ROOT, b.dir), "spec.json");
    assert.ok(specFile !== null, `${b.dir} missing spec.json`);
    const chk = runCli([
      "--experimental=prove",
      "spec-check",
      "--spec",
      specFile.path,
      "--contract",
      join(b.dir, "contract.json"),
      "--target",
      b.target,
      "--json",
    ]);
    assert.equal(chk.status, 0, `${b.dir} spec-check: ${chk.stdout}${chk.stderr}`);
    const rep = JSON.parse(chk.stdout) as { ok: boolean; target: string };
    assert.equal(rep.ok, true, `${b.dir} spec-check ok`);
    assert.equal(rep.target, b.target, `${b.dir} spec-check target`);
  }
});

test("catalog path specs: spec-eval accepts all 41 public + boundary answers and rejects all wrong alternatives on both targets", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-path-spec-eval-"));
  try {
    let x64PublicCount = 0;
    let armPublicCount = 0;

    for (const b of PATH_SPECS) {
      const pubFile = resolveBundleFileOnDisk(join(ROOT, b.dir), "tests/public.json");
      assert.ok(pubFile !== null, `${b.dir} missing tests/public.json`);
      const specFile = resolveBundleFileOnDisk(join(ROOT, b.dir), "spec.json");
      assert.ok(specFile !== null, `${b.dir} missing spec.json`);
      const pub = JSON.parse(readFileSync(pubFile.path, "utf8")) as PublicCasesFile;
      assert.equal(pub.cases.length, b.expectedPublicCases, `${b.dir} public case count`);

      const positiveCases: SpecEvalCase[] = [];
      const negativeCases: SpecEvalCase[] = [];

      for (const c of pub.cases) {
        const pathHex = c.buffers["path"] ?? "";
        const len = c.params.len;
        const expected = c.returns[b.retName];
        assert.equal(typeof expected, "number", `${b.dir} case ${c.name} missing return ${b.retName}`);
        if (typeof expected !== "number") continue;

        positiveCases.push({
          name: c.name,
          inputs: { path_hex: pathHex, len },
          expected: { [b.retName]: toSpecScalar(expected) },
        });

        for (const wrong of buildWrongCandidates(expected, len)) {
          negativeCases.push({
            name: `${c.name}_wrong_${String(wrong)}`,
            inputs: { path_hex: pathHex, len },
            expected: { [b.retName]: toSpecScalar(wrong) },
          });
        }
      }

      if (b.target === "linux-x86_64") x64PublicCount += pub.cases.length;
      else armPublicCount += pub.cases.length;

      for (const edge of EDGE_INPUTS[b.routine]) {
        const hex = Buffer.from(edge.path, "utf8").toString("hex");
        const len = edge.path.length;
        positiveCases.push({
          name: `edge_${edge.label}`,
          inputs: { path_hex: hex, len },
          expected: { [b.retName]: toSpecScalar(edge.expected) },
        });
        for (const wrong of edge.wrong) {
          negativeCases.push({
            name: `edge_${edge.label}_wrong_${String(wrong)}`,
            inputs: { path_hex: hex, len },
            expected: { [b.retName]: toSpecScalar(wrong) },
          });
        }
      }

      const posFile = join(tmpDir, `${b.target}-${b.routine}-pos.json`);
      const negFile = join(tmpDir, `${b.target}-${b.routine}-neg.json`);
      writeFileSync(posFile, JSON.stringify({ cases: positiveCases }), "utf8");
      writeFileSync(negFile, JSON.stringify({ cases: negativeCases }), "utf8");

      const posRes = runCli([
        "--experimental=prove",
        "spec-eval",
        "--spec",
        specFile.path,
        "--contract",
        join(b.dir, "contract.json"),
        "--cases",
        posFile,
        "--target",
        b.target,
        "--json",
      ]);
      assert.equal(posRes.status, 0, `${b.dir} positive spec-eval: ${posRes.stdout}${posRes.stderr}`);
      const posRep = JSON.parse(posRes.stdout) as SpecEvalReport;
      assert.equal(posRep.ok, true);
      assert.equal(posRep.target, b.target);
      assert.equal(posRep.passed, positiveCases.length);
      assert.equal(posRep.failed, 0);

      const negRes = runCli([
        "--experimental=prove",
        "spec-eval",
        "--spec",
        specFile.path,
        "--contract",
        join(b.dir, "contract.json"),
        "--cases",
        negFile,
        "--target",
        b.target,
        "--json",
      ]);
      assert.equal(negRes.status, 1, `${b.dir} negative spec-eval must fail: ${negRes.stdout}${negRes.stderr}`);
      const negRep = JSON.parse(negRes.stdout) as SpecEvalReport;
      assert.equal(negRep.ok, false);
      assert.equal(negRep.code, "spec-eval-failed");
      assert.equal(negRep.target, b.target);
      assert.equal(negRep.passed, 0, `${b.dir} accepted a wrong answer: ${JSON.stringify(negRep.cases.filter((x) => x.ok))}`);
      assert.equal(negRep.failed, negativeCases.length);
      for (const item of negRep.cases) {
        assert.equal(item.ok, false, `${b.dir} ${item.name} must fail`);
        assert.equal(item.code, "ensures-failed", `${b.dir} ${item.name} failed with ${item.code} instead of ensures-failed`);
      }
    }

    assert.equal(x64PublicCount, 41);
    assert.equal(armPublicCount, 41);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
