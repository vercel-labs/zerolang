/**
 * Goal-side quantifier unrolling (`forall_stride` / per-invariant `unroll`) and the pointer
 * cancellation that makes it useful.
 *
 * A loop that scans a constant-size block advances `forall j < hi` to `forall j < hi + stride`.
 * Discharged as one quantifier, the solver has to case-split the new block at a symbolic index,
 * which it cannot do. Unrolled, the remainder becomes `stride` instances at concrete offsets.
 * `linearAddress` then cancels `p + (X - p)` so those instances name the same bytes the routine
 * loaded, instead of two terms that only denote the same address.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { ROOT, runCli } from "../harness.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/index.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";

const FIXTURES = resolve(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

function hexBytes(hex: string): number[] {
  const bytes: number[] = [];
  for (const line of hex.split("\n")) {
    const m = /^([0-9a-f]{4}):\s*(.*)$/.exec(line.trim());
    if (m === null) continue;
    const addr = Number.parseInt(m[1] as string, 16);
    const body = ((m[2] as string).split(";")[0] as string).replace(/[^0-9a-f]/gi, "").toLowerCase();
    for (let i = 0; i + 1 < body.length; i += 2) bytes[addr + i / 2] = Number.parseInt(body.slice(i, i + 2), 16);
  }
  return bytes;
}

function specOf(name: string) {
  const parsed = parseAndValidateSpec(readFixture(name), null);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  return (parsed as { ok: true; spec: Parameters<typeof parseProofHints>[1] }).spec;
}

function emitFor(hex: readonly number[], hintsText: string) {
  const spec = specOf("foralls-scan.spec.json");
  const parsed = parseProofHints(hintsText, spec);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  const hints = (parsed as { ok: true; hints: NonNullable<Parameters<typeof emitX64ProofVcs>[2]> }).hints;
  const emitted = emitX64ProofVcs(hex, spec, hints, false, true);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  return { hints, vcs: (emitted as { ok: true; vcs: { name: string; smt2: string }[] }).vcs };
}

function runProof(hexPath: string): { status: number | null; stdout: string } {
  return runCli([
    "--experimental=prove", "prove",
    "--smt-only", "--target", "linux-x86_64",
    "--hex", hexPath,
    "--spec", join(FIXTURES, "foralls-scan.spec.json"),
    "--hints", join(FIXTURES, "foralls-scan.x86_64.proof.json"),
    "--timeout-ms", "20000",
  ]);
}

test("forall unrolling: header accepts the stride forms and refuses out-of-range or non-x86-64 ones", () => {
  const spec = specOf("foralls-scan.spec.json");
  const base = JSON.parse(readFixture("foralls-scan.x86_64.proof.json")) as Record<string, unknown>;

  const withRoot = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
  withRoot["forall_stride"] = 16;
  const ok = parseProofHints(JSON.stringify(withRoot), spec);
  assert.equal(ok.ok, true, ok.ok ? "" : `${ok.code}: ${ok.message}`);
  assert.equal((ok as { ok: true; hints: { forallStride?: number } }).hints.forallStride, 16);

  const with256 = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
  with256["forall_stride"] = 256;
  const ok256 = parseProofHints(JSON.stringify(with256), spec);
  assert.equal(ok256.ok, true, ok256.ok ? "" : `${ok256.code}: ${ok256.message}`);
  assert.equal((ok256 as { ok: true; hints: { forallStride?: number } }).hints.forallStride, 256);

  const withWasm = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
  withWasm["target"] = "wasm32";
  withWasm["reg_bindings"] = { p: "local0", len: "local1" };
  withWasm["ret_bindings"] = { index: "ret0" };
  withWasm["invariants"] = [];
  withWasm["forall_stride"] = 16;
  const okWasm = parseProofHints(JSON.stringify(withWasm), spec);
  assert.equal(okWasm.ok, true, okWasm.ok ? "" : `${okWasm.code}: ${okWasm.message}`);
  assert.equal((okWasm as { ok: true; hints: { forallStride?: number } }).hints.forallStride, 16);

  const cases: { name: string; mutate: (h: Record<string, unknown>) => void; code: string }[] = [
    { name: "stride 0", mutate: (h) => { h["forall_stride"] = 0; }, code: "hints-invalid" },
    { name: "stride 257", mutate: (h) => { h["forall_stride"] = 257; }, code: "hints-invalid" },
    { name: "stride fractional", mutate: (h) => { h["forall_stride"] = 1.5; }, code: "hints-invalid" },
    {
      name: "stride 257 on wasm32",
      mutate: (h) => {
        h["target"] = "wasm32";
        h["reg_bindings"] = { p: "local0", len: "local1" };
        h["ret_bindings"] = { index: "ret0" };
        h["invariants"] = [];
        h["forall_stride"] = 257;
      },
      code: "hints-invalid",
    },
    {
      name: "invariant unroll 0",
      mutate: (h) => {
        const inv = (h["invariants"] as Record<string, unknown>[])[0] as Record<string, unknown>;
        inv["unroll"] = 0;
      },
      code: "hints-invalid",
    },
  ];
  for (const c of cases) {
    const hints = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
    c.mutate(hints);
    const parsed = parseProofHints(JSON.stringify(hints), spec);
    assert.equal(parsed.ok, false, `${c.name}: expected a refusal`);
    assert.equal((parsed as { code: string }).code, c.code, `${c.name}: ${JSON.stringify(parsed)}`);
  }
});

test("forall unrolling: a p-relative load cancels `p + (X - p)` instead of leaving an opaque address", () => {
  const { vcs } = emitFor(hexBytes(readFixture("foralls-scan.hex")), readFixture("foralls-scan.x86_64.proof.json"));
  const all = vcs.map((v) => v.smt2).join("\n");
  assert.doesNotMatch(all, /\(bvadd s0_rdi \(bvsub qv_/, "the invariant's load must not keep `p + (j - p)`");
  assert.match(all, /\(select s0_mem qv_/, "the invariant's load must name its absolute address directly");
});

test("forall unrolling: the scanner proves, and a wrong exit path is refuted", () => {
  if (!HAS_Z3) return;
  const good = runProof(join(FIXTURES, "foralls-scan.hex"));
  assert.equal(good.status, 0, good.stdout);
  const goodRec = JSON.parse(good.stdout) as { ok: boolean; verdict: string; vcs: { name: string; status: string }[] };
  assert.equal(goodRec.verdict, "PROVED");
  assert.equal(
    goodRec.vcs.some((v) => v.status === "sat" && v.name !== "vc_non_vacuity"),
    false,
    "no proof VC may be satisfiable for the correct routine",
  );

  // Mutant: the loop stops on a byte that is *not* a newline (`je` -> `jne`), so the returned
  // index can point at a non-newline byte: the postcondition must fail, not time out.
  const dir = mkdtempSync(join(tmpdir(), "zero-foralls-"));
  try {
    const bad = readFixture("foralls-scan.hex").replace("0008: 74 05", "0008: 75 05");
    const path = join(dir, "foralls-scan-bad.hex");
    writeFileSync(path, bad);
    const res = runProof(path);
    const rec = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { name: string; status: string }[] };
    assert.equal(rec.verdict, "REFUTED");
    assert.ok(
      rec.vcs.some((v) => v.status === "sat" && v.name !== "vc_non_vacuity"),
      "a wrong routine must produce a satisfiable proof VC, not merely an unknown one",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("forall unrolling: only an exact single cancellation folds the pointer, never a richer term", () => {
  const hints = JSON.parse(readFixture("foralls-scan.x86_64.proof.json")) as {
    invariants: { expr: { args: Record<string, unknown>[] } }[];
  };
  const inv = hints.invariants[0] as { expr: { args: Record<string, unknown>[] } };
  const forall = inv.expr.args.find((a) => a["op"] === "forall_u64") as Record<string, unknown>;
  const body = forall["body"] as Record<string, unknown>;
  const load = body["a"] as Record<string, unknown>;
  // p + ((X - p) - p) is not p + (T - p): the folding must leave it alone.
  load["off"] = {
    op: "sub",
    a: { op: "sub", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "param", name: "p" } },
    b: { op: "param", name: "p" },
  };
  const { vcs } = emitFor(hexBytes(readFixture("foralls-scan.hex")), JSON.stringify(hints));
  const all = vcs.map((v) => v.smt2).join("\n");
  assert.match(all, /\(bvadd s0_rdi \(bvsub/, "a double subtraction must stay unfolded");
});
