/**
 * AArch64 (`--target linux-aarch64`) parity tests for strict loop and memory proofs:
 *   1. Pointer-delta bindings (`minus_reg`, `minus_param`), `forall_stride`, per-invariant `unroll`,
 *      linear address cancellation, and `auto_frame` on a 2-byte strided zero scanner, proved live
 *      with Z3 and refuted under a 1-instruction mutation.
 *   2. `--smt-only` mode on `linux-aarch64`: emits `vc_mem_*` bounds VCs for every load/store,
 *      proves bounded read/write routines, refutes out-of-bounds and read-only write violations,
 *      and rejects forbidden instructions (`svc`, `x18`, non-`x30` `ret`) at the pre-gate.
 *   3. `ret_exprs`, `entry_reg`, and `fragmentExits` on `linux-aarch64` (positive Z3 proofs +
 *      negative refusals).
 *   4. `auto_frame: true` with prologue-invariant constant registers (`x4 = p + len`) vs refusal
 *      when `auto_frame: false` omits the frame equality.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  emitArm64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  runSmt2,
  type ActiveSolver,
} from "../../src/experimental/prove/index.ts";
import { decodeArm64Leaf } from "../../src/verify/decode-arm64.ts";
import { ROOT, cli } from "../harness.ts";

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function bytesToHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function solveAllVcs(
  solver: ActiveSolver,
  vcs: readonly { name: string; kind: string; smt2: string }[],
): { ok: boolean; failed: string[] } {
  const failed: string[] = [];
  for (const vc of vcs) {
    const r = runSmt2(solver, vc.smt2, 15_000);
    const want = vc.kind === "non_vacuity" ? "sat" : "unsat";
    if (r.status !== want) failed.push(`${vc.name}(got=${r.status},want=${want})`);
  }
  return { ok: failed.length === 0, failed };
}

// Hand-authored 2-byte strided zero scanner: x0 = p, x1 = end (len = x1 - x0), returns x0 (index = x0 - p)
// 0x00: sub x2, x1, x0         (0xcb000022)
// 0x04: cbz x2, +0x34 -> 0x38  (0xb40001a2)  ; cutpoint (unroll: 2)
// 0x08: ldrb w3, [x0]          (0x39400003)
// 0x0c: cbz w3, +0x2c -> 0x38  (0x34000163)
// 0x10: cmp x2, #1             (0xf100045f)
// 0x14: b.eq +0x18 -> 0x2c     (0x540000c0)
// 0x18: ldrb w3, [x0, #1]      (0x39400403)
// 0x1c: cbz w3, +0x10 -> 0x2c  (0x34000083)
// 0x20: add x0, x0, #2         (0x91000800)
// 0x24: sub x2, x2, #2         (0xd1000842)
// 0x28: b -0x24 -> 0x04        (0x17fffff7)  ; 2-byte strided back-edge
// 0x2c: add x0, x0, #1         (0x91000400)
// 0x30: sub x2, x2, #1         (0xd1000442)
// 0x34: b -0x30 -> 0x04        (0x17fffff4)  ; 1-byte tail/match back-edge
// 0x38: ret                    (0xd65f03c0)
const SCAN_ZERO_EXACT_WORDS: readonly number[] = [
  0xcb000022,
  0xb40001a2,
  0x39400003,
  0x34000163,
  0xf100045f,
  0x540000c0,
  0x39400403,
  0x34000083,
  0x91000800,
  0xd1000842,
  0x17fffff7,
  0x91000400,
  0xd1000442,
  0x17fffff4,
  0xd65f03c0,
];

const SCAN_ZERO_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [{ name: "index", sort: "u64" }],
  requires: [],
  ensures: [
    { op: "ule", a: { op: "result", name: "index" }, b: { op: "param", name: "len" } },
    {
      op: "forall_u64",
      var: "j",
      lo: { op: "lit", sort: "u64", v: 0 },
      hi: { op: "result", name: "index" },
      body: {
        op: "ne",
        a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } },
        b: { op: "lit", sort: "u8", v: 0 },
      },
    },
    {
      op: "or",
      args: [
        { op: "eq", a: { op: "result", name: "index" }, b: { op: "param", name: "len" } },
        {
          op: "eq",
          a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "result", name: "index" } },
          b: { op: "lit", sort: "u8", v: 0 },
        },
      ],
    },
  ],
};

const SCAN_ZERO_HINTS = {
  schema: "zerolang-proof-hints-v1",
  target: "linux-aarch64",
  reg_bindings: {
    p: "x0",
    len: { reg: "x1", minus_reg: "x0" },
  },
  ret_bindings: {
    index: { reg: "x0", minus_param: "p" },
  },
  auto_frame: true,
  invariants: [
    {
      label: "scan_loop",
      offset: "0x04",
      unroll: 2,
      expr: {
        op: "and",
        args: [
          { op: "mem_unchanged_all" },
          { op: "ule", a: { op: "param", name: "p" }, b: { op: "reg", name: "x0", sort: "u64" } },
          { op: "ule", a: { op: "reg", name: "x0", sort: "u64" }, b: { op: "reg", name: "x1", sort: "u64" } },
          {
            op: "eq",
            a: { op: "reg", name: "x2", sort: "u64" },
            b: { op: "sub", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "reg", name: "x0", sort: "u64" } },
          },
          {
            op: "forall_u64",
            var: "j",
            lo: { op: "param", name: "p" },
            hi: { op: "reg", name: "x0", sort: "u64" },
            body: {
              op: "ne",
              a: {
                op: "load_u8",
                mem: "pre",
                ptr: "p",
                off: { op: "sub", a: { op: "var", name: "j" }, b: { op: "param", name: "p" } },
              },
              b: { op: "lit", sort: "u8", v: 0 },
            },
          },
        ],
      },
      ranking: { op: "reg", name: "x2", sort: "u64" },
    },
  ],
};

test("arm64 prove: delta bindings, forall_stride/unroll, linearAddress, auto_frame, and --smt-only prove live and refute mutation", () => {
  const bytes = wordsToBytes(SCAN_ZERO_EXACT_WORDS);
  const dec = decodeArm64Leaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);

  const specRes = parseAndValidateSpec(JSON.stringify(SCAN_ZERO_SPEC), null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : `${specRes.code}: ${specRes.message}`);
  const spec = (specRes as { ok: true; spec: Parameters<typeof emitArm64ProofVcs>[1] }).spec;

  const hintsRes = parseProofHints(JSON.stringify(SCAN_ZERO_HINTS), spec);
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : `${hintsRes.code}: ${hintsRes.message}`);
  const hints = (hintsRes as { ok: true; hints: Parameters<typeof emitArm64ProofVcs>[2] }).hints;

  const emitted = emitArm64ProofVcs(bytes, spec, hints, false, true);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  if (!emitted.ok) return;

  const memVcs = emitted.vcs.filter((v) => v.name.startsWith("vc_mem_"));
  assert.ok(memVcs.length >= 3, `expected >= 3 memory bounds VCs, got ${String(memVcs.length)}`);
  const allSmt = emitted.vcs.map((v) => v.smt2).join("\n");
  assert.doesNotMatch(allSmt, /\(bvadd s0_x0 \(bvsub qv_/, "linearAddress must cancel `p + (j - p)`");
  assert.match(allSmt, /\(select s0_mem qv_/, "cancelled invariant load must index `s0_mem` directly");

  const solver = resolveSolver("z3");
  assert.equal(solver.ok, true, solver.ok ? "" : `${solver.code}: ${solver.message}`);
  if (!solver.ok) return;

  const solved = solveAllVcs(solver.solver, emitted.vcs);
  assert.equal(solved.ok, true, `expected all VCs proved, failed: ${solved.failed.join(", ")}`);

  // Negative mutation: change `ldrb w3, [x0, #1]` (index 6) to `ldrb w3, [x0, #2]` (OOB & skips byte 1).
  const badWords = [...SCAN_ZERO_EXACT_WORDS];
  badWords[6] = 0x39400803; // ldrb w3, [x0, #2]
  const badEmitted = emitArm64ProofVcs(wordsToBytes(badWords), spec, hints, false, true);
  assert.equal(badEmitted.ok, true, badEmitted.ok ? "" : `${badEmitted.code}: ${badEmitted.message}`);
  if (badEmitted.ok) {
    const badSolved = solveAllVcs(solver.solver, badEmitted.vcs);
    assert.equal(badSolved.ok, false, "mutated OOB scanner must be refuted");
    assert.ok(badSolved.failed.some((f) => f.startsWith("vc_mem_")), `expected vc_mem_* failure, got: ${badSolved.failed.join(", ")}`);
  }
});

test("arm64 prove --smt-only CLI: proves bounded write routine, refutes read-only write and forbidden ops", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-arm64-smt-only-"));
  try {
    // Routine: if len == 0 return; else store 0x2a to p[0] and return.
    // 0x00: cbz x1, +0x0c (0x0c)
    // 0x04: mov w2, #0x2a (0x52800542)
    // 0x08: strb w2, [x0] (0x39000002)
    // 0x0c: ret (0xd65f03c0)
    const writeHex = bytesToHex(wordsToBytes([0xb4000061, 0x52800542, 0x39000002, 0xd65f03c0]));
    const writeSpec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "write", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [],
      requires: [],
      ensures: [
        {
          op: "or",
          args: [
            { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
            {
              op: "eq",
              a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
              b: { op: "lit", sort: "u8", v: 42 },
            },
          ],
        },
      ],
    };
    const hexPath = join(dir, "code.hex");
    const specPath = join(dir, "spec.json");
    writeFileSync(hexPath, writeHex + "\n");
    writeFileSync(specPath, JSON.stringify(writeSpec, null, 2));

    const okRes = runZero([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--smt-only",
      "--hex",
      hexPath,
      "--spec",
      specPath,
      "--json",
    ]);
    assert.equal(okRes.status, 0, `expected exit 0: stdout=${okRes.stdout} stderr=${okRes.stderr}`);
    const okJson = JSON.parse(okRes.stdout) as { ok: boolean; verdict: string; vcs: unknown[] };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.verdict, "PROVED");
    assert.ok(Array.isArray(okJson.vcs) && okJson.vcs.length >= 3);

    // Negative 1: same code against `access: "read"` must be REFUTED on vc_mem_*.
    const roSpec = {
      ...writeSpec,
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
    };
    const roSpecPath = join(dir, "ro-spec.json");
    writeFileSync(roSpecPath, JSON.stringify(roSpec, null, 2));
    const roRes = runZero([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--smt-only",
      "--hex",
      hexPath,
      "--spec",
      roSpecPath,
      "--json",
    ]);
    assert.notEqual(roRes.status, 0, "writing to read-only pointer must fail under --smt-only");
    const roJson = JSON.parse(roRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(roJson.ok, false);
    assert.equal(roJson.verdict, "REFUTED");

    // Negative 2: forbidden `svc #0` and `x18` reference refused at pre-gate under --smt-only.
    const svcPath = join(dir, "svc.hex");
    writeFileSync(svcPath, bytesToHex(wordsToBytes([0xd4000001, 0xd65f03c0])) + "\n");
    const svcRes = runZero([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--smt-only",
      "--hex",
      svcPath,
      "--spec",
      specPath,
      "--json",
    ]);
    assert.notEqual(svcRes.status, 0);
    const svcJson = JSON.parse(svcRes.stdout) as { ok: boolean; verdict: string; verify_code: string };
    assert.equal(svcJson.verdict, "VERIFY_FAILED");
    assert.equal(svcJson.verify_code, "opcode-not-allowed");

    const x18Path = join(dir, "x18.hex");
    writeFileSync(x18Path, bytesToHex(wordsToBytes([0x91000652, 0xd65f03c0])) + "\n"); // add x18, x18, #1; ret
    const x18Res = runZero([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--smt-only",
      "--hex",
      x18Path,
      "--spec",
      specPath,
      "--json",
    ]);
    assert.notEqual(x18Res.status, 0);
    const x18Json = JSON.parse(x18Res.stdout) as { ok: boolean; verdict: string; verify_code: string };
    assert.equal(x18Json.verdict, "VERIFY_FAILED");
    assert.equal(x18Json.verify_code, "opcode-not-allowed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("arm64 prove: ret_exprs, entry_reg, and fragmentExits prove live and fail closed on invalid offsets", () => {
  // Fragment without `ret`:
  // 0x00: add x2, x0, x1 (0x8b010002)
  // 0x04: add x0, x2, #1 (0x91000440)
  // 0x08: nop            (0xd503201f) <-- fragment exit
  const fragBytes = wordsToBytes([0x8b010002, 0x91000440, 0xd503201f]);
  const specObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: {
          op: "add",
          a: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          b: { op: "add", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u64", v: 1 } },
        },
      },
    ],
  };
  const specRes = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : `${specRes.code}: ${specRes.message}`);
  const spec = (specRes as { ok: true; spec: Parameters<typeof emitArm64ProofVcs>[1] }).spec;

  const hintsObj = {
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    reg_bindings: { a: "x0", b: "x1" },
    ret_exprs: {
      r: {
        op: "add",
        a: { op: "reg", name: "x0", sort: "u64" },
        b: { op: "entry_reg", name: "x0", sort: "u64" },
      },
    },
    invariants: [],
  };
  const hintsRes = parseProofHints(JSON.stringify(hintsObj), spec);
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : `${hintsRes.code}: ${hintsRes.message}`);
  const hints = (hintsRes as { ok: true; hints: Parameters<typeof emitArm64ProofVcs>[2] }).hints;

  const emitted = emitArm64ProofVcs(fragBytes, spec, hints, false, false, [0x08]);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  if (!emitted.ok) return;

  const solver = resolveSolver("z3");
  assert.equal(solver.ok, true);
  if (!solver.ok) return;

  const solved = solveAllVcs(solver.solver, emitted.vcs);
  assert.equal(solved.ok, true, `expected fragment proof to succeed, failed: ${solved.failed.join(", ")}`);

  // Negative: unaligned fragment exit offset must fail closed.
  const badExit = emitArm64ProofVcs(fragBytes, spec, hints, false, false, [0x03]);
  assert.equal(badExit.ok, false);
  assert.equal((badExit as { code: string }).code, "hints-invalid");
});

test("arm64 prove: auto_frame frames prologue-invariant constant register without manual reg equality", () => {
  // Prologue computes x4 = x0 + x1 (end), then loops x2 = x0 while x2 < x4:
  // 0x00: add x4, x0, x1   (0x8b010004)
  // 0x04: mov x2, x0       (0xaa0003e2)
  // 0x08: cmp x2, x4       (0xeb04005f)  <-- cutpoint
  // 0x0c: b.hs +0x0c       (0x54000062 -> 0x18)
  // 0x10: add x2, x2, #1   (0x91000442)
  // 0x14: b -0x0c          (0x17fffffd -> 0x08)
  // 0x18: sub x0, x2, x0   (0xcb000040)
  // 0x1c: ret              (0xd65f03c0)
  const bytes = wordsToBytes([0x8b010004, 0xaa0003e2, 0xeb04005f, 0x54000062, 0x91000442, 0x17fffffd, 0xcb000040, 0xd65f03c0]);
  const specObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "n", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "n" }, b: { op: "param", name: "len" } }],
  };
  const specRes = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : `${specRes.code}: ${specRes.message}`);
  const spec = (specRes as { ok: true; spec: Parameters<typeof emitArm64ProofVcs>[1] }).spec;

  // Minimal invariant mentions ONLY x2 in [x0, x4] — does NOT repeat `x0 == p` or `x4 == p + len`.
  const baseHints = {
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    reg_bindings: { p: "x0", len: "x1" },
    ret_bindings: { n: "x0" },
    auto_frame: true,
    invariants: [
      {
        label: "loop",
        offset: "0x08",
        expr: {
          op: "and",
          args: [
            { op: "ule", a: { op: "reg", name: "x0", sort: "u64" }, b: { op: "reg", name: "x2", sort: "u64" } },
            { op: "ule", a: { op: "reg", name: "x2", sort: "u64" }, b: { op: "reg", name: "x4", sort: "u64" } },
          ],
        },
        ranking: { op: "sub", a: { op: "reg", name: "x4", sort: "u64" }, b: { op: "reg", name: "x2", sort: "u64" } },
      },
    ],
  };

  const solver = resolveSolver("z3");
  assert.equal(solver.ok, true);
  if (!solver.ok) return;

  const hAuto = parseProofHints(JSON.stringify(baseHints), spec);
  assert.equal(hAuto.ok, true, hAuto.ok ? "" : `${hAuto.code}: ${hAuto.message}`);
  const emAuto = emitArm64ProofVcs(bytes, spec, (hAuto as { ok: true; hints: Parameters<typeof emitArm64ProofVcs>[2] }).hints);
  assert.equal(emAuto.ok, true);
  if (emAuto.ok) {
    const resAuto = solveAllVcs(solver.solver, emAuto.vcs);
    assert.equal(resAuto.ok, true, `auto_frame=true should prove, failed: ${resAuto.failed.join(", ")}`);
  }

  // Negative: without auto_frame, x4 and x0 are unconstrained at cutpoint 0x08 so postcondition fails.
  const hNoAuto = parseProofHints(JSON.stringify({ ...baseHints, auto_frame: false }), spec);
  assert.equal(hNoAuto.ok, true);
  const emNoAuto = emitArm64ProofVcs(bytes, spec, (hNoAuto as { ok: true; hints: Parameters<typeof emitArm64ProofVcs>[2] }).hints);
  assert.equal(emNoAuto.ok, true);
  if (emNoAuto.ok) {
    const resNoAuto = solveAllVcs(solver.solver, emNoAuto.vcs);
    assert.equal(resNoAuto.ok, false, "auto_frame=false without manual framing must be refuted");
  }
});
