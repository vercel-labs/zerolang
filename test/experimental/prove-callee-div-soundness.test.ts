import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitCalleeSummaryEntailmentVcs } from "../../src/experimental/prove/smt-x64.ts";
import { computeQuerySetDigest, resolveSolver, runSmt2, type SolvedQueryRecord } from "../../src/experimental/prove/solver.ts";
import { cli } from "../harness.ts";
import { spawnSync } from "node:child_process";

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const c = cli();
  const res = spawnSync(c.file, [...c.prefix, ...args], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("Finding 2: div trap-freedom checks are enforced at loop cutpoints even when auto_frame is false", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-div-cutpoint-"));
  try {
    // 00: 31 d2       xor edx, edx
    // 02: 48 f7 f1    div rcx           ; faults #DE if rcx == 0
    // 05: 48 85 ff    test rdi, rdi     ; loop cutpoint 0x05
    // 08: 74 05       jz 0x0f
    // 0a: 48 ff cf    dec rdi
    // 0d: eb f6       jmp 0x05
    // 0f: c3          ret
    const hexPath = join(tmpDir, "div_loop.hex");
    writeFileSync(hexPath, "31 d2 48 f7 f1 48 85 ff 74 05 48 ff cf eb f6 c3\n", "utf8");

    const hintsPath = join(tmpDir, "div_loop.proof.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        // auto_frame intentionally omitted (defaults to false)
        reg_bindings: { n: "rdi", d: "rcx" },
        ret_bindings: { q: "rax" },
        invariants: [
          {
            label: "loop",
            offset: "0x05",
            expr: { op: "lit", sort: "bool", v: true },
            ranking: { op: "reg", name: "rdi", sort: "u64" },
          },
        ],
      }),
      "utf8",
    );

    // Negative control: d (rcx) may be 0 -> div faults -> must REFUTE.
    const badSpecPath = join(tmpDir, "div_bad.spec.json");
    writeFileSync(
      badSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "n", kind: "int", sort: "u64" },
          { name: "d", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "q", sort: "u64" }],
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      "utf8",
    );
    const badRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath,
      "--spec", badSpecPath,
      "--hints", hintsPath,
      "--smt-only", "--no-cache",
      "--solver", "z3",
      "--timeout-ms", "15000",
      "--json",
    ]);
    assert.notEqual(badRes.status, 0, `expected trapping div to fail proof: ${badRes.stdout}`);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.verdict, "REFUTED");

    // Positive control: d != 0 required -> proves trap-free.
    const goodSpecPath = join(tmpDir, "div_good.spec.json");
    writeFileSync(
      goodSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "n", kind: "int", sort: "u64" },
          { name: "d", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "q", sort: "u64" }],
        requires: [
          { op: "ne", a: { op: "param", name: "d" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath,
      "--spec", goodSpecPath,
      "--hints", hintsPath,
      "--smt-only", "--no-cache",
      "--solver", "z3",
      "--timeout-ms", "15000",
      "--json",
    ]);
    assert.equal(goodRes.status, 0, `expected non-zero div to prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJson = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(goodJson.ok, true);
    assert.equal(goodJson.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Finding 3: callee entailment honors minus_reg parameter bindings and rejects mismatches", () => {
  const calleeSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
      { name: "len", kind: "int", sort: "u64" },
      { name: "k", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [],
    ensures: [
      { op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "k" } },
    ],
  });
  const calleeHintsText = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    reg_bindings: {
      p: "rdi",
      len: { reg: "rsi", minus_reg: "rdi" },
      k: { reg: "rcx", minus_reg: "rdx" },
    },
    ret_bindings: { out: "rax" },
    invariants: [],
  });
  const callerSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });

  const cSpecRes = parseAndValidateSpec(calleeSpecText, null);
  assert.equal(cSpecRes.ok, true);
  const rSpecRes = parseAndValidateSpec(callerSpecText, null);
  assert.equal(rSpecRes.ok, true);
  if (!cSpecRes.ok || !rSpecRes.ok) return;
  const cHintsRes = parseProofHints(calleeHintsText, cSpecRes.spec);
  assert.equal(cHintsRes.ok, true);
  if (!cHintsRes.ok) return;

  // (a) Caller expecting raw count in rsi (expectedMinusReg: null) must reject callee with minus_reg: rdi.
  const mismatch = emitCalleeSummaryEntailmentVcs(
    cSpecRes.spec,
    cHintsRes.hints,
    rSpecRes.spec,
    null,
    [
      { calleeParam: "p", expectedReg: "rdi", expectedMinusReg: null },
      { calleeParam: "len", expectedReg: "rsi", expectedMinusReg: null },
    ],
    [{ op: "cmp", cmpOp: "eq", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "reg", name: "rcx", sort: "u64" } }],
    [],
  );
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) {
    assert.equal(mismatch.code, "prove-callee-binding-mismatch");
  }

  // (b) Even when len's minus_reg matches, claiming rax == rcx (ignoring k's minus_reg: rdx) must be SAT (refuted),
  //     while claiming rax == rcx - rdx must be UNSAT (proved).
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3) return;
  const falseClaim = emitCalleeSummaryEntailmentVcs(
    cSpecRes.spec,
    cHintsRes.hints,
    rSpecRes.spec,
    null,
    [
      { calleeParam: "p", expectedReg: "rdi", expectedMinusReg: null },
      { calleeParam: "len", expectedReg: "rsi", expectedMinusReg: "rdi" },
    ],
    [{ op: "cmp", cmpOp: "eq", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "entry_reg", name: "rcx", sort: "u64" } }],
    [],
  );
  assert.equal(falseClaim.ok, true);
  if (falseClaim.ok) {
    const r = runSmt2("z3", falseClaim.vcs[0]!.smt2, 10_000);
    assert.equal(r.status, "sat", "claiming rax == rcx when callee proved rax == rcx - rdx must be refutable (sat)");
  }

  const trueClaim = emitCalleeSummaryEntailmentVcs(
    cSpecRes.spec,
    cHintsRes.hints,
    rSpecRes.spec,
    null,
    [
      { calleeParam: "p", expectedReg: "rdi", expectedMinusReg: null },
      { calleeParam: "len", expectedReg: "rsi", expectedMinusReg: "rdi" },
    ],
    [
      {
        op: "cmp",
        cmpOp: "eq",
        a: { op: "reg", name: "rax", sort: "u64" },
        b: { op: "bin", binOp: "sub", a: { op: "entry_reg", name: "rcx", sort: "u64" }, b: { op: "entry_reg", name: "rdx", sort: "u64" } },
      },
    ],
    [],
  );
  assert.equal(trueClaim.ok, true);
  if (trueClaim.ok) {
    const r = runSmt2("z3", trueClaim.vcs[0]!.smt2, 10_000);
    assert.equal(r.status, "unsat", "claiming rax == rcx - rdx when callee proved rax == k (rcx - rdx) must be entailed (unsat)");
  }
});

test("Finding 1: stateful callee frame_outside substitutes callee params with caller call-site args", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-stateful-callee-"));
  try {
    // Callee at 0x00 (1 byte `ret`, padded to 0x04 with nops): proves `frame_outside(st, 0, param(span))`
    // and `st[0] == pre(st[0]) + fold(len)` for `len == 0` (non-`mem_unchanged_all` stateful summary,
    // so applyCalleeSummary havocs `mem` outside the proved frame window).
    //   00: c3             ret
    //   01: 90 90 90       nop; nop; nop
    // Caller at 0x04 (7 bytes): receives `span == 8` in rcx at entry, overwrites `rcx = 16`, tail-jumps to 0x00.
    //   04: b9 10 00 00 00 mov ecx, 16
    //   09: eb f5          jmp 0x00        ; next=0x0b, target=0x00, rel8 = -11 = 0xf5
    const calleeHex = "c3";
    const linkedHex = "c3 90 90 90 b9 10 00 00 00 eb f5";
    const linkedPath = join(tmpDir, "linked.hex");
    const calleePath = join(tmpDir, "callee.hex");
    writeFileSync(calleePath, calleeHex + "\n", "utf8");
    writeFileSync(linkedPath, linkedHex + "\n", "utf8");

    const foldDef = {
      name: "lf_count",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: {
        op: "add",
        a: { op: "acc" },
        b: {
          op: "ite",
          cond: { op: "eq", a: { op: "elem" }, b: { op: "lit", sort: "u8", v: 10 } },
          then: { op: "lit", sort: "u64", v: 1 },
          else: { op: "lit", sort: "u64", v: 0 },
        },
      },
    };

    const calleeSpecPath = join(tmpDir, "callee.spec.json");
    writeFileSync(
      calleeSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "st", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16, nullable: false },
          { name: "span", kind: "int", sort: "u64" },
        ],
        returns: [],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "frame_outside", ptr: "st", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "param", name: "span" } },
          {
            op: "eq",
            a: { op: "load_u64", mem: "post", ptr: "st", off: { op: "lit", sort: "u64", v: 0 } },
            b: {
              op: "add",
              a: { op: "load_u64", mem: "pre", ptr: "st", off: { op: "lit", sort: "u64", v: 0 } },
              b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } },
            },
          },
        ],
      }),
      "utf8",
    );

    const calleeHintsPath = join(tmpDir, "callee.proof.json");
    writeFileSync(
      calleeHintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi", st: "rdx", span: "rcx" },
        ret_bindings: {},
        invariants: [],
      }),
      "utf8",
    );

    const callerHintsPath = join(tmpDir, "caller.proof.json");
    writeFileSync(
      callerHintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi", st: "rdx", span: "rcx" },
        ret_bindings: {},
        invariants: [],
      }),
      "utf8",
    );

    // Negative control: caller receives span == 8 at entry, overwrites rcx = 16 before calling callee,
    // and falsely claims frame_outside(st, 0, param(span)) (i.e. bytes 8..15 unchanged). Must REFUTE!
    const badCallerSpecPath = join(tmpDir, "caller_bad.spec.json");
    writeFileSync(
      badCallerSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 136,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "st", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16, nullable: false },
          { name: "span", kind: "int", sort: "u64" },
        ],
        returns: [],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "span" }, b: { op: "lit", sort: "u64", v: 8 } },
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "frame_outside", ptr: "st", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "param", name: "span" } },
        ],
      }),
      "utf8",
    );

    const calleeArg = `-0x4:${calleePath}:${calleeSpecPath}:${calleeHintsPath}`;
    const badRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedPath,
      "--offset", "0x4",
      "--length", "7",
      "--spec", badCallerSpecPath,
      "--hints", callerHintsPath,
      "--callee-tail", calleeArg,
      "--smt-only", "--no-cache",
      "--solver", "z3",
      "--timeout-ms", "20000",
      "--json",
    ]);
    assert.notEqual(badRes.status, 0, `expected false caller spec (span=8 vs call-site rcx=16) to fail: ${badRes.stdout}`);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string; code?: string; counterexample?: { vc_name: string } };
    assert.equal(badJson.ok, false, `badRes=${badRes.stdout}`);
    assert.equal(badJson.verdict, "REFUTED", `badRes=${badRes.stdout}`);
    assert.equal(badJson.code, "prove-refuted", `badRes=${badRes.stdout}`);
    assert.equal(badJson.counterexample?.vc_name, "vc_entry_0_ret", `expected refutation on caller postcondition vc_entry_0_ret: ${badRes.stdout}`);

    // Positive control: caller accurately claims frame_outside(st, 0, 16). Must PROVE!
    const goodCallerSpecPath = join(tmpDir, "caller_good.spec.json");
    writeFileSync(
      goodCallerSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 136,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
          { name: "st", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16, nullable: false },
          { name: "span", kind: "int", sort: "u64" },
        ],
        returns: [],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "span" }, b: { op: "lit", sort: "u64", v: 8 } },
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "frame_outside", ptr: "st", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 16 } },
        ],
      }),
      "utf8",
    );
    const goodRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedPath,
      "--offset", "0x4",
      "--length", "7",
      "--spec", goodCallerSpecPath,
      "--hints", callerHintsPath,
      "--callee-tail", calleeArg,
      "--smt-only", "--no-cache",
      "--solver", "z3",
      "--timeout-ms", "20000",
      "--json",
    ]);
    assert.equal(goodRes.status, 0, `expected true caller spec (span=16) to prove: ${goodRes.stdout} ${goodRes.stderr}`);
    const goodJson = JSON.parse(goodRes.stdout) as {
      ok: boolean;
      verdict: string;
      solved_query_set_sha256: string | null;
      solved_queries: SolvedQueryRecord[];
    };
    assert.equal(goodJson.ok, true);
    assert.equal(goodJson.verdict, "PROVED");
    assert.ok(
      goodJson.solved_queries.some((q) => q.role.startsWith("callee_") && q.role !== "callee_entailment" && q.callee_target === "-4"),
      "successful callee proof receipt must retain callee query records",
    );
    assert.ok(
      goodJson.solved_queries.some((q) => q.role === "callee_entailment" && q.callee_target === "-4"),
      "successful callee proof receipt must retain callee_entailment query records",
    );
    assert.equal(
      goodJson.solved_query_set_sha256,
      computeQuerySetDigest(goodJson.solved_queries),
      "solved_query_set_sha256 must digest all callee, entailment, and main query records",
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Review regression: divU64 before a loop cutpoint with auto_frame: true does not falsely preserve rax", () => {
  const hasZ3 = resolveSolver("z3").ok;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-div-autoframe-"));
  try {
    // Routine (19 bytes):
    //   00: 31 d2       xor edx, edx     ; rdx = 0 (rax untouched before div)
    //   02: 48 f7 f1    div rcx          ; rax = s0_rax / rcx, rdx = s0_rax % rcx
    //   05: 45 31 c0    xor r8d, r8d     ; r8 = 0
    //   08: 4c 39 c6    cmp rsi, r8      ; loop cutpoint 0x08
    //   0b: 74 05       je 0x12
    //   0d: 49 ff c0    inc r8
    //   10: eb f6       jmp 0x08
    //   12: c3          ret
    const hexPath = join(tmpDir, "div_autoframe.hex");
    writeFileSync(hexPath, "31 d2 48 f7 f1 45 31 c0 4c 39 c6 74 05 49 ff c0 eb f6 c3\n", "utf8");
    const specPath = join(tmpDir, "div_autoframe.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u64" },
          { name: "d", kind: "int", sort: "u64" },
          { name: "n", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "q", sort: "u64" }],
        requires: [
          { op: "ne", a: { op: "param", name: "d" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "q" }, b: { op: "udiv", a: { op: "param", name: "x" }, b: { op: "param", name: "d" } } },
        ],
      }),
      "utf8",
    );
    const hintsPath = join(tmpDir, "div_autoframe.proof.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        auto_frame: true,
        reg_bindings: { x: "rax", d: "rcx", n: "rsi" },
        ret_bindings: { q: "rax" },
        invariants: [
          {
            label: "loop",
            offset: "0x08",
            expr: {
              op: "and",
              args: [
                { op: "ule", a: { op: "reg", name: "r8", sort: "u64" }, b: { op: "param", name: "n" } },
                { op: "eq", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "udiv", a: { op: "param", name: "x" }, b: { op: "param", name: "d" } } },
              ],
            },
            ranking: { op: "sub", a: { op: "param", name: "n" }, b: { op: "reg", name: "r8", sort: "u64" } },
          },
        ],
      }),
      "utf8",
    );
    const res = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath,
      "--spec", specPath,
      "--hints", hintsPath,
      "--smt-only", "--no-cache",
      "--solver", "z3",
      "--timeout-ms", "15000",
      "--json",
    ]);
    assert.equal(res.status, 0, `expected divU64 before cutpoint with auto_frame: true to prove: ${res.stdout} ${res.stderr}`);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
