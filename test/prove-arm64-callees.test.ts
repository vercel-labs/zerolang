import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { parseProofHints } from "../src/experimental/prove/hints.ts";
import { emitArm64CalleeSummaryEntailmentVcs } from "../src/experimental/prove/smt-arm64.ts";

const ROOT = new URL("..", import.meta.url).pathname;

function runProve(args: string[]) {
  return spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), "--experimental=prove", ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
}

function hasZ3(): boolean {
  const r = spawnSync("z3", ["--version"], { encoding: "utf8" });
  return r.status === 0;
}

/**
 * AArch64 helper instructions (little-endian 32-bit words):
 * - `add x0, x0, #1`       = 0x91000400 -> 00 04 00 91
 * - `add x0, x0, #2`       = 0x91000800 -> 00 08 00 91
 * - `ret`                  = 0xd65f03c0 -> c0 03 5f d6
 * - `stp x29, x30, [sp, #-16]!` = 0xa9bf7bfd -> fd 7b bf a9
 * - `ldp x29, x30, [sp], #16`   = 0xa8c17bfd -> fd 7b c1 a8
 * - `sub sp, sp, #8`       = 0xd10023ff -> ff 23 00 d1
 * - `add sp, sp, #8`       = 0x910023ff -> ff 23 00 91
 * - `bl +0x10` (4 insns)   = 0x94000004 -> 04 00 00 94
 * - `bl +0x0c` (3 insns)   = 0x94000003 -> 03 00 00 94
 * - `b +0x08`  (2 insns)   = 0x14000002 -> 02 00 00 14
 * - `b +0x04`  (1 insn)    = 0x14000001 -> 01 00 00 14
 */

const CALLEE_INC1_HEX = "00 04 00 91 ; add x0, x0, #1\nc0 03 5f d6 ; ret\n";

// Caller (20 bytes): stp x29,x30,[sp,#-16]! ; bl +16 (target=20) ; add x0,x0,#1 ; ldp x29,x30,[sp],#16 ; ret
// Followed immediately at offset 20 (0x14) by callee inc1 (8 bytes):
const CALLER_BL_LINKED_HEX = [
  "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
  "04 00 00 94 ; bl +0x10 -> 0x14",          // 0x04 (0x04 + 0x10 = 0x14 = 20)
  "00 04 00 91 ; add x0, x0, #1",            // 0x08
  "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x0c
  "c0 03 5f d6 ; ret",                       // 0x10
  CALLEE_INC1_HEX,                           // 0x14..0x1b
].join("\n");

// Tail-call caller (8 bytes): add x0, x0, #1 ; b +4 (target=8)
// Followed at offset 8 by callee inc1 (8 bytes):
const CALLER_TAIL_LINKED_HEX = [
  "00 04 00 91 ; add x0, x0, #1", // 0x00
  "01 00 00 14 ; b +0x04 -> 0x08",// 0x04 (0x04 + 0x04 = 0x08 = 8)
  CALLEE_INC1_HEX,                // 0x08..0x0f
].join("\n");

const CALLEE_INC1_SPEC = JSON.stringify({
  schema: "zerolang-spec-v1",
  stack_bytes: 0,
  params: [{ name: "x", kind: "int", sort: "u64" }],
  returns: [{ name: "r", sort: "u64" }],
  requires: [],
  ensures: [
    { op: "mem_unchanged_all" },
    { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
  ],
}, null, 2);

const CALLER_INC2_SPEC = JSON.stringify({
  schema: "zerolang-spec-v1",
  stack_bytes: 16,
  params: [{ name: "x", kind: "int", sort: "u64" }],
  returns: [{ name: "r", sort: "u64" }],
  requires: [],
  ensures: [
    { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 2 } } },
  ],
}, null, 2);

test("ARM64 --callee (bl) and --callee-tail (b) emit sound VCs and prove end-to-end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-callee-"));
  const solver = hasZ3() ? "z3" : "none";
  try {
    const calleeHex = join(dir, "callee.hex");
    const calleeSpec = join(dir, "callee.spec.json");
    const callerBlHex = join(dir, "caller-bl.hex");
    const callerTailHex = join(dir, "caller-tail.hex");
    const callerSpec = join(dir, "caller.spec.json");

    writeFileSync(calleeHex, CALLEE_INC1_HEX, "utf8");
    writeFileSync(calleeSpec, CALLEE_INC1_SPEC, "utf8");
    writeFileSync(callerBlHex, CALLER_BL_LINKED_HEX, "utf8");
    writeFileSync(callerTailHex, CALLER_TAIL_LINKED_HEX, "utf8");
    writeFileSync(callerSpec, CALLER_INC2_SPEC, "utf8");

    // 1. Positive control: `bl` caller with saved/restored x30 & 16-byte aligned sp
    const blRes = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", callerBlHex,
      "--offset", "0",
      "--length", "20",
      "--spec", callerSpec,
      "--callee", `20:${calleeHex}:${calleeSpec}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assert.equal(blRes.status, 0, blRes.stdout + blRes.stderr);
    const blJson = JSON.parse(blRes.stdout) as { ok: boolean; verdict: string; vcs: { name: string }[] };
    assert.equal(blJson.ok, true);
    assert.equal(blJson.verdict, solver === "z3" ? "PROVED" : "EMITTED");
    assert.ok(blJson.vcs.some((v) => v.name.startsWith("vc_precall_")), "must emit pre-call VC for bl");
    assert.ok(blJson.vcs.some((v) => v.name.startsWith("vc_ret_integrity_")), "must emit ret-integrity VC for bl");

    // 2. Positive control: tail `b` caller delegating directly to callee
    const tailRes = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", callerTailHex,
      "--offset", "0",
      "--length", "8",
      "--spec", callerSpec,
      "--callee-tail", `8:${calleeHex}:${calleeSpec}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assert.equal(tailRes.status, 0, tailRes.stdout + tailRes.stderr);
    const tailJson = JSON.parse(tailRes.stdout) as { ok: boolean; verdict: string; vcs: { name: string }[] };
    assert.equal(tailJson.ok, true);
    assert.equal(tailJson.verdict, solver === "z3" ? "PROVED" : "EMITTED");
    assert.ok(tailJson.vcs.some((v) => v.name.startsWith("vc_precall_")), "must emit pre-call VC for tail b");

    // 3. `prove-all` DAG integration with `depends_on` + `callees` / `callee_tails` on linux-aarch64
    const manifestPath = join(dir, "prove-all.json");
    writeFileSync(
      manifestPath,
      JSON.stringify({
        schema: "zerolang-prove-all-manifest-v1",
        targets: [
          {
            id: "arm64_inc1",
            target: "linux-aarch64",
            hex: "callee.hex",
            spec: "callee.spec.json",
          },
          {
            id: "arm64_inc2_bl",
            depends_on: ["arm64_inc1"],
            target: "linux-aarch64",
            hex: "caller-bl.hex",
            offset: "0",
            length: "20",
            spec: "caller.spec.json",
            smt_only: true,
            callees: ["20:callee.hex:callee.spec.json"],
          },
          {
            id: "arm64_inc2_tail",
            depends_on: ["arm64_inc1"],
            target: "linux-aarch64",
            hex: "caller-tail.hex",
            offset: "0",
            length: "8",
            spec: "caller.spec.json",
            smt_only: true,
            callee_tails: ["8:callee.hex:callee.spec.json"],
          },
        ],
      }, null, 2),
      "utf8",
    );
    const allRes = runProve([
      "prove-all",
      "--manifest", manifestPath,
      "--solver", solver,
      "--no-cache",
    ]);
    assert.equal(allRes.status, 0, allRes.stdout + allRes.stderr);
    const allJson = JSON.parse(allRes.stdout) as { ok: boolean; waves: string[][]; total: number; failed: number };
    assert.equal(allJson.ok, true);
    assert.equal(allJson.total, 3);
    assert.equal(allJson.failed, 0);
    assert.deepEqual(allJson.waves[0], ["arm64_inc1"]);
    assert.equal(allJson.waves.length, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ARM64 --callee / --callee-tail fail closed on missing summary, byte mismatch, clobbered x30, misaligned sp, and bad tail sp", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-callee-neg-"));
  const solver = hasZ3() ? "z3" : "none";
  try {
    const calleeHex = join(dir, "callee.hex");
    const wrongCalleeHex = join(dir, "wrong-callee.hex");
    const calleeSpec = join(dir, "callee.spec.json");
    const callerBlHex = join(dir, "caller-bl.hex");
    const callerSpec = join(dir, "caller.spec.json");

    writeFileSync(calleeHex, CALLEE_INC1_HEX, "utf8");
    writeFileSync(wrongCalleeHex, "00 08 00 91\nc0 03 5f d6\n", "utf8");
    writeFileSync(calleeSpec, CALLEE_INC1_SPEC, "utf8");
    writeFileSync(callerBlHex, CALLER_BL_LINKED_HEX, "utf8");
    writeFileSync(callerSpec, CALLER_INC2_SPEC, "utf8");

    // Negative 1: `bl` with no `--callee` -> refused (`prove-unmodeled-insn`)
    const noCallee = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", callerBlHex,
      "--offset", "0",
      "--length", "20",
      "--spec", callerSpec,
      "--smt-only",
      "--solver", "none",
    ]);
    assert.equal(noCallee.status, 1);
    assert.equal((JSON.parse(noCallee.stdout) as { code: string }).code, "prove-unmodeled-insn");

    // Negative 2: `--callee` bytes disagree with linked image -> refused (`prove-callee-bytes-mismatch`)
    const mismatch = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", callerBlHex,
      "--offset", "0",
      "--length", "20",
      "--spec", callerSpec,
      "--callee", `20:${wrongCalleeHex}:${calleeSpec}`,
      "--smt-only",
      "--solver", "none",
    ]);
    assert.equal(mismatch.status, 1);
    assert.equal((JSON.parse(mismatch.stdout) as { code: string }).code, "prove-callee-bytes-mismatch");

    // Negative 3: `--callee` on unsupported wasm32 target -> exit 2 usage error
    const badTarget = runProve([
      "prove",
      "--target", "wasm32",
      "--hex", callerBlHex,
      "--spec", callerSpec,
      "--callee", `20:${calleeHex}:${calleeSpec}`,
      "--solver", "none",
    ]);
    assert.notEqual(badTarget.status, 0);

    // Negative 4 (requires Z3): `bl` WITHOUT saving/restoring `x30` -> REFUTED (`vc_ret_integrity`)
    if (solver === "z3") {
      // Caller (12 bytes): bl +0x0c (target=12) ; add x0, x0, #1 ; ret  (forgets to save/restore x30!)
      const badLrHex = join(dir, "bad-lr.hex");
      writeFileSync(
        badLrHex,
        ["03 00 00 94 ; bl +0x0c -> 12", "00 04 00 91 ; add x0, x0, #1", "c0 03 5f d6 ; ret", CALLEE_INC1_HEX].join("\n"),
        "utf8",
      );
      const badLrRes = runProve([
        "prove",
        "--target", "linux-aarch64",
        "--hex", badLrHex,
        "--offset", "0",
        "--length", "12",
        "--spec", callerSpec,
        "--callee", `12:${calleeHex}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
      ]);
      assert.equal(badLrRes.status, 1, "caller clobbering x30 via bl without saving/restoring must be REFUTED");
      assert.equal((JSON.parse(badLrRes.stdout) as { verdict: string }).verdict, "REFUTED");

      // Negative 5: `bl` with misaligned sp (`sub sp, sp, #8` before `bl`) -> REFUTED (AAPCS64 16-byte SP alignment)
      const badSpHex = join(dir, "bad-sp.hex");
      writeFileSync(
        badSpHex,
        [
          "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
          "ff 23 00 d1 ; sub sp, sp, #8",            // 0x04 (misaligns sp!)
          "05 00 00 94 ; bl +0x14 -> 0x1c (28)",     // 0x08
          "ff 23 00 91 ; add sp, sp, #8",            // 0x0c
          "00 04 00 91 ; add x0, x0, #1",            // 0x10
          "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x14
          "c0 03 5f d6 ; ret",                       // 0x18
          CALLEE_INC1_HEX,                           // 0x1c (28)
        ].join("\n"),
        "utf8",
      );
      const badSpRes = runProve([
        "prove",
        "--target", "linux-aarch64",
        "--hex", badSpHex,
        "--offset", "0",
        "--length", "28",
        "--spec", callerSpec,
        "--callee", `28:${calleeHex}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
      ]);
      assert.equal(badSpRes.status, 1, "misaligned sp at bl must be REFUTED");
      assert.equal((JSON.parse(badSpRes.stdout) as { verdict: string }).verdict, "REFUTED");

      // Negative 6: tail `b` with unrestored sp (`sub sp, sp, #16 ; b callee`) -> REFUTED
      const badTailHex = join(dir, "bad-tail.hex");
      writeFileSync(
        badTailHex,
        [
          "ff 43 00 d1 ; sub sp, sp, #16", // 0x00
          "00 04 00 91 ; add x0, x0, #1",  // 0x04
          "01 00 00 14 ; b +0x04 -> 12",   // 0x08
          CALLEE_INC1_HEX,                 // 0x0c (12)
        ].join("\n"),
        "utf8",
      );
      const badTailRes = runProve([
        "prove",
        "--target", "linux-aarch64",
        "--hex", badTailHex,
        "--offset", "0",
        "--length", "12",
        "--spec", callerSpec,
        "--callee-tail", `12:${calleeHex}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
      ]);
      assert.equal(badTailRes.status, 1, "tail call with unrestored sp must be REFUTED");
      assert.equal((JSON.parse(badTailRes.stdout) as { verdict: string }).verdict, "REFUTED");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security review regression 1: BL overwrites x30 before callee input snapshots and preconditions", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-callee-lr-"));
  const solver = hasZ3() ? "z3" : "none";
  try {
    // Callee reads its input from x30 (`mov x0, x30 ; ret`) and returns it in x0.
    const calleeHex = join(dir, "read-lr.hex");
    const calleeSpec = join(dir, "read-lr.spec.json");
    const calleeHints = join(dir, "read-lr.hints.json");
    writeFileSync(calleeHex, "e0 03 1e aa ; mov x0, x30\nc0 03 5f d6 ; ret\n", "utf8");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 0,
        params: [{ name: "lr_in", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "lr_in" } },
        ],
      }, null, 2),
      "utf8",
    );
    writeFileSync(
      calleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-aarch64",
        reg_bindings: { lr_in: "x30" },
        ret_bindings: { r: "x0" },
        invariants: [],
      }, null, 2),
      "utf8",
    );

    // Caller writes `x30 = 42` right before `bl read_lr`. On AArch64 hardware, `bl` overwrites
    // `x30` with the return address BEFORE entering `read_lr`, so `read_lr` NEVER sees 42!
    const callerHex = join(dir, "caller-bl-lr.hex");
    const callerSpec = join(dir, "caller-bl-lr.spec.json");
    writeFileSync(
      callerHex,
      [
        "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
        "5e 05 80 d2 ; movz x30, #42",             // 0x04
        "03 00 00 94 ; bl +0x0c -> 0x14 (20)",     // 0x08 (overwrites x30 with return address!)
        "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x0c
        "c0 03 5f d6 ; ret",                       // 0x10
        "e0 03 1e aa ; mov x0, x30",               // 0x14 (20)
        "c0 03 5f d6 ; ret",                       // 0x18
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 42 } },
        ],
      }, null, 2),
      "utf8",
    );

    if (solver === "z3") {
      const res = runProve([
        "prove",
        "--target", "linux-aarch64",
        "--hex", callerHex,
        "--offset", "0",
        "--length", "20",
        "--spec", callerSpec,
        "--callee", `20:${calleeHex}:${calleeSpec}:${calleeHints}`,
        "--smt-only",
        "--solver", "z3",
      ]);
      assert.equal(res.status, 1, "caller claiming r == 42 through x30-bound param across bl must be REFUTED");
      assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "REFUTED");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security review regression 2: scalar callee summary matches callee proof result bindings and checks entailment on asserted summary", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-callee-retbind-"));
  const solver = hasZ3() ? "z3" : "none";
  try {
    // 2a. Secondary result (`returns[1]` in `x1`): callee returns lo = x + 1 in x0 and hi = x + 2 in x1.
    const pairHex = join(dir, "pair.hex");
    const pairSpec = join(dir, "pair.spec.json");
    writeFileSync(
      pairHex,
      ["00 04 00 91 ; add x0, x0, #1", "01 04 00 91 ; add x1, x0, #1", "c0 03 5f d6 ; ret"].join("\n"),
      "utf8",
    );
    writeFileSync(
      pairSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 0,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "lo", sort: "u64" }, { name: "hi", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "lo" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
          { op: "eq", a: { op: "result", name: "hi" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 2 } } },
        ],
      }, null, 2),
      "utf8",
    );
    // Caller calls pair and returns x0 + x1 (which is 2*x + 3, NOT 999!).
    const pairCallerHex = join(dir, "pair-caller.hex");
    writeFileSync(
      pairCallerHex,
      [
        "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
        "04 00 00 94 ; bl +0x10 -> 0x14 (20)",     // 0x04
        "00 00 01 8b ; add x0, x0, x1",            // 0x08
        "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x0c
        "c0 03 5f d6 ; ret",                       // 0x10
        "00 04 00 91 ; add x0, x0, #1",            // 0x14 (20)
        "01 04 00 91 ; add x1, x0, #1",            // 0x18
        "c0 03 5f d6 ; ret",                       // 0x1c
      ].join("\n"),
      "utf8",
    );
    const pairBadSpec = join(dir, "pair-bad.spec.json");
    writeFileSync(
      pairBadSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 999 } }],
      }, null, 2),
      "utf8",
    );
    const pairGoodSpec = join(dir, "pair-good.spec.json");
    writeFileSync(
      pairGoodSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "add",
              a: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } },
              b: { op: "lit", sort: "u64", v: 3 },
            },
          },
        ],
      }, null, 2),
      "utf8",
    );

    // 2b. Computed result (`ret_exprs`): callee writes `x + 5` into `x1` (leaving `x0 == x`).
    const retExprHex = join(dir, "retexpr.hex");
    const retExprSpec = join(dir, "retexpr.spec.json");
    const retExprHints = join(dir, "retexpr.hints.json");
    writeFileSync(retExprHex, "01 14 00 91 ; add x1, x0, #5\nc0 03 5f d6 ; ret\n", "utf8");
    writeFileSync(
      retExprSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 0,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 5 } } },
        ],
      }, null, 2),
      "utf8",
    );
    writeFileSync(
      retExprHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-aarch64",
        reg_bindings: { x: "x0" },
        ret_exprs: { r: { op: "reg", name: "x1", sort: "u64" } },
        invariants: [],
      }, null, 2),
      "utf8",
    );
    // Caller calls retexpr and returns x0 (NOT x1!), falsely claiming r == x + 5.
    const retExprBadCallerHex = join(dir, "retexpr-bad-caller.hex");
    writeFileSync(
      retExprBadCallerHex,
      [
        "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
        "03 00 00 94 ; bl +0x0c -> 0x10 (16)",     // 0x04
        "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x08
        "c0 03 5f d6 ; ret",                       // 0x0c
        "01 14 00 91 ; add x1, x0, #5",            // 0x10 (16)
        "c0 03 5f d6 ; ret",                       // 0x14
      ].join("\n"),
      "utf8",
    );
    // Positive caller copies x1 into x0 before returning.
    const retExprGoodCallerHex = join(dir, "retexpr-good-caller.hex");
    writeFileSync(
      retExprGoodCallerHex,
      [
        "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
        "04 00 00 94 ; bl +0x10 -> 0x14 (20)",     // 0x04
        "e0 03 01 aa ; mov x0, x1",                // 0x08
        "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x0c
        "c0 03 5f d6 ; ret",                       // 0x10
        "01 14 00 91 ; add x1, x0, #5",            // 0x14 (20)
        "c0 03 5f d6 ; ret",                       // 0x18
      ].join("\n"),
      "utf8",
    );
    const retExprCallerSpec = join(dir, "retexpr-caller.spec.json");
    writeFileSync(
      retExprCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 5 } } },
        ],
      }, null, 2),
      "utf8",
    );

    // 2c. Delta result (`ret_bindings` with `minus_param`): callee computes `x0 = x + 7`, so `x0 - x == 7`.
    const deltaHex = join(dir, "delta.hex");
    const deltaSpec = join(dir, "delta.spec.json");
    const deltaHints = join(dir, "delta.hints.json");
    writeFileSync(deltaHex, "00 1c 00 91 ; add x0, x0, #7\nc0 03 5f d6 ; ret\n", "utf8");
    writeFileSync(
      deltaSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 0,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "d", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "d" }, b: { op: "lit", sort: "u64", v: 7 } },
        ],
      }, null, 2),
      "utf8",
    );
    writeFileSync(
      deltaHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-aarch64",
        reg_bindings: { x: "x0" },
        ret_bindings: { d: { reg: "x0", minus_param: "x" } },
        invariants: [],
      }, null, 2),
      "utf8",
    );
    const deltaCallerHex = join(dir, "delta-caller.hex");
    writeFileSync(
      deltaCallerHex,
      [
        "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
        "03 00 00 94 ; bl +0x0c -> 0x10 (16)",     // 0x04
        "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x08
        "c0 03 5f d6 ; ret",                       // 0x0c
        "00 1c 00 91 ; add x0, x0, #7",            // 0x10 (16)
        "c0 03 5f d6 ; ret",                       // 0x14
      ].join("\n"),
      "utf8",
    );
    const deltaBadSpec = join(dir, "delta-bad.spec.json");
    writeFileSync(
      deltaBadSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 7 } }],
      }, null, 2),
      "utf8",
    );
    const deltaGoodSpec = join(dir, "delta-good.spec.json");
    writeFileSync(
      deltaGoodSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 7 } } },
        ],
      }, null, 2),
      "utf8",
    );

    if (solver === "z3") {
      // 2a: secondary result must not collide on x0 and create a contradiction!
      const rPairBad = runProve([
        "prove", "--target", "linux-aarch64", "--hex", pairCallerHex, "--offset", "0", "--length", "20",
        "--spec", pairBadSpec, "--callee", `20:${pairHex}:${pairSpec}`, "--smt-only", "--solver", "z3",
      ]);
      assert.equal(rPairBad.status, 1, "false postcondition on multi-return callee must be REFUTED");
      assert.equal((JSON.parse(rPairBad.stdout) as { verdict: string }).verdict, "REFUTED");

      const rPairGood = runProve([
        "prove", "--target", "linux-aarch64", "--hex", pairCallerHex, "--offset", "0", "--length", "20",
        "--spec", pairGoodSpec, "--callee", `20:${pairHex}:${pairSpec}`, "--smt-only", "--solver", "z3",
      ]);
      assert.equal(rPairGood.status, 0, rPairGood.stdout + rPairGood.stderr);
      assert.equal((JSON.parse(rPairGood.stdout) as { verdict: string }).verdict, "PROVED");

      // 2b: computed ret_exprs result in x1 must NOT be asserted on x0!
      const rRetExprBad = runProve([
        "prove", "--target", "linux-aarch64", "--hex", retExprBadCallerHex, "--offset", "0", "--length", "16",
        "--spec", retExprCallerSpec, "--callee", `16:${retExprHex}:${retExprSpec}:${retExprHints}`, "--smt-only", "--solver", "z3",
      ]);
      assert.equal(rRetExprBad.status, 1, "caller returning x0 when callee ret_exprs bound result to x1 must be REFUTED");
      assert.equal((JSON.parse(rRetExprBad.stdout) as { verdict: string }).verdict, "REFUTED");

      const rRetExprGood = runProve([
        "prove", "--target", "linux-aarch64", "--hex", retExprGoodCallerHex, "--offset", "0", "--length", "20",
        "--spec", retExprCallerSpec, "--callee", `20:${retExprHex}:${retExprSpec}:${retExprHints}`, "--smt-only", "--solver", "z3",
      ]);
      assert.equal(rRetExprGood.status, 0, rRetExprGood.stdout + rRetExprGood.stderr);
      assert.equal((JSON.parse(rRetExprGood.stdout) as { verdict: string }).verdict, "PROVED");

      // 2c: delta ret_binding (`x0 - x == 7`) must NOT assert `x0 == 7`!
      const rDeltaBad = runProve([
        "prove", "--target", "linux-aarch64", "--hex", deltaCallerHex, "--offset", "0", "--length", "16",
        "--spec", deltaBadSpec, "--callee", `16:${deltaHex}:${deltaSpec}:${deltaHints}`, "--smt-only", "--solver", "z3",
      ]);
      assert.equal(rDeltaBad.status, 1, "caller claiming x0 == 7 when callee proved x0 - x == 7 must be REFUTED");
      assert.equal((JSON.parse(rDeltaBad.stdout) as { verdict: string }).verdict, "REFUTED");

      const rDeltaGood = runProve([
        "prove", "--target", "linux-aarch64", "--hex", deltaCallerHex, "--offset", "0", "--length", "16",
        "--spec", deltaGoodSpec, "--callee", `16:${deltaHex}:${deltaSpec}:${deltaHints}`, "--smt-only", "--solver", "z3",
      ]);
      assert.equal(rDeltaGood.status, 0, rDeltaGood.stdout + rDeltaGood.stderr);
      assert.equal((JSON.parse(rDeltaGood.stdout) as { verdict: string }).verdict, "PROVED");

      // 2d. Direct entailment check on asserted physical-register summary:
      // Callee proved `x1 == x + 5`; asserting `x0 == __pre_x0 + 5` MUST fail entailment (sat),
      // while asserting `x1 == __pre_x0 + 5` MUST succeed (unsat).
      const cSpecParsed = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          stack_bytes: 0,
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "r", sort: "u64" }],
          requires: [],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 5 } } },
          ],
        }),
        null,
      );
      assert.equal(cSpecParsed.ok, true);
      if (!cSpecParsed.ok) return;
      const cHintsParsed = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-aarch64",
          reg_bindings: { x: "x0" },
          ret_bindings: { r: "x1" },
          invariants: [],
        }),
        cSpecParsed.spec,
      );
      assert.equal(cHintsParsed.ok, true);
      if (!cHintsParsed.ok) return;

      const wrongClaim = emitArm64CalleeSummaryEntailmentVcs(
        cSpecParsed.spec,
        cHintsParsed.hints,
        cSpecParsed.spec,
        null,
        [{ calleeParam: "x", expectedReg: "x0", expectedMinusReg: null }],
        [
          { op: "mem_unchanged_all" },
          {
            op: "cmp",
            cmpOp: "eq",
            a: { op: "reg", name: "x0", sort: "u64" },
            b: { op: "bin", binOp: "add", a: { op: "var", name: "__pre_x0" }, b: { op: "lit", sort: "u64", raw: "5", value: { lo: 5, hi: 0, bit64: 0 }, boolValue: false } },
          },
        ],
        [],
      );
      assert.equal(wrongClaim.ok, true, wrongClaim.ok ? "" : `${wrongClaim.code}: ${wrongClaim.message}`);
      if (!wrongClaim.ok) return;
      const z3Wrong = spawnSync("z3", ["-in"], { input: wrongClaim.vcs[0]!.smt2, encoding: "utf8" });
      assert.equal(z3Wrong.stdout.trim(), "sat", "asserting result on wrong register x0 must NOT be entailed");

      const rightClaim = emitArm64CalleeSummaryEntailmentVcs(
        cSpecParsed.spec,
        cHintsParsed.hints,
        cSpecParsed.spec,
        null,
        [{ calleeParam: "x", expectedReg: "x0", expectedMinusReg: null }],
        [
          { op: "mem_unchanged_all" },
          {
            op: "cmp",
            cmpOp: "eq",
            a: { op: "reg", name: "x1", sort: "u64" },
            b: { op: "bin", binOp: "add", a: { op: "var", name: "__pre_x0" }, b: { op: "lit", sort: "u64", raw: "5", value: { lo: 5, hi: 0, bit64: 0 }, boolValue: false } },
          },
        ],
        [],
      );
      assert.equal(rightClaim.ok, true, rightClaim.ok ? "" : `${rightClaim.code}: ${rightClaim.message}`);
      if (!rightClaim.ok) return;
      const z3Right = spawnSync("z3", ["-in"], { input: rightClaim.vcs[0]!.smt2, encoding: "utf8" });
      assert.equal(z3Right.stdout.trim(), "unsat", "asserting result on proven register x1 must be entailed");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ARM64 fold callee with default AAPCS64 bindings, equality precondition, and scalar bounds translates to x0..x7 (not SysV)", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-fold-callee-"));
  const solver = hasZ3() ? "z3" : "none";
  try {
    // Callee: (buf: ptr -> x0, len: u64 -> x1, k: u64 -> x2) with default AAPCS64 bindings,
    // requires len == 0 and k == 3 (with k in [1, 7]), returns 0 == fold_at(s, len).
    // Bytes: mov x0, #0 (00 00 80 d2); ret (c0 03 5f d6)
    const calleeHex = join(dir, "fold-callee.hex");
    const calleeSpec = join(dir, "fold-callee.spec.json");
    const callerHex = join(dir, "fold-caller.hex");
    const callerSpec = join(dir, "fold-caller.spec.json");

    writeFileSync(calleeHex, "00 00 80 d2\nc0 03 5f d6\n", "utf8");
    const foldDef = {
      name: "s",
      ptr: "buf",
      count: "len",
      elem: "u8",
      init: { op: "lit", sort: "u64", v: "0" },
      step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
    };
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
          { name: "k", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "res", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: "0" } },
          { op: "eq", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u64", v: "3" } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "fold_at", name: "s", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );

    // Caller (28 bytes, callee linked at offset 28):
    //   0x00: sub sp, sp, #16    -> ff 43 00 d1
    //   0x04: str x30, [sp]      -> fe 03 00 f9
    //   0x08: mov x2, #3         -> 62 00 80 d2
    //   0x0c: bl +16 (-> 0x1c)   -> 04 00 00 94
    //   0x10: ldr x30, [sp]      -> fe 03 40 f9
    //   0x14: add sp, sp, #16    -> ff 43 00 91
    //   0x18: ret                -> c0 03 5f d6
    //   0x1c: callee bytes (8 bytes)
    writeFileSync(
      callerHex,
      [
        "ff 43 00 d1",
        "fe 03 00 f9",
        "62 00 80 d2",
        "04 00 00 94",
        "fe 03 40 f9",
        "ff 43 00 91",
        "c0 03 5f d6",
        "00 00 80 d2",
        "c0 03 5f d6",
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "res", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: "0" } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "fold_at", name: "s", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );

    const res = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", callerHex,
      "--offset", "0",
      "--length", "28",
      "--spec", callerSpec,
      "--callee", `28:${calleeHex}:${calleeSpec}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const json = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
    assert.equal(json.ok, true);
    assert.equal(json.verdict, solver === "z3" ? "PROVED" : "EMITTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
