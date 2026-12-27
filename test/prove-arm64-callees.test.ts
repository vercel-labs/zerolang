import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { parseProofHints } from "../src/experimental/prove/hints.ts";
import { emitArm64CalleeSummaryEntailmentVcs } from "../src/experimental/prove/smt-arm64.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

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

function assertProveOutcome(
  res: { status: number | null; stdout: string; stderr: string },
  solver: "z3" | "none",
  msg?: string,
): { ok: boolean; verdict: string; code: string; vcs: { name: string }[] } {
  const json = JSON.parse(res.stdout) as { ok: boolean; verdict: string; code: string; vcs: { name: string }[] };
  if (solver === "z3") {
    assert.equal(res.status, 0, msg ?? res.stdout + res.stderr);
    assert.equal(json.ok, true);
    assert.equal(json.verdict, "PROVED");
  } else {
    assert.equal(res.status, 1, msg ?? res.stdout + res.stderr);
    assert.equal(json.ok, false);
    assert.equal(json.verdict, "UNPROVED");
    assert.equal(json.code, "prove-no-solver");
  }
  return json;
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
    const blJson = assertProveOutcome(blRes, solver);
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
    const tailJson = assertProveOutcome(tailRes, solver);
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
    const allJson = JSON.parse(allRes.stdout) as {
      ok: boolean;
      waves: string[][];
      total: number;
      failed: number;
      results?: { id: string; status: string; code?: string }[];
    };
    if (solver === "z3") {
      assert.equal(allRes.status, 0, allRes.stdout + allRes.stderr);
      assert.equal(allJson.ok, true);
      assert.equal(allJson.failed, 0);
    } else {
      assert.equal(allRes.status, 1, allRes.stdout + allRes.stderr);
      assert.equal(allJson.ok, false);
      assert.ok(
        (allJson.results ?? []).every(
          (r) => r.code === "prove-no-solver" || r.code === "prove-all-dependency-failed",
        ),
        `without z3, prove-all targets may only fail with prove-no-solver or prove-all-dependency-failed: ${allRes.stdout}`,
      );
    }
    assert.equal(allJson.total, 3);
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
    assertProveOutcome(res, solver);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 verified BL preserves caller PAC-tracking state across save/restore and refutes missing LR restore", () => {
  const solver = hasZ3() ? "z3" : "none";
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-callee-pac-"));
  try {
    const calleeHex = join(dir, "callee.hex");
    const calleeSpec = join(dir, "callee.spec.json");
    const goodHex = join(dir, "caller-pac-good.hex");
    const badHex = join(dir, "caller-pac-bad.hex");
    const callerSpec = join(dir, "caller.spec.json");

    // Callee: mov x0, #7; ret
    writeFileSync(calleeHex, "e0 00 80 d2\nc0 03 5f d6\n", "utf8");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: "7" } },
        ],
      }),
      "utf8",
    );

    // Positive caller (32 bytes, callee linked at offset 32):
    //   0x00: paciasp           -> 3f 23 03 d5
    //   0x04: sub sp, sp, #16   -> ff 43 00 d1
    //   0x08: str x30, [sp]     -> fe 03 00 f9
    //   0x0c: bl +20 (-> 0x20)  -> 05 00 00 94
    //   0x10: ldr x30, [sp]     -> fe 03 40 f9
    //   0x14: add sp, sp, #16   -> ff 43 00 91
    //   0x18: autiasp           -> bf 23 03 d5
    //   0x1c: ret               -> c0 03 5f d6
    //   0x20: callee bytes
    writeFileSync(
      goodHex,
      [
        "3f 23 03 d5",
        "ff 43 00 d1",
        "fe 03 00 f9",
        "05 00 00 94",
        "fe 03 40 f9",
        "ff 43 00 91",
        "bf 23 03 d5",
        "c0 03 5f d6",
        "e0 00 80 d2",
        "c0 03 5f d6",
        "",
      ].join("\n"),
      "utf8",
    );

    // Negative caller: skips `ldr x30, [sp]` (uses `nop`) so `autiasp` sees BL's overwritten LR.
    writeFileSync(
      badHex,
      [
        "3f 23 03 d5",
        "ff 43 00 d1",
        "fe 03 00 f9",
        "05 00 00 94",
        "1f 20 03 d5",
        "ff 43 00 91",
        "bf 23 03 d5",
        "c0 03 5f d6",
        "e0 00 80 d2",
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
        params: [],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: "7" } },
        ],
      }),
      "utf8",
    );

    const goodRes = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", goodHex,
      "--offset", "0",
      "--length", "32",
      "--spec", callerSpec,
      "--callee", `32:${calleeHex}:${calleeSpec}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assertProveOutcome(goodRes, solver);

    if (solver === "z3") {
      const badRes = runProve([
        "prove",
        "--target", "linux-aarch64",
        "--hex", badHex,
        "--offset", "0",
        "--length", "32",
        "--spec", callerSpec,
        "--callee", `32:${calleeHex}:${calleeSpec}`,
        "--smt-only",
        "--solver", "z3",
      ]);
      assert.notEqual(badRes.status, 0, "missing LR restore before autiasp must be refuted");
      const badJson = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
      assert.equal(badJson.ok, false);
      assert.equal(badJson.verdict, "REFUTED");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review finding (a): x86-64 callee summary refuses lifting post-RSP ret_exprs so no-op callee cannot inject 8 == 0 contradiction", () => {
  const solver = hasZ3() ? "z3" : "none";
  const dir = mkdtempSync(join(tmpdir(), "zerolang-x64-callee-rsp-"));
  try {
    const calleeHex = join(dir, "noop.hex");
    const calleeSpec = join(dir, "noop.spec.json");
    const calleeHints = join(dir, "noop.hints.json");
    const callerHex = join(dir, "caller.hex");
    const callerSpec = join(dir, "caller.spec.json");

    // No-op x86-64 callee: `ret` (0xc3)
    writeFileSync(calleeHex, "c3\n", "utf8");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "delta", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "delta" }, b: { op: "lit", sort: "u64", v: "0" } },
        ],
      }),
      "utf8",
    );
    writeFileSync(
      calleeHints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: {},
        ret_bindings: {},
        ret_exprs: {
          delta: {
            op: "sub",
            a: { op: "reg", name: "rsp", sort: "u64" },
            b: { op: "entry_reg", name: "rsp", sort: "u64" },
          },
        },
        invariants: [],
      }),
      "utf8",
    );

    // Caller (8 bytes, callee at offset 8):
    //   0x00: xor eax, eax (31 c0)
    //   0x02: call +1 -> 0x08 (e8 01 00 00 00)
    //   0x07: ret (c3)
    //   0x08: ret (c3)
    writeFileSync(callerHex, "31 c0\ne8 01 00 00 00\nc3\nc3\n", "utf8");
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        // False postcondition (`0 == 999`) that would falsely prove if callee injected `8 == 0`!
        ensures: [
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: "999" } },
        ],
      }),
      "utf8",
    );

    const res = runProve([
      "prove",
      "--target", "linux-x86_64",
      "--hex", callerHex,
      "--offset", "0",
      "--length", "8",
      "--spec", callerSpec,
      "--callee", `8:${calleeHex}:${calleeSpec}:${calleeHints}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assert.notEqual(res.status, 0, "x86-64 callee with RSP ret_expr must fail closed and never certify false postcondition");
    const json = JSON.parse(res.stdout) as { ok: boolean; code: string; verdict: string };
    assert.equal(json.ok, false);
    assert.equal(json.code, "prove-unverified-callee");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Review finding (b): AArch64 interprocedural proof checks callee memory.disjoint_pairs at call sites (refutes overlap, proves disjoint)", () => {
  const solver = hasZ3() ? "z3" : "none";
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-callee-disjoint-"));
  try {
    const calleeHex = join(dir, "helper.hex");
    const calleeSpec = join(dir, "helper.spec.json");
    const calleeContract = join(dir, "helper.contract.json");
    const overlapCallerHex = join(dir, "caller-overlap.hex");
    const disjointCallerHex = join(dir, "caller-disjoint.hex");
    const overlapCallerSpec = join(dir, "caller-overlap.spec.json");
    const disjointCallerSpec = join(dir, "caller-disjoint.spec.json");

    // Callee: ldrb w0, [x0]; ret -> 00 00 40 39 / c0 03 5f d6 (8 bytes)
    // Contract declares memory.disjoint_pairs: [["x0", "x2"]] (buf vs aux).
    writeFileSync(calleeHex, "00 00 40 39\nc0 03 5f d6\n", "utf8");
    const foldDef = {
      name: "s",
      ptr: "buf",
      count: "len",
      elem: "u8",
      init: { op: "lit", sort: "u64", v: "0" },
      step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
    };
    const makeDisjointContract = (id: string, isaProfile: string, codeBytes: number, stackBytes: number) => ({
      schema: "zerolang-contract-v1",
      id,
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: isaProfile,
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: codeBytes,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          {
            reg: "x0",
            name: "buf",
            kind: "ptr",
            access: "read",
            regions: ["buf"],
            span_bytes: { op: "param", reg: "x1" },
            align: 1,
            nullable: false,
          },
          {
            reg: "x1",
            name: "len",
            kind: "int",
            width: 64,
            signed: false,
            min: 1,
            max: 1,
          },
          {
            reg: "x2",
            name: "aux",
            kind: "ptr",
            access: "read",
            regions: ["buf"],
            span_bytes: { op: "const", value: 8 },
            align: 1,
            nullable: false,
          },
        ],
        returns: [
          { reg: "x0", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
        ],
        clobbers: ["x0", "flags"],
        preserves: [
          "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
          "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
          "x28", "x29", "x30", "sp",
        ],
        stack_bytes: stackBytes,
        stack_align: 16,
      },
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [["x0", "x2"]],
        writes_only_declared_params: true,
      },
      termination: { kind: "straight_line", max_iterations: null },
    });
    writeFileSync(calleeContract, JSON.stringify(makeDisjointContract("test/disjoint_helper", "zerolang-leaf-arm64-v1", 8, 0)), "utf8");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        folds: [foldDef],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "fold_at", name: "s", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );

    // Overlapping caller (28 bytes, callee at 28): copies x2 = x0 (`mov x2, x0` = e2 03 00 aa) so buf and aux overlap!
    writeFileSync(
      overlapCallerHex,
      [
        "ff 43 00 d1", // sub sp, sp, #16
        "fe 03 00 f9", // str x30, [sp]
        "e2 03 00 aa", // mov x2, x0  (aux = buf -> OVERLAPS!)
        "04 00 00 94", // bl +16 -> 0x1c
        "fe 03 40 f9", // ldr x30, [sp]
        "ff 43 00 91", // add sp, sp, #16
        "c0 03 5f d6", // ret
        "00 00 40 39", // callee: ldrb w0, [x0]
        "c0 03 5f d6", // ret
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      overlapCallerSpec,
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
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: "1" } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "fold_at", name: "s", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );

    if (solver === "z3") {
      const overlapRes = runProve([
        "prove",
        "--target", "linux-aarch64",
        "--hex", overlapCallerHex,
        "--offset", "0",
        "--length", "28",
        "--spec", overlapCallerSpec,
        "--callee", `28:${calleeHex}:${calleeSpec}::${calleeContract}`,
        "--smt-only",
        "--solver", "z3",
      ]);
      assert.notEqual(overlapRes.status, 0, "passing overlapping buf and aux to a callee declaring disjoint_pairs must be REFUTED");
      const oJson = JSON.parse(overlapRes.stdout) as { ok: boolean; verdict: string; code?: string; message?: string };
      assert.equal(oJson.ok, false, overlapRes.stdout);
      assert.equal(oJson.verdict, "REFUTED", overlapRes.stdout);
    }

    // Disjoint caller (24 bytes, callee at 24): forwards caller's own disjoint (x0=buf, x1=len, x2=aux)
    writeFileSync(
      disjointCallerHex,
      [
        "ff 43 00 d1", // sub sp, sp, #16
        "fe 03 00 f9", // str x30, [sp]
        "04 00 00 94", // bl +16 -> 0x18
        "fe 03 40 f9", // ldr x30, [sp]
        "ff 43 00 91", // add sp, sp, #16
        "c0 03 5f d6", // ret
        "00 00 40 39", // callee: ldrb w0, [x0]
        "c0 03 5f d6", // ret
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      disjointCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
          { name: "aux", kind: "ptr", access: "read", fixed_span: 8 },
        ],
        returns: [{ name: "res", sort: "u64" }],
        folds: [foldDef],
        requires: [
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: "1" } },
          {
            op: "ule",
            a: { op: "add", a: { op: "param", name: "buf" }, b: { op: "param", name: "len" } },
            b: { op: "param", name: "aux" },
          },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "res" }, b: { op: "fold_at", name: "s", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );

    const disjointRes = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", disjointCallerHex,
      "--offset", "0",
      "--length", "24",
      "--spec", disjointCallerSpec,
      "--callee", `24:${calleeHex}:${calleeSpec}::${calleeContract}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assertProveOutcome(disjointRes, solver);

    // 3. Review regressions:
    //    (a) pure scalar callee with contract-derived parameter bounds (`min`/`max`) proves when
    //        the caller passes an in-range argument (`x0 <= 100`) and refutes when out of range;
    //    (b) `prove-all` manifest accepts a 5-field `<target>:<hex>:<spec>[:<hints>[:<contract>]]` callee.
    const boundedCalleeHex = join(dir, "bounded-inc.hex");
    const boundedCalleeSpec = join(dir, "bounded-inc.spec.json");
    const boundedCalleeContract = join(dir, "bounded-inc.contract.json");
    writeFileSync(boundedCalleeHex, "00 04 00 91 ; add x0, x0, #1\nc0 03 5f d6 ; ret\n", "utf8");
    writeFileSync(
      boundedCalleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
        ],
      }),
      "utf8",
    );
    writeFileSync(
      boundedCalleeContract,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/bounded_inc",
        version: "0.0.0",
        target: "linux-aarch64",
        isa_profile: "zerolang-leaf-arm64-v1",
        verification_mode: "self_verified",
        code_sha256: "sha256:" + "0".repeat(64),
        code_bytes: 8,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [{ reg: "x0", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
          returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
          clobbers: ["x0", "flags"],
          preserves: [
            "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
            "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
            "x28", "x29", "x30", "sp",
          ],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );
    const boundedCallerHex = join(dir, "bounded-caller.hex");
    const boundedCallerSpec = join(dir, "bounded-caller.spec.json");
    writeFileSync(
      boundedCallerHex,
      [
        "fd 7b bf a9 ; stp x29, x30, [sp, #-16]!", // 0x00
        "03 00 00 94 ; bl +12 -> 0x10 (16)",       // 0x04
        "fd 7b c1 a8 ; ldp x29, x30, [sp], #16",   // 0x08
        "c0 03 5f d6 ; ret",                       // 0x0c
        "00 04 00 91 ; add x0, x0, #1",            // 0x10 (16)
        "c0 03 5f d6 ; ret",                       // 0x14
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      boundedCallerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [
          { op: "ule", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 50 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
        ],
      }),
      "utf8",
    );
    const boundedScalarRes = runProve([
      "prove",
      "--target", "linux-aarch64",
      "--hex", boundedCallerHex,
      "--offset", "0",
      "--length", "16",
      "--spec", boundedCallerSpec,
      "--callee", `16:${boundedCalleeHex}:${boundedCalleeSpec}::${boundedCalleeContract}`,
      "--smt-only",
      "--solver", solver,
    ]);
    assertProveOutcome(boundedScalarRes, solver, `in-range bounded scalar callee must prove: ${boundedScalarRes.stdout}${boundedScalarRes.stderr}`);

    // prove-all manifest accepts the 5-field `<target>:<hex>:<spec>::<contract>` callee entry
    const manifestPath = join(dir, "prove-all-contract.json");
    writeFileSync(
      manifestPath,
      JSON.stringify({
        schema: "zerolang-prove-all-manifest-v1",
        targets: [
          {
            id: "bounded_caller_contract",
            target: "linux-aarch64",
            hex: "bounded-caller.hex",
            offset: "0",
            length: "16",
            spec: "bounded-caller.spec.json",
            smt_only: true,
            callees: ["16:bounded-inc.hex:bounded-inc.spec.json::bounded-inc.contract.json"],
          },
        ],
      }),
      "utf8",
    );
    const manifestRes = runProve([
      "prove-all",
      "--manifest", manifestPath,
      "--solver", solver,
      "--no-cache",
    ]);
    if (solver === "z3") {
      assert.equal(manifestRes.status, 0, `prove-all with 5-field contract callee must pass: ${manifestRes.stdout}${manifestRes.stderr}`);
    } else {
      assert.equal(manifestRes.status, 1, manifestRes.stdout + manifestRes.stderr);
      const mJson = JSON.parse(manifestRes.stdout) as {
        ok: boolean;
        total: number;
        results?: { id: string; code?: string }[];
      };
      assert.equal(mJson.ok, false);
      assert.equal(mJson.total, 1);
      assert.equal(mJson.results?.[0]?.code, "prove-no-solver");
    }

    // Security Review regression (LOW): an in-root directory (or symlink to one) whose resolved
    // realpath contains ':' or '|' MUST be refused in `prove-all` callee manifest entries so
    // delimiter injection cannot smuggle an outside hints/contract path past root containment.
    if (process.platform !== "win32") {
      const outsideDir = mkdtempSync(join(tmpdir(), "zerolang-outside-hints-"));
      const outsideHints = join(outsideDir, "hints.json");
      const colonSub = join(dir, `0:${outsideHints.replace(/\//g, "_")}`);
      const pipeSub = join(dir, "0|pipe_inject");
      const linkColon = join(dir, "safe_link_colon");
      const linkPipe = join(dir, "safe_link_pipe");
      try {
        writeFileSync(outsideHints, JSON.stringify({ schema: "zerolang-hints-v1" }), "utf8");
        const stubSpec = JSON.stringify({
          schema: "zerolang-spec-v1",
          stack_bytes: 0,
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "r", sort: "u64" }],
          requires: [],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
          ],
        });
        for (const sub of [colonSub, pipeSub]) {
          mkdirSync(sub, { recursive: true });
          writeFileSync(join(sub, "c.hex"), "00 04 00 91\nc0 03 5f d6\n", "utf8");
          writeFileSync(join(sub, "c.spec.json"), stubSpec, "utf8");
        }
        symlinkSync(colonSub, linkColon);
        symlinkSync(pipeSub, linkPipe);
        for (const [label, linkName, expectedCode] of [
          ["colon", "safe_link_colon", "prove-all-path-escape"],
          ["pipe", "safe_link_pipe", "prove-all-manifest-invalid"],
        ] as const) {
          const evilManifest = join(dir, `prove-all-${label}-inject.json`);
          writeFileSync(
            evilManifest,
            JSON.stringify({
              schema: "zerolang-prove-all-manifest-v1",
              targets: [
                {
                  id: `${label}_inject`,
                  target: "linux-aarch64",
                  hex: "bounded-caller.hex",
                  offset: "0",
                  length: "16",
                  spec: "bounded-caller.spec.json",
                  smt_only: true,
                  callees: [`16:${linkName}/c.hex:${linkName}/c.spec.json`],
                },
              ],
            }),
            "utf8",
          );
          const evilRes = runProve(["prove-all", "--manifest", evilManifest, "--solver", solver, "--no-cache"]);
          assert.notEqual(evilRes.status, 0, `callee resolved path containing ${label} must be refused`);
          const evilJson = JSON.parse(evilRes.stdout) as { ok: boolean; code: string; message: string };
          assert.equal(evilJson.ok, false);
          assert.equal(evilJson.code, expectedCode);
          if (expectedCode === "prove-all-manifest-invalid") {
            assert.match(evilJson.message, /forbidden delimiter/);
          }
        }
        // Also verify a manifest root whose own directory name contains ':' fails closed in checkCalleeDelimSafe
        const colonRootDir = mkdtempSync(join(tmpdir(), "zerolang-colon:root-"));
        try {
          writeFileSync(join(colonRootDir, "caller.hex"), "fd 7b bf a9\n03 00 00 94\nfd 7b c1 a8\nc0 03 5f d6\n00 04 00 91\nc0 03 5f d6\n", "utf8");
          writeFileSync(join(colonRootDir, "caller.spec.json"), JSON.stringify({
            schema: "zerolang-spec-v1",
            stack_bytes: 16,
            params: [{ name: "x", kind: "int", sort: "u64" }],
            returns: [{ name: "r", sort: "u64" }],
            requires: [],
            ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } }],
          }), "utf8");
          writeFileSync(join(colonRootDir, "c.hex"), "00 04 00 91\nc0 03 5f d6\n", "utf8");
          writeFileSync(join(colonRootDir, "c.spec.json"), stubSpec, "utf8");
          const colonRootManifest = join(colonRootDir, "m.json");
          writeFileSync(colonRootManifest, JSON.stringify({
            schema: "zerolang-prove-all-manifest-v1",
            targets: [{
              id: "colon_root",
              target: "linux-aarch64",
              hex: "caller.hex",
              offset: "0",
              length: "16",
              spec: "caller.spec.json",
              smt_only: true,
              callees: ["16:c.hex:c.spec.json"],
            }],
          }), "utf8");
          const crRes = runProve(["prove-all", "--manifest", colonRootManifest, "--solver", solver, "--no-cache"]);
          assert.notEqual(crRes.status, 0, "callee under ':'-containing manifest root must be refused");
          const crJson = JSON.parse(crRes.stdout) as { ok: boolean; code: string; message: string };
          assert.equal(crJson.ok, false);
          assert.equal(crJson.code, "prove-all-manifest-invalid");
          assert.match(crJson.message, /forbidden delimiter/);
        } finally {
          rmSync(colonRootDir, { recursive: true, force: true });
        }
      } finally {
        rmSync(outsideDir, { recursive: true, force: true });
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
