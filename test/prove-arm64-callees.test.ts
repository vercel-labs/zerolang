import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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
