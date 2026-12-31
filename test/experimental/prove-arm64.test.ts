/**
 * Tests for Linux AArch64 (`--target linux-aarch64`) support in `--experimental=prove`:
 *   1. Real hand-written arm64 routine proofs (verified via `verifyLeaf` under
 *      `zerolang-leaf-arm64-v1` and `zerolang-neon-arm64-v1`) with live Z3 proofs,
 *      deterministic receipts, and 1-instruction negative mutations that MUST be REFUTED:
 *        - `LENGTH_LEAF` (from `test/emu/arm64-fixture.ts`)
 *        - `COUNT_NEWLINES_LEAF` (from `test/emu/arm64-fixture.ts`) against `0grep-count_lf_scalar.spec.json`
 *        - `WRITE_HELLO_LEAF` (from `test/emu/arm64-fixture.ts`) with post-memory + `frame_outside`
 *        - `is_ascii_word_byte` (arm64) against `0grep-is_ascii_word_byte.spec.json` (NZCV `c` flag result)
 *        - `core/memchr` (arm64) with `linux-aarch64` contract against `core-memchr.spec.json`
 *        - `neon_has_byte16` (arm64 NEON under `zerolang-neon-arm64-v1`) with `exists_u64`
 *   2. CLI wiring of `--target linux-aarch64` across `spec-check`, `spec-fmt`, `spec-eval`,
 *      and `prove` (including anatomy `--dir` auto-discovery and catalog `sys-arm64` syscall refusal).
 *   3. Fail-closed negative & security checks: unmodeled ops (`bl`, `svc`, `adr`, FP `fadd`,
 *      atomics, `x18`, non-`x30` `ret`), `VERIFY_FAILED`, missing invariant/ranking, `VACUOUS`,
 *      target/profile/contract/hints mismatches, duplicate/invalid bindings.
 *   4. Differential tests comparing `smt-arm64.ts` SMT semantics bit-for-bit against main's
 *      built-in ARM64 emulator (`Arm64Cpu` + `EmuMemory` + `stepCpu`) on random inputs across
 *      every lifted scalar and integer NEON instruction class.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { stepCpu } from "../../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../../src/arm64/emu/state.ts";
import {
  emitArm64DiffCheckSmt2,
  emitArm64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  runSmt2,
  type Arm64ConcreteState,
} from "../../src/experimental/prove/index.ts";
import { verifyLeaf } from "../../src/verify/index.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../../src/verify/isa-arm64.ts";
import { COUNT_NEWLINES_LEAF, LENGTH_LEAF, WRITE_HELLO_LEAF } from "../emu/arm64-fixture.ts";
import { ROOT, cli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");

function runZero(args: readonly string[], env: Record<string, string> = {}): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
    env: { ...process.env, ...env },
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function wordsToHex(words: readonly number[]): string {
  const bytes = wordsToBytes(words);
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push((bytes[i] as number).toString(16).padStart(2, "0"));
  }
  return parts.join(" ") + "\n";
}

function hexToBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

function writeJson(dir: string, name: string, obj: unknown): string {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", "utf8");
  return p;
}

function arm64Preserves(clobbers: readonly string[]): string[] {
  const all = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
    "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
    "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
    "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "flags",
  ];
  return all.filter((r) => clobbers.indexOf(r) < 0);
}

function sumVcMs(vcs: readonly { ms: number }[]): number {
  let total = 0;
  for (let i = 0; i < vcs.length; i++) total += (vcs[i] as { ms: number }).ms;
  return total;
}

// Hand-authored AArch64 machine words (checked read-only with decodeArm64Leaf + verifyLeaf + Arm64Cpu).

/**
 * `is_ascii_word_byte(w0: u8) -> c flag`
 * Returns C=1 iff b == '_' || ('0' <= b <= '9') || ('a' <= (b | 0x20) <= 'z').
 */
const ARM64_IS_ASCII_WORD_BYTE: readonly number[] = [
  0x53001c00, // 0x00: uxtb w0, w0
  0x71017c1f, // 0x04: cmp  w0, #0x5f
  0x54000120, // 0x08: b.eq 0x2c
  0x5100c001, // 0x0c: sub  w1, w0, #0x30
  0x52800122, // 0x10: movz w2, #9
  0x6b01005f, // 0x14: cmp  w2, w1
  0x540000a2, // 0x18: b.hs 0x2c
  0x321b0000, // 0x1c: orr  w0, w0, #0x20
  0x51018400, // 0x20: sub  w0, w0, #0x61
  0x52800321, // 0x24: movz w1, #25
  0x6b00003f, // 0x28: cmp  w1, w0
  0xd65f03c0, // 0x2c: ret
];

/**
 * `core/memchr(x0: buf, x1: len, w2: byte) -> x0`
 * Returns pointer to first occurrence of `byte` in `[buf, buf + len)`, or 0 if not found.
 */
const ARM64_MEMCHR: readonly number[] = [
  0x53001c42, // 0x00: uxtb w2, w2
  0xd2800003, // 0x04: movz x3, #0
  0xb40000e1, // 0x08: cbz  x1, 0x24
  0x38636804, // 0x0c: ldrb w4, [x0, x3]
  0x6b02009f, // 0x10: cmp  w4, w2
  0x540000c0, // 0x14: b.eq 0x2c
  0x91000463, // 0x18: add  x3, x3, #1
  0xeb01007f, // 0x1c: cmp  x3, x1
  0x54ffff63, // 0x20: b.lo 0x0c
  0xd2800000, // 0x24: movz x0, #0
  0xd65f03c0, // 0x28: ret
  0x8b030000, // 0x2c: add  x0, x0, x3
  0xd65f03c0, // 0x30: ret
];

/**
 * `neon_has_byte16(x0: buf[16], w1: needle) -> w0` (1 if present in 16 bytes, else 0).
 * Verified under `zerolang-neon-arm64-v1`.
 */
const ARM64_NEON_HAS_BYTE16: readonly number[] = [
  0x3dc00000, // 0x00: ldr   q0, [x0]
  0x4e010c21, // 0x04: dup   v1.16b, w1
  0x6e218c00, // 0x08: cmeq  v0.16b, v0.16b, v1.16b
  0x6e30a800, // 0x0c: umaxv b0, v0.16b
  0x0e013c00, // 0x10: umov  w0, v0.b[0]
  0x7100001f, // 0x14: cmp   w0, #0
  0x1a9f07e0, // 0x18: cset  w0, ne
  0xd65f03c0, // 0x1c: ret
];

/**
 * `pac_identity(x0: x) -> x0`: `bti c; paciasp; add x0, x0, #0; autiasp; ret`.
 */
const ARM64_PAC_BTI_ID: readonly number[] = [
  0xd503245f, // 0x00: bti c
  0xd503233f, // 0x04: paciasp
  0x91000000, // 0x08: add x0, x0, #0
  0xd50323bf, // 0x0c: autiasp
  0xd65f03c0, // 0x10: ret
];

test("linux-aarch64 CLI wiring: spec-check, spec-fmt, spec-eval, anatomy discovery, and catalog sys-arm64 refusal", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-arm64-cli-"));
  try {
    const specPath = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
    const casesPath = join(FIXTURES, "0grep-count_lf_scalar.cases.json");

    // 1. spec-check --target linux-aarch64
    const chk = runZero(["--experimental=prove", "spec-check", "--spec", specPath, "--target", "linux-aarch64"]);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const chkJson = JSON.parse(chk.stdout) as { ok: boolean; target: string; folds: number; experimental?: string };
    assert.equal(chkJson.ok, true);
    assert.equal(chkJson.target, "linux-aarch64");
    assert.equal(chkJson.folds, 1);
    assert.equal("experimental" in chkJson, false);

    // 2. spec-eval --target linux-aarch64
    const ev = runZero(["--experimental=prove", "spec-eval", "--spec", specPath, "--cases", casesPath, "--target", "linux-aarch64"]);
    assert.equal(ev.status, 0, ev.stdout + ev.stderr);
    const evJson = JSON.parse(ev.stdout) as { ok: boolean; target: string; passed: number; failed: number };
    assert.equal(evJson.ok, true);
    assert.equal(evJson.target, "linux-aarch64");
    assert.equal(evJson.passed, 5);
    assert.equal(evJson.failed, 0);

    // 3. spec-check refuses mismatched --target vs --contract
    const x64Contract = join(ROOT, "catalog/core/memchr@0.0.0/x86_64");
    const memchrSpec = join(FIXTURES, "core-memchr.spec.json");
    const mismatch = runZero(["--experimental=prove", "spec-check", "--spec", memchrSpec, "--contract", x64Contract, "--target", "linux-aarch64"]);
    assert.equal(mismatch.status, 1);
    assert.equal((JSON.parse(mismatch.stdout) as { code: string }).code, "spec-target-mismatch");

    // 4. catalog/sys-arm64 items are syscall:* contracts and fail closed with spec-unsupported-syscall
    const sysWriteContract = join(ROOT, "catalog/sys/write@0.0.0/arm64");
    const dummyContractSpec = writeJson(tmpDir, "sys.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    });
    const sysChk = runZero(["--experimental=prove", "spec-check", "--spec", dummyContractSpec, "--contract", sysWriteContract, "--target", "linux-aarch64"]);
    assert.equal(sysChk.status, 1);
    assert.equal((JSON.parse(sysChk.stdout) as { code: string }).code, "spec-unsupported-syscall");

    // 5. Invalid --target returns exit 2 usage
    const badTarget = runZero(["--experimental=prove", "spec-check", "--spec", specPath, "--target", "riscv64"]);
    assert.equal(badTarget.status, 2);

    // 6. Anatomy --dir discovery with --target linux-aarch64 finds src/aarch64/*.hex and proof/aarch64/*.proof.json
    const bundleDir = join(tmpDir, "bundle");
    mkdirSync(join(bundleDir, "src", "aarch64"), { recursive: true });
    mkdirSync(join(bundleDir, "proof", "aarch64"), { recursive: true });
    writeFileSync(join(bundleDir, "src", "aarch64", "len.hex"), LENGTH_LEAF + "\n", "utf8");
    writeJson(bundleDir, "spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "len" } },
      ],
    });
    writeJson(join(bundleDir, "proof", "aarch64"), "len.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { p: "x0", len: "x1" },
      ret_bindings: { out: "x0" },
    });
    const emitDir = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--dir", bundleDir,
      "--solver", "none",
    ]);
    assert.equal(emitDir.status, 1, emitDir.stdout + emitDir.stderr);
    const jEmit = JSON.parse(emitDir.stdout) as {
      ok: boolean;
      verdict: string;
      code: string;
      target: string;
      profile: string;
      hints_sha256: string | null;
      vc_set_sha256: string;
    };
    assert.equal(jEmit.ok, false);
    assert.equal(jEmit.verdict, "UNPROVED");
    assert.equal(jEmit.code, "prove-no-solver");
    assert.equal(jEmit.target, "linux-aarch64");
    assert.equal(jEmit.profile, "zerolang-leaf-arm64-v1");
    assert.notEqual(jEmit.hints_sha256, null);

    // 7. Node vs dist/zero byte-for-byte parity on linux-aarch64 spec-check, spec-eval, and prove --solver none
    const shippedBin = join(ROOT, "dist", "zero");
    if (existsSync(shippedBin)) {
      const parityCmds: readonly (readonly string[])[] = [
        ["--experimental=prove", "spec-check", "--spec", specPath, "--target", "linux-aarch64"],
        ["--experimental=prove", "spec-eval", "--spec", specPath, "--cases", casesPath, "--target", "linux-aarch64"],
        ["--experimental=prove", "prove", "--target", "linux-aarch64", "--dir", bundleDir, "--solver", "none"],
      ];
      for (const cmdArgs of parityCmds) {
        const nodeRes = spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), ...cmdArgs], { cwd: ROOT, encoding: "utf8", timeout: 30_000 });
        const binRes = spawnSync(shippedBin, [...cmdArgs], { cwd: ROOT, encoding: "utf8", timeout: 30_000 });
        assert.equal(binRes.status, nodeRes.status, cmdArgs.join(" ") + " status");
        assert.equal(binRes.stdout, nodeRes.stdout, cmdArgs.join(" ") + " stdout");
        assert.equal(binRes.stderr, nodeRes.stderr, cmdArgs.join(" ") + " stderr");
      }
    }

    // 8. Scan examples/*/src/aarch64: every file with a spec must be proved here. A file without one is verified by
    //    its own example suite
    const examplesDir = join(ROOT, "examples");
    let aarch64ExampleSpecCount = 0;
    if (existsSync(examplesDir)) {
      for (const name of readdirSync(examplesDir)) {
        const aarch64Dir = join(examplesDir, name, "src", "aarch64");
        if (existsSync(aarch64Dir)) {
          for (const f of readdirSync(aarch64Dir)) {
            if (!f.endsWith(".hex")) continue;
            const routine = f.slice(0, -4);
            const specs = join(examplesDir, name, "specs");
            if (existsSync(join(specs, "aarch64", `${routine}.spec.json`)) || existsSync(join(specs, `${routine}.spec.json`))) {
              aarch64ExampleSpecCount += 1;
            }
          }
        }
      }
    }
    assert.equal(aarch64ExampleSpecCount, 0, "update prove-arm64.test.ts when examples/*/src/aarch64 routines with specs are added");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("linux-aarch64 SMT prover: real arm64 routines PROVED with receipts and negative mutations REFUTED", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-arm64-live-"));
  try {
    // Verify all hand-written arm64 fixtures with main's verifyLeaf first
    assert.equal(verifyLeaf(hexToBytes(LENGTH_LEAF), LEAF_ARM64_PROFILE).ok, true);
    assert.equal(verifyLeaf(hexToBytes(COUNT_NEWLINES_LEAF), LEAF_ARM64_PROFILE).ok, true);
    assert.equal(verifyLeaf(wordsToBytes(ARM64_IS_ASCII_WORD_BYTE), LEAF_ARM64_PROFILE).ok, true);
    assert.equal(verifyLeaf(wordsToBytes(ARM64_MEMCHR), LEAF_ARM64_PROFILE).ok, true);
    assert.equal(verifyLeaf(wordsToBytes(ARM64_PAC_BTI_ID), LEAF_ARM64_PROFILE).ok, true);

    const solverCheck = resolveSolver("z3");
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.equal(solverCheck.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
    }
    if (!solverCheck.ok) return;

    type ProofReport = {
      ok: boolean;
      verdict: string;
      code: string;
      target: string;
      profile: string;
      code_sha256: string;
      spec_sha256: string;
      hints_sha256: string | null;
      vc_set_sha256: string;
      solver: string;
      solver_version: string;
      vcs: { name: string; kind: string; status: string; ms: number }[];
    };

    // --- Proof 1: LENGTH_LEAF + mutation ---
    const lenHex = join(tmpDir, "len.hex");
    writeFileSync(lenHex, LENGTH_LEAF + "\n", "utf8");
    const lenSpec = writeJson(tmpDir, "len.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "len" } },
      ],
    });
    const pLen = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", lenHex, "--spec", lenSpec, "--solver", "z3"]);
    assert.equal(pLen.status, 0, pLen.stdout + pLen.stderr);
    const jLen = JSON.parse(pLen.stdout) as ProofReport;
    assert.equal(jLen.verdict, "PROVED");
    assert.equal(jLen.target, "linux-aarch64");
    assert.equal(jLen.profile, "zerolang-leaf-arm64-v1");
    assert.match(jLen.vc_set_sha256, /^sha256:[0-9a-f]{64}$/);
    // Deterministic VC hash check
    const pLen2 = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", lenHex, "--spec", lenSpec, "--solver", "none"]);
    assert.equal((JSON.parse(pLen2.stdout) as ProofReport).vc_set_sha256, jLen.vc_set_sha256);

    // Negative mutation: `add x0, x1, #1; ret` instead of `mov x0, x1; ret`
    const lenMutHex = join(tmpDir, "len-mut.hex");
    writeFileSync(lenMutHex, wordsToHex([0x91000420, 0xd65f03c0]), "utf8");
    const pLenMut = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", lenMutHex, "--spec", lenSpec, "--solver", "z3"]);
    assert.equal(pLenMut.status, 1);
    assert.equal((JSON.parse(pLenMut.stdout) as ProofReport).verdict, "REFUTED");

    // --- Proof 2: COUNT_NEWLINES_LEAF against portable 0grep-count_lf_scalar.spec.json + mutation ---
    const lfHex = join(tmpDir, "count_lf.hex");
    writeFileSync(lfHex, COUNT_NEWLINES_LEAF + "\n", "utf8");
    const lfSpec = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
    const lfHints = writeJson(tmpDir, "count_lf.aarch64.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { p: "x0", len: "x1" },
      ret_bindings: { count: "x0" },
      invariants: [
        {
          label: "scan_loop",
          offset: "0x08",
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "ugt", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "lit", sort: "u64", v: 0 } },
              { op: "ule", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "param", name: "len" } },
              {
                op: "eq",
                a: { op: "reg", name: "x0", sort: "u64" },
                b: {
                  op: "add",
                  a: { op: "param", name: "p" },
                  b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1", sort: "u64" } },
                },
              },
              {
                op: "ule",
                a: { op: "reg", name: "x2", sort: "u64" },
                b: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1", sort: "u64" } },
              },
              {
                op: "eq",
                a: { op: "reg", name: "x2", sort: "u64" },
                b: {
                  op: "fold_at",
                  name: "lf_count",
                  index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x1", sort: "u64" } },
                },
              },
            ],
          },
          ranking: { op: "reg", name: "x1", sort: "u64" },
        },
      ],
    });
    const pLf = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", lfHex,
      "--spec", lfSpec,
      "--hints", lfHints,
      "--solver", "z3",
    ]);
    assert.equal(pLf.status, 0, pLf.stdout + pLf.stderr);
    const jLf = JSON.parse(pLf.stdout) as ProofReport;
    assert.equal(jLf.verdict, "PROVED");

    // Negative mutation: change `cmp w3, #0x0a` (7f 28 00 71) -> `cmp w3, #0x0b` (7f 2c 00 71)
    const lfMutHex = join(tmpDir, "count_lf_mut.hex");
    writeFileSync(lfMutHex, COUNT_NEWLINES_LEAF.replace("7f280071", "7f2c0071") + "\n", "utf8");
    const pLfMut = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", lfMutHex,
      "--spec", lfSpec,
      "--hints", lfHints,
      "--solver", "z3",
    ]);
    assert.equal(pLfMut.status, 1);
    assert.equal((JSON.parse(pLfMut.stdout) as ProofReport).verdict, "REFUTED");

    // --- Proof 3: WRITE_HELLO_LEAF (contract + post-memory + frame_outside) + mutation ---
    const helloHex = join(tmpDir, "hello.hex");
    writeFileSync(helloHex, WRITE_HELLO_LEAF + "\n", "utf8");
    const helloContract = writeJson(tmpDir, "hello.contract.json", {
      schema: "zerolang-contract-v1",
      id: "test/write_hello",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-neon-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      code_bytes: hexToBytes(WRITE_HELLO_LEAF).length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "buf", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 5 }, align: 1, nullable: false },
        ],
        returns: [
          { reg: "x0", name: "written", kind: "int", width: 64, signed: false, min: 0, max: 5 },
        ],
        clobbers: ["x0", "x3", "x4"],
        preserves: arm64Preserves(["x0", "x3", "x4"]),
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    });
    const helloSpec = writeJson(tmpDir, "hello.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "written" }, b: { op: "lit", sort: "u64", v: 5 } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "buf", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0x68 } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "buf", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0x65 } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "buf", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0x6c } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "buf", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0x6c } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "buf", off: { op: "lit", sort: "u64", v: 4 } }, b: { op: "lit", sort: "u8", v: 0x6f } },
        { op: "frame_outside", ptr: "buf", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 5 } },
      ],
    });
    const pHello = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", helloHex,
      "--spec", helloSpec,
      "--contract", helloContract,
      "--solver", "z3",
    ]);
    assert.equal(pHello.status, 0, pHello.stdout + pHello.stderr);
    const jHello = JSON.parse(pHello.stdout) as ProofReport;
    assert.equal(jHello.verdict, "PROVED");
    assert.equal(jHello.profile, "zerolang-neon-arm64-v1");

    // Negative mutation: change `mov w4, #0x6f` (e4 0d 80 52) -> `mov w4, #0x70` (04 0e 80 52)
    const helloMutHex = join(tmpDir, "hello_mut.hex");
    writeFileSync(helloMutHex, WRITE_HELLO_LEAF.replace("e40d8052", "040e8052") + "\n", "utf8");
    const pHelloMut = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", helloMutHex,
      "--spec", helloSpec,
      "--contract", helloContract,
      "--solver", "z3",
    ]);
    assert.equal(pHelloMut.status, 1);
    assert.equal((JSON.parse(pHelloMut.stdout) as ProofReport).verdict, "REFUTED");

    // --- Proof 4: is_ascii_word_byte against portable 0grep-is_ascii_word_byte.spec.json + mutation ---
    const wordHex = join(tmpDir, "word.hex");
    writeFileSync(wordHex, wordsToHex(ARM64_IS_ASCII_WORD_BYTE), "utf8");
    const wordSpec = join(FIXTURES, "0grep-is_ascii_word_byte.spec.json");
    const wordHints = writeJson(tmpDir, "word.aarch64.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { b: "w0" },
      ret_bindings: { is_word: "c" },
    });
    const pWord = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", wordHex,
      "--spec", wordSpec,
      "--hints", wordHints,
      "--solver", "z3",
    ]);
    assert.equal(pWord.status, 0, pWord.stdout + pWord.stderr);
    const jWord = JSON.parse(pWord.stdout) as ProofReport;
    assert.equal(jWord.verdict, "PROVED");

    // Negative mutation: `cmp w0, #0x5f` -> `cmp w0, #0x5e` ('_' becomes '^')
    const wordMutWords = ARM64_IS_ASCII_WORD_BYTE.slice();
    wordMutWords[1] = 0x7101781f;
    const wordMutHex = join(tmpDir, "word_mut.hex");
    writeFileSync(wordMutHex, wordsToHex(wordMutWords), "utf8");
    const pWordMut = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", wordMutHex,
      "--spec", wordSpec,
      "--hints", wordHints,
      "--solver", "z3",
    ]);
    assert.equal(pWordMut.status, 1);
    assert.equal((JSON.parse(pWordMut.stdout) as ProofReport).verdict, "REFUTED");

    // --- Proof 5: core/memchr (ARM64 + linux-aarch64 contract + forall_u64 invariant) + mutation ---
    const memchrHex = join(tmpDir, "memchr.hex");
    writeFileSync(memchrHex, wordsToHex(ARM64_MEMCHR), "utf8");
    const memchrContract = writeJson(tmpDir, "memchr.contract.json", {
      schema: "zerolang-contract-v1",
      id: "core/memchr",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      code_bytes: ARM64_MEMCHR.length * 4,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf", "rodata"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
          { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
          { reg: "x2", name: "byte", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        ],
        returns: [
          { reg: "x0", name: "found", kind: "ptr", region: "buf", span_bytes: { op: "const", value: 1 }, nullable: true },
        ],
        clobbers: ["x0", "x2", "x3", "x4", "flags"],
        preserves: arm64Preserves(["x0", "x2", "x3", "x4", "flags"]),
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "bounded_loop", max_iterations: { op: "param", reg: "x1" } },
    });
    const memchrSpec = join(FIXTURES, "core-memchr.spec.json");
    const memchrHints = writeJson(tmpDir, "memchr.aarch64.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { buf: "x0", len: "x1", byte: "w2" },
      ret_bindings: { found: "x0" },
      invariants: [
        {
          label: "scan_loop",
          offset: "0x0c",
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "x0", sort: "u64" }, b: { op: "param", name: "buf" } },
              { op: "eq", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "param", name: "len" } },
              { op: "eq", a: { op: "reg", name: "w2", sort: "u32" }, b: { op: "zext", target: "u32", x: { op: "param", name: "byte" } } },
              { op: "ult", a: { op: "reg", name: "x3", sort: "u64" }, b: { op: "param", name: "len" } },
              {
                op: "forall_u64",
                var: "j",
                lo: { op: "lit", sort: "u64", v: 0 },
                hi: { op: "reg", name: "x3", sort: "u64" },
                body: {
                  op: "ne",
                  a: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "var", name: "j" } },
                  b: { op: "param", name: "byte" },
                },
              },
            ],
          },
          ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "x3", sort: "u64" } },
        },
      ],
    });
    const pMemchr = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", memchrHex,
      "--spec", memchrSpec,
      "--contract", memchrContract,
      "--hints", memchrHints,
      "--solver", "z3",
    ]);
    assert.equal(pMemchr.status, 0, pMemchr.stdout + pMemchr.stderr);
    const jMemchr = JSON.parse(pMemchr.stdout) as ProofReport;
    assert.equal(jMemchr.verdict, "PROVED");

    // Negative mutation: 1-bit flip `b.eq 0x2c` -> `b.ne 0x2c` (matches != byte; passes verifyLeaf, REFUTED by Z3)
    const memchrMutWords = ARM64_MEMCHR.slice();
    memchrMutWords[5] = 0x540000c1; // b.ne 0x2c
    const memchrMutHex = join(tmpDir, "memchr_mut.hex");
    writeFileSync(memchrMutHex, wordsToHex(memchrMutWords), "utf8");
    const pMemchrMut = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", memchrMutHex,
      "--spec", memchrSpec,
      "--contract", memchrContract,
      "--hints", memchrHints,
      "--solver", "z3",
    ]);
    assert.equal(pMemchrMut.status, 1);
    assert.equal((JSON.parse(pMemchrMut.stdout) as ProofReport).verdict, "REFUTED");

    // --- Proof 6: NEON 16-byte scan (`zerolang-neon-arm64-v1` + contract) + mutation ---
    const neonHex = join(tmpDir, "neon_has_byte16.hex");
    writeFileSync(neonHex, wordsToHex(ARM64_NEON_HAS_BYTE16), "utf8");
    const neonContract = writeJson(tmpDir, "neon_has_byte16.contract.json", {
      schema: "zerolang-contract-v1",
      id: "test/neon_has_byte16",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-neon-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      code_bytes: ARM64_NEON_HAS_BYTE16.length * 4,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf", "rodata"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
          { reg: "x1", name: "needle", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        ],
        returns: [
          { reg: "x0", name: "found", kind: "int", width: 32, signed: false, min: 0, max: 1 },
        ],
        clobbers: ["x0", "flags"],
        preserves: arm64Preserves(["x0", "flags"]),
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    });
    const neonSpec = writeJson(tmpDir, "neon_has_byte16.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "result", name: "found" },
          b: {
            op: "ite",
            cond: {
              op: "exists_u64",
              var: "i",
              lo: { op: "lit", sort: "u64", v: 0 },
              hi: { op: "lit", sort: "u64", v: 16 },
              body: {
                op: "eq",
                a: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "var", name: "i" } },
                b: { op: "param", name: "needle" },
              },
            },
            then: { op: "lit", sort: "u32", v: 1 },
            else: { op: "lit", sort: "u32", v: 0 },
          },
        },
      ],
    });
    const pNeon = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", neonHex,
      "--spec", neonSpec,
      "--contract", neonContract,
      "--solver", "z3",
    ]);
    assert.equal(pNeon.status, 0, pNeon.stdout + pNeon.stderr);
    const jNeon = JSON.parse(pNeon.stdout) as ProofReport;
    assert.equal(jNeon.verdict, "PROVED");
    assert.equal(jNeon.profile, "zerolang-neon-arm64-v1");

    // Negative mutation: `umaxv` (0x6e30a800) -> `uminv` (0x6e31a800) (forall instead of exists)
    const neonMutWords = ARM64_NEON_HAS_BYTE16.slice();
    neonMutWords[3] = 0x6e31a800;
    const neonMutHex = join(tmpDir, "neon_mut.hex");
    writeFileSync(neonMutHex, wordsToHex(neonMutWords), "utf8");
    const pNeonMut = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", neonMutHex,
      "--spec", neonSpec,
      "--contract", neonContract,
      "--solver", "z3",
    ]);
    assert.equal(pNeonMut.status, 1);
    assert.equal((JSON.parse(pNeonMut.stdout) as ProofReport).verdict, "REFUTED");

    // --- Proof 7: PAC + BTI paired prologue/epilogue (`bti c; paciasp; add x0,x0,#0; autiasp; ret`) ---
    const pacHex = join(tmpDir, "pac.hex");
    writeFileSync(pacHex, wordsToHex(ARM64_PAC_BTI_ID), "utf8");
    const pacSpec = writeJson(tmpDir, "pac.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "y", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "y" }, b: { op: "param", name: "x" } },
      ],
    });
    const pPac = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", pacHex,
      "--spec", pacSpec,
      "--solver", "z3",
    ]);
    assert.equal(pPac.status, 0, pPac.stdout + pPac.stderr);
    const jPac = JSON.parse(pPac.stdout) as ProofReport;
    assert.equal(jPac.verdict, "PROVED");

    // Negative mutation: `add x0, x0, #1` instead of `#0`
    const pacMutHex = join(tmpDir, "pac_mut.hex");
    writeFileSync(pacMutHex, wordsToHex([0xd503245f, 0xd503233f, 0x91000400, 0xd50323bf, 0xd65f03c0]), "utf8");
    const pPacMut = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", pacMutHex,
      "--spec", pacSpec,
      "--solver", "z3",
    ]);
    assert.equal(pPacMut.status, 1);
    assert.equal((JSON.parse(pPacMut.stdout) as ProofReport).verdict, "REFUTED");

    // Sanity check proof speed: every single proof completes quickly
    assert.ok(sumVcMs(jLen.vcs) < 5000);
    assert.ok(sumVcMs(jLf.vcs) < 5000);
    assert.ok(sumVcMs(jHello.vcs) < 5000);
    assert.ok(sumVcMs(jWord.vcs) < 5000);
    assert.ok(sumVcMs(jMemchr.vcs) < 5000);
    assert.ok(sumVcMs(jNeon.vcs) < 5000);
    assert.ok(sumVcMs(jPac.vcs) < 5000);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("linux-aarch64 disjoint_pairs: an empty span may alias inside the other span", () => {
  // `mov w0, #1; ret`: a leaf that always answers 1.
  const leafWords: readonly number[] = [0x52800020, 0xd65f03c0];
  const leafBytes = wordsToBytes(leafWords);
  assert.equal(verifyLeaf(leafBytes, LEAF_ARM64_PROFILE).ok, true, "the fixture leaf verifies");
  const digest = createHash("sha256").update(Buffer.from(leafBytes)).digest("hex");

  const solverCheck = resolveSolver("z3");
  if (process.env.ZERO_REQUIRE_Z3 === "1") {
    assert.equal(solverCheck.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
  }
  if (!solverCheck.ok) return;

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-arm64-alias-"));
  try {
    const hexPath = join(tmpDir, "alias.hex");
    writeFileSync(hexPath, wordsToHex(leafWords), "utf8");
    const contractPath = writeJson(tmpDir, "alias.contract.json", {
      schema: "zerolang-contract-v1",
      id: "test/disjoint_alias",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + digest,
      code_bytes: leafBytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "ap", kind: "ptr", access: "read", regions: ["buf", "rodata", "scratch", "arena", "framebuf", "stack"], span_bytes: { op: "param", reg: "x2" }, align: 1, nullable: false },
          { reg: "x1", name: "bp", kind: "ptr", access: "read", regions: ["buf", "rodata", "scratch", "arena", "framebuf", "stack"], span_bytes: { op: "param", reg: "x3" }, align: 1, nullable: false },
          { reg: "x2", name: "sa", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
          { reg: "x3", name: "sb", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        ],
        returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 3 }],
        clobbers: ["x0", "flags"],
        preserves: [
          "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
          "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
          "x26", "x27", "x28", "x29", "x30", "sp",
        ],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [["x0", "x1"]], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    });
    // With a contract the spec imports its params and returns, so only the conditions are here.
    // The one input region the pair's assumption must not exclude: `bp` is empty (`sb == 0`) and
    // its address sits inside `ap`'s span.
    const emptyAliasInside = {
      op: "and",
      args: [
        { op: "ult", a: { op: "param", name: "ap" }, b: { op: "param", name: "bp" } },
        {
          op: "ult",
          a: { op: "param", name: "bp" },
          b: { op: "add", a: { op: "param", name: "ap" }, b: { op: "param", name: "sa" } },
        },
        { op: "eq", a: { op: "param", name: "sb" }, b: { op: "lit", sort: "u64", v: 0 } },
      ],
    };
    // A spec the leaf only honours outside that region: answer 2 there, 1 elsewhere.
    const conditionalSpec = writeJson(tmpDir, "alias.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: { op: "ite", cond: emptyAliasInside, then: { op: "lit", sort: "u64", v: 2 }, else: { op: "lit", sort: "u64", v: 1 } },
        },
      ],
    });
    const wrong = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", hexPath, "--spec", conditionalSpec, "--contract", contractPath, "--solver", "z3",
    ]);
    assert.equal(
      wrong.status,
      1,
      "a leaf that answers 1 when an empty pointer aliases inside the other span must not be proved: " + wrong.stdout + wrong.stderr,
    );
    assert.equal((JSON.parse(wrong.stdout) as { verdict: string }).verdict, "REFUTED");

    // The same leaf is correct for the unconditional spec, so the assumption still suffices.
    const plainSpec = writeJson(tmpDir, "alias-plain.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 1 } }],
    });
    const correct = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", hexPath, "--spec", plainSpec, "--contract", contractPath, "--solver", "z3",
    ]);
    assert.equal(correct.status, 0, correct.stdout + correct.stderr);
    assert.equal((JSON.parse(correct.stdout) as { verdict: string }).verdict, "PROVED");

    // The emitted assumption carries both zero-length disjuncts, whatever the solver decides.
    const emitted = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", hexPath, "--spec", conditionalSpec, "--contract", contractPath, "--solver", "none",
    ]);
    assert.equal(emitted.status, 1, emitted.stdout + emitted.stderr);
    const emittedObj = JSON.parse(emitted.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(emittedObj.ok, false);
    assert.equal(emittedObj.verdict, "UNPROVED");
    assert.equal(emittedObj.code, "prove-no-solver");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("linux-aarch64 stack-disjointness: an empty pointer span may fall inside the private stack window", () => {
  // Allocates a 16-byte stack frame and returns 1 iff `sp < buf < entry_sp` (else 0):
  //   sub sp, sp, #16      ; 0xd10043ff
  //   add x2, sp, #0       ; 0x910003e2
  //   sub x2, x0, x2       ; 0xcb020002
  //   sub x2, x2, #1       ; 0xd1000442
  //   cmp x2, #15          ; 0xf1003c5f
  //   cset x0, lo          ; 0x9a9f27e0
  //   add sp, sp, #16      ; 0x910043ff
  //   ret                  ; 0xd65f03c0
  const leafWords: readonly number[] = [
    0xd10043ff, 0x910003e2, 0xcb020002, 0xd1000442,
    0xf1003c5f, 0x9a9f27e0, 0x910043ff, 0xd65f03c0,
  ];
  const leafBytes = wordsToBytes(leafWords);
  assert.equal(verifyLeaf(leafBytes, LEAF_ARM64_PROFILE).ok, true, "the fixture leaf verifies");
  const digest = createHash("sha256").update(Buffer.from(leafBytes)).digest("hex");

  const solverCheck = resolveSolver("z3");
  if (process.env.ZERO_REQUIRE_Z3 === "1") {
    assert.equal(solverCheck.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
  }
  if (!solverCheck.ok) return;

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-arm64-stack-empty-"));
  try {
    const hexPath = join(tmpDir, "stack_empty.hex");
    writeFileSync(hexPath, wordsToHex(leafWords), "utf8");
    const contractPath = writeJson(tmpDir, "stack_empty.contract.json", {
      schema: "zerolang-contract-v1",
      id: "test/stack_empty_span",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + digest,
      code_bytes: leafBytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf", "rodata", "scratch", "arena", "framebuf", "stack"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
          { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        ],
        returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
        clobbers: ["x0", "x2", "flags"],
        preserves: arm64Preserves(["x0", "x2", "flags"]),
        stack_bytes: 16,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    });

    // Unconditional `r == 0` fails when `len == 0` and `buf` lies inside `(s0_sp - 16, s0_sp)`.
    const unguardedSpec = writeJson(tmpDir, "stack_empty_unguarded.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
    });
    const wrong = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", hexPath, "--spec", unguardedSpec, "--contract", contractPath, "--solver", "z3",
    ]);
    assert.equal(
      wrong.status,
      1,
      "a leaf that returns 1 when an empty pointer falls inside the private stack window must not be proved: " + wrong.stdout + wrong.stderr,
    );
    assert.equal((JSON.parse(wrong.stdout) as { verdict: string }).verdict, "REFUTED");

    // Guarding on `len > 0` excludes the empty span, so the non-empty disjointness still proves `r == 0`.
    const guardedSpec = writeJson(tmpDir, "stack_empty_guarded.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "or",
          args: [
            { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
          ],
        },
      ],
    });
    const right = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", hexPath, "--spec", guardedSpec, "--contract", contractPath, "--solver", "z3",
    ]);
    assert.equal(right.status, 0, right.stdout + right.stderr);
    assert.equal((JSON.parse(right.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("linux-aarch64 fail-closed negative checks and security regressions", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-arm64-neg-"));
  try {
    const simpleSpecParsed = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "y", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "y" }, b: { op: "param", name: "x" } }],
      }),
      null,
    );
    assert.equal(simpleSpecParsed.ok, true);
    if (!simpleSpecParsed.ok) return;
    const sp = simpleSpecParsed.spec;

    // 1. Unmodeled instruction classes fail closed with prove-unmodeled-insn:
    //    bl, svc, adr, FP fadd s0,s0,s1, atomic ldxr, forbidden x18, non-x30 ret
    const unmodeledCases: readonly { label: string; words: readonly number[] }[] = [
      { label: "bl", words: [0x94000001, 0xd65f03c0] },
      { label: "svc", words: [0xd4000001, 0xd65f03c0] },
      { label: "adr", words: [0x10000000, 0xd65f03c0] },
      { label: "fadd_s", words: [0x1e212800, 0xd65f03c0] },
      { label: "fcvt", words: [0x1e22c000, 0xd65f03c0] },
      { label: "ldxr", words: [0xc85f7c00, 0xd65f03c0] },
      { label: "x18_forbidden", words: [0x91000412, 0xd65f03c0] },
      { label: "ret_x1", words: [0xd65f0020] },
    ];
    for (const tc of unmodeledCases) {
      const r = emitArm64ProofVcs(wordsToBytes(tc.words), sp, null);
      assert.equal(r.ok, false, tc.label + " must fail closed");
      if (!r.ok) assert.equal(r.code, "prove-unmodeled-insn", tc.label + ": " + r.message);
    }

    // 2. Missing loop invariant fails closed with prove-missing-invariant
    const lfSpec = parseAndValidateSpec(readFileSync(join(FIXTURES, "0grep-count_lf_scalar.spec.json"), "utf8"), null);
    assert.equal(lfSpec.ok, true);
    if (lfSpec.ok) {
      const noInv = emitArm64ProofVcs(hexToBytes(COUNT_NEWLINES_LEAF), lfSpec.spec, null);
      assert.equal(noInv.ok, false);
      if (!noInv.ok) assert.equal(noInv.code, "prove-missing-invariant");

      // 3. Missing ranking measure fails closed with prove-missing-ranking
      const noRankH = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-aarch64",
          invariants: [{ offset: "0x08", expr: { op: "lit", sort: "bool", v: true } }],
        }),
        lfSpec.spec,
      );
      assert.equal(noRankH.ok, true);
      if (noRankH.ok) {
        const noRank = emitArm64ProofVcs(hexToBytes(COUNT_NEWLINES_LEAF), lfSpec.spec, noRankH.hints);
        assert.equal(noRank.ok, false);
        if (!noRank.ok) assert.equal(noRank.code, "prove-missing-ranking");
      }
    }

    // 4. Hints validation regressions: x18 forbidden, w/x width mismatch, duplicate base, cross-arch flag
    const hX18 = parseProofHints(
      JSON.stringify({ schema: "zerolang-proof-hints-v1", target: "linux-aarch64", reg_bindings: { x: "x18" } }),
      sp,
    );
    assert.equal(hX18.ok, false);

    const hWidth = parseProofHints(
      JSON.stringify({ schema: "zerolang-proof-hints-v1", target: "linux-aarch64", reg_bindings: { x: "w0" } }),
      sp,
    );
    assert.equal(hWidth.ok, false);
    if (!hWidth.ok) assert.equal(hWidth.code, "hints-reg-sort-mismatch");

    const hX64Flag = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-aarch64",
        invariants: [{ offset: "0x0", expr: { op: "flag", name: "sf" } }],
      }),
      sp,
    );
    assert.equal(hX64Flag.ok, false);

    const hArmFlagOnX64 = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        invariants: [{ offset: "0x0", expr: { op: "flag", name: "nf" } }],
      }),
      sp,
    );
    assert.equal(hArmFlagOnX64.ok, false);

    // 5. CLI gates: verifyLeaf failure (`VERIFY_FAILED`), wrong profile for target, vacuous spec (`VACUOUS`)
    const specFile = writeJson(tmpDir, "s.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "y", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "y" }, b: { op: "param", name: "x" } }],
    });
    const svcHex = join(tmpDir, "svc.hex");
    writeFileSync(svcHex, wordsToHex([0xd4000001, 0xd65f03c0]), "utf8");
    const vFail = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", svcHex, "--spec", specFile, "--solver", "none"]);
    assert.equal(vFail.status, 1);
    assert.equal((JSON.parse(vFail.stdout) as { verdict: string }).verdict, "VERIFY_FAILED");

    // Passing x86-64 profile on linux-aarch64 returns usage error (exit 2)
    const idHex = join(tmpDir, "id.hex");
    writeFileSync(idHex, wordsToHex([0xd65f03c0]), "utf8");
    const badProf = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--profile", "zerolang-func-v2",
      "--hex", idHex,
      "--spec", specFile,
      "--solver", "none",
    ]);
    assert.equal(badProf.status, 2);

    // Vacuous spec -> VACUOUS
    const solverCheck = resolveSolver("z3");
    if (solverCheck.ok) {
      const vacSpec = writeJson(tmpDir, "vac.spec.json", {
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "y", sort: "u64" }],
        requires: [{ op: "lit", sort: "bool", v: false }],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      });
      const pVac = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", idHex, "--spec", vacSpec, "--solver", "z3"]);
      assert.equal(pVac.status, 1);
      assert.equal((JSON.parse(pVac.stdout) as { verdict: string }).verdict, "VACUOUS");
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

/** Deterministic xorshift32 PRNG for reproducible differential tests. */
function makeRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s ^ (s << 13)) >>> 0;
    s = (s ^ (s >>> 17)) >>> 0;
    s = (s ^ (s << 5)) >>> 0;
    return s >>> 0;
  };
}

/** Runs a straight-line A64 sequence (ending in `ret`) on `Arm64Cpu` + `EmuMemory` and returns concrete pre/post states. */
function runArm64EmuSnippet(
  words: readonly number[],
  rng: () => number,
  options?: {
    overrideRegs?: ReadonlyMap<number, readonly [number, number]>;
    setupMem?: boolean;
    setupVecs?: boolean;
  },
): { pre: Arm64ConcreteState; post: Arm64ConcreteState; memAddrs: number[] } {
  const CODE_BASE = 0x400000;
  const DATA_BASE = 0x500000;
  const STACK_BASE = 0x600000;
  const STACK_INIT = 0x600800; // 16-byte aligned, room above & below
  const RET_SENTINEL = 0x700000;

  const mem = new EmuMemory(1024 * 1024);
  const codeBytes = new Uint8Array(wordsToBytes(words));
  mem.mapPages(CODE_BASE, 0x1000, PERM_R | PERM_X);
  mem.loadBytes(CODE_BASE, codeBytes);
  const dataInit = new Uint8Array(0x1000);
  const stackInit = new Uint8Array(0x1000);
  for (let i = 0; i < 128; i++) dataInit[i] = rng() & 0xff;
  for (let i = 0; i < 128; i++) stackInit[0x800 - 64 + i] = rng() & 0xff;
  mem.mapPages(DATA_BASE, 0x1000, PERM_R | PERM_W);
  mem.loadBytes(DATA_BASE, dataInit);
  mem.mapPages(STACK_BASE, 0x1000, PERM_R | PERM_W);
  mem.loadBytes(STACK_BASE, stackInit);

  const cpu = new Arm64Cpu();
  const preLo: number[] = new Array<number>(32).fill(0);
  const preHi: number[] = new Array<number>(32).fill(0);
  for (let r = 0; r < 31; r++) {
    if (r === 18) continue;
    const lo = rng();
    const hi = rng();
    cpu.xLo[r] = lo;
    cpu.xHi[r] = hi;
    preLo[r] = lo;
    preHi[r] = hi;
  }
  // x30 = RET_SENTINEL, sp = STACK_INIT
  cpu.xLo[30] = RET_SENTINEL;
  cpu.xHi[30] = 0;
  preLo[30] = RET_SENTINEL;
  preHi[30] = 0;
  cpu.xLo[31] = STACK_INIT;
  cpu.xHi[31] = 0;
  preLo[31] = STACK_INIT;
  preHi[31] = 0;

  if (options?.setupMem === true) {
    // x10 = DATA_BASE + 32 (room for negative unscaled/pre-index offsets)
    cpu.xLo[10] = DATA_BASE + 32;
    cpu.xHi[10] = 0;
    preLo[10] = DATA_BASE + 32;
    preHi[10] = 0;
    // x11 = small positive index in [0, 3]
    const idx = rng() & 3;
    cpu.xLo[11] = idx;
    cpu.xHi[11] = 0;
    preLo[11] = idx;
    preHi[11] = 0;
  }

  if (options?.overrideRegs !== undefined) {
    for (const [r, pair] of options.overrideRegs) {
      cpu.xLo[r] = pair[0] >>> 0;
      cpu.xHi[r] = pair[1] >>> 0;
      preLo[r] = pair[0] >>> 0;
      preHi[r] = pair[1] >>> 0;
    }
  }

  const nzcvBits = (rng() & 0xf) << 28;
  cpu.nzcv = nzcvBits >>> 0;

  let preVecs: number[] | undefined = undefined;
  if (options?.setupVecs === true) {
    preVecs = new Array<number>(128).fill(0);
    for (let i = 0; i < 128; i++) {
      const w = rng();
      cpu.v[i] = w;
      preVecs[i] = w;
    }
  }

  const memAddrs: number[] = [];
  const preMemBytes: { addr: number; byte: number }[] = [];
  if (options?.setupMem === true) {
    for (let i = 0; i < 96; i++) {
      const a = DATA_BASE + i;
      memAddrs.push(a);
      preMemBytes.push({ addr: a, byte: dataInit[i] as number });
    }
    for (let i = -32; i < 32; i++) {
      const a = STACK_INIT + i;
      memAddrs.push(a);
      preMemBytes.push({ addr: a, byte: stackInit[0x800 + i] as number });
    }
  }

  cpu.setPc(CODE_BASE);
  let steps = 0;
  while (cpu.getPc() !== RET_SENTINEL && steps < 64) {
    const st = stepCpu(cpu, mem);
    assert.equal(st, STEP_OK, `emulator faulted (status=${String(st)}) at pc=0x${cpu.getPc().toString(16)}`);
    steps += 1;
  }
  assert.equal(cpu.getPc(), RET_SENTINEL, "snippet did not reach ret");

  const postLo: number[] = new Array<number>(32).fill(0);
  const postHi: number[] = new Array<number>(32).fill(0);
  for (let r = 0; r < 32; r++) {
    postLo[r] = cpu.xLo[r] as number;
    postHi[r] = cpu.xHi[r] as number;
  }
  let postVecs: number[] | undefined = undefined;
  if (options?.setupVecs === true) {
    postVecs = new Array<number>(128).fill(0);
    for (let i = 0; i < 128; i++) postVecs[i] = cpu.v[i] as number;
  }
  const postMemBytes: { addr: number; byte: number }[] = [];
  if (options?.setupMem === true) {
    for (let i = 0; i < memAddrs.length; i++) {
      const a = memAddrs[i] as number;
      const b = mem.readU8(a);
      assert.ok(b >= 0);
      postMemBytes.push({ addr: a, byte: b });
    }
  }

  return {
    pre: { regsLo: preLo, regsHi: preHi, vecs: preVecs, nzcv: nzcvBits >>> 0, memBytes: preMemBytes },
    post: { regsLo: postLo, regsHi: postHi, vecs: postVecs, nzcv: cpu.nzcv >>> 0, memBytes: postMemBytes },
    memAddrs,
  };
}

test("differential test: SMT semantics matches main's ARM64 emulator bit-for-bit across all lifted instruction classes on random inputs", () => {
  const solverCheck = resolveSolver("z3");
  if (process.env.ZERO_REQUIRE_Z3 === "1") {
    assert.equal(solverCheck.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
  }
  if (!solverCheck.ok) return;

  const rng = makeRng(0x5eed_a641);
  const RET = 0xd65f03c0;

  type DiffCase = {
    name: string;
    words: readonly number[];
    checkRegs: readonly number[];
    checkVecs?: readonly number[];
    setupMem?: boolean;
    setupVecs?: boolean;
    trials: number;
    overrideRegs?: () => ReadonlyMap<number, readonly [number, number]>;
  };

  const cases: readonly DiffCase[] = [
    {
      name: "add_sub_imm_and_flags_w_x",
      words: [
        0x9100a420, // add  x0, x1, #0x29
        0x11400c42, // add  w2, w2, #3, lsl #12 (zeroes upper 32 bits of x2!)
        0xf101fc63, // subs x3, x3, #0x7f (sets NZCV)
        0x7100289f, // cmp  w4, #0x0a (sets 32-bit NZCV)
        RET,
      ],
      checkRegs: [0, 2, 3, 4],
      trials: 5,
    },
    {
      name: "add_sub_shifted_and_extended_reg",
      words: [
        0x8b020c20, // add  x0, x1, x2, lsl #3
        0xeb441063, // subs x3, x3, x4, lsr #4
        0x0b850884, // add  w4, w4, w5, asr #2
        0x8b2648a5, // add  x5, x5, w6, uxtw #2
        0xeb27c0e6, // subs x6, x7, w7, sxtw #0
        0xab2880a7, // adds x7, x5, w8, sxtb #0
        RET,
      ],
      checkRegs: [0, 3, 4, 5, 6, 7],
      trials: 5,
    },
    {
      name: "logical_imm_and_shifted_reg",
      words: [
        0x92403c20, // and  x0, x1, #0xffff
        0xb2401c42, // orr  x2, x2, #0xff
        0xd2800003, // movz x3, #0
        0xf2401c64, // ands x4, x3, #0xff
        0x8a220425, // bic  x5, x1, x2, lsl #1
        0xaa640866, // orn  x6, x3, x4, lsr #2
        0xca850ca7, // eon  x7, x5, x5, asr #3
        0x6ac60cc8, // bics w8, w6, w6, ror #3 (zeroes upper 32 bits + sets flags)
        RET,
      ],
      checkRegs: [0, 2, 3, 4, 5, 6, 7, 8],
      trials: 5,
    },
    {
      name: "movz_movn_movk_32_and_64",
      words: [
        0xd28a5a50, // movz x16, #0x52d2
        0xf2a12350, // movk x16, #0x091a, lsl #16
        0xf2c87650, // movk x16, #0x43b2, lsl #32
        0xf2effef0, // movk x16, #0x7ff7, lsl #48
        0x928000f1, // movn x17, #7
        0x52801230, // movz w16 -> wait, use w9!
        0x52801229, // movz w9, #0x91
        0x72aabcd9, // movk w9, #0x55e6, lsl #16 (must zero upper 32 bits of x9!)
        0x128000ea, // movn w10, #7
        RET,
      ],
      checkRegs: [9, 10, 16, 17],
      trials: 4,
    },
    {
      name: "bitfields_sbfm_ubfm_bfm_extr",
      words: [
        0x9344fc20, // asr  x0, x1, #4
        0xd345fc42, // lsr  x2, x2, #5
        0xd37ce463, // lsl  x3, x3, #4
        0x93401c84, // sxtb x4, w4
        0x93403ca5, // sxth x5, w5
        0x93407cc6, // sxtw x6, w6
        0x53001ce7, // uxtb w7, w7
        0x53003d08, // uxth w8, w8
        0xd3432c29, // ubfx x9, x1, #3, #9
        0x9345384a, // sbfx x10, x2, #5, #10
        0xb37c1c6b, // bfi  x11, x3, #4, #8
        0x33042c8c, // bfxil w12, w4, #4, #8
        0x93c2302d, // extr x13, x1, x2, #12
        0x13841c8e, // ror  w14, w4, #7
        RET,
      ],
      checkRegs: [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
      trials: 4,
    },
    {
      name: "csel_csinc_csinv_csneg_ccmp_ccmn",
      words: [
        0xeb02003f, // cmp   x1, x2
        0x9a84b060, // csel  x0, x3, x4, lt
        0x9a8604a5, // csinc x5, x5, x6, eq
        0x5a8820e7, // csinv w7, w7, w8, hs
        0xda89c529, // csneg x9, x9, x9, gt
        0xfa42a825, // ccmp  x1, x2, #5, ge
        0xba43b06a, // ccmn  w3, w3, #10, lt
        0xfa470823, // ccmp  x1, #7, #3, eq
        RET,
      ],
      checkRegs: [0, 5, 7, 9],
      trials: 6,
    },
    {
      name: "div_varshift_bitops_bswap_bitscan",
      words: [
        0x9ac20820, // udiv  x0, x1, x2
        0x9ac40c63, // sdiv  x3, x3, x4
        0x1ac608a5, // udiv  w5, w5, w6
        0x1ac80ce7, // sdiv  w7, w7, w8
        0x9ac22029, // lslv  x9, x1, x2
        0x9ac3244a, // lsrv  x10, x2, x3
        0x9ac4286b, // asrv  x11, x3, x4
        0x1ac52c8c, // rorv  w12, w4, w5
        0xdac0002d, // rbit  x13, x1
        0x5ac0004e, // rbit  w14, w2
        0xdac0046f, // rev16 x15, x3
        0xdac00890, // rev32 x16, x4
        0xdac00cb1, // rev   x17, x5
        0xdac01033, // clz   x19, x1
        0x5ac01054, // clz   w20, w2
        0xdac01475, // cls   x21, x3
        0x5ac01496, // cls   w22, w4
        RET,
      ],
      checkRegs: [0, 3, 5, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22],
      trials: 4,
    },
    {
      name: "div_edge_cases_zero_and_int_min",
      words: [
        0x9ac20820, // udiv x0, x1, x2 (x2=0 -> 0)
        0x9ac40c63, // sdiv x3, x3, x4 (INT64_MIN / -1 -> INT64_MIN)
        0x1ac60ca5, // sdiv w5, w5, w6 (INT32_MIN / -1 -> INT32_MIN)
        0x1ac20ce7, // sdiv w7, w7, w2 (w2=0 -> 0)
        0xdac01054, // clz  x20, x2 (0 -> 64)
        0xdac01455, // cls  x21, x2 (0 -> 63)
        0xdac01496, // cls  x22, x4 (-1 -> 63)
        RET,
      ],
      checkRegs: [0, 3, 5, 7, 20, 21, 22],
      trials: 1,
      overrideRegs: () =>
        new Map<number, readonly [number, number]>([
          [2, [0, 0]],
          [3, [0, 0x80000000]],
          [4, [0xffffffff, 0xffffffff]],
          [5, [0x80000000, 0xdeadbeef]],
          [6, [0xffffffff, 0]],
        ]),
    },
    {
      name: "mul_madd_msub_widening_umulh_smulh_carry",
      words: [
        0x9b020c20, // madd   x0, x1, x2, x3
        0x9b049065, // msub   x5, x3, x4, x4
        0x1b069ca7, // msub   w7, w5, w6, w7
        0x9b220c28, // smaddl x8, w1, w2, x3
        0x9ba49069, // umsubl x9, w3, w4, x4
        0x9b427c2a, // smulh  x10, x1, x2
        0x9bc47c6b, // umulh  x11, x3, x4
        0xba02002c, // adcs   x12, x1, x2
        0xfa04006d, // sbcs   x13, x3, x4
        RET,
      ],
      checkRegs: [0, 5, 7, 8, 9, 10, 11, 12, 13],
      trials: 4,
    },
    {
      name: "load_store_single_pair_writeback_regoff_signext",
      words: [
        0xf9000141, // str   x1, [x10]
        0xb9000942, // str   w2, [x10, #8]
        0x79001943, // strh  w3, [x10, #12]
        0x39003944, // strb  w4, [x10, #14]
        0x38804545, // strb  w5, [x10, #4]! (pre-index)
        0x38402d40, // ldrb  w0, [x10], #2  (post-index)
        0x38800146, // ldrsb x6, [x10, #0]
        0x38c00147, // ldrsb w7, [x10, #0] (sign-extend to 32, zero upper 32!)
        0x78800148, // ldrsh x8, [x10, #0]
        0xb8800149, // ldrsw x9, [x10, #0]
        0xf86b794c, // ldr   x12, [x10, x11, lsl #3]
        0xa9bf0bf3, // stp   x19, x2, [sp, #-16]!
        0xa8c113f4, // ldp   x20, x4, [sp], #16
        0x69401555, // ldpsw x21, x5, [x10]
        RET,
      ],
      checkRegs: [0, 4, 5, 6, 7, 8, 9, 10, 12, 20, 21, 31],
      setupMem: true,
      trials: 4,
    },
    {
      name: "branches_cbz_cbnz_tbz_tbnz_bcond",
      words: [
        0x36080041, // 0x00: tbz  w1, #1, 0x08
        0x91000400, // 0x04: add  x0, x0, #1
        0x37100042, // 0x08: tbnz w2, #2, 0x10
        0x91000800, // 0x0c: add  x0, x0, #2
        0xb4000043, // 0x10: cbz  x3, 0x18
        0x91001000, // 0x14: add  x0, x0, #4
        0xeb04003f, // 0x18: cmp  x1, x4
        0x5400004c, // 0x1c: b.gt 0x24
        0x91002000, // 0x20: add  x0, x0, #8
        0xd503201f, // 0x24: nop
        RET,        // 0x28: ret
      ],
      checkRegs: [0],
      trials: 5,
    },
    {
      name: "neon_integer_bitwise_arith_cmp_shuffle_shift_copy",
      words: [
        0x4e010c20, // dup    v0.16b, w1
        0x4e221c01, // and    v1.16b, v0.16b, v2.16b
        0x4ea31c22, // orr    v2.16b, v1.16b, v3.16b
        0x6e241c43, // eor    v3.16b, v2.16b, v4.16b
        0x6e651c64, // bsl    v4.16b, v3.16b, v5.16b
        0x4e258425, // add    v5.16b, v1.16b, v5.16b
        0x6e668446, // sub    v6.8h,  v2.8h,  v6.8h
        0x6e258c07, // cmeq   v7.16b, v0.16b, v5.16b
        0x4e263428, // cmgt   v8.16b, v1.16b, v6.16b
        0x6e30a8e9, // umaxv  b9, v7.16b
        0x0e013d20, // umov   w0, v9.b[0]
        0x4e022c61, // smov   x1, v3.h[0]
        0x4f00e4aa, // movi   v10.16b, #5
        0x4f0b554b, // shl    v11.16b, v10.16b, #3
        0x6f0c056c, // ushr   v12.16b, v11.16b, #4
        0x4e20584d, // cnt    v13.16b, v2.16b
        0x6e20586e, // mvn    v14.16b, v3.16b
        0x6e03204f, // ext    v15.16b, v2.16b, v3.16b, #4
        0x4e033850, // zip1   v16.16b, v2.16b, v3.16b
        0x4e031851, // uzp1   v17.16b, v2.16b, v3.16b
        0x9e6600a2, // fmov   x2, d5
        0x9e670043, // fmov   d3, x2
        RET,
      ],
      checkRegs: [0, 1, 2],
      checkVecs: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
      setupVecs: true,
      trials: 3,
    },
  ];

  let totalTrials = 0;
  for (const tc of cases) {
    const bytes = wordsToBytes(tc.words);
    for (let t = 0; t < tc.trials; t++) {
      const emu = runArm64EmuSnippet(tc.words, rng, {
        overrideRegs: tc.overrideRegs !== undefined ? tc.overrideRegs() : undefined,
        setupMem: tc.setupMem,
        setupVecs: tc.setupVecs,
      });
      const smt = emitArm64DiffCheckSmt2(
        bytes,
        emu.pre,
        emu.post,
        tc.checkRegs,
        tc.checkVecs ?? [],
        tc.setupMem === true ? emu.memAddrs : [],
      );
      assert.equal(smt.ok, true, `${tc.name}[${String(t)}]: ${smt.ok ? "" : smt.message}`);
      if (!smt.ok) return;
      const res = runSmt2("z3", smt.smt2, 15_000);
      assert.equal(res.status, "unsat", `${tc.name}[${String(t)}] disagreed with emulator: ${res.status} (${res.detail})`);
      totalTrials += 1;
    }
  }
  assert.ok(totalTrials >= 45, `expected >= 45 differential trials, ran ${String(totalTrials)}`);
});
