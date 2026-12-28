import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { collectCalleeClobberRegs, emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { resolveSolver } from "../../src/experimental/prove/solver.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { liftX64Insn } from "../../src/verify/lift-x64.ts";
import { runCli } from "../harness.ts";

function requireZ3OrSkip(t: { skip(msg?: string): void }): boolean {
  const solver = resolveSolver("z3");
  if (!solver.ok) {
    if (process.env["ZERO_REQUIRE_Z3"] === "1") {
      assert.fail(`z3 solver required by ZERO_REQUIRE_Z3=1: ${solver.code}: ${solver.message}`);
    }
    t.skip("z3 solver not available (set ZERO_REQUIRE_Z3=1 to fail instead of skipping)");
    return false;
  }
  return true;
}

const SPEC_JSON = JSON.stringify({
  schema: "zerolang-spec-v1",
  params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 }],
  returns: [{ name: "r", sort: "u64" }],
  requires: [],
  ensures: [
    {
      op: "eq",
      a: { op: "result", name: "r" },
      b: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
    },
  ],
});

test("liftX64Insn and emitX64ProofVcs refuse FS/GS segment-prefixed memory accesses", () => {
  // Baseline without segment prefix: `mov rax, [rdi]; ret` (48 8b 07 c3)
  const flatBytes = [0x48, 0x8b, 0x07, 0xc3];
  // With FS segment prefix: `mov rax, fs:[rdi]; ret` (64 48 8b 07 c3)
  const fsBytes = [0x64, 0x48, 0x8b, 0x07, 0xc3];
  // With GS segment prefix: `mov rax, gs:[rdi]; ret` (65 48 8b 07 c3)
  const gsBytes = [0x65, 0x48, 0x8b, 0x07, 0xc3];
  // With FS absolute TLS slot read: `mov rax, fs:[0x28]; ret` (64 48 8b 04 25 28 00 00 00 c3)
  const fsCanaryBytes = [0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, 0xc3];

  const decFs = decodeLeaf(fsBytes);
  assert.equal(decFs.ok, true);
  if (decFs.ok) {
    assert.equal(decFs.insns[0]!.segPrefix, "fs");
    const lifted = liftX64Insn(decFs.insns[0]!);
    assert.equal(lifted.tier, "havoc", "fs:-prefixed instruction must lift to havoc");
  }

  const decGs = decodeLeaf(gsBytes);
  assert.equal(decGs.ok, true);
  if (decGs.ok) {
    assert.equal(decGs.insns[0]!.segPrefix, "gs");
    const lifted = liftX64Insn(decGs.insns[0]!);
    assert.equal(lifted.tier, "havoc", "gs:-prefixed instruction must lift to havoc");
  }

  const parsedSpec = parseAndValidateSpec(SPEC_JSON, null);
  assert.equal(parsedSpec.ok, true, parsedSpec.ok ? "" : parsedSpec.message);
  if (!parsedSpec.ok) return;

  // Positive control: unprefixed flat memory load emits VCs cleanly.
  const okFlat = emitX64ProofVcs(flatBytes, parsedSpec.spec, null);
  assert.equal(okFlat.ok, true, okFlat.ok ? "" : okFlat.message);

  // Negative: FS- and GS-prefixed loads must be refused fail-closed, never falsely proved equal to flat [rdi].
  for (const [label, bytes] of [
    ["fs:[rdi]", fsBytes],
    ["gs:[rdi]", gsBytes],
    ["fs:[0x28]", fsCanaryBytes],
  ] as const) {
    const res = emitX64ProofVcs(bytes, parsedSpec.spec, null);
    assert.equal(res.ok, false, `${label} must be refused by emitX64ProofVcs`);
    if (!res.ok) {
      assert.equal(res.code, "prove-unmodeled-insn");
    }
    const clob = collectCalleeClobberRegs(bytes);
    assert.equal(clob.ok, false, `${label} must be refused by collectCalleeClobberRegs`);
  }
});

test("CLI: zero prove --callee proves flat callee and refuses FS/GS segment-prefixed callee", (t) => {
  if (!requireZ3OrSkip(t)) return;
  const work = mkdtempSync(join(tmpdir(), "zerolang-prove-seg-"));
  try {
    const mkScalarSpec = (stackBytes: number, withMemUnchanged: boolean): string =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: stackBytes,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [
          ...(withMemUnchanged ? [{ op: "mem_unchanged_all" }] : []),
          { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
      });
    const callerSpecPath = join(work, "caller.spec.json");
    const calleeSpecPath = join(work, "callee.spec.json");
    const hintsPath = join(work, "hints.json");
    const callerFlatLinkedPath = join(work, "linked-flat.hex");
    const callerFsLinkedPath = join(work, "linked-fs.hex");
    const callerGsLinkedPath = join(work, "linked-gs.hex");
    const flatCalleeHexPath = join(work, "callee-flat.hex");
    const fsCalleeHexPath = join(work, "callee-fs.hex");
    const gsCalleeHexPath = join(work, "callee-gs.hex");
    writeFileSync(callerSpecPath, mkScalarSpec(64, false), "utf8");
    writeFileSync(calleeSpecPath, mkScalarSpec(32, true), "utf8");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { x: "rdi" },
        ret_bindings: { out: "rax" },
        invariants: [],
      }),
      "utf8",
    );
    // Caller (6 B at 0x00): `call +0x01` (target = 0x06); `ret`
    const callerHex = "e8 01 00 00 00 c3";
    // Callee (flat): `push rbp; mov rax, [rsp]; pop rbp; xor eax, eax; ret`
    const flatCallee = "55 48 8b 04 24 5d 31 c0 c3";
    // Callee (fs:): `push rbp; mov rax, fs:[rsp]; pop rbp; xor eax, eax; ret`
    const fsCallee = "55 64 48 8b 04 24 5d 31 c0 c3";
    // Callee (gs:): `push rbp; mov rax, gs:[rsp]; pop rbp; xor eax, eax; ret`
    const gsCallee = "55 65 48 8b 04 24 5d 31 c0 c3";
    writeFileSync(flatCalleeHexPath, flatCallee + "\n", "utf8");
    writeFileSync(callerFlatLinkedPath, callerHex + "\n" + flatCallee + "\n", "utf8");
    writeFileSync(fsCalleeHexPath, fsCallee + "\n", "utf8");
    writeFileSync(callerFsLinkedPath, callerHex + "\n" + fsCallee + "\n", "utf8");
    writeFileSync(gsCalleeHexPath, gsCallee + "\n", "utf8");
    writeFileSync(callerGsLinkedPath, callerHex + "\n" + gsCallee + "\n", "utf8");

    // Positive control: unprefixed flat callee proves cleanly.
    const okRes = runCli([
      "--experimental=prove", "prove",
      "--hex", callerFlatLinkedPath,
      "--offset", "0",
      "--length", "6",
      "--spec", callerSpecPath,
      "--hints", hintsPath,
      "--callee", `0x06:${flatCalleeHexPath}:${calleeSpecPath}:${hintsPath}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    const okRep = JSON.parse(okRes.stdout) as { ok: boolean; verdict?: string };
    assert.equal(okRep.ok, true);
    assert.equal(okRep.verdict, "PROVED");

    // Negative: identical callee prefixed with `64` (`fs:`) or `65` (`gs:`) MUST be refused fail-closed!
    for (const [label, linkedPath, calleePath] of [
      ["fs:", callerFsLinkedPath, fsCalleeHexPath],
      ["gs:", callerGsLinkedPath, gsCalleeHexPath],
    ] as const) {
      const badRes = runCli([
        "--experimental=prove", "prove",
        "--hex", linkedPath,
        "--offset", "0",
        "--length", "6",
        "--spec", callerSpecPath,
        "--hints", hintsPath,
        "--callee", `0x06:${calleePath}:${calleeSpecPath}:${hintsPath}`,
        "--smt-only",
        "--solver", "z3",
        "--no-cache",
      ]);
      assert.notEqual(badRes.status, 0, `callee with ${label} memory access must not be proved: ${badRes.stdout}`);
      const badRep = JSON.parse(badRes.stdout) as { ok: boolean; verdict?: string; code?: string };
      assert.equal(badRep.ok, false);
      assert.notEqual(badRep.verdict, "PROVED");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
