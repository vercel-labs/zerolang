import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { verifyCatalogBundleShadow } from "../src/catalog/verify-ir.ts";
import { runCli } from "./harness.ts";

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function a64(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function toHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
}

/** Encodes AArch64 `bl` from `fromOff` to `toOff` (byte offsets, 4-byte aligned). */
function arm64Bl(fromOff: number, toOff: number): number {
  const imm26 = ((toOff - fromOff) >> 2) & 0x03ffffff;
  return (0x94000000 | imm26) >>> 0;
}

const X64_CLOBBERS = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
const X64_PRESERVES = ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"];
const ARM64_CLOBBERS = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "flags",
];
const ARM64_PRESERVES = [
  "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

type ContractOpts = {
  id: string;
  target?: "linux-x86_64" | "linux-aarch64";
  isaProfile?: string;
  params: Record<string, unknown>[];
  returns?: Record<string, unknown>[];
  clobbers?: string[];
  preserves?: string[];
  stackBytes: number;
  stackAlign?: 8 | 16;
  recursion?: Record<string, unknown>;
  sideEffect?: "pure" | "mem_write";
  termination?: "straight_line" | "bounded_loop" | "nested_bounded_loop" | "bounded_recursion";
  maxIterations?: Record<string, unknown> | null;
  allowedEntryOffsets?: number[];
};

function makeContractRaw(bytes: readonly number[], opts: ContractOpts): Record<string, unknown> {
  const target = opts.target ?? "linux-x86_64";
  const isArm = target === "linux-aarch64";
  const codeBuf = Buffer.from(bytes);
  const termKind = opts.termination ?? (opts.recursion !== undefined ? "bounded_recursion" : "straight_line");
  const term: Record<string, unknown> = { kind: termKind };
  if (opts.maxIterations !== undefined && opts.maxIterations !== null) {
    term.max_iterations = opts.maxIterations;
  } else if (termKind === "bounded_loop" || termKind === "nested_bounded_loop") {
    term.max_iterations = { op: "const", value: 1024 };
  }
  return {
    schema: "zerolang-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target,
    isa_profile: opts.isaProfile ?? (isArm ? "zerolang-func-arm64-v2" : "zerolang-func-v2"),
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(codeBuf),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: opts.allowedEntryOffsets ?? [0],
    abi: {
      params: opts.params,
      returns: opts.returns ?? [
        { reg: isArm ? "x0" : "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
      clobbers: opts.clobbers ?? (isArm ? ARM64_CLOBBERS : X64_CLOBBERS),
      preserves: opts.preserves ?? (isArm ? ARM64_PRESERVES : X64_PRESERVES),
      stack_bytes: opts.stackBytes,
      stack_align: opts.stackAlign ?? (isArm ? 16 : 8),
      ...(opts.recursion !== undefined ? { recursion: opts.recursion } : {}),
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: term,
  };
}

function makeContract(bytes: readonly number[], opts: ContractOpts): RoutineContract {
  const raw = makeContractRaw(bytes, opts);
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.errors));
  return val.value;
}

function writeSealedBundle(dir: string, bytes: readonly number[], opts: ContractOpts): string {
  const target = opts.target ?? "linux-x86_64";
  const archDir = target === "linux-aarch64" ? "aarch64" : "x86_64";
  mkdirSync(join(dir, archDir), { recursive: true });
  mkdirSync(join(dir, "tests"), { recursive: true });

  const contractText = JSON.stringify(makeContractRaw(bytes, opts), null, 2) + "\n";
  const codeText = toHex(bytes);
  const files: { path: string; data: Buffer }[] = [
    { path: "intent.md", data: Buffer.from(`# ${opts.id}\n\nTest catalog bundle.\n`, "utf8") },
    { path: "tests/public.json", data: Buffer.from('{"cases":[]}\n', "utf8") },
    { path: "contract.json", data: Buffer.from(contractText, "utf8") },
    { path: `${archDir}/convention.md`, data: Buffer.from("# test convention\n", "utf8") },
    { path: `${archDir}/proof-card.md`, data: Buffer.from("# test proof card\n", "utf8") },
    { path: `${archDir}/code.hex`, data: Buffer.from(codeText, "utf8") },
  ];

  const manifestFiles: Record<string, string> = {};
  const entries: { path: string; sha256: string }[] = [];
  for (const f of files) {
    writeFileSync(join(dir, f.path), f.data);
    const d = sha256Buffer(f.data);
    manifestFiles[f.path] = d;
    entries.push({ path: f.path, sha256: d });
  }
  const manifest = {
    schema: "zerolang-manifest-v1",
    id: opts.id,
    version: "0.0.0",
    files: manifestFiles,
    bundle_digest: computeBundleDigest(entries),
    tests_digest: computeTestsDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  return dir;
}

// ===========================================================================
// 1. x86-64 Intra-Bundle Direct DAG Calls (Positive & Negative)
// ===========================================================================

test("positive: x86-64 intra-bundle direct DAG calls (1-level, 2-level nested, multi-call, loop, callee-saved)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-dag-x64-"));
  try {
    // 1a. 1-level DAG call: main calls helper_add1(rdi -> rax)
    //   00: e8 01 00 00 00    call 0x06
    //   05: c3                ret
    //   06: 48 8d 47 01       lea rax, [rdi + 1]
    //   0a: c3                ret
    const dag1 = [0xe8, ...le32(1), 0xc3, 0x48, 0x8d, 0x47, 0x01, 0xc3];
    const opts1: ContractOpts = {
      id: "test/x64_dag1",
      params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 }],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 1, max: 1001 }],
      stackBytes: 8,
    };
    const r1 = verifyContractBytes(makeContract(dag1, opts1), dag1);
    assert.equal(r1.ok, true, `${r1.code}: ${r1.message}`);
    assert.equal(r1.facts?.stackBytes, 8);

    const d1 = writeSealedBundle(join(tmp, "dag1"), dag1, opts1);
    const sh1 = verifyCatalogBundleShadow(d1);
    assert.equal(sh1.oldResult.ok, true, `${sh1.oldResult.code}: ${sh1.oldResult.message}`);
    assert.equal(sh1.irResult.ok, true, `${sh1.irResult.code}: ${sh1.irResult.message}`);
    assert.equal(sh1.diff, null);

    // Also check CLI (`zero catalog verify --dir`) under current runtime (Node or dist/zero).
    const cli = runCli(["catalog", "verify", "--dir", d1, "--json"]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const cliOut = JSON.parse(cli.stdout) as { ok: boolean; facts: { stackBytes: number } };
    assert.equal(cliOut.ok, true);
    assert.equal(cliOut.facts.stackBytes, 8);

    // 1b. 2-level nested DAG: main (push rbx: 8B) -> H1 (sub rsp, 16: 16B) -> H2 (leaf)
    //   Total worst-case stack = 8 (rbx) + 8 (call H1) + 16 (H1 frame) + 8 (call H2) = 40 B
    //   main:
    //     00: 53                push rbx
    //     01: 48 89 fb          mov rbx, rdi
    //     04: e8 05 00 00 00    call 0x0e (H1)
    //     09: 48 01 d8          add rax, rbx
    //     0c: 5b                pop rbx
    //     0d: c3                ret
    //   H1 (0x0e):
    //     0e: 48 83 ec 10       sub rsp, 16
    //     12: e8 05 00 00 00    call 0x1c (H2)
    //     17: 48 83 c4 10       add rsp, 16
    //     1b: c3                ret
    //   H2 (0x1c):
    //     1c: 48 8d 47 02       lea rax, [rdi + 2]
    //     20: c3                ret
    const dag2 = [
      0x53,
      0x48, 0x89, 0xfb,
      0xe8, ...le32(5),
      0x48, 0x01, 0xd8,
      0x5b,
      0xc3,
      // H1 at 0x0e:
      0x48, 0x83, 0xec, 0x10,
      0xe8, ...le32(5),
      0x48, 0x83, 0xc4, 0x10,
      0xc3,
      // H2 at 0x1c:
      0x48, 0x8d, 0x47, 0x02,
      0xc3,
    ];
    const opts2: ContractOpts = {
      id: "test/x64_dag2",
      params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 }],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 2, max: 2002 }],
      stackBytes: 40,
    };
    const r2 = verifyContractBytes(makeContract(dag2, opts2), dag2);
    assert.equal(r2.ok, true, `${r2.code}: ${r2.message}`);
    assert.equal(r2.facts?.stackBytes, 40);
    const sh2 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "dag2"), dag2, opts2));
    assert.equal(sh2.oldResult.ok, true, `${sh2.oldResult.code}: ${sh2.oldResult.message}`);
    assert.equal(sh2.irResult.ok, true, `${sh2.irResult.code}: ${sh2.irResult.message}`);

    // 1c. Context-sensitive multi-call with two distinct pointer params (`rdi` read, `rsi` write)
    //   main:
    //     00: e8 0c 00 00 00    call 0x11 (load_u8: reads [rdi] -> eax)
    //     05: 48 89 f7          mov rdi, rsi
    //     08: e8 08 00 00 00    call 0x15 (store_u8: writes [rdi] = al)
    //     0d: 31 c0             xor eax, eax
    //     0f: c3                ret
    //     10: 90                nop
    //   load_u8 (0x11):
    //     11: 0f b6 07          movzx eax, byte ptr [rdi]
    //     14: c3                ret
    //   store_u8 (0x15):
    //     15: 88 07             mov byte ptr [rdi], al
    //     17: c3                ret
    const dagMem = [
      0xe8, ...le32(12),
      0x48, 0x89, 0xf7,
      0xe8, ...le32(8),
      0x31, 0xc0,
      0xc3,
      0x90,
      0x0f, 0xb6, 0x07, 0xc3,
      0x88, 0x07, 0xc3,
    ];
    const optsMem: ContractOpts = {
      id: "test/x64_dag_mem",
      params: [
        { reg: "rdi", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false },
        { reg: "rsi", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false },
      ],
      returns: [{ reg: "rax", name: "rc", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      stackBytes: 8,
      sideEffect: "mem_write",
    };
    const shMem = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "dag_mem"), dagMem, optsMem));
    assert.equal(shMem.oldResult.ok, true, `${shMem.oldResult.code}: ${shMem.oldResult.message}`);
    assert.equal(shMem.irResult.ok, true, `${shMem.irResult.code}: ${shMem.irResult.message}`);

    // 1d. Calling an internal helper inside a bounded loop (helper preserves loop counter `rcx`)
    //   main(rdi = n in [1, 16]):
    //     00: 48 89 f9          mov rcx, rdi
    //     03: 31 c0             xor eax, eax
    //   loop (0x05):
    //     05: e8 06 00 00 00    call 0x10 (inc_rax)
    //     0a: 48 ff c9          dec rcx
    //     0d: 75 f6             jne 0x05
    //     0f: c3                ret
    //   inc_rax (0x10):
    //     10: 48 ff c0          inc rax
    //     13: c3                ret
    const dagLoop = [
      0x48, 0x89, 0xf9,
      0x31, 0xc0,
      0xe8, ...le32(6),
      0x48, 0xff, 0xc9,
      0x75, 0xf6,
      0xc3,
      0x48, 0xff, 0xc0,
      0xc3,
    ];
    const optsLoop: ContractOpts = {
      id: "test/x64_dag_loop",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 1, max: 16 }],
      stackBytes: 8,
      termination: "bounded_loop",
      maxIterations: { op: "param", reg: "rdi" },
    };
    const shLoop = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "dag_loop"), dagLoop, optsLoop));
    assert.equal(shLoop.oldResult.ok, true, `${shLoop.oldResult.code}: ${shLoop.oldResult.message}`);
    assert.equal(shLoop.irResult.ok, true, `${shLoop.irResult.code}: ${shLoop.irResult.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("negative: x86-64 intra-bundle DAG call safety invariants fail closed", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-dag-neg-"));
  try {
    const baseParams = [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 16 }];

    // N1: external call target outside bundle -> external-call-not-allowed
    const extCall = [0xe8, ...le32(32), 0xc3];
    const shExt = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n1"), extCall, { id: "test/n1", params: baseParams, stackBytes: 8 }));
    assert.equal(shExt.oldResult.ok, false);
    assert.equal(shExt.irResult.ok, false);
    assert.equal(shExt.oldResult.code, "external-call-not-allowed");
    assert.equal(shExt.irResult.code, "external-call-not-allowed");

    // N2: call into middle of multi-byte instruction -> entry-into-interior
    //   00: e8 02 00 00 00 (target = 0x07, middle of `48 8d 47 01` at 0x06)
    const midCall = [0xe8, ...le32(2), 0xc3, 0x48, 0x8d, 0x47, 0x01, 0xc3];
    const shMid = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n2"), midCall, { id: "test/n2", params: baseParams, stackBytes: 8 }));
    assert.equal(shMid.oldResult.ok, false);
    assert.equal(shMid.irResult.ok, false);
    assert.equal(shMid.oldResult.code, "entry-into-interior");
    assert.equal(shMid.irResult.code, "entry-into-interior");

    // N3: call overlapping main's own fallthrough CFG (`call +0; ret`) -> entry-into-interior
    const overlapCall = [0xe8, ...le32(0), 0xc3];
    const shOvl = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n3"), overlapCall, { id: "test/n3", params: baseParams, stackBytes: 16 }));
    assert.equal(shOvl.oldResult.ok, false);
    assert.equal(shOvl.irResult.ok, false);
    assert.equal(shOvl.oldResult.code, "entry-into-interior");
    assert.equal(shOvl.irResult.code, "entry-into-interior");

    // N4: self-recursive internal helper (H -> H) -> call-cycle
    //   00: e8 01 00 00 00    call 0x06
    //   05: c3                ret
    //   06: e8 fb ff ff ff    call 0x06
    //   0b: c3                ret
    const helperSelfCyc = [0xe8, ...le32(1), 0xc3, 0xe8, ...le32(-5), 0xc3];
    const shCyc1 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n4"), helperSelfCyc, { id: "test/n4", params: baseParams, stackBytes: 64 }));
    assert.equal(shCyc1.oldResult.ok, false);
    assert.equal(shCyc1.irResult.ok, false);
    assert.equal(shCyc1.oldResult.code, "call-cycle");
    assert.equal(shCyc1.irResult.code, "call-cycle");

    // N5: mutual cycle between internal helpers (H1 -> H2 -> H1) -> call-cycle
    //   00: e8 01 00 00 00    call 0x06 (H1)
    //   05: c3                ret
    //   06: e8 01 00 00 00    call 0x0c (H2)
    //   0b: c3                ret
    //   0c: e8 f5 ff ff ff    call 0x06 (H1)
    //   11: c3                ret
    const helperMutCyc = [0xe8, ...le32(1), 0xc3, 0xe8, ...le32(1), 0xc3, 0xe8, ...le32(-11), 0xc3];
    const shCyc2 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n5"), helperMutCyc, { id: "test/n5", params: baseParams, stackBytes: 64 }));
    assert.equal(shCyc2.oldResult.ok, false);
    assert.equal(shCyc2.irResult.ok, false);
    assert.equal(shCyc2.oldResult.code, "call-cycle");
    assert.equal(shCyc2.irResult.code, "call-cycle");

    // N6: helper calling back to entry offset 0 (0 -> H -> 0) -> call-cycle
    //   00: e8 01 00 00 00    call 0x06 (H)
    //   05: c3                ret
    //   06: e8 f5 ff ff ff    call 0x00 (main)
    //   0b: c3                ret
    const helperToMain = [0xe8, ...le32(1), 0xc3, 0xe8, ...le32(-11), 0xc3];
    const shCyc3 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n6"), helperToMain, {
      id: "test/n6",
      params: baseParams,
      stackBytes: 64,
      recursion: { measure_reg: "rdi", max_depth: 4 },
      termination: "bounded_recursion",
    }));
    assert.equal(shCyc3.oldResult.ok, false);
    assert.equal(shCyc3.irResult.ok, false);
    assert.equal(shCyc3.oldResult.code, "call-cycle");
    assert.equal(shCyc3.irResult.code, "call-cycle");

    // N7: stack budget overflow across DAG call (`caller 8 + ret 8 + helper 16 = 32 > stack_bytes 24`) -> stack-imbalance
    const dagStackOver = [
      0x53,
      0xe8, ...le32(2),
      0x5b,
      0xc3,
      // H at 0x08: sub rsp, 16; add rsp, 16; ret
      0x48, 0x83, 0xec, 0x10,
      0x48, 0x83, 0xc4, 0x10,
      0x31, 0xc0,
      0xc3,
    ];
    const shStack = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n7"), dagStackOver, { id: "test/n7", params: baseParams, stackBytes: 24 }));
    assert.equal(shStack.oldResult.ok, false);
    assert.equal(shStack.irResult.ok, false);
    assert.equal(shStack.oldResult.code, "stack-imbalance");
    assert.equal(shStack.irResult.code, "stack-imbalance");

    // N8: internal helper clobbers preserved register (`rbx`) without saving -> refused
    const dagClob = [0xe8, ...le32(1), 0xc3, 0x48, 0x31, 0xdb, 0x31, 0xc0, 0xc3];
    const shClob = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n8"), dagClob, { id: "test/n8", params: baseParams, stackBytes: 8 }));
    assert.equal(shClob.oldResult.ok, false);
    assert.equal(shClob.irResult.ok, false);

    // N9: internal helper clobbers caller's loop induction register (`rcx`) -> non-monotone-back-edge
    //   00: 48 89 f9          mov rcx, rdi
    //   03: 31 c0             xor eax, eax
    //   05: e8 06 00 00 00    call 0x10 (clobbers rcx!)
    //   0a: 48 ff c9          dec rcx
    //   0d: 75 f6             jne 0x05
    //   0f: c3                ret
    //   10: b9 05 00 00 00    mov ecx, 5
    //   15: c3                ret
    const dagLoopClob = [
      0x48, 0x89, 0xf9,
      0x31, 0xc0,
      0xe8, ...le32(6),
      0x48, 0xff, 0xc9,
      0x75, 0xf6,
      0xc3,
      0xb9, ...le32(5),
      0xc3,
    ];
    const shLoopClob = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n9"), dagLoopClob, {
      id: "test/n9",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 1, max: 16 }],
      stackBytes: 8,
      termination: "bounded_loop",
      maxIterations: { op: "param", reg: "rdi" },
    }));
    assert.equal(shLoopClob.oldResult.ok, false);
    assert.equal(shLoopClob.irResult.ok, false);
    assert.equal(shLoopClob.oldResult.code, "non-monotone-back-edge");
    assert.equal(shLoopClob.irResult.code, "non-monotone-back-edge");

    // N10: internal helper contains a loop while contract declares `straight_line` -> termination-mismatch
    //   00: e8 01 00 00 00    call 0x06
    //   05: c3                ret
    //   06: 48 89 f9          mov rcx, rdi
    //   09: 48 ff c9          dec rcx
    //   0c: 75 fb             jne 0x09
    //   0e: 31 c0             xor eax, eax
    //   10: c3                ret
    const helperLoop = [0xe8, ...le32(1), 0xc3, 0x48, 0x89, 0xf9, 0x48, 0xff, 0xc9, 0x75, 0xfb, 0x31, 0xc0, 0xc3];
    const shTerm = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n10"), helperLoop, {
      id: "test/n10",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 1, max: 16 }],
      stackBytes: 8,
      termination: "straight_line",
    }));
    assert.equal(shTerm.oldResult.ok, false);
    assert.equal(shTerm.irResult.ok, false);
    assert.equal(shTerm.oldResult.code, "termination-mismatch");
    assert.equal(shTerm.irResult.code, "termination-mismatch");

    // N11: internal helper reads out-of-bounds memory -> illegal-memory-access
    const helperOob = [0xe8, ...le32(1), 0xc3, 0x0f, 0xb6, 0x47, 0x04, 0xc3];
    const shOob = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n11"), helperOob, {
      id: "test/n11",
      params: [
        { reg: "rdi", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
      ],
      stackBytes: 8,
    }));
    assert.equal(shOob.oldResult.ok, false);
    assert.equal(shOob.irResult.ok, false);
    assert.equal(shOob.oldResult.code, "illegal-memory-access");
    assert.equal(shOob.irResult.code, "illegal-memory-access");

    // N12: helper-call under `stack_align: 8` must keep unknown mod-16 residue (`mod8_any`),
    // so aligned 16-byte SIMD stack access (`movaps [rsp], xmm0`) inside the helper fails closed
    // (`unaligned-memory-access`) in both legacy and IR verifiers, while `stack_align: 16` verifies.
    //   00: e8 01 00 00 00    call 0x06
    //   05: c3                ret
    //   06: 48 83 ec 10       sub rsp, 16
    //   0a: 0f 29 04 24       movaps [rsp], xmm0
    //   0e: 48 83 c4 10       add rsp, 16
    //   12: 31 c0             xor eax, eax
    //   14: c3                ret
    const helperSimdAlign = [
      0xe8, ...le32(1),
      0xc3,
      0x48, 0x83, 0xec, 0x10,
      0x0f, 0x29, 0x04, 0x24,
      0x48, 0x83, 0xc4, 0x10,
      0x31, 0xc0,
      0xc3,
    ];
    const shSimdAlign8 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n12_align8"), helperSimdAlign, {
      id: "test/n12_align8",
      isaProfile: "zerolang-simd-v1",
      params: [],
      stackBytes: 32,
      stackAlign: 8,
    }));
    assert.equal(shSimdAlign8.oldResult.ok, false);
    assert.equal(shSimdAlign8.irResult.ok, false);
    assert.equal(shSimdAlign8.oldResult.code, "unaligned-memory-access");
    assert.equal(shSimdAlign8.irResult.code, "unaligned-memory-access");

    const shSimdAlign16 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "n12_align16"), helperSimdAlign, {
      id: "test/n12_align16",
      isaProfile: "zerolang-simd-v1",
      params: [],
      stackBytes: 32,
      stackAlign: 16,
    }));
    assert.equal(shSimdAlign16.oldResult.ok, true, `${shSimdAlign16.oldResult.code}: ${shSimdAlign16.oldResult.message}`);
    assert.equal(shSimdAlign16.irResult.ok, true, `${shSimdAlign16.irResult.code}: ${shSimdAlign16.irResult.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ===========================================================================
// 2. AArch64 Intra-Bundle Direct DAG Calls (Positive & Negative)
// ===========================================================================

test("positive & negative: AArch64 intra-bundle DAG calls with x30 link-register discipline", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-dag-arm64-"));
  try {
    // Positive 1: main saves x29, x30; calls leaf helper H1; restores x29, x30; returns.
    //   00: stp x29, x30, [sp, #-16]!   0xa9bf7bfd
    //   04: bl  0x10
    //   08: ldp x29, x30, [sp], #16     0xa8c17bfd
    //   0c: ret                         0xd65f03c0
    //   10: add x0, x0, #1              0x91000400
    //   14: ret                         0xd65f03c0
    const armDag1 = a64([
      0xa9bf7bfd,
      arm64Bl(0x04, 0x10),
      0xa8c17bfd,
      0xd65f03c0,
      0x91000400,
      0xd65f03c0,
    ]);
    const opts1: ContractOpts = {
      id: "test/arm64_dag1",
      target: "linux-aarch64",
      params: [{ reg: "x0", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 }],
      stackBytes: 16,
    };
    const sh1 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm1"), armDag1, opts1));
    assert.equal(sh1.oldResult.ok, true, `${sh1.oldResult.code}: ${sh1.oldResult.message}`);
    assert.equal(sh1.irResult.ok, true, `${sh1.irResult.code}: ${sh1.irResult.message}`);
    assert.equal(sh1.oldResult.facts?.stackBytes, 16);

    // Positive 2: 2-level nested AArch64 DAG (main -> H1 -> H2, both main and H1 save x30; total stack = 32B)
    //   00: stp x29, x30, [sp, #-16]!
    //   04: bl  0x10 (H1)
    //   08: ldp x29, x30, [sp], #16
    //   0c: ret
    //   10: stp x29, x30, [sp, #-16]!
    //   14: bl  0x20 (H2)
    //   18: ldp x29, x30, [sp], #16
    //   1c: ret
    //   20: add x0, x0, #3              0x91000c00
    //   24: ret
    const armDag2 = a64([
      0xa9bf7bfd,
      arm64Bl(0x04, 0x10),
      0xa8c17bfd,
      0xd65f03c0,
      0xa9bf7bfd,
      arm64Bl(0x14, 0x20),
      0xa8c17bfd,
      0xd65f03c0,
      0x91000c00,
      0xd65f03c0,
    ]);
    const opts2: ContractOpts = {
      id: "test/arm64_dag2",
      target: "linux-aarch64",
      params: [{ reg: "x0", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 }],
      stackBytes: 32,
    };
    const sh2 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm2"), armDag2, opts2));
    assert.equal(sh2.oldResult.ok, true, `${sh2.oldResult.code}: ${sh2.oldResult.message}`);
    assert.equal(sh2.irResult.ok, true, `${sh2.irResult.code}: ${sh2.irResult.message}`);
    assert.equal(sh2.oldResult.facts?.stackBytes, 32);

    // Negative 1: AArch64 main calls `bl H1` WITHOUT saving x30 -> refused
    const armNoSaveMain = a64([arm64Bl(0x00, 0x08), 0xd65f03c0, 0x91000400, 0xd65f03c0]);
    const shNeg1 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm_neg1"), armNoSaveMain, opts1));
    assert.equal(shNeg1.oldResult.ok, false);
    assert.equal(shNeg1.irResult.ok, false);

    // Negative 2: AArch64 H1 calls `bl H2` WITHOUT saving x30 -> stack-imbalance
    const armNoSaveHelper = a64([
      0xa9bf7bfd,
      arm64Bl(0x04, 0x10),
      0xa8c17bfd,
      0xd65f03c0,
      arm64Bl(0x10, 0x18),
      0xd65f03c0,
      0x91000c00,
      0xd65f03c0,
    ]);
    const shNeg2 = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm_neg2"), armNoSaveHelper, opts2));
    assert.equal(shNeg2.oldResult.ok, false);
    assert.equal(shNeg2.irResult.ok, false);
    assert.equal(shNeg2.oldResult.code, "stack-imbalance");
    assert.equal(shNeg2.irResult.code, "stack-imbalance");

    // Negative 3: AArch64 post-index stack writeback load (`ldp x0, x2, [sp], #16`) overwrites x0
    // after `cmp x0, #4`; stale flag facts must be dropped so `b.hs` cannot refine reloaded x0 to [0, 3].
    //   00: sub sp, sp, #16         0xd10043ff
    //   04: str x0, [sp, #0]        0xf90003e0
    //   08: movz x0, #0             0xd2800000
    //   0c: cmp x0, #4              0xf100101f
    //   10: ldp x0, x2, [sp], #16   0xa8c10be0
    //   14: b.hs 0x20               0x54000062
    //   18: ldrb w0, [x1, x0]       0x38606820  (OOB when entry x0 >= 8!)
    //   1c: ret                     0xd65f03c0
    //   20: movz x0, #0             0xd2800000
    //   24: ret                     0xd65f03c0
    const armStaleFlags = a64([
      0xd10043ff,
      0xf90003e0,
      0xd2800000,
      0xf100101f,
      0xa8c10be0,
      0x54000062,
      0x38606820,
      0xd65f03c0,
      0xd2800000,
      0xd65f03c0,
    ]);
    const shStale = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm_stale_flags"), armStaleFlags, {
      id: "test/arm64_stale_flags",
      target: "linux-aarch64",
      params: [
        { reg: "x0", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: 100 },
        { reg: "x1", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
      ],
      stackBytes: 16,
    }));
    assert.equal(shStale.oldResult.ok, false);
    assert.equal(shStale.irResult.ok, false);
    assert.equal(shStale.oldResult.code, "illegal-memory-access");
    assert.equal(shStale.irResult.code, "illegal-memory-access");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ===========================================================================
// 3. x86-64 `bounded_recursion` via `catalog verify` (reusing `recursion.ts`)
// ===========================================================================

/**
 * Direct recursive `sum_to_n(rdi)`:
 *   00: 48 85 ff          test rdi, rdi
 *   03: 74 11             jz 0x16 (base)
 *   05: 53                push rbx
 *   06: 48 89 fb          mov rbx, rdi
 *   09: 48 ff cf          dec rdi
 *   0c: e8 ef ff ff ff    call 0x00 (rel32 = -17)
 *   11: 48 01 d8          add rax, rbx
 *   14: 5b                pop rbx
 *   15: c3                ret
 *   16: 31 c0             xor eax, eax
 *   18: c3                ret
 */
const X64_SUM_TO_N: number[] = [
  0x48, 0x85, 0xff,
  0x74, 0x11,
  0x53,
  0x48, 0x89, 0xfb,
  0x48, 0xff, 0xcf,
  0xe8, ...le32(-17),
  0x48, 0x01, 0xd8,
  0x5b,
  0xc3,
  0x31, 0xc0,
  0xc3,
];

test("positive: x86-64 catalog verify bounded_recursion (linear, double, logarithmic, interval, writer, +DAG helper)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-rec-x64-"));
  try {
    // 3a. Linear direct recursion `sum_to_n(rdi)` (16 * 16 + 8 = 264 B)
    const sumOpts: ContractOpts = {
      id: "test/cat_sum_to_n",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
      stackBytes: 264,
      recursion: { measure_reg: "rdi", max_depth: 16 },
      termination: "bounded_recursion",
    };
    const dSum = writeSealedBundle(join(tmp, "sum"), X64_SUM_TO_N, sumOpts);
    const shSum = verifyCatalogBundleShadow(dSum);
    assert.equal(shSum.oldResult.ok, true, `${shSum.oldResult.code}: ${shSum.oldResult.message}`);
    assert.equal(shSum.irResult.ok, true, `${shSum.irResult.code}: ${shSum.irResult.message}`);
    assert.equal(shSum.oldResult.facts?.maxRecursionDepth, 16);
    assert.equal(shSum.oldResult.facts?.stackBytes, 264);

    // CLI check under active runtime (Node / dist/zero)
    const cli = runCli(["catalog", "verify", "--dir", dSum, "--json"]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const cliOut = JSON.parse(cli.stdout) as { ok: boolean; facts: { maxRecursionDepth?: number; stackBytes: number } };
    assert.equal(cliOut.ok, true);
    assert.equal(cliOut.facts.maxRecursionDepth, 16);
    assert.equal(cliOut.facts.stackBytes, 264);

    // 3b. Logarithmic halving recursion (`shr rdi, 1`, n <= 255 -> <= 8 nested calls)
    //   00: 48 85 ff          test rdi, rdi
    //   03: 74 0c             jz 0x11
    //   05: 48 d1 ef          shr rdi, 1
    //   08: e8 f3 ff ff ff    call 0x00 (rel32 = -13)
    //   0d: 48 ff c0          inc rax
    //   10: c3                ret
    //   11: 31 c0             xor eax, eax
    //   13: c3                ret
    const x64Log = [
      0x48, 0x85, 0xff,
      0x74, 0x0c,
      0x48, 0xd1, 0xef,
      0xe8, ...le32(-13),
      0x48, 0xff, 0xc0,
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const logOpts: ContractOpts = {
      id: "test/cat_log2",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      stackBytes: 80,
      recursion: { measure_reg: "rdi", max_depth: 10 },
      termination: "bounded_recursion",
    };
    const shLog = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "log"), x64Log, logOpts));
    assert.equal(shLog.oldResult.ok, true, `${shLog.oldResult.code}: ${shLog.oldResult.message}`);
    assert.equal(shLog.irResult.ok, true, `${shLog.irResult.code}: ${shLog.irResult.message}`);

    // 3c. Interval `measure_expr: hi - lo` binary-search recursion (`lo = rdi`, `hi = rsi`, `dir = rdx`, `max_depth = 11`)
    //   00: 48 39 f7          cmp rdi, rsi
    //   03: 73 21             jae base (0x26)
    //   05: 48 89 f8          mov rax, rdi
    //   08: 48 01 f0          add rax, rsi
    //   0b: 48 d1 e8          shr rax, 1
    //   0e: 48 85 d2          test rdx, rdx
    //   11: 74 09             jz right (0x1c)
    //   13: 48 89 c6          mov rsi, rax          ; left half: (lo, mid)
    //   16: e8 e5 ff ff ff    call 0x00 (rel = -27)
    //   1b: c3                ret
    //   1c: 48 8d 78 01       lea rdi, [rax + 1]    ; right half: (mid + 1, hi)
    //   20: e8 db ff ff ff    call 0x00 (rel = -37)
    //   25: c3                ret
    //   26: 31 c0             xor eax, eax          ; base
    //   28: c3                ret
    const x64Interval = [
      0x48, 0x39, 0xf7,
      0x73, 0x21,
      0x48, 0x89, 0xf8,
      0x48, 0x01, 0xf0,
      0x48, 0xd1, 0xe8,
      0x48, 0x85, 0xd2,
      0x74, 0x09,
      0x48, 0x89, 0xc6,
      0xe8, ...le32(-27),
      0xc3,
      0x48, 0x8d, 0x78, 0x01,
      0xe8, ...le32(-37),
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const ivOpts: ContractOpts = {
      id: "test/cat_interval",
      params: [
        { reg: "rdi", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
        { reg: "rsi", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
        { reg: "rdx", name: "dir", kind: "int", width: 64, signed: false, min: 0, max: 1 },
      ],
      stackBytes: 88,
      recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 11 },
      termination: "bounded_recursion",
    };
    const shIv = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "interval"), x64Interval, ivOpts));
    assert.equal(shIv.oldResult.ok, true, `${shIv.oldResult.code}: ${shIv.oldResult.message}`);
    assert.equal(shIv.irResult.ok, true, `${shIv.irResult.code}: ${shIv.irResult.message}`);

    // 3d. Recursive routine that ALSO calls an internal DAG helper `H` (accounting for helper stack in base frame!)
    //   main(rdi in [0, 8]):
    //     00: 48 85 ff          test rdi, rdi
    //     03: 74 11             jz 0x16 (base: call helper H)
    //     05: 53                push rbx
    //     06: 48 89 fb          mov rbx, rdi
    //     09: 48 ff cf          dec rdi
    //     0c: e8 ef ff ff ff    call 0x00 (self)
    //     11: 48 01 d8          add rax, rbx
    //     14: 5b                pop rbx
    //     15: c3                ret
    //   base (0x16):
    //     16: e8 01 00 00 00    call 0x1c (H: sub rsp, 16; xor eax, eax; add rsp, 16; ret)
    //     1b: c3                ret
    //   H (0x1c):
    //     1c: 48 83 ec 10       sub rsp, 16
    //     20: 31 c0             xor eax, eax
    //     22: 48 83 c4 10       add rsp, 16
    //     26: c3                ret
    //   Total worst-case stack = 8 * (8 + 8) + max(8, 0 + 8 + 16) = 128 + 24 = 152 B!
    const x64RecAndDag = [
      0x48, 0x85, 0xff,
      0x74, 0x11,
      0x53,
      0x48, 0x89, 0xfb,
      0x48, 0xff, 0xcf,
      0xe8, ...le32(-17),
      0x48, 0x01, 0xd8,
      0x5b,
      0xc3,
      // base at 0x16:
      0xe8, ...le32(1),
      0xc3,
      // H at 0x1c:
      0x48, 0x83, 0xec, 0x10,
      0x31, 0xc0,
      0x48, 0x83, 0xc4, 0x10,
      0xc3,
    ];
    const recDagOpts: ContractOpts = {
      id: "test/cat_rec_dag",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
      stackBytes: 152,
      recursion: { measure_reg: "rdi", max_depth: 8 },
      termination: "bounded_recursion",
    };
    const shRecDag = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rec_dag"), x64RecAndDag, recDagOpts));
    assert.equal(shRecDag.oldResult.ok, true, `${shRecDag.oldResult.code}: ${shRecDag.oldResult.message}`);
    assert.equal(shRecDag.irResult.ok, true, `${shRecDag.irResult.code}: ${shRecDag.irResult.message}`);
    assert.equal(shRecDag.oldResult.facts?.stackBytes, 152);

    // 3e. Recursive writer storing to provably-disjoint non-stack buffer while measure is spilled on stack!
    //   fill_rec(rdi=n in [0, 8], rsi=buf writable 16B):
    //     00: 48 85 ff          test rdi, rdi
    //     03: 74 22             jz 0x27 (base)
    //     05: 48 83 ec 10       sub rsp, 16
    //     09: 48 89 3c 24       mov [rsp], rdi
    //     0d: c6 06 2a          mov byte ptr [rsi], 0x2a
    //     10: 48 8b 3c 24       mov rdi, [rsp]
    //     14: 48 ff cf          dec rdi
    //     17: e8 e4 ff ff ff    call 0x00 (rel32 = -28)
    //     1c: 48 83 c4 10       add rsp, 16
    //     20: 31 c0             xor eax, eax
    //     22: c3                ret
    //     23: 90 90 90 90       nop x4
    //     27: 31 c0             xor eax, eax
    //     29: c3                ret
    const x64RecWriter = [
      0x48, 0x85, 0xff,
      0x74, 0x22,
      0x48, 0x83, 0xec, 0x10,
      0x48, 0x89, 0x3c, 0x24,
      0xc6, 0x06, 0x2a,
      0x48, 0x8b, 0x3c, 0x24,
      0x48, 0xff, 0xcf,
      0xe8, ...le32(-28),
      0x48, 0x83, 0xc4, 0x10,
      0x31, 0xc0,
      0xc3,
      0x90, 0x90, 0x90, 0x90,
      0x31, 0xc0,
      0xc3,
    ];
    const writerOpts: ContractOpts = {
      id: "test/cat_rec_writer",
      params: [
        { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "rsi", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      ],
      returns: [{ reg: "rax", name: "rc", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      stackBytes: 208,
      recursion: { measure_reg: "rdi", max_depth: 8 },
      sideEffect: "mem_write",
      termination: "bounded_recursion",
    };
    const shWr = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rec_wr"), x64RecWriter, writerOpts));
    assert.equal(shWr.oldResult.ok, true, `${shWr.oldResult.code}: ${shWr.oldResult.message}`);
    assert.equal(shWr.irResult.ok, true, `${shWr.irResult.code}: ${shWr.irResult.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("negative: x86-64 catalog verify bounded_recursion safety checks fail closed", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-rec-neg-"));
  try {
    // RN1: self-call without `abi.recursion` -> call-cycle
    const shNoRec = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn1"), X64_SUM_TO_N, {
      id: "test/rn1",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
      stackBytes: 264,
      termination: "straight_line",
    }));
    assert.equal(shNoRec.oldResult.ok, false);
    assert.equal(shNoRec.irResult.ok, false);
    assert.equal(shNoRec.oldResult.code, "call-cycle");
    assert.equal(shNoRec.irResult.code, "call-cycle");

    // RN2: self-call with `abi.recursion` but `termination.kind: "straight_line"` -> termination-mismatch
    const shBadTerm = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn2"), X64_SUM_TO_N, {
      id: "test/rn2",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
      stackBytes: 264,
      recursion: { measure_reg: "rdi", max_depth: 16 },
      termination: "straight_line",
    }));
    assert.equal(shBadTerm.oldResult.ok, false);
    assert.equal(shBadTerm.irResult.ok, false);
    assert.equal(shBadTerm.oldResult.code, "termination-mismatch");
    assert.equal(shBadTerm.irResult.code, "termination-mismatch");

    // RN3: non-decreasing recursive call (`call 0x00` without decrementing `rdi`) -> recursion-unbounded
    const nonDec = [0x48, 0x85, 0xff, 0x74, 0x06, 0xe8, ...le32(-10), 0xc3, 0x31, 0xc0, 0xc3];
    const shNonDec = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn3"), nonDec, {
      id: "test/rn3",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
      stackBytes: 128,
      recursion: { measure_reg: "rdi", max_depth: 8 },
      termination: "bounded_recursion",
    }));
    assert.equal(shNonDec.oldResult.ok, false);
    assert.equal(shNonDec.irResult.ok, false);
    assert.equal(shNonDec.oldResult.code, "recursion-unbounded");
    assert.equal(shNonDec.irResult.code, "recursion-unbounded");

    // RN4: argument exceeds `max_depth` (`maxN = 20`, `max_depth = 16`) -> recursion-depth-exceeded
    const shDepth = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn4"), X64_SUM_TO_N, {
      id: "test/rn4",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 20 }],
      stackBytes: 384,
      recursion: { measure_reg: "rdi", max_depth: 16 },
      termination: "bounded_recursion",
    }));
    assert.equal(shDepth.oldResult.ok, false);
    assert.equal(shDepth.irResult.ok, false);
    assert.equal(shDepth.oldResult.code, "recursion-depth-exceeded");
    assert.equal(shDepth.irResult.code, "recursion-depth-exceeded");

    // RN5: cumulative recursive stack exceeds `abi.stack_bytes` (`264 > 256`) -> stack-imbalance
    const shStack = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn5"), X64_SUM_TO_N, {
      id: "test/rn5",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
      stackBytes: 256,
      recursion: { measure_reg: "rdi", max_depth: 16 },
      termination: "bounded_recursion",
    }));
    assert.equal(shStack.oldResult.ok, false);
    assert.equal(shStack.irResult.ok, false);
    assert.equal(shStack.oldResult.code, "stack-imbalance");
    assert.equal(shStack.irResult.code, "stack-imbalance");

    // RN6: recursive routine exposing non-zero alternate entry offset -> recursion-unbounded
    const shAltEntry = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn6"), X64_SUM_TO_N, {
      id: "test/rn6",
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
      stackBytes: 264,
      recursion: { measure_reg: "rdi", max_depth: 16 },
      termination: "bounded_recursion",
      allowedEntryOffsets: [0, 0x16],
    }));
    assert.equal(shAltEntry.oldResult.ok, false);
    assert.equal(shAltEntry.irResult.ok, false);
    assert.equal(shAltEntry.oldResult.code, "recursion-unbounded");
    assert.equal(shAltEntry.irResult.code, "recursion-unbounded");

    // RN7: recursive call violates int precondition (sets `rsi` to 100 when contract requires `rsi <= 10`) -> contract-precondition-failed
    //   00: 48 85 ff          test rdi, rdi
    //   03: 74 0f             jz 0x14
    //   05: 48 ff cf          dec rdi
    //   08: be 64 00 00 00    mov esi, 100
    //   0d: e8 ee ff ff ff    call 0x00 (rel32 = -18)
    //   12: c3                ret
    //   13: 90                nop
    //   14: 31 c0             xor eax, eax
    //   16: c3                ret
    const badPre = [
      0x48, 0x85, 0xff,
      0x74, 0x0f,
      0x48, 0xff, 0xcf,
      0xbe, ...le32(100),
      0xe8, ...le32(-18),
      0xc3,
      0x90,
      0x31, 0xc0,
      0xc3,
    ];
    const shPre = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn7"), badPre, {
      id: "test/rn7",
      params: [
        { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "rsi", name: "k", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      ],
      stackBytes: 128,
      recursion: { measure_reg: "rdi", max_depth: 8 },
      termination: "bounded_recursion",
    }));
    assert.equal(shPre.oldResult.ok, false);
    assert.equal(shPre.irResult.ok, false);
    assert.equal(shPre.oldResult.code, "contract-precondition-failed");
    assert.equal(shPre.irResult.code, "contract-precondition-failed");

    // RN8: recursive call passing an undersized 10-byte buffer (`rsi`) into `rdx` whose span is
    // `sub(16, rdi)` with `rdi` in `[0, 7]` (true worst-case span = 16 - 0 = 16 > 10) -> contract-precondition-failed
    //   00: 48 85 ff          test rdi, rdi
    //   03: 74 0c             jz 0x11
    //   05: 48 ff cf          dec rdi
    //   08: 48 89 f2          mov rdx, rsi
    //   0b: e8 f0 ff ff ff    call 0x00 (rel32 = -16)
    //   10: c3                ret
    //   11: 31 c0             xor eax, eax
    //   13: c3                ret
    const badSubSpan = [
      0x48, 0x85, 0xff,
      0x74, 0x0c,
      0x48, 0xff, 0xcf,
      0x48, 0x89, 0xf2,
      0xe8, ...le32(-16),
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const shSubSpan = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn8"), badSubSpan, {
      id: "test/rn8",
      params: [
        { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "rsi", name: "small", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 10 }, align: 1, nullable: false },
        {
          reg: "rdx",
          name: "need",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "sub", a: { op: "const", value: 16 }, b: { op: "param", reg: "rdi" } },
          align: 1,
          nullable: false,
        },
      ],
      stackBytes: 128,
      recursion: { measure_reg: "rdi", max_depth: 8 },
      termination: "bounded_recursion",
    }));
    assert.equal(shSubSpan.oldResult.ok, false);
    assert.equal(shSubSpan.irResult.ok, false);
    assert.equal(shSubSpan.oldResult.code, "contract-precondition-failed");
    assert.equal(shSubSpan.irResult.code, "contract-precondition-failed");

    // RN9: nested multiplication under subtraction `sub(256, mul(sub(8, rcx), sub(8, r8)))`
    // where `rcx = r9 & 7` and `r8 = r10 & 7` with `r9, r10 in [20, 24]`.
    // At runtime (`rcx, r8 in [0, 7]`), callee needs `256 - (8 - rcx)*(8 - r8)` in `[192, 255]` B,
    // so passing a 128-byte buffer (`rsi`) into `rdx` must fail closed (`contract-precondition-failed`),
    // even though `8 - P_r9 <= -12` and `8 - P_r10 <= -12` would multiply to `+144` if unchecked.
    //   00: 48 85 ff          test rdi, rdi
    //   03: 74 17             jz 0x1c
    //   05: 44 89 c9          mov ecx, r9d
    //   08: 83 e1 07          and ecx, 7
    //   0b: 45 89 d0          mov r8d, r10d
    //   0e: 41 83 e0 07       and r8d, 7
    //   12: 48 ff cf          dec rdi
    //   15: 48 89 f2          mov rdx, rsi
    //   18: e8 e3 ff ff ff    call 0x00 (rel32 = -29)
    //   1d: c3                ret
    //   1e: 90 90             nop; nop
    //   20: 31 c0             xor eax, eax
    //   22: c3                ret
    const badNestedMulSub = [
      0x48, 0x85, 0xff,
      0x74, 0x1b,
      0x44, 0x89, 0xc9,
      0x83, 0xe1, 0x07,
      0x45, 0x89, 0xd0,
      0x41, 0x83, 0xe0, 0x07,
      0x48, 0xff, 0xcf,
      0x48, 0x89, 0xf2,
      0xe8, ...le32(-29),
      0xc3,
      0x90, 0x90,
      0x31, 0xc0,
      0xc3,
    ];
    const shNestedMulSub = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "rn9"), badNestedMulSub, {
      id: "test/rn9",
      params: [
        { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "rcx", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "r8", name: "y", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "r9", name: "p", kind: "int", width: 64, signed: false, min: 20, max: 24 },
        { reg: "r10", name: "q", kind: "int", width: 64, signed: false, min: 20, max: 24 },
        { reg: "rsi", name: "small", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 128 }, align: 1, nullable: false },
        {
          reg: "rdx",
          name: "need",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: {
            op: "sub",
            a: { op: "const", value: 256 },
            b: {
              op: "mul",
              a: { op: "sub", a: { op: "const", value: 8 }, b: { op: "param", reg: "rcx" } },
              b: { op: "sub", a: { op: "const", value: 8 }, b: { op: "param", reg: "r8" } },
            },
          },
          align: 1,
          nullable: false,
        },
      ],
      stackBytes: 128,
      recursion: { measure_reg: "rdi", max_depth: 8 },
      termination: "bounded_recursion",
    }));
    assert.equal(shNestedMulSub.oldResult.ok, false);
    assert.equal(shNestedMulSub.irResult.ok, false);
    assert.equal(shNestedMulSub.oldResult.code, "contract-precondition-failed");
    assert.equal(shNestedMulSub.irResult.code, "contract-precondition-failed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ===========================================================================
// 4. AArch64 `bounded_recursion` via `catalog verify`
// ===========================================================================

test("positive & negative: AArch64 catalog verify bounded_recursion (armSum + negative checks)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-rec-arm64-"));
  try {
    // ARM64 sum_to_n(x0): 12 nested calls * 32 B + 32 B base = 416 B <= 416 B
    //   00: cbz x0, +0x28 (0x28: ret)
    //   04: stp x29, x30, [sp, #-32]!
    //   08: str x19, [sp, #16]
    //   0c: mov x19, x0
    //   10: sub x0, x0, #1
    //   14: bl  -0x14 (0x00)
    //   18: add x0, x0, x19
    //   1c: ldr x19, [sp, #16]
    //   20: ldp x29, x30, [sp], #32
    //   24: ret
    //   28: ret
    const armSum = a64([
      0xb4000140,
      0xa9be7bfd,
      0xf9000bf3,
      0xaa0003f3,
      0xd1000400,
      arm64Bl(0x14, 0x00),
      0x8b130000,
      0xf9400bf3,
      0xa8c27bfd,
      0xd65f03c0,
      0xd65f03c0,
    ]);
    const armSumOpts: ContractOpts = {
      id: "test/cat_arm64_sum",
      target: "linux-aarch64",
      params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 12 }],
      stackBytes: 416,
      recursion: { measure_reg: "x0", max_depth: 12 },
      termination: "bounded_recursion",
    };
    const dArm = writeSealedBundle(join(tmp, "arm_sum"), armSum, armSumOpts);
    const shArm = verifyCatalogBundleShadow(dArm);
    assert.equal(shArm.oldResult.ok, true, `${shArm.oldResult.code}: ${shArm.oldResult.message}`);
    assert.equal(shArm.irResult.ok, true, `${shArm.irResult.code}: ${shArm.irResult.message}`);
    assert.equal(shArm.oldResult.facts?.maxRecursionDepth, 12);
    assert.equal(shArm.oldResult.facts?.stackBytes, 416);

    const rep = verifyCatalogBundle(dArm, false);
    assert.equal(rep.ok, true);
    assert.equal(rep.facts?.maxRecursionDepth, 12);

    // Negative 1: AArch64 recursive stack exceeds `abi.stack_bytes` (416 > 400) -> stack-imbalance
    const shArmStack = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm_stack"), armSum, {
      ...armSumOpts,
      id: "test/cat_arm64_sum_over",
      stackBytes: 400,
    }));
    assert.equal(shArmStack.oldResult.ok, false);
    assert.equal(shArmStack.irResult.ok, false);
    assert.equal(shArmStack.oldResult.code, "stack-imbalance");
    assert.equal(shArmStack.irResult.code, "stack-imbalance");

    // Negative 2: AArch64 non-decreasing `bl 0x00` -> recursion-unbounded
    const armNonDec = a64([
      0xb40000a0, // cbz x0, +0x14 (0x14: ret)
      0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
      arm64Bl(0x08, 0x00),
      0xa8c17bfd, // ldp x29, x30, [sp], #16
      0xd65f03c0, // ret
      0xd65f03c0, // ret
    ]);
    const shArmNonDec = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm_nondec"), armNonDec, {
      ...armSumOpts,
      id: "test/cat_arm64_nondec",
      stackBytes: 256,
    }));
    assert.equal(shArmNonDec.oldResult.ok, false);
    assert.equal(shArmNonDec.irResult.ok, false);
    assert.equal(shArmNonDec.oldResult.code, "recursion-unbounded");
    assert.equal(shArmNonDec.irResult.code, "recursion-unbounded");

    // Negative 3: AArch64 nested multiplication under subtraction `sub(256, mul(sub(8, x3), sub(8, x4)))`
    // where `x3 = x5 & 7` and `x4 = x6 & 7` with `x5, x6 in [20, 24]`.
    // Symbolic `8 - P_x5 <= -12` and `8 - P_x6 <= -12` must never multiply into `+144` to understate
    // the required span `[192, 255]` B and accept a 128-byte buffer (`x1`).
    //   00: cbz x0, +0x24 (0x24: ret)  0xb4000120
    //   04: stp x29, x30, [sp, #-16]!  0xa9bf7bfd
    //   08: and x3, x5, #7             0x924008a3
    //   0c: and x4, x6, #7             0x924008c4
    //   10: sub x0, x0, #1             0xd1000400
    //   14: mov x2, x1                 0xaa0103e2
    //   18: bl  -0x18 (0x00)           0x97fffffa
    //   1c: ldp x29, x30, [sp], #16    0xa8c17bfd
    //   20: ret                        0xd65f03c0
    //   24: ret                        0xd65f03c0
    const armNestedMulSub = a64([
      0xb4000120,
      0xa9bf7bfd,
      0x924008a3,
      0x924008c4,
      0xd1000400,
      0xaa0103e2,
      arm64Bl(0x18, 0x00),
      0xa8c17bfd,
      0xd65f03c0,
      0xd65f03c0,
    ]);
    const shArmMulSub = verifyCatalogBundleShadow(writeSealedBundle(join(tmp, "arm_mul_sub"), armNestedMulSub, {
      id: "test/cat_arm64_mul_sub",
      target: "linux-aarch64",
      params: [
        { reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "x1", name: "small", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 128 }, align: 1, nullable: false },
        {
          reg: "x2",
          name: "need",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: {
            op: "sub",
            a: { op: "const", value: 256 },
            b: {
              op: "mul",
              a: { op: "sub", a: { op: "const", value: 8 }, b: { op: "param", reg: "x3" } },
              b: { op: "sub", a: { op: "const", value: 8 }, b: { op: "param", reg: "x4" } },
            },
          },
          align: 1,
          nullable: false,
        },
        { reg: "x3", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "x4", name: "y", kind: "int", width: 64, signed: false, min: 0, max: 8 },
        { reg: "x5", name: "p", kind: "int", width: 64, signed: false, min: 20, max: 24 },
        { reg: "x6", name: "q", kind: "int", width: 64, signed: false, min: 20, max: 24 },
      ],
      stackBytes: 256,
      recursion: { measure_reg: "x0", max_depth: 8 },
      termination: "bounded_recursion",
    }));
    assert.equal(shArmMulSub.oldResult.ok, false);
    assert.equal(shArmMulSub.irResult.ok, false);
    assert.equal(shArmMulSub.oldResult.code, "contract-precondition-failed");
    assert.equal(shArmMulSub.irResult.code, "contract-precondition-failed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
