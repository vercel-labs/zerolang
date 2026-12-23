import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, sha256Buffer, computeTestsDigest } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { type CallContext } from "../src/verify/calls.ts";
import { buildCfg } from "../src/verify/cfg.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyElf, type AuthoredRange } from "../src/verify/elf.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { verifyRangesScoped } from "../src/cli/commands.ts";
import { EXPERIMENTAL_FEATURES, prepareExperimental } from "../src/experimental/registry.ts";
import { parseElfArgs } from "../src/host/cli.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { readHexFile, runCli } from "./harness.ts";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeCatalogBundle(
  dir: string,
  opts: {
    id: string;
    target?: "linux-x86_64" | "linux-aarch64";
    isaProfile?: string;
    hex: string;
    bytes: readonly number[];
    params?: unknown[];
    returns?: unknown[];
    clobbers?: string[];
    preserves?: string[];
    stackBytes?: number;
  },
): void {
  const target = opts.target ?? "linux-x86_64";
  const archDir = target === "linux-aarch64" ? "aarch64" : "x86_64";
  mkdirSync(join(dir, archDir), { recursive: true });
  mkdirSync(join(dir, "tests"), { recursive: true });

  const codeBuf = Buffer.from(opts.bytes);
  const codeSha = sha256Buffer(codeBuf);
  const intent = "# test bundle\n";
  const convention = "# convention\n";
  const proofCard = "# proof card\n";
  const publicTests = JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }, null, 2) + "\n";

  const contract = {
    schema: "zerolang-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target,
    isa_profile: opts.isaProfile ?? (target === "linux-aarch64" ? "zerolang-leaf-arm64-v1" : "zerolang-leaf-v1"),
    verification_mode: "self_verified",
    code_sha256: codeSha,
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params ?? [],
      returns: opts.returns ?? [
        {
          reg: target === "linux-aarch64" ? "x0" : "rax",
          name: "out",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_u64",
        },
      ],
      clobbers:
        opts.clobbers ??
        (target === "linux-aarch64"
          ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"]
          : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"]),
      preserves:
        opts.preserves ??
        (target === "linux-aarch64"
          ? ["x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"]
          : ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"]),
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
  };
  const contractText = JSON.stringify(contract, null, 2) + "\n";

  const files: Record<string, string> = {
    "contract.json": contractText,
    "intent.md": intent,
    "tests/public.json": publicTests,
    [`${archDir}/code.hex`]: opts.hex + "\n",
    [`${archDir}/convention.md`]: convention,
    [`${archDir}/proof-card.md`]: proofCard,
  };
  const fileEntries: { path: string; sha256: string }[] = [];
  const fileMap: Record<string, string> = {};
  for (const [rel, content] of Object.entries(files)) {
    writeFileSync(join(dir, rel), content, "utf8");
    const h = sha256Buffer(Buffer.from(content, "utf8"));
    fileEntries.push({ path: rel, sha256: h });
    fileMap[rel] = h;
  }
  const bundleDigest = computeBundleDigest(fileEntries);
  const manifest = {
    schema: "zerolang-manifest-v1",
    id: opts.id,
    version: "0.0.0",
    files: fileMap,
    bundle_digest: bundleDigest,
    tests_digest: computeTestsDigest(fileEntries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
}

test("soundness 1: catalog verification and buildCfg fail closed on uncertified jmp_indirect", () => {
  // `31 c0 ff e0` = `xor eax, eax; jmp rax`
  const bytes = [0x31, 0xc0, 0xff, 0xe0];
  const dir = makeTempDir("zero-sec-jmp-ind-");
  try {
    writeCatalogBundle(dir, {
      id: "test/jmp_ind",
      hex: "31 c0 ff e0",
      bytes,
    });
    const res = verifyCatalogBundle(dir, false);
    assert.equal(res.ok, false, "catalog verifier must refuse uncertified jmp_indirect");
    assert.equal(res.code, "opcode-not-allowed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // `buildCfg` called without certified jump targets must also fail closed, never treating jmp_indirect as an exit.
  const decoded = decodeLeaf(bytes);
  assert.equal(decoded.ok, true);
  if (decoded.ok) {
    const indexOf = new Map<number, number>();
    for (let i = 0; i < decoded.insns.length; i++) {
      indexOf.set(decoded.insns[i]!.offset, i);
    }
    const cfg = buildCfg(decoded.insns, indexOf, bytes.length);
    assert.equal(cfg.ok, false, "buildCfg must refuse jmp_indirect without certified targets");
    if (!cfg.ok) {
      assert.equal(cfg.violation.code, "unproven-indirect-jump");
    }
  }
});

function writeU16(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
}

function writeU32(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, off: number, v: number): void {
  writeU32(buf, off, v >>> 0);
  writeU32(buf, off + 4, Math.floor(v / 0x100000000) >>> 0);
}

function writePhdr(
  buf: Uint8Array,
  idx: number,
  type: number,
  flags: number,
  offset: number,
  vaddr: number,
  filesz: number,
  memsz: number,
  align: number,
): void {
  const base = 64 + idx * 56;
  writeU32(buf, base, type);
  writeU32(buf, base + 4, flags);
  writeU64(buf, base + 8, offset);
  writeU64(buf, base + 16, vaddr);
  writeU64(buf, base + 24, vaddr);
  writeU64(buf, base + 32, filesz);
  writeU64(buf, base + 40, memsz);
  writeU64(buf, base + 48, align);
}

function buildArm64BtiElf(codeWords: readonly number[]): { image: number[]; ranges: AuthoredRange[] } {
  const roVa = 0x400000;
  const rxVa = roVa + 0x20000;
  const rwVa = rxVa + 0x20000;
  const noteOff = 0x200;
  const noteSize = 32;

  const buf = new Uint8Array(0x3000);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  writeU16(buf, 16, 2);
  writeU16(buf, 18, 183); // EM_AARCH64
  writeU32(buf, 20, 1);
  writeU64(buf, 24, rxVa);
  writeU64(buf, 32, 64);
  writeU16(buf, 52, 64);
  writeU16(buf, 54, 56);
  writeU16(buf, 56, 5);

  writePhdr(buf, 0, 1, 4, 0x0000, roVa, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 1, 1, 5, 0x1000, rxVa, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 2, 1, 6, 0x2000, rwVa, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 3, 0x6474e551, 6, 0, 0, 0, 0, 16);
  writePhdr(buf, 4, 0x6474e553, 4, noteOff, roVa + noteOff, noteSize, noteSize, 8);
  writeU32(buf, noteOff, 4);
  writeU32(buf, noteOff + 4, 16);
  writeU32(buf, noteOff + 8, 5);
  buf.set([0x47, 0x4e, 0x55, 0x00], noteOff + 12);
  writeU32(buf, noteOff + 16, 0xc0000000);
  writeU32(buf, noteOff + 20, 4);
  writeU32(buf, noteOff + 24, 0x3); // BTI | PAC
  writeU32(buf, noteOff + 28, 0);

  for (let off = 0x1000; off < 0x2000; off += 4) {
    writeU32(buf, off, 0xd4200000); // brk #0
  }
  for (let i = 0; i < codeWords.length; i++) {
    writeU32(buf, 0x1000 + i * 4, codeWords[i]!);
  }
  return {
    image: Array.from(buf),
    ranges: [
      {
        range_id: "entry",
        file_offset: 0x1000,
        capacity: 0x1000,
        used_length: codeWords.length * 4,
        allowed_edges: [0],
      },
    ],
  };
}

test("soundness 2: required AArch64 BTI scan refuses undeclared implicit call landing pads (paciasp/pacibsp)", () => {
  const W_BTI_C = 0xd503245f;
  const W_PACIASP = 0xd503233f;
  const W_PACIBSP = 0xd503237f;
  const W_MOV_X0_0 = 0xd2800000;
  const W_RETAA = 0xd65f0bff;
  const W_RETAB = 0xd65f0fff;

  // Positive: `paciasp` at declared e_entry (offset 0) is allowed.
  const valid = buildArm64BtiElf([W_PACIASP, W_MOV_X0_0, W_RETAA]);
  const validRes = verifyElf(valid.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: valid.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(validRes.ok, true, `entry paciasp must verify: ${validRes.code} ${validRes.message}`);

  // Negative: undeclared interior `paciasp` after `bti c` must fail closed.
  const interiorPaciasp = buildArm64BtiElf([W_BTI_C, W_PACIASP, W_MOV_X0_0, W_RETAA]);
  const resA = verifyElf(interiorPaciasp.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: interiorPaciasp.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(resA.ok, false, "undeclared interior paciasp must fail BTI scan");
  assert.equal(resA.code, "elf-bti-pac");

  // Negative: undeclared interior `pacibsp` after `bti c` must fail closed.
  const interiorPacibsp = buildArm64BtiElf([W_BTI_C, W_PACIBSP, W_MOV_X0_0, W_RETAB]);
  const resB = verifyElf(interiorPacibsp.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: interiorPacibsp.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(resB.ok, false, "undeclared interior pacibsp must fail BTI scan");
  assert.equal(resB.code, "elf-bti-pac");
});

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function makeRecContract(id: string, codeBytes: number, maxN: number, maxDepth: number, stackBytes: number): RoutineContract {
  const raw = {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: codeBytes,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: maxN }],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: stackBytes,
      stack_align: 8,
      recursion: { measure_reg: "rdi", max_depth: maxDepth },
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded_recursion" },
  };
  const parsed = parseJson(JSON.stringify(raw));
  if (!parsed.ok) throw new Error(parsed.message);
  const checked = validateContract(parsed.value);
  if (!checked.ok) throw new Error(JSON.stringify(checked.errors));
  return checked.value;
}

test("soundness 4: recursive verification binds cumulative stack use to abi.stack_bytes", () => {
  // sum_to_n: 16 nested calls * 16B + 8B base frame = 264B cumulative stack.
  const sumToN: number[] = [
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
  // Negative: declaring only single-frame stack_bytes (16 < 264) must fail closed.
  const underDeclared = makeRecContract("test/sum_under", sumToN.length, 16, 16, 16);
  const ctxUnder: CallContext = {
    callerRangeId: "sum",
    callerVa: 0x1000,
    targets: [{ rangeId: "sum", entryVa: 0x1000, allowedOffsets: [0], contract: underDeclared, callees: ["sum"] }],
  };
  const bad = verifyLeaf(sumToN, FUNC_V2_PROFILE, ctxUnder, underDeclared);
  assert.equal(bad.ok, false, "cumulative recursive stack exceeding abi.stack_bytes must fail closed");
  assert.equal(bad.code, "stack-imbalance");

  // Positive: declaring full cumulative stack_bytes (264) verifies cleanly.
  const exact = makeRecContract("test/sum_exact", sumToN.length, 16, 16, 264);
  const ctxExact: CallContext = {
    callerRangeId: "sum",
    callerVa: 0x1000,
    targets: [{ rangeId: "sum", entryVa: 0x1000, allowedOffsets: [0], contract: exact, callees: ["sum"] }],
  };
  const ok = verifyLeaf(sumToN, FUNC_V2_PROFILE, ctxExact, exact);
  assert.equal(ok.ok, true, `exact cumulative stack_bytes must verify: ${ok.code}: ${ok.message}`);
  assert.equal(ok.facts?.stackBytes, 264);
});

test("soundness 5: catalog placement at pinned envelope entry enforces leaf ABI preconditions", () => {
  const dir = makeTempDir("zero-sec-env-place-");
  try {
    const placeBundleInTpl = (
      projDir: string,
      bundleId: string,
      bundlePath: string,
    ): { app: number[]; range: { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[]; catalog: { id: string; version: string; bundle_digest: string } } } => {
      const created = runCli(["new", projDir, "--template", "elf64-pie"]);
      assert.equal(created.status, 0, created.stdout + created.stderr);
      const proj = JSON.parse(readFileSync(join(projDir, "project.json"), "utf8")) as {
        ranges: Array<{ range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[]; catalog?: unknown }>;
        catalog_ranges?: unknown;
      };
      const entryRange = proj.ranges[0]!;
      const manifest = JSON.parse(readFileSync(join(bundlePath, "manifest.json"), "utf8")) as { bundle_digest: string };
      const code = Array.from(readHexFile(join(bundlePath, "x86_64/code.hex")));
      const appBuf = Buffer.from(readFileSync(join(projDir, "app")));
      for (let i = 0; i < entryRange.capacity; i++) {
        appBuf[entryRange.file_offset + i] = i < code.length ? code[i]! : 0xcc;
      }
      writeFileSync(join(projDir, "app"), appBuf);
      const placedRange = {
        range_id: entryRange.range_id,
        file_offset: entryRange.file_offset,
        capacity: entryRange.capacity,
        used_length: code.length,
        allowed_edges: [],
        catalog: { id: bundleId, version: "0.0.0", bundle_digest: manifest.bundle_digest },
      };
      proj.ranges[0] = placedRange;
      proj.catalog_ranges = [
        {
          range_id: placedRange.range_id,
          file_offset: placedRange.file_offset,
          capacity: placedRange.capacity,
          used_length: placedRange.used_length,
          verification_mode: "self_verified",
          side_effect_class: "pure",
        },
      ];
      writeFileSync(join(projDir, "project.json"), JSON.stringify(proj, null, 2) + "\n");
      return { app: Array.from(appBuf), range: placedRange };
    };

    // Negative: `core/memcpy` writes through `rdi` and expects `rdx`, violating leaf ABI at envelope entry.
    const badDir = join(dir, "bad-memcpy");
    const bad = placeBundleInTpl(badDir, "core/memcpy", "catalog/core/memcpy@0.0.0");

    const vBad = verifyProject({ projectDir: badDir, verifierVersion: "0.0.0", layout: "envelope", full: true });
    assert.equal(vBad.ok, false, "verifyProject must refuse memcpy at pinned envelope entry");
    assert.equal(vBad.code, "contract-precondition-failed");

    const rBad = verifyRangesScoped(bad.app, [bad.range], true);
    assert.notEqual(rBad.refusal, null, "verifyRangesScoped must refuse memcpy at pinned envelope entry");
    assert.equal(rBad.refusal?.code, "contract-precondition-failed");

    const elfBad = runCli(["verify-elf", "--elf", join(badDir, "app"), "--project", badDir]);
    assert.equal(elfBad.status, 1, `verify-elf must refuse memcpy at pinned envelope entry: ${elfBad.stdout}`);
    assert.equal((JSON.parse(elfBad.stdout) as { code: string }).code, "contract-precondition-failed");

    // Positive: `core/strlen` matches leaf ABI (read-only rdi measured by rsi) and verifies cleanly.
    const goodDir = join(dir, "good-strlen");
    const good = placeBundleInTpl(goodDir, "core/strlen", "catalog/core/strlen@0.0.0");

    const vGood = verifyProject({ projectDir: goodDir, verifierVersion: "0.0.0", layout: "envelope", full: true });
    assert.equal(vGood.ok, true, `verifyProject with strlen at envelope entry must pass: ${vGood.code} ${vGood.message}`);

    const rGood = verifyRangesScoped(good.app, [good.range], true);
    assert.equal(rGood.refusal, null, `verifyRangesScoped with strlen must pass: ${rGood.refusal?.message ?? ""}`);

    const elfGood = runCli(["verify-elf", "--elf", join(goodDir, "app"), "--project", goodDir]);
    assert.equal(elfGood.status, 0, `verify-elf with strlen at envelope entry must pass: ${elfGood.stdout + elfGood.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildTwoFuncWasm(fn0Body: readonly number[], fn1Body: readonly number[]): { bytes: number[]; fn0Offset: number; fn1Offset: number } {
  // Minimal wasm32 module:
  //   type 0: () -> ()
  //   func section: 2 functions of type 0
  //   export section: export "f0" (func 0), "f1" (func 1)
  //   code section: body0, body1
  const out: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // type section (id 1): 1 type: 0x60 0x00 0x00
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    // func section (id 3): 2 funcs -> type 0, type 0
    0x03, 0x03, 0x02, 0x00, 0x00,
    // export section (id 7): "f0" -> func 0, "f1" -> func 1
    0x07, 0x0b, 0x02,
    0x02, 0x66, 0x30, 0x00, 0x00,
    0x02, 0x66, 0x31, 0x00, 0x01,
  ];
  const codePayloadLen = 1 + (1 + fn0Body.length) + (1 + fn1Body.length);
  assert.ok(codePayloadLen < 128 && fn0Body.length < 128 && fn1Body.length < 128);
  out.push(0x0a, codePayloadLen, 0x02);
  out.push(fn0Body.length);
  const fn0Offset = out.length;
  for (const b of fn0Body) out.push(b);
  out.push(fn1Body.length);
  const fn1Offset = out.length;
  for (const b of fn1Body) out.push(b);
  return { bytes: out, fn0Offset, fn1Offset };
}

test("soundness 6: a wasm exception only waives its own item and never skips checks on the rest of the module", () => {
  // fn0: 1 local (i32 local 0). Loop updates local 0 by +1 then -1 -> `non-monotone-back-edge`!
  //   locals: 01 01 7f
  //   loop (void): 03 40
  //     local.get 0 (20 00), i32.const 1 (41 01), i32.add (6a), local.set 0 (21 00)
  //     local.get 0 (20 00), i32.const 1 (41 01), i32.sub (6b), local.set 0 (21 00)  <-- offset +16 in body
  //     local.get 0 (20 00), br_if 0 (0d 00)
  //   end (0b)
  //   end (0b)
  const fn0Body = [
    0x01, 0x01, 0x7f,
    0x03, 0x40,
    0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00,
    0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00,
    0x20, 0x00, 0x0d, 0x00,
    0x0b,
    0x0b,
  ];
  // fn1 (bad): unbounded infinite loop `loop; br 0; end; end`
  const fn1BadBody = [0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b];
  // fn1 (good): empty function `end`
  const fn1GoodBody = [0x00, 0x0b];

  const dir = makeTempDir("zero-sec-wasm-exc-");
  try {
    const setupWasmProject = (sub: string, fn1: readonly number[]) => {
      const pdir = join(dir, sub);
      mkdirSync(join(pdir, "tests"), { recursive: true });
      const mod = buildTwoFuncWasm(fn0Body, fn1);
      const appBuf = Buffer.from(mod.bytes);
      writeFileSync(join(pdir, "app"), appBuf);
      writeFileSync(join(pdir, "intent.md"), "# wasm test\n");
      writeFileSync(join(pdir, "tests", "public.json"), JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }) + "\n");
      // Single range covering the whole module (offset 0), matching wasm project layout.
      writeFileSync(
        join(pdir, "project.json"),
        JSON.stringify(
          {
            schema: "zerolang-project-v1",
            target: "wasm32-core",
            abi: "zerolang-wasm32-leaf-v1",
            ranges: [
              {
                range_id: "mod",
                file_offset: 0,
                capacity: appBuf.length,
                used_length: appBuf.length,
                allowed_edges: [],
              },
            ],
          },
          null,
          2,
        ) + "\n",
      );
      // Pin the exact `local.set 0` (21 00) instruction of the opposing `-1` update in fn0.
      const siteOffset = mod.fn0Offset + 17;
      const siteLen = 2;
      const siteSha = sha256Buffer(appBuf.subarray(siteOffset, siteOffset + siteLen));
      writeFileSync(
        join(pdir, "exceptions.json"),
        JSON.stringify(
          {
            schema: "zerolang-exceptions-v1",
            max_exceptions: 1,
            exceptions: [
              {
                id: "fn0-loop",
                range_id: "mod",
                offset: siteOffset,
                length: siteLen,
                bytes_sha256: siteSha,
                kind: "loop-termination",
                invariant: "reviewed test loop",
                mitigation: "test only",
                reviewed_by: "test",
              },
            ],
          },
          null,
          2,
        ) + "\n",
      );
      return pdir;
    };

    // Negative: fn0's exception MUST NOT waive fn1's unwaived unbounded loop!
    const badDir = setupWasmProject("bad", fn1BadBody);
    const badRes = verifyProject({ projectDir: badDir, verifierVersion: "0.0.0", full: true });
    assert.equal(badRes.ok, false, "exception in fn0 must not waive unwaived unbounded loop in fn1");
    assert.equal(badRes.code, "unbounded-loop");

    // Positive: when fn1 is clean, fn0's scoped exception waives only fn0's loop and the module verifies.
    const goodDir = setupWasmProject("good", fn1GoodBody);
    const goodRes = verifyProject({ projectDir: goodDir, verifierVersion: "0.0.0", full: true });
    assert.equal(goodRes.ok, true, `scoped wasm exception with clean fn1 must verify: ${goodRes.code} ${goodRes.message}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("soundness 7: required CET scan catches undeclared endbr64 straddling adjacent executable segments", () => {
  // Layout (x86-64 ET_EXEC, 4 KiB pages):
  //   RO:   file 0x0000..0x1000, VA 0x400000 (ELF hdr + 5 phdrs + PT_GNU_PROPERTY IBT|SHSTK at 0x200)
  //   RX 1: file 0x1000..0x2000, VA 0x401000..0x402000 (`endbr64; ret` at 0x401000; `mov eax, 0x1e0ff300` at 0x401ffb..0x402000 -> ends in `f3 0f 1e`)
  //   RX 2: file 0x2000..0x3000, VA 0x402000..0x403000 (catalog range at 0x402000 starting with `0xfa` -> straddling `f3 0f 1e fa` at 0x401ffd!)
  const roVa = 0x400000;
  const rx1Va = 0x401000;
  const rx2Va = 0x402000;
  const noteOff = 0x200;
  const noteSize = 32;

  const buildAdjacentCetElf = (rx2FirstByte: number) => {
    const buf = new Uint8Array(0x3000);
    buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
    writeU16(buf, 16, 2); // ET_EXEC
    writeU16(buf, 18, 62); // EM_X86_64
    writeU32(buf, 20, 1);
    writeU64(buf, 24, rx1Va); // e_entry
    writeU64(buf, 32, 64); // e_phoff
    writeU16(buf, 52, 64);
    writeU16(buf, 54, 56);
    writeU16(buf, 56, 5);

    writePhdr(buf, 0, 1, 4, 0x0000, roVa, 0x1000, 0x1000, 0x1000);
    writePhdr(buf, 1, 1, 5, 0x1000, rx1Va, 0x1000, 0x1000, 0x1000);
    writePhdr(buf, 2, 1, 5, 0x2000, rx2Va, 0x1000, 0x1000, 0x1000);
    writePhdr(buf, 3, 0x6474e551, 6, 0, 0, 0, 0, 16); // PT_GNU_STACK RW (NX)
    writePhdr(buf, 4, 0x6474e553, 4, noteOff, roVa + noteOff, noteSize, noteSize, 8);
    // PT_GNU_PROPERTY: GNU_PROPERTY_X86_FEATURE_1_AND (0xc0000002) = IBT (1) | SHSTK (2) = 3
    writeU32(buf, noteOff, 4);
    writeU32(buf, noteOff + 4, 16);
    writeU32(buf, noteOff + 8, 5);
    buf.set([0x47, 0x4e, 0x55, 0x00], noteOff + 12);
    writeU32(buf, noteOff + 16, 0xc0000002);
    writeU32(buf, noteOff + 20, 4);
    writeU32(buf, noteOff + 24, 0x3);
    writeU32(buf, noteOff + 28, 0);

    buf.fill(0xcc, 0x1000, 0x3000);
    // RX 1 entry: `endbr64; ret`
    buf.set([0xf3, 0x0f, 0x1e, 0xfa, 0xc3], 0x1000);
    // RX 1 tail (0x1ffb..0x2000): `mov eax, 0x1e0ff300` -> last 3 bytes are `f3 0f 1e`
    buf.set([0xb8, 0x00, 0xf3, 0x0f, 0x1e], 0x1ffb);
    // RX 2 start (0x2000): `rx2FirstByte` followed by `c3`
    buf.set([rx2FirstByte, 0xc3], 0x2000);

    return {
      image: Array.from(buf),
      ranges: [
        { range_id: "entry", file_offset: 0x1000, capacity: 16, used_length: 5, allowed_edges: [0] },
        { range_id: "tail", file_offset: 0x1ffb, capacity: 5, used_length: 5, allowed_edges: [] },
      ] as AuthoredRange[],
      catalog: [
        {
          range_id: "cat2",
          file_offset: 0x2000,
          capacity: 16,
          used_length: 2,
          verification_mode: "self_verified" as const,
          side_effect_class: "pure" as const,
        },
      ],
    };
  };

  // Negative: `rx2FirstByte = 0xfa` creates undeclared `f3 0f 1e fa` at VA 0x401ffd across RX1|RX2!
  const bad = buildAdjacentCetElf(0xfa);
  const badRes = verifyElf(bad.image, {
    arch: X86_64_ARCH,
    layout: "standalone",
    ranges: bad.ranges,
    catalog: bad.catalog,
    cet: "required",
  });
  assert.equal(badRes.ok, false, "undeclared endbr64 straddling adjacent RX segments must fail CET scan");
  assert.equal(badRes.code, "elf-cet");

  // Positive: `rx2FirstByte = 0x90` (nop) does not form `endbr64` and verifies cleanly.
  const good = buildAdjacentCetElf(0x90);
  const goodRes = verifyElf(good.image, {
    arch: X86_64_ARCH,
    layout: "standalone",
    ranges: good.ranges,
    catalog: good.catalog,
    cet: "required",
  });
  assert.equal(goodRes.ok, true, `non-endbr64 boundary across adjacent RX segments must pass: ${goodRes.code} ${goodRes.message}`);
});

test("soundness 8: AArch64 catalog verifier invalidates upper-register pointer walks on w/x counter writes", () => {
  // AArch64 little-endian instruction words:
  //   0x00: mov x16, x0          (orr x16, xzr, x0) = 0xaa0003f0 -> f0 03 00 aa
  //   0x04: add w1, w1, #100                        = 0x11019021 -> 21 90 01 11
  //   0x08: ldrb w0, [x16, #50]                     = 0x3940ca00 -> 00 ca 40 39
  //   0x0c: ret                                     = 0xd65f03c0 -> c0 03 5f d6
  const bytes = [
    0xf0, 0x03, 0x00, 0xaa,
    0x21, 0x90, 0x01, 0x11,
    0x00, 0xca, 0x40, 0x39,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const dir = makeTempDir("zero-sec-arm64-upper-");
  try {
    writeCatalogBundle(dir, {
      id: "test/arm64_upper_walk",
      target: "linux-aarch64",
      isaProfile: "zerolang-leaf-arm64-v1",
      hex: "f0 03 00 aa\n21 90 01 11\n00 ca 40 39\nc0 03 5f d6",
      bytes,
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
          min: 0,
          max: "profile.max_input_bytes",
        },
      ],
    });
    const res = verifyCatalogBundle(dir, false);
    assert.equal(res.ok, false, "out-of-bounds read via x16 after overwriting w1 counter must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("soundness 9: experimental-flag stripping does not consume flag values or let guest argv disable namespaces", () => {
  const dir = makeTempDir("zero-sec-exp-strip-");
  try {
    const elfPath = join(dir, "dummy.elf");
    writeFileSync(elfPath, Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
    const rawArgv = [
      "node",
      "src/cli.ts",
      "run-elf",
      "--elf",
      elfPath,
      "--argv",
      "--experimental=prove",
      "--argv",
      "--allow-no-namespaces",
    ];
    const prepared = prepareExperimental(rawArgv, undefined, EXPERIMENTAL_FEATURES);
    assert.equal(prepared.ok, true, prepared.ok ? "" : prepared.error);
    if (!prepared.ok) return;
    assert.equal(prepared.features.length, 0, "--experimental=prove as --argv value must not enable prove");
    assert.deepEqual(prepared.argv, rawArgv, "flag value tokens must remain intact");

    const parsed = parseElfArgs(prepared.argv.slice(2));
    assert.notEqual(parsed.options, null, parsed.detail);
    if (parsed.options === null) return;
    assert.equal(parsed.options.requireNamespaces, true, "guest arguments must never disable required namespaces");
    assert.deepEqual(parsed.options.argv, ["--experimental=prove", "--allow-no-namespaces"]);

    // Also verify tokens after `--` are never stripped.
    const afterDash = prepareExperimental(
      ["node", "src/cli.ts", "run-elf", "--elf", elfPath, "--", "--experimental=prove"],
      undefined,
      EXPERIMENTAL_FEATURES,
    );
    assert.equal(afterDash.ok, true);
    if (afterDash.ok) {
      assert.equal(afterDash.features.length, 0);
      assert.equal(afterDash.argv[afterDash.argv.length - 1], "--experimental=prove");
    }

    // Boolean flags like --require-padded and --no-simd must NOT swallow a following --experimental=...
    for (const boolFlag of ["--require-padded", "--no-simd", "--require-guard-gaps"]) {
      const afterBool = prepareExperimental(
        ["node", "src/cli.ts", "validate-wasm", "--wasm", "a.wasm", boolFlag, "--experimental=hex-index"],
        undefined,
        EXPERIMENTAL_FEATURES,
      );
      assert.equal(afterBool.ok, true, `${boolFlag} followed by --experimental=hex-index`);
      if (afterBool.ok) {
        assert.deepEqual(
          afterBool.features.map((f) => f.name),
          ["hex-index"],
          `${boolFlag} must not swallow --experimental=hex-index`,
        );
      }
    }

    // Value-taking --profile must preserve its value token even if it looks like --experimental=...
    const afterProfile = prepareExperimental(
      ["node", "src/cli.ts", "verify-leaf", "--profile", "--experimental=prove", "--hex", "c3"],
      undefined,
      EXPERIMENTAL_FEATURES,
    );
    assert.equal(afterProfile.ok, true);
    if (afterProfile.ok) {
      assert.equal(afterProfile.features.length, 0);
      assert.equal(afterProfile.argv.includes("--experimental=prove"), true);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("soundness 10: authored root revisions freeze acceptance criteria and refuse replacement on write", () => {
  const dir = makeTempDir("zero-sec-root-criteria-");
  try {
    const origIntent = join(dir, "orig-intent.md");
    const origTests = join(dir, "orig-tests.json");
    const evilIntent = join(dir, "evil-intent.md");
    const evilTests = join(dir, "evil-tests.json");
    writeFileSync(origIntent, "# Authored root intent\n");
    writeFileSync(origTests, JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }) + "\n");
    writeFileSync(evilIntent, "# Replaced intent\n");
    writeFileSync(evilTests, JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }, null, 2) + "\n");

    // 1. Authored root via `zero create --range ... --leaf ... --intent-file ... --tests-file ...`
    const proj1 = join(dir, "proj-custom");
    const created1 = runCli([
      "create",
      proj1,
      "--range",
      "main:4096:128",
      "--leaf",
      "31 c0 c3",
      "--intent-file",
      origIntent,
      "--tests-file",
      origTests,
    ]);
    assert.equal(created1.status, 0, created1.stdout + created1.stderr);

    const attack1 = runCli([
      "write",
      "--project",
      proj1,
      "--range",
      "main",
      "--leaf-hex",
      "b8 01 00 00 00 c3",
      "--intent-file",
      evilIntent,
      "--tests-file",
      evilTests,
    ]);
    assert.equal(attack1.status, 1, `write must refuse replacing authored root criteria: ${attack1.stdout}`);
    assert.equal((JSON.parse(attack1.stdout) as { code: string }).code, "criteria-frozen");
    assert.equal(readFileSync(join(proj1, "intent.md"), "utf8"), "# Authored root intent\n");

    // 2. Authored root via `zero create --template elf64-pie --intent-file ... --tests-file ...`
    const proj2 = join(dir, "proj-tpl-authored");
    const created2 = runCli([
      "create",
      proj2,
      "--template",
      "elf64-pie",
      "--intent-file",
      origIntent,
      "--tests-file",
      origTests,
    ]);
    assert.equal(created2.status, 0, created2.stdout + created2.stderr);

    const attack2 = runCli([
      "write",
      "--project",
      proj2,
      "--range",
      "leaf_main",
      "--leaf-hex",
      "b8 01 00 00 00 c3",
      "--intent-file",
      evilIntent,
      "--tests-file",
      evilTests,
    ]);
    assert.equal(attack2.status, 1, `write must refuse replacing authored template root criteria: ${attack2.stdout}`);
    assert.equal((JSON.parse(attack2.stdout) as { code: string }).code, "criteria-frozen");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verifier drops LEA pointer facts on loop back edges when offsets become negative", () => {
  // Loop A: test rsi, rsi; jz done; xor eax, eax; mov ecx, 4;
  //   loop: movzx edx, byte [rdi]; add rax, rdx; lea rdi, [rdi - 1]; dec rcx; jnz loop; done: ret
  // Reads buf[0], buf[-1], buf[-2], buf[-3] (out-of-bounds before buffer start).
  const negFromZero = [
    0x48, 0x85, 0xf6,             // test rsi, rsi
    0x74, 0x16,                   // jz +22 (done)
    0x31, 0xc0,                   // xor eax, eax
    0xb9, 0x04, 0x00, 0x00, 0x00, // mov ecx, 4
    0x0f, 0xb6, 0x17,             // movzx edx, byte [rdi]
    0x48, 0x01, 0xd0,             // add rax, rdx
    0x48, 0x8d, 0x7f, 0xff,       // lea rdi, [rdi - 1]
    0x48, 0xff, 0xc9,             // dec rcx
    0x75, 0xf1,                   // jnz -15 (loop)
    0xc3,                         // ret
  ];
  const resA = verifyLeaf(negFromZero);
  assert.equal(resA.ok, false, `leaf verifier must reject negative LEA walk across back edge: ${JSON.stringify(resA)}`);
  assert.equal(resA.code, "illegal-memory-access");

  // Loop B: starts at positive offset +2 with len >= 4, then decrements 8 times with lea rdi, [rdi - 1].
  // Reads buf[2], buf[1], buf[0], buf[-1], ..., buf[-5].
  const negFromPos = [
    0x48, 0x83, 0xfe, 0x04,       // cmp rsi, 4
    0x72, 0x1a,                   // jb +26 (done)
    0x31, 0xc0,                   // xor eax, eax
    0x48, 0x8d, 0x7f, 0x02,       // lea rdi, [rdi + 2]
    0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0x0f, 0xb6, 0x17,             // movzx edx, byte [rdi]
    0x48, 0x01, 0xd0,             // add rax, rdx
    0x48, 0x8d, 0x7f, 0xff,       // lea rdi, [rdi - 1]
    0x48, 0xff, 0xc9,             // dec rcx
    0x75, 0xf1,                   // jnz -15 (loop)
    0xc3,                         // ret
  ];
  const resB = verifyLeaf(negFromPos);
  assert.equal(resB.ok, false, `leaf verifier must reject positive-start LEA walk going negative: ${JSON.stringify(resB)}`);
  assert.equal(resB.code, "illegal-memory-access");

  // Catalog verifier must also reject the same negative LEA walk across a back edge.
  const catDir = makeTempDir("zero-sound-lea-back-");
  try {
    const hex = negFromZero.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    writeCatalogBundle(catDir, {
      id: "test/neg_lea_loop",
      hex,
      bytes: negFromZero,
      params: [
        { reg: "rdi", name: "buf", kind: "ptr", region: "buf", access: "read", span_bytes: "rsi", nullable: false },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      ],
    });
    const catRes = verifyCatalogBundle(catDir, false);
    assert.equal(catRes.ok, false, `catalog verifier must reject negative LEA walk across back edge: ${JSON.stringify(catRes)}`);
  } finally {
    rmSync(catDir, { recursive: true, force: true });
  }

  // Positive control: a bounded forward LEA walk (`lea rdi, [rdi + 1]`, `dec rsi; jnz loop`) still verifies.
  const forwardOk = [
    0x31, 0xc0,             // xor eax, eax
    0x48, 0x85, 0xf6,       // test rsi, rsi
    0x74, 0x0f,             // jz +15 (done)
    0x0f, 0xb6, 0x17,       // movzx edx, byte [rdi]
    0x48, 0x01, 0xd0,       // add rax, rdx
    0x48, 0x8d, 0x7f, 0x01, // lea rdi, [rdi + 1]
    0x48, 0xff, 0xce,       // dec rsi
    0x75, 0xf1,             // jnz -15 (loop)
    0xc3,                   // ret
  ];
  const resPos = verifyLeaf(forwardOk);
  assert.equal(resPos.ok, true, `bounded forward LEA walk must still verify: ${JSON.stringify(resPos)}`);
});
