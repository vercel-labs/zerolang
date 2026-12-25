import assert from "node:assert/strict";
import { test } from "node:test";

import { runArm64LeafEmu } from "../src/arm64/emu/index.ts";
import { arm64AluBound } from "../src/catalog/alu.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { sha256Buffer } from "../src/catalog/validate.ts";
import { verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

function makeContract(hexText: string, overrides?: {
  x3Max?: number;
  x3Min?: number;
  x0Scale?: number;
  x2Scale?: number;
  x0Access?: "read" | "readwrite";
}): { contract: RoutineContract; bytes: number[] } {
  const parsed = parseHexInput(hexText);
  assert.equal(parsed.ok, true, "hex parse failed");
  const bytes = parsed.bytes;
  const raw = {
    schema: "zerolang-contract-v2",
    id: "test-arm64/sym_bounds",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(Buffer.from(bytes)),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "pos",
          kind: "ptr",
          access: overrides?.x0Access ?? "read",
          regions: ["buf"],
          span_bytes: { op: "mul", a: { op: "param", reg: "x3" }, b: { op: "const", value: overrides?.x0Scale ?? 12 } },
          align: 4,
          nullable: false,
        },
        {
          reg: "x1",
          name: "idx",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "mul", a: { op: "param", reg: "x4" }, b: { op: "const", value: 4 } },
          align: 4,
          nullable: false,
        },
        {
          reg: "x2",
          name: "out",
          kind: "ptr",
          access: "readwrite",
          regions: ["buf"],
          span_bytes: { op: "mul", a: { op: "param", reg: "x3" }, b: { op: "const", value: overrides?.x2Scale ?? 24 } },
          align: 4,
          nullable: false,
        },
        {
          reg: "x3",
          name: "n_verts",
          kind: "int",
          width: 64,
          signed: false,
          min: overrides?.x3Min ?? 0,
          max: overrides?.x3Max ?? 1048576,
        },
        {
          reg: "x4",
          name: "n_idx",
          kind: "int",
          width: 64,
          signed: false,
          min: 1,
          max: 1048576,
        },
      ],
      returns: [
        { reg: "x0", name: "err", kind: "int", width: 32, signed: false, min: 0, max: 1 },
      ],
      clobbers: ["x0", "x5", "x6", "x9", "x13", "x14", "v0", "v1", "v2", "v3", "v4", "flags"],
      preserves: [
        "x1", "x2", "x3", "x4", "x7", "x8", "x10", "x11", "x12", "x15", "x16", "x17",
        "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
        "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "sp",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "mem_write",
      disjoint_pairs: [["x2", "x0"], ["x2", "x1"]],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
  };
  return { contract: raw as unknown as RoutineContract, bytes };
}

test("positive: AArch64 single index check proves shifted-add derived pointers and constant displacements", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 40 b9 ; ldr  w9, [x1]
    0004: 3f 01 03 eb ; cmp  x9, x3
    0008: e2 01 00 54 ; b.hs #60
    000c: 29 05 09 8b ; add  x9, x9, x9, lsl #1
    0010: 0d 08 09 8b ; add  x13, x0, x9, lsl #2
    0014: 4e 0c 09 8b ; add  x14, x2, x9, lsl #3
    0018: a0 01 40 bd ; ldr  s0, [x13]
    001c: a1 05 40 bd ; ldr  s1, [x13, #4]
    0020: a2 09 40 bd ; ldr  s2, [x13, #8]
    0024: c0 01 00 bd ; str  s0, [x14]
    0028: c1 05 00 bd ; str  s1, [x14, #4]
    002c: c2 09 00 bd ; str  s2, [x14, #8]
    0030: c0 0d 00 bd ; str  s0, [x14, #12]
    0034: c1 11 00 bd ; str  s1, [x14, #16]
    0038: c2 15 00 bd ; str  s2, [x14, #20]
    003c: 00 00 80 d2 ; movz x0, #0
    0040: c0 03 5f d6 ; ret
    0044: 20 00 80 d2 ; movz x0, #1
    0048: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, true, `expected verified, got ${res.code}: ${res.message}`);
});

test("positive: AArch64 guarded sub #1 + mul + lsl + pointer add proves offset bounds", () => {
  const { contract, bytes } = makeContract(`
    0000: a3 01 00 b4 ; cbz  x3, #52
    0004: 65 04 00 d1 ; sub  x5, x3, #1
    0008: 29 00 40 b9 ; ldr  w9, [x1]
    000c: 3f 01 05 eb ; cmp  x9, x5
    0010: 28 01 00 54 ; b.hi #36
    0014: 66 00 80 d2 ; movz x6, #3
    0018: 29 7d 06 9b ; mul  x9, x9, x6
    001c: 29 f5 7e d3 ; lsl  x9, x9, #2
    0020: 0d 00 09 8b ; add  x13, x0, x9
    0024: a0 01 40 bd ; ldr  s0, [x13]
    0028: a2 09 40 bd ; ldr  s2, [x13, #8]
    002c: 00 00 80 d2 ; movz x0, #0
    0030: c0 03 5f d6 ; ret
    0034: 20 00 80 d2 ; movz x0, #1
    0038: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, true, `expected verified, got ${res.code}: ${res.message}`);
});

test("positive: scalar fmadd/fmsub/fnmadd/fnmsub verify and execute accurately in AArch64 emulator", () => {
  const { contract, bytes } = makeContract(`
    0000: c3 01 00 b4 ; cbz  x3, #56
    0004: 00 00 40 bd ; ldr  s0, [x0]
    0008: 01 04 40 bd ; ldr  s1, [x0, #4]
    000c: 02 08 40 bd ; ldr  s2, [x0, #8]
    0010: 03 08 01 1f ; fmadd s3, s0, s1, s2
    0014: 04 88 01 1f ; fmsub s4, s0, s1, s2
    0018: 03 0c 00 bd ; str  s3, [x0, #12]
    001c: 04 10 00 bd ; str  s4, [x0, #16]
    0020: 03 08 21 1f ; fnmadd s3, s0, s1, s2
    0024: 04 88 21 1f ; fnmsub s4, s0, s1, s2
    0028: 03 14 00 bd ; str  s3, [x0, #20]
    002c: 04 18 00 bd ; str  s4, [x0, #24]
    0030: 00 00 80 d2 ; movz x0, #0
    0034: c0 03 5f d6 ; ret
    0038: 20 00 80 d2 ; movz x0, #1
    003c: c0 03 5f d6 ; ret
  `, { x0Scale: 28, x0Access: "readwrite" });
  const ver = verifyContractBytes(contract, bytes);
  assert.equal(ver.ok, true, `expected verified, got ${ver.code}: ${ver.message}`);

  const ioBuf = new Uint8Array(28);
  const dv = new DataView(ioBuf.buffer);
  dv.setFloat32(0, 3.0, true);  // s0 = 3.0
  dv.setFloat32(4, 4.0, true);  // s1 = 4.0
  dv.setFloat32(8, 20.0, true); // s2 = 20.0
  const reply = runArm64LeafEmu({
    code: new Uint8Array(bytes),
    stdin: ioBuf,
    limits: { timeoutMs: 2000, cpuMs: 2000, rssBytes: 64 * 1024 * 1024, stdoutCap: 4096, stderrCap: 4096 },
    trace: false,
    maxSteps: 1000,
    requireNamespaces: false,
    verified: true,
    rwInput: true,
    dumpInput: true,
    regs: { x3: "1" },
  });
  assert.equal(reply.error, "", reply.detail);
  assert.equal(reply.run.ok, true);
  assert.ok(reply.inputAfter != null);
  const outBytes = reply.inputAfter;
  const outDv = new DataView(outBytes.buffer, outBytes.byteOffset, outBytes.byteLength);
  assert.equal(outDv.getFloat32(12, true), 32.0);   // 20 + 3*4 = 32
  assert.equal(outDv.getFloat32(16, true), 8.0);    // 20 - 3*4 = 8
  assert.equal(outDv.getFloat32(20, true), -32.0);  // -(20 + 3*4) = -32
  assert.equal(outDv.getFloat32(24, true), -8.0);   // -(20 - 3*4) = -8
});

test("negative: derived pointer read past 12-byte vertex span fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 40 b9 ; ldr  w9, [x1]
    0004: 3f 01 03 eb ; cmp  x9, x3
    0008: c2 00 00 54 ; b.hs #24
    000c: 29 05 09 8b ; add  x9, x9, x9, lsl #1
    0010: 0d 08 09 8b ; add  x13, x0, x9, lsl #2
    0014: a0 0d 40 bd ; ldr  s0, [x13, #12]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
    0020: 20 00 80 d2 ; movz x0, #1
    0024: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: off-by-one guard (b.hi instead of b.hs) fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 40 b9 ; ldr  w9, [x1]
    0004: 3f 01 03 eb ; cmp  x9, x3
    0008: c8 00 00 54 ; b.hi #24
    000c: 29 05 09 8b ; add  x9, x9, x9, lsl #1
    0010: 0d 08 09 8b ; add  x13, x0, x9, lsl #2
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
    0020: 20 00 80 d2 ; movz x0, #1
    0024: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: 32-bit pointer add truncates upper bits and fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 40 b9 ; ldr  w9, [x1]
    0004: 3f 01 03 eb ; cmp  x9, x3
    0008: c2 00 00 54 ; b.hs #24
    000c: 29 05 09 8b ; add  x9, x9, x9, lsl #1
    0010: 0d 08 09 0b ; add  w13, w0, w9, lsl #2
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
    0020: 20 00 80 d2 ; movz x0, #1
    0024: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: unguarded sub #1 underflow on x3.min=0 fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 65 04 00 d1 ; sub  x5, x3, #1
    0004: 29 00 40 b9 ; ldr  w9, [x1]
    0008: 3f 01 05 eb ; cmp  x9, x5
    000c: c8 00 00 54 ; b.hi #24
    0010: 29 05 09 8b ; add  x9, x9, x9, lsl #1
    0014: 0d 08 09 8b ; add  x13, x0, x9, lsl #2
    0018: a0 01 40 bd ; ldr  s0, [x13]
    001c: 00 00 80 d2 ; movz x0, #0
    0020: c0 03 5f d6 ; ret
    0024: 20 00 80 d2 ; movz x0, #1
    0028: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: shift overflow past MAX_TRACKED fails closed", () => {
  const { contract, bytes } = makeContract(
    `
    0000: 29 00 40 b9 ; ldr  w9, [x1]
    0004: 3f 01 03 eb ; cmp  x9, x3
    0008: c2 00 00 54 ; b.hs #24
    000c: 29 05 09 8b ; add  x9, x9, x9, lsl #1
    0010: 0d 08 09 8b ; add  x13, x0, x9, lsl #2
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
    0020: 20 00 80 d2 ; movz x0, #1
    0024: c0 03 5f d6 ; ret
  `,
    { x3Max: 0x40000000 },
  );
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: truncating uxtb extend drops symbolic bound and fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 40 b9 ; ldr  w9, [x1]
    0004: 3f 01 03 eb ; cmp  x9, x3
    0008: a2 00 00 54 ; b.hs #20
    000c: 0d 08 29 8b ; add  x13, x0, w9, uxtb #2
    0010: a0 01 40 bd ; ldr  s0, [x13]
    0014: 00 00 80 d2 ; movz x0, #0
    0018: c0 03 5f d6 ; ret
    001c: 20 00 80 d2 ; movz x0, #1
    0020: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("positive: AArch64 3-address sub x9, x9, #4 keeps walking pointer invariant across loop", () => {
  const { contract, bytes } = makeContract(`
    0000: ed 03 00 aa ; mov  x13, x0
    0004: e9 03 03 aa ; mov  x9, x3
    0008: 3f 11 00 f1 ; cmp  x9, #4
    000c: e3 00 00 54 ; b.lo #28
    0010: a0 01 c0 3d ; ldr  q0, [x13]
    0014: a0 05 c0 3d ; ldr  q0, [x13, #16]
    0018: a0 09 c0 3d ; ldr  q0, [x13, #32]
    001c: ad c1 00 91 ; add  x13, x13, #48
    0020: 29 11 00 d1 ; sub  x9, x9, #4
    0024: f9 ff ff 17 ; b #-28
    0028: 00 00 80 d2 ; movz x0, #0
    002c: c0 03 5f d6 ; ret
  `);
  const looped = {
    ...contract,
    termination: { kind: "bounded_loop" as const, max_iterations: { op: "param" as const, reg: "x3" } },
  };
  const res = verifyContractBytes(looped, bytes);
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message} at ${res.offset}`);
});

test("negative: AArch64 walking pointer with mismatched stride (add #52 vs sub #4) fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: ed 03 00 aa ; mov  x13, x0
    0004: e9 03 03 aa ; mov  x9, x3
    0008: 3f 11 00 f1 ; cmp  x9, #4
    000c: e3 00 00 54 ; b.lo #28
    0010: a0 01 c0 3d ; ldr  q0, [x13]
    0014: a0 05 c0 3d ; ldr  q0, [x13, #16]
    0018: a0 09 c0 3d ; ldr  q0, [x13, #32]
    001c: ad d1 00 91 ; add  x13, x13, #52
    0020: 29 11 00 d1 ; sub  x9, x9, #4
    0024: f9 ff ff 17 ; b #-28
    0028: 00 00 80 d2 ; movz x0, #0
    002c: c0 03 5f d6 ; ret
  `);
  const looped = {
    ...contract,
    termination: { kind: "bounded_loop" as const, max_iterations: { op: "param" as const, reg: "x3" } },
  };
  const res = verifyContractBytes(looped, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: 64-bit arm64AluBound refuses logical ops on values wider than MAX_TRACKED", () => {
  const wide = 0x100000000;
  const zero = 0;
  for (const op of ["and", "ands", "orr", "eor", "bic", "bics", "orn", "eon"]) {
    assert.equal(arm64AluBound(op, { lo: wide, hi: wide, align: 1 }, { lo: zero, hi: zero, align: 1 }, 64, false), null, op);
    assert.equal(arm64AluBound(op, { lo: wide, hi: wide, align: 1 }, { lo: wide, hi: wide, align: 1 }, 64, false), null, op);
  }
  assert.deepEqual(arm64AluBound("orr", { lo: 0x10000, hi: 0x10000, align: 1 }, { lo: 0x20, hi: 0x20, align: 1 }, 64, false), {
    lo: 0x10020,
    hi: 0x10020,
    align: 1,
  });
});

test("negative: wide lsl offset (>= 2^32) through 64-bit orr into pointer add fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 80 d2 ; movz x9, #1
    0004: 29 7d 60 d3 ; lsl  x9, x9, #32
    0008: 05 00 80 d2 ; movz x5, #0
    000c: 29 01 05 aa ; orr  x9, x9, x5
    0010: 4d 00 09 8b ; add  x13, x2, x9
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: wide lsl offset (>= 2^32) through 64-bit eor into pointer add fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 80 d2 ; movz x9, #1
    0004: 29 7d 60 d3 ; lsl  x9, x9, #32
    0008: 05 00 80 d2 ; movz x5, #0
    000c: 29 01 05 ca ; eor  x9, x9, x5
    0010: 4d 00 09 8b ; add  x13, x2, x9
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: wide mul offset (>= 2^32) through 64-bit and into pointer add fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 25 00 a0 d2 ; movz x5, #1, lsl #16
    0004: a9 7c 05 9b ; mul  x9, x5, x5
    0008: 26 01 00 91 ; add  x6, x9, #0
    000c: 29 01 06 8a ; and  x9, x9, x6
    0010: 4d 00 09 8b ; add  x13, x2, x9
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: wide lsl offset (>= 2^32) through 64-bit bic into pointer add fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 29 00 80 d2 ; movz x9, #1
    0004: 29 7d 60 d3 ; lsl  x9, x9, #32
    0008: 05 00 80 d2 ; movz x5, #0
    000c: 29 01 25 8a ; bic  x9, x9, x5
    0010: 4d 00 09 8b ; add  x13, x2, x9
    0014: a0 01 40 bd ; ldr  s0, [x13]
    0018: 00 00 80 d2 ; movz x0, #0
    001c: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: 32-bit self-orr on a 64-bit pointer drops provenance and fails closed", () => {
  const { contract, bytes } = makeContract(`
    0000: 4d 00 02 2a ; orr  w13, w2, w2
    0004: a0 01 40 bd ; ldr  s0, [x13]
    0008: 00 00 80 d2 ; movz x0, #0
    000c: c0 03 5f d6 ; ret
  `);
  const res = verifyContractBytes(contract, bytes);
  assert.equal(res.ok, false);
  assert.equal(res.code, "illegal-memory-access");
});
