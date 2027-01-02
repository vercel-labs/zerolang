import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  APP_PAYLOAD_MAX_CORE_BYTES,
  APP_V1_MMAP_SLOT,
  APP_V1_PROFILE_ID,
  GPU_V1_PROFILE_ID,
  HOST_ERRNO,
  HOST_OPEN_FLAGS,
  HOST_SEEK_WHENCE,
  packAppPayloadV1,
  patchPinnedElfAppImage,
  patchPinnedMachOAppImage,
  patchPinnedPeAppImage,
  replayHeadlessAppV2,
  resolveHostSlotsWithProfiles,
  runHeadlessAppV2,
  slotOffset,
  validateAppAssetRelativePath,
  verifyAppPayloadV1,
  verifyCore,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

// ---- Small hand-encoded x86-64 & AArch64 instruction helpers (test fixtures only) ----

function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function x64LeaRip(regCode: number, fromOff: number, targetOff: number): number[] {
  // 48 8d <modrm: 00 reg 101> <disp32> (7 bytes; next IP = fromOff + 7)
  const disp = (targetOff - (fromOff + 7)) | 0;
  const rex = 0x48 | ((regCode >>> 3) << 2);
  const modrm = ((regCode & 7) << 3) | 5;
  return [rex, 0x8d, modrm, disp & 0xff, (disp >>> 8) & 0xff, (disp >>> 16) & 0xff, (disp >>> 24) & 0xff];
}

function x64MovImm32(regCode: number, imm: number): number[] {
  const out: number[] = [];
  if (regCode >= 8) out.push(0x41);
  out.push(0xb8 + (regCode & 7), imm & 0xff, (imm >>> 8) & 0xff, (imm >>> 16) & 0xff, (imm >>> 24) & 0xff);
  return out;
}

function x64MovImm64SignExt(regCode: number, imm32: number): number[] {
  // 48/49 c7 c0+r imm32 (mov r64, sign-extended imm32)
  const rex = regCode >= 8 ? 0x49 : 0x48;
  return [rex, 0xc7, 0xc0 + (regCode & 7), imm32 & 0xff, (imm32 >>> 8) & 0xff, (imm32 >>> 16) & 0xff, (imm32 >>> 24) & 0xff];
}

function x64MovReg64(dst: number, src: number): number[] {
  const rex = 0x48 | ((src >>> 3) << 2) | (dst >>> 3);
  const modrm = 0xc0 | ((src & 7) << 3) | (dst & 7);
  return [rex, 0x89, modrm];
}

function x64CmpRaxImm32(imm32: number): number[] {
  return [0x48, 0x3d, imm32 & 0xff, (imm32 >>> 8) & 0xff, (imm32 >>> 16) & 0xff, (imm32 >>> 24) & 0xff];
}

function x64JccRel32(cc: number, fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 6)) | 0;
  return [0x0f, cc, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

// x86-64 register numbers
const RAX = 0, RCX = 1, RDX = 2, RBX = 3, RSI = 6, RDI = 7, R12 = 12, R13 = 13, R14 = 14, R15 = 15;
const CC_NE = 0x85, CC_L = 0x8c, CC_S = 0x88;

function armBl(fromOff: number, targetOff: number): number[] {
  const w = (0x94000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armB(fromOff: number, targetOff: number): number[] {
  const w = (0x14000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armBcond(cond: number, fromOff: number, targetOff: number): number[] {
  const imm19 = (((targetOff - fromOff) >> 2) & 0x7ffff) >>> 0;
  const w = (0x54000000 | (imm19 << 5) | (cond & 0xf)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armAdrp(rd: number, pageDelta: number): number[] {
  const immlo = pageDelta & 3;
  const immhi = (pageDelta >>> 2) & 0x7ffff;
  const w = (0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armAddImm(rd: number, rn: number, imm12: number): number[] {
  const w = (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armSubImm(rd: number, rn: number, imm12: number): number[] {
  const w = (0xd1000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armMovZ(rd: number, imm16: number): number[] {
  const w = (0xd2800000 | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armMovN(rd: number, imm16: number): number[] {
  // mov rd, #(~imm16) -> e.g. armMovN(rd, k - 1) sets rd = -k
  const w = (0x92800000 | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armMovReg(rd: number, rm: number): number[] {
  const w = (0xaa0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armCmpImm(rn: number, imm12: number): number[] {
  const w = (0xf100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armCmnImm(rn: number, imm12: number): number[] {
  // adds xzr, rn, #imm12 -> flags for rn == -imm12
  const w = (0xb100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armLdr64(rt: number, rn: number, byteOff: number): number[] {
  const w = (0xf9400000 | ((byteOff >> 3) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armLdrb(rt: number, rn: number, byteOff: number): number[] {
  const w = (0x39400000 | ((byteOff & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armStrb(rt: number, rn: number, byteOff: number): number[] {
  const w = (0x39000000 | ((byteOff & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

const ARM_EQ = 0x0, ARM_NE = 0x1, ARM_LT = 0xb;

function packRodataStrings(strings: readonly string[]): { readonly bytes: number[]; readonly offsets: number[]; readonly lens: number[] } {
  const bytes: number[] = [];
  const offsets: number[] = [];
  const lens: number[] = [];
  const enc = new TextEncoder();
  for (let i = 0; i < strings.length; i++) {
    offsets.push(bytes.length);
    const b = enc.encode(strings[i]!);
    lens.push(b.length);
    for (let j = 0; j < b.length; j++) bytes.push(b[j]!);
    bytes.push(0); // NUL separator for readability (guest passes exact plen)
  }
  return { bytes, offsets, lens };
}

// ---- Test 1: Portable relative asset path confinement ----

test("validateAppAssetRelativePath enforces identical path confinement rules across platforms", () => {
  for (const good of ["hello.bin", "assets/level1.bin", "a/b/c/data-01_v2.dat", "unicode/caf\u00e9.bin"]) {
    const r = validateAppAssetRelativePath(good);
    assert.equal(r.ok, true, `expected valid path '${good}': ${r.ok ? "" : r.message}`);
  }

  const accCases = [
    "/etc/passwd",
    "/",
    "..",
    "../outside.txt",
    "assets/../outside.txt",
    "assets/sub/../../outside.txt",
    "assets\\hello.bin",
    "C:hello.bin",
    "assets/hello.bin:stream",
  ];
  for (const p of accCases) {
    const r = validateAppAssetRelativePath(p);
    assert.equal(r.ok, false, `must reject '${p}'`);
    if (!r.ok) assert.equal(r.errno, HOST_ERRNO.EACCES, `expected -EACCES for '${p}', got ${String(r.errno)}`);
  }

  const invalCases = [
    "",
    ".",
    "./hello.bin",
    "assets/./hello.bin",
    "assets/",
    "assets//hello.bin",
    "bad\x00name",
    "bad\nname",
    "bad\x7fname",
    "assets/trailing.",
    "assets/trailing ",
    "CON",
    "assets/nul.txt",
    "assets/COM1.bin",
    "assets/lpt9",
  ];
  for (const p of invalCases) {
    const r = validateAppAssetRelativePath(p);
    assert.equal(r.ok, false, `must reject '${p}'`);
    if (!r.ok) assert.equal(r.errno, HOST_ERRNO.EINVAL, `expected -EINVAL for '${p}', got ${String(r.errno)}`);
  }

  const tooLong = validateAppAssetRelativePath("a".repeat(241));
  assert.equal(tooLong.ok, false);
  if (!tooLong.ok) assert.equal(tooLong.errno, HOST_ERRNO.ENAMETOOLONG);

  // Invalid UTF-8 (overlong / truncated / lone surrogate)
  for (const badUtf8 of [new Uint8Array([0xff, 0xfe]), new Uint8Array([0xc0, 0xaf]), new Uint8Array([0xed, 0xa0, 0x80])]) {
    const r = validateAppAssetRelativePath(badUtf8);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.errno, HOST_ERRNO.EINVAL);
  }
});

// ---- Test 2: Static verifier (`verifyWriteSafety`) bounds & read-only enforcement for `host_mmap_ro` ----

test("verifyWriteSafety and packAppPayloadV1 enforce verifier-visible read-only buffer bounds on host_mmap_ro (x86-64 and AArch64)", () => {
  // Profile gating: slot 51 is refused in base v1, admitted in app-v1 WITHOUT gpu-v1, while 47..50 require gpu-v1 and 52 is always reserved!
  const noProf = resolveHostSlotsWithProfiles(["host_exit", "host_mmap_ro"]);
  assert.equal(noProf.ok, false);
  if (!noProf.ok) assert.equal(noProf.code, "host-slot-profile-required");

  const appProf = resolveHostSlotsWithProfiles(["host_exit", "host_open", "host_seek", "host_read", "host_close", "host_mem_free", "host_mmap_ro"], [APP_V1_PROFILE_ID]);
  assert.equal(appProf.ok, true);

  // Slot 52 is reserved even with app-v1 + gpu-v1
  const call52 = [0x00, 0x00, 0x80, 0xd2, ...armBl(4, slotOffset(52)), 0x00, 0x00, 0x80, 0xd2, ...armBl(12, slotOffset(0))];
  const r52 = verifyCore({
    isa: "aarch64",
    bytes: call52,
    allowedHostSlots: ["host_exit"],
    activeProfiles: [APP_V1_PROFILE_ID, GPU_V1_PROFILE_ID],
  });
  assert.equal(r52.ok, false);
  if (!r52.ok) assert.equal(r52.code, "core-reserved-host-slot");

  // Helper to build an x86-64 core exercising host_open -> host_mmap_ro(h, 0, mapLen, 0) -> action -> host_mem_free -> host_close -> host_exit.
  const pathBytes = Array.from(new TextEncoder().encode("assets/a.bin"));
  const buildX64MmapCore = (mode: "valid" | "store" | "read_into_mmap" | "overread_load" | "overread_write" | "unchecked_ptr" | "use_after_free"): number[] => {
    const code: number[] = [];
    const failPatches: number[] = [];
    const emitFailJump = (cc: number): void => {
      failPatches.push(code.length);
      code.push(...x64JccRel32(cc, code.length, 0));
    };

    // r12 = open("assets/a.bin", len, RDONLY, 0)
    code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES));
    code.push(...x64MovImm32(RSI, pathBytes.length));
    code.push(...x64MovImm32(RDX, HOST_OPEN_FLAGS.RDONLY));
    code.push(...x64MovImm32(RCX, 0));
    code.push(...x64Call(code.length, slotOffset(12)));
    code.push(...x64MovReg64(R12, RAX));
    code.push(0x48, 0x85, 0xc0); // test rax, rax
    emitFailJump(CC_S);

    // r13 = host_mmap_ro(r12, 0, 16, 0)
    code.push(...x64MovReg64(RDI, R12));
    code.push(...x64MovImm32(RSI, 0));
    code.push(...x64MovImm32(RDX, 16));
    code.push(...x64MovImm32(RCX, 0));
    code.push(...x64Call(code.length, slotOffset(APP_V1_MMAP_SLOT)));
    if (mode !== "unchecked_ptr") {
      code.push(0x48, 0x85, 0xc0); // test rax, rax
      emitFailJump(CC_S);
    }
    code.push(...x64MovReg64(R13, RAX));

    if (mode === "valid") {
      // Load last valid byte [r13 + 15] and pass (r13, 16) to host_write(1, r13, 16)
      code.push(0x41, 0x0f, 0xb6, 0x45, 0x0f); // movzx eax, byte ptr [r13 + 15]
      code.push(...x64MovImm32(RDI, 1));
      code.push(...x64MovReg64(RSI, R13));
      code.push(...x64MovImm32(RDX, 16));
      code.push(...x64Call(code.length, slotOffset(2)));
    } else if (mode === "store") {
      // Attempt direct store byte ptr [r13 + 0], 0x41 -> MUST FAIL CLOSED!
      code.push(0x41, 0xc6, 0x45, 0x00, 0x41);
    } else if (mode === "read_into_mmap") {
      // Attempt host_read(r12, r13, 4) into read-only mmap -> MUST FAIL CLOSED!
      code.push(...x64MovReg64(RDI, R12));
      code.push(...x64MovReg64(RSI, R13));
      code.push(...x64MovImm32(RDX, 4));
      code.push(...x64Call(code.length, slotOffset(1)));
    } else if (mode === "overread_load") {
      // Attempt direct load 1 byte past proved 16-byte mmap: [r13 + 16] -> MUST FAIL CLOSED!
      code.push(0x41, 0x0f, 0xb6, 0x45, 0x10);
    } else if (mode === "overread_write") {
      // Attempt host_write(1, r13, 17) past proved 16-byte mmap -> MUST FAIL CLOSED!
      code.push(...x64MovImm32(RDI, 1));
      code.push(...x64MovReg64(RSI, R13));
      code.push(...x64MovImm32(RDX, 17));
      code.push(...x64Call(code.length, slotOffset(2)));
    } else if (mode === "unchecked_ptr") {
      // Load from r13 WITHOUT checking >= 0 -> MUST FAIL CLOSED!
      code.push(0x41, 0x0f, 0xb6, 0x45, 0x00);
    }

    // host_mem_free(r13, 16)
    code.push(...x64MovReg64(RDI, R13));
    code.push(...x64MovImm32(RSI, 16));
    code.push(...x64Call(code.length, slotOffset(5)));

    if (mode === "use_after_free") {
      // Read [r13 + 0] AFTER host_mem_free -> MUST FAIL CLOSED!
      code.push(0x41, 0x0f, 0xb6, 0x45, 0x00);
    }

    // host_close(r12) + host_exit(0)
    code.push(...x64MovReg64(RDI, R12));
    code.push(...x64Call(code.length, slotOffset(3)));
    code.push(...x64MovImm32(RDI, 0));
    code.push(...x64Call(code.length, slotOffset(0)));

    const failTarget = code.length;
    code.push(...x64MovImm32(RDI, 1));
    code.push(...x64Call(code.length, slotOffset(0)));
    for (const p of failPatches) {
      const patched = x64JccRel32(code[p + 1]!, p, failTarget);
      for (let k = 0; k < patched.length; k++) code[p + k] = patched[k]!;
    }
    return code;
  };

  const slots = [0, 1, 2, 3, 5, 12, 25, APP_V1_MMAP_SLOT];

  const validX64 = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: buildX64MmapCore("valid"),
    rodataBytes: pathBytes,
    allowedSlotIndices: slots,
    strictReadSafety: true,
  });
  assert.equal(validX64.ok, true, validX64.ok ? "" : validX64.message);
  if (validX64.ok) {
    assert.equal(verifyAppPayloadV1(validX64.payload).ok, true);
  }

  for (const badMode of ["store", "read_into_mmap", "overread_load", "overread_write", "unchecked_ptr", "use_after_free"] as const) {
    const res = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: buildX64MmapCore(badMode),
      rodataBytes: pathBytes,
      allowedSlotIndices: slots,
      strictReadSafety: true,
    });
    assert.equal(res.ok, false, `x86_64 adversarial mode '${badMode}' MUST fail closed`);
  }

  // AArch64 positive + negative verifier checks for `host_mmap_ro`
  const buildArm64MmapCore = (mode: "valid" | "store" | "overread" | "use_after_free"): number[] => {
    const code: number[] = [];
    const failPatches: number[] = [];
    const emitFailBranch = (cond: number): void => {
      failPatches.push(code.length);
      code.push(...armBcond(cond, code.length, 0));
    };

    // x19 = host_open(rodata, pathBytes.length, RDONLY, 0)
    code.push(...armAdrp(0, APP_PAYLOAD_MAX_CORE_BYTES >>> 12)); // core + 0x1000000
    code.push(...armMovZ(1, pathBytes.length));
    code.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
    code.push(...armMovZ(3, 0));
    code.push(...armBl(code.length, slotOffset(12)));
    code.push(...armCmpImm(0, 0));
    emitFailBranch(ARM_LT);
    code.push(...armMovReg(19, 0));

    // x20 = host_mmap_ro(x19, 0, 16, 0)
    code.push(...armMovReg(0, 19));
    code.push(...armMovZ(1, 0));
    code.push(...armMovZ(2, 16));
    code.push(...armMovZ(3, 0));
    code.push(...armBl(code.length, slotOffset(APP_V1_MMAP_SLOT)));
    code.push(...armCmpImm(0, 0));
    emitFailBranch(ARM_LT);
    code.push(...armMovReg(20, 0));

    if (mode === "valid") {
      code.push(...armLdrb(1, 20, 15)); // valid last byte
      code.push(...armMovZ(0, 1));
      code.push(...armMovReg(1, 20));
      code.push(...armMovZ(2, 16));
      code.push(...armBl(code.length, slotOffset(2)));
    } else if (mode === "store") {
      code.push(...armMovZ(1, 0x41));
      code.push(...armStrb(1, 20, 0)); // illegal store to alloc_ro!
    } else if (mode === "overread") {
      code.push(...armLdrb(1, 20, 16)); // 1 byte past proved 16-byte span!
    }

    // host_mem_free(x20, 16)
    code.push(...armMovReg(0, 20));
    code.push(...armMovZ(1, 16));
    code.push(...armBl(code.length, slotOffset(5)));

    if (mode === "use_after_free") {
      code.push(...armLdrb(1, 20, 0));
    }

    // host_close(x19); host_exit(0)
    code.push(...armMovReg(0, 19));
    code.push(...armBl(code.length, slotOffset(3)));
    code.push(...armMovZ(0, 0));
    code.push(...armBl(code.length, slotOffset(0)));

    const failOff = code.length;
    code.push(...armMovZ(0, 1));
    code.push(...armBl(code.length, slotOffset(0)));
    for (const p of failPatches) {
      const w = armBcond(code[p]! & 0xf, p, failOff);
      for (let k = 0; k < 4; k++) code[p + k] = w[k]!;
    }
    return code;
  };

  const validArm = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: buildArm64MmapCore("valid"),
    rodataBytes: pathBytes,
    allowedSlotIndices: slots,
    strictReadSafety: true,
  });
  assert.equal(validArm.ok, true, validArm.ok ? "" : validArm.message);

  for (const badMode of ["store", "overread", "use_after_free"] as const) {
    const res = packAppPayloadV1({
      isa: "aarch64",
      coreBytes: buildArm64MmapCore(badMode),
      rodataBytes: pathBytes,
      allowedSlotIndices: slots,
      strictReadSafety: true,
    });
    assert.equal(res.ok, false, `aarch64 adversarial mode '${badMode}' MUST fail closed`);
  }
});

// ---- Builder for full end-to-end AArch64 guest core (used in BOTH Headless Replay v2 AND live macOS!) ----

function buildEndToEndArm64AssetCore(extraEscapePath?: string): {
  readonly coreBytes: number[];
  readonly rodataBytes: number[];
  readonly slotIndices: readonly number[];
  readonly slotNames: readonly string[];
} {
  // Rodata string table:
  // 0: "assets/hello.bin"   (16 B) — valid asset ("0123456789ABCDEF")
  // 1: "../outside.txt"     (14 B) — traversal escape -> -EACCES
  // 2: "/etc/passwd"        (11 B) — absolute path -> -EACCES
  // 3: "assets\\hello.bin"  (16 B) — backslash -> -EACCES
  // 4: "assets:stream"      (13 B) — colon/ADS -> -EACCES
  // 5: "assets/missing.bin" (18 B) — absent -> -ENOENT
  // 6: "assets"             (6 B)  — directory -> -EISDIR
  // 7: "assets/hello.bin/x" (18 B) — file as dir -> -ENOTDIR
  // 8: "assets/."           (8 B)  — dot segment -> -EINVAL
  // 9: extraEscapePath      (optional symlink escape -> -EACCES)
  const strings = [
    "assets/hello.bin",
    "../outside.txt",
    "/etc/passwd",
    "assets\\hello.bin",
    "assets:stream",
    "assets/missing.bin",
    "assets",
    "assets/hello.bin/x",
    "assets/.",
    extraEscapePath ?? "../outside.txt",
  ];
  const ro = packRodataStrings(strings);
  const code: number[] = [];
  const failFixups: { readonly pos: number; readonly codeNum: number }[] = [];

  const failIf = (cond: number, codeNum: number): void => {
    failFixups.push({ pos: code.length, codeNum });
    code.push(...armBcond(cond, code.length, 0));
  };

  const loadRoPtr = (rd: number, idx: number): void => {
    code.push(...armAdrp(rd, APP_PAYLOAD_MAX_CORE_BYTES >>> 12)); // core + 0x1000000
    if (ro.offsets[idx]! > 0) code.push(...armAddImm(rd, rd, ro.offsets[idx]!));
  };

  // Save scratch_ptr in x28 (from HostContext + 40)
  code.push(...armLdr64(28, 0, 40));

  // 1. Open "assets/hello.bin" RDONLY -> x19
  loadRoPtr(0, 0);
  code.push(...armMovZ(1, ro.lens[0]!));
  code.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(12)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 10);
  code.push(...armMovReg(19, 0));

  // 2. host_seek(x19, 0, SEEK_END) -> must == 16
  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 0));
  code.push(...armMovZ(2, HOST_SEEK_WHENCE.END));
  code.push(...armBl(code.length, slotOffset(25)));
  code.push(...armCmpImm(0, 16));
  failIf(ARM_NE, 11);

  // 3. host_seek(x19, 4, SEEK_SET) -> must == 4, then host_read(x19, scratch, 4) -> "4567" -> write stdout
  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 4));
  code.push(...armMovZ(2, HOST_SEEK_WHENCE.SET));
  code.push(...armBl(code.length, slotOffset(25)));
  code.push(...armCmpImm(0, 4));
  failIf(ARM_NE, 12);

  code.push(...armMovReg(0, 19));
  code.push(...armMovReg(1, 28));
  code.push(...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(1)));
  code.push(...armCmpImm(0, 4));
  failIf(ARM_NE, 13);

  code.push(...armMovZ(0, 1));
  code.push(...armMovReg(1, 28));
  code.push(...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(2)));

  // 4. Relative negative seek: host_seek(x19, -2, SEEK_CUR) -> must == 6, host_read 2 B -> "67"
  code.push(...armMovReg(0, 19));
  code.push(...armMovN(1, 1)); // -2
  code.push(...armMovZ(2, HOST_SEEK_WHENCE.CUR));
  code.push(...armBl(code.length, slotOffset(25)));
  code.push(...armCmpImm(0, 6));
  failIf(ARM_NE, 14);

  code.push(...armMovReg(0, 19));
  code.push(...armMovReg(1, 28));
  code.push(...armMovZ(2, 2));
  code.push(...armBl(code.length, slotOffset(1)));
  code.push(...armCmpImm(0, 2));
  failIf(ARM_NE, 15);

  code.push(...armMovZ(0, 1));
  code.push(...armMovReg(1, 28));
  code.push(...armMovZ(2, 2));
  code.push(...armBl(code.length, slotOffset(2)));

  // 5. host_mmap_ro(x19, 0, 16, 0) -> x20, and non-zero offset host_mmap_ro(x19, 5, 6, 0) -> x21
  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 0));
  code.push(...armMovZ(2, 16));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 16);
  code.push(...armMovReg(20, 0));

  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 5));
  code.push(...armMovZ(2, 6));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 17);
  code.push(...armMovReg(21, 0));

  // 6. Negative: host_write on RO asset handle x19 -> must return -EBADF (-9)
  code.push(...armMovReg(0, 19));
  code.push(...armMovReg(1, 28));
  code.push(...armMovZ(2, 1));
  code.push(...armBl(code.length, slotOffset(2)));
  code.push(...armCmnImm(0, 9));
  failIf(ARM_NE, 18);

  // 7. Negative: host_mmap_ro past EOF (off=10, len=7 -> 17 > 16) -> -EINVAL (-22), flags=1 -> -EINVAL, len=0 -> -EINVAL
  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 10));
  code.push(...armMovZ(2, 7));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...armCmnImm(0, 22));
  failIf(ARM_NE, 19);

  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 0));
  code.push(...armMovZ(2, 4));
  code.push(...armMovZ(3, 1));
  code.push(...armBl(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...armCmnImm(0, 22));
  failIf(ARM_NE, 20);

  // 8. Close x19 FIRST -> active mmaps x20 and x21 MUST remain readable!
  code.push(...armMovReg(0, 19));
  code.push(...armBl(code.length, slotOffset(3)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_NE, 21);

  // Closed handle x19 refused by host_seek and host_mmap_ro with -EBADF (-9)
  code.push(...armMovReg(0, 19));
  code.push(...armMovZ(1, 0));
  code.push(...armMovZ(2, HOST_SEEK_WHENCE.SET));
  code.push(...armBl(code.length, slotOffset(25)));
  code.push(...armCmnImm(0, 9));
  failIf(ARM_NE, 22);

  // Direct load byte [x20 + 15] == 'F' (0x46) and write x20[0..16) + x21[0..6) to stdout!
  code.push(...armLdrb(2, 20, 15));
  code.push(...armCmpImm(2, 0x46));
  failIf(ARM_NE, 23);

  code.push(...armMovZ(0, 1));
  code.push(...armMovReg(1, 20));
  code.push(...armMovZ(2, 16));
  code.push(...armBl(code.length, slotOffset(2)));

  code.push(...armMovZ(0, 1));
  code.push(...armMovReg(1, 21));
  code.push(...armMovZ(2, 6));
  code.push(...armBl(code.length, slotOffset(2)));

  // 9. Exact-length host_mem_free(x20, 16) -> 0, host_mem_free(x21, 6) -> 0
  code.push(...armMovReg(0, 20));
  code.push(...armMovZ(1, 16));
  code.push(...armBl(code.length, slotOffset(5)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_NE, 25);

  code.push(...armMovReg(0, 21));
  code.push(...armMovZ(1, 6));
  code.push(...armBl(code.length, slotOffset(5)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_NE, 26);

  // Also test wrong-length host_mem_free(ptr, 8) -> -EINVAL (-22) on a fresh 16-byte mapping (no double-free!)
  loadRoPtr(0, 0);
  code.push(...armMovZ(1, ro.lens[0]!));
  code.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(12)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 27);
  code.push(...armMovReg(24, 0));

  code.push(...armMovReg(0, 24));
  code.push(...armMovZ(1, 0));
  code.push(...armMovZ(2, 16));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 28);
  code.push(...armMovReg(25, 0));

  code.push(...armMovReg(0, 25));
  code.push(...armMovZ(1, 8));
  code.push(...armBl(code.length, slotOffset(5)));
  code.push(...armCmnImm(0, 22));
  failIf(ARM_NE, 24);

  code.push(...armMovReg(0, 24));
  code.push(...armBl(code.length, slotOffset(3)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_NE, 29);

  // 10. Negative path confinement & flags checks:
  const negOpens: readonly { readonly strIdx: number; readonly flags: number; readonly expectNeg: number; readonly codeNum: number }[] = [
    { strIdx: 1, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 13, codeNum: 30 }, // ../outside.txt -> -EACCES
    { strIdx: 2, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 13, codeNum: 31 }, // /etc/passwd -> -EACCES
    { strIdx: 3, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 13, codeNum: 32 }, // backslash -> -EACCES
    { strIdx: 4, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 13, codeNum: 33 }, // colon -> -EACCES
    { strIdx: 5, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 2, codeNum: 34 },  // missing -> -ENOENT
    { strIdx: 6, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 21, codeNum: 35 }, // dir -> -EISDIR
    { strIdx: 7, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 20, codeNum: 36 }, // file/x -> -ENOTDIR
    { strIdx: 8, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 22, codeNum: 37 }, // dot -> -EINVAL
    { strIdx: 9, flags: HOST_OPEN_FLAGS.RDONLY, expectNeg: 13, codeNum: 46 }, // symlink escape -> -EACCES
    { strIdx: 0, flags: HOST_OPEN_FLAGS.WRONLY, expectNeg: 13, codeNum: 38 }, // WRONLY -> -EACCES
    { strIdx: 0, flags: HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.CREAT, expectNeg: 13, codeNum: 39 }, // CREAT -> -EACCES
    { strIdx: 0, flags: 0x8000, expectNeg: 22, codeNum: 40 },                 // unknown flags -> -EINVAL
  ];
  for (const tc of negOpens) {
    loadRoPtr(0, tc.strIdx);
    code.push(...armMovZ(1, ro.lens[tc.strIdx]!));
    code.push(...armMovZ(2, tc.flags));
    code.push(...armMovZ(3, 0));
    code.push(...armBl(code.length, slotOffset(12)));
    code.push(...armCmnImm(0, tc.expectNeg));
    failIf(ARM_NE, tc.codeNum);
  }

  // 11. Negative: host_seek on stdio (0) -> -EBADF (-9)
  code.push(...armMovZ(0, 0));
  code.push(...armMovZ(1, 0));
  code.push(...armMovZ(2, HOST_SEEK_WHENCE.SET));
  code.push(...armBl(code.length, slotOffset(25)));
  code.push(...armCmnImm(0, 9));
  failIf(ARM_NE, 41);

  // 12. Bounded handles: open 64 concurrent handles in loop -> all succeed; 65th returns -EMFILE (-24); close first -> open succeeds!
  // Store handles in scratch[0..255] as u32? Even simpler: keep count x22 = 0..64, save first handle in x23!
  code.push(...armMovZ(22, 0)); // i = 0
  const loopTop = code.length;
  loadRoPtr(0, 0);
  code.push(...armMovZ(1, ro.lens[0]!));
  code.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(12)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 42);
  // Save handle from i==0 in x23 (if i == 0, x23 = x0)
  code.push(...armCmpImm(22, 0));
  const skipSavePos = code.length;
  code.push(...armBcond(ARM_NE, code.length, 0));
  code.push(...armMovReg(23, 0));
  const afterSave = code.length;
  {
    const w = armBcond(ARM_NE, skipSavePos, afterSave);
    for (let k = 0; k < 4; k++) code[skipSavePos + k] = w[k]!;
  }
  code.push(...armAddImm(22, 22, 1));
  code.push(...armCmpImm(22, 64));
  code.push(...armBcond(ARM_LT, code.length, loopTop));

  // 65th open MUST return -EMFILE (-24)!
  loadRoPtr(0, 0);
  code.push(...armMovZ(1, ro.lens[0]!));
  code.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(12)));
  code.push(...armCmnImm(0, 24));
  failIf(ARM_NE, 43);

  // Close x23 -> 64th handle slot freed -> opening again succeeds!
  code.push(...armMovReg(0, 23));
  code.push(...armBl(code.length, slotOffset(3)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_NE, 44);

  loadRoPtr(0, 0);
  code.push(...armMovZ(1, ro.lens[0]!));
  code.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
  code.push(...armMovZ(3, 0));
  code.push(...armBl(code.length, slotOffset(12)));
  code.push(...armCmpImm(0, 0));
  failIf(ARM_LT, 45);

  // Exit 0!
  code.push(...armMovZ(0, 0));
  code.push(...armBl(code.length, slotOffset(0)));

  // Emit per-code fail stubs
  for (const fx of failFixups) {
    const stubOff = code.length;
    const cond = code[fx.pos]! & 0xf;
    const patched = armBcond(cond, fx.pos, stubOff);
    for (let k = 0; k < 4; k++) code[fx.pos + k] = patched[k]!;
    code.push(...armMovZ(0, fx.codeNum));
    code.push(...armBl(code.length, slotOffset(0)));
  }

  return {
    coreBytes: code,
    rodataBytes: ro.bytes,
    slotIndices: [0, 1, 2, 3, 5, 12, 25, APP_V1_MMAP_SLOT],
    slotNames: ["host_exit", "host_read", "host_write", "host_close", "host_mem_free", "host_open", "host_seek", "host_mmap_ro"],
  };
}

// ---- Test 3: Headless Replay v2 (`src/xplat/headless-app.ts`) positive, negative, and deterministic replay ----

test("Headless Replay v2 supports bundle-confined host_open, host_seek, host_read, host_close, host_mmap_ro, bounded handles, and fail-closed replay", () => {
  const prog = buildEndToEndArm64AssetCore();
  const assetContent = new TextEncoder().encode("0123456789ABCDEF");
  const assetFiles = { "assets/hello.bin": assetContent };

  const run = runHeadlessAppV2({
    coreBytes: prog.coreBytes,
    rodataBytes: prog.rodataBytes,
    allowedHostSlots: prog.slotNames,
    assetFiles,
  });
  assert.equal(run.ok, true, run.ok ? "" : run.message);
  if (!run.ok) return;
  assert.equal(run.outcome, "exited", `unexpected outcome=${run.outcome} detail=${run.detail}`);
  assert.equal(run.exitCode, 0, `expected exit 0, got ${String(run.exitCode)}`);
  // Expected stdout: "4567" (seek 4 read 4) + "67" (seek -2 CUR read 2) + "0123456789ABCDEF" (mmap off=0 len=16) + "56789A" (mmap off=5 len=6)
  assert.equal(new TextDecoder().decode(run.stdout), "4567670123456789ABCDEF56789A");

  // Strict deterministic replay succeeds with matching assetFiles!
  const repOk = replayHeadlessAppV2(
    {
      coreBytes: prog.coreBytes,
      rodataBytes: prog.rodataBytes,
      allowedHostSlots: prog.slotNames,
      assetFiles,
    },
    run.transcript,
  );
  assert.equal(repOk.ok, true);
  if (repOk.ok) {
    assert.equal(repOk.outcome, "exited", repOk.detail);
    assert.equal(repOk.exitCode, 0);
    assert.equal(repOk.transcript.transcript_sha256, run.transcript.transcript_sha256);
  }

  // Tampering 1 byte of the asset during replay MUST fail closed with `replay-mismatch`!
  const tampered = assetContent.slice();
  tampered[0]! ^= 0x01;
  const repBad = replayHeadlessAppV2(
    {
      coreBytes: prog.coreBytes,
      rodataBytes: prog.rodataBytes,
      allowedHostSlots: prog.slotNames,
      assetFiles: { "assets/hello.bin": tampered },
    },
    run.transcript,
  );
  assert.equal(repBad.ok, true);
  if (repBad.ok) {
    assert.equal(repBad.outcome, "replay-mismatch");
  }

  // Hardware-level PERM_R write fault in headless emulator (using allowUnverified to test runtime hardware protection!)
  const ro = packRodataStrings(["assets/hello.bin"]);
  const writeFaultCore: number[] = [];
  writeFaultCore.push(...armAdrp(0, APP_PAYLOAD_MAX_CORE_BYTES >>> 12));
  writeFaultCore.push(...armMovZ(1, ro.lens[0]!));
  writeFaultCore.push(...armMovZ(2, HOST_OPEN_FLAGS.RDONLY));
  writeFaultCore.push(...armMovZ(3, 0));
  writeFaultCore.push(...armBl(writeFaultCore.length, slotOffset(12)));
  writeFaultCore.push(...armMovZ(1, 0));
  writeFaultCore.push(...armMovZ(2, 16));
  writeFaultCore.push(...armMovZ(3, 0));
  writeFaultCore.push(...armBl(writeFaultCore.length, slotOffset(APP_V1_MMAP_SLOT)));
  writeFaultCore.push(...armMovZ(1, 0x41));
  writeFaultCore.push(...armStrb(1, 0, 0)); // write to PERM_R page -> SIGSEGV!
  writeFaultCore.push(...armMovZ(0, 0));
  writeFaultCore.push(...armBl(writeFaultCore.length, slotOffset(0)));

  const faultRun = runHeadlessAppV2({
    coreBytes: writeFaultCore,
    rodataBytes: ro.bytes,
    allowedHostSlots: ["host_exit", "host_open", "host_mmap_ro"],
    assetFiles,
    allowUnverified: true,
  });
  assert.equal(faultRun.ok, true);
  if (faultRun.ok) {
    assert.equal(faultRun.outcome, "fault", `expected fault writing PERM_R mmap, got ${faultRun.outcome}`);
  }
});

// ---- Builder for full end-to-end x86-64 guest core (shared across BOTH live Linux AND live Windows!) ----

function buildEndToEndX64AssetCore(extraEscapePath?: string): {
  readonly coreBytes: number[];
  readonly rodataBytes: number[];
  readonly slotIndices: readonly number[];
} {
  const strings = [
    "assets/hello.bin",            // 0: valid 16-byte asset ("0123456789ABCDEF")
    "../outside.txt",              // 1: traversal escape -> -EACCES
    "/etc/passwd",                 // 2: absolute path -> -EACCES
    "assets\\hello.bin",           // 3: backslash -> -EACCES
    "assets:stream",               // 4: colon/ADS -> -EACCES
    "assets/missing.bin",          // 5: missing -> -ENOENT
    "assets/sub",                  // 6: directory -> -EISDIR
    "assets/hello.bin/x",          // 7: file as dir -> -ENOTDIR
    "assets/.",                    // 8: dot segment -> -EINVAL
    extraEscapePath ?? "../outside.txt", // 9: platform-specific symlink/junction escape -> -EACCES
  ];
  const ro = packRodataStrings(strings);
  const code: number[] = [];
  const failFixups: { readonly pos: number; readonly cc: number; readonly codeNum: number }[] = [];

  const failIf = (cc: number, codeNum: number): void => {
    failFixups.push({ pos: code.length, cc, codeNum });
    code.push(...x64JccRel32(cc, code.length, 0));
  };

  // Save scratch_ptr in r15 (HostContext + 40: mov r15, [rdi + 40] -> 4c 8b 7f 28)
  code.push(0x4c, 0x8b, 0x7f, 0x28);

  // 1. Open "assets/hello.bin" RDONLY -> r12
  code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES + ro.offsets[0]!));
  code.push(...x64MovImm32(RSI, ro.lens[0]!));
  code.push(...x64MovImm32(RDX, HOST_OPEN_FLAGS.RDONLY));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(12)));
  code.push(0x48, 0x85, 0xc0); // test rax, rax
  failIf(CC_S, 10);
  code.push(...x64MovReg64(R12, RAX));

  // 2. host_seek(r12, 0, SEEK_END) -> 16
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 0));
  code.push(...x64MovImm32(RDX, HOST_SEEK_WHENCE.END));
  code.push(...x64Call(code.length, slotOffset(25)));
  code.push(...x64CmpRaxImm32(16));
  failIf(CC_NE, 11);

  // 3. host_seek(r12, 4, SEEK_SET) -> 4; host_read(r12, r15, 4) -> "4567"; write stdout
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 4));
  code.push(...x64MovImm32(RDX, HOST_SEEK_WHENCE.SET));
  code.push(...x64Call(code.length, slotOffset(25)));
  code.push(...x64CmpRaxImm32(4));
  failIf(CC_NE, 12);

  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovReg64(RSI, R15));
  code.push(...x64MovImm32(RDX, 4));
  code.push(...x64Call(code.length, slotOffset(1)));
  code.push(...x64CmpRaxImm32(4));
  failIf(CC_NE, 13);

  code.push(...x64MovImm32(RDI, 1));
  code.push(...x64MovReg64(RSI, R15));
  code.push(...x64MovImm32(RDX, 4));
  code.push(...x64Call(code.length, slotOffset(2)));

  // 4. Relative negative seek: host_seek(r12, -2, SEEK_CUR) -> 6; host_read(r12, r15, 2) -> "67"; write stdout
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm64SignExt(RSI, -2));
  code.push(...x64MovImm32(RDX, HOST_SEEK_WHENCE.CUR));
  code.push(...x64Call(code.length, slotOffset(25)));
  code.push(...x64CmpRaxImm32(6));
  failIf(CC_NE, 14);

  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovReg64(RSI, R15));
  code.push(...x64MovImm32(RDX, 2));
  code.push(...x64Call(code.length, slotOffset(1)));
  code.push(...x64CmpRaxImm32(2));
  failIf(CC_NE, 15);

  code.push(...x64MovImm32(RDI, 1));
  code.push(...x64MovReg64(RSI, R15));
  code.push(...x64MovImm32(RDX, 2));
  code.push(...x64Call(code.length, slotOffset(2)));

  // 5. host_mmap_ro(r12, 0, 16, 0) -> r13, and non-zero offset host_mmap_ro(r12, 5, 6, 0) -> r14
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 0));
  code.push(...x64MovImm32(RDX, 16));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(0x48, 0x85, 0xc0);
  failIf(CC_S, 16);
  code.push(...x64MovReg64(R13, RAX));

  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 5));
  code.push(...x64MovImm32(RDX, 6));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(0x48, 0x85, 0xc0);
  failIf(CC_S, 17);
  code.push(...x64MovReg64(R14, RAX));

  // 6. Negative: host_write on RO asset handle r12 -> -EBADF (-9)
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovReg64(RSI, R15));
  code.push(...x64MovImm32(RDX, 1));
  code.push(...x64Call(code.length, slotOffset(2)));
  code.push(...x64CmpRaxImm32(-9));
  failIf(CC_NE, 18);

  // 7. Negative: host_mmap_ro past EOF -> -EINVAL (-22), flags != 0 -> -EINVAL (-22)
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 10));
  code.push(...x64MovImm32(RDX, 7));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...x64CmpRaxImm32(-22));
  failIf(CC_NE, 19);

  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 0));
  code.push(...x64MovImm32(RDX, 4));
  code.push(...x64MovImm32(RCX, 1));
  code.push(...x64Call(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(...x64CmpRaxImm32(-22));
  failIf(CC_NE, 20);

  // 8. Close r12 FIRST -> active mmaps r13 and r14 MUST remain readable!
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64Call(code.length, slotOffset(3)));
  code.push(...x64CmpRaxImm32(0));
  failIf(CC_NE, 21);

  // Closed handle refused by host_seek -> -EBADF (-9)
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 0));
  code.push(...x64MovImm32(RDX, HOST_SEEK_WHENCE.SET));
  code.push(...x64Call(code.length, slotOffset(25)));
  code.push(...x64CmpRaxImm32(-9));
  failIf(CC_NE, 22);

  // Direct load byte [r13 + 15] == 'F' (0x46), write r13[0..16) and r14[0..6) to stdout!
  code.push(0x41, 0x0f, 0xb6, 0x45, 0x0f); // movzx eax, byte ptr [r13 + 15]
  code.push(...x64CmpRaxImm32(0x46));
  failIf(CC_NE, 23);

  code.push(...x64MovImm32(RDI, 1));
  code.push(...x64MovReg64(RSI, R13));
  code.push(...x64MovImm32(RDX, 16));
  code.push(...x64Call(code.length, slotOffset(2)));

  code.push(...x64MovImm32(RDI, 1));
  code.push(...x64MovReg64(RSI, R14));
  code.push(...x64MovImm32(RDX, 6));
  code.push(...x64Call(code.length, slotOffset(2)));

  // 9. Exact-length host_mem_free(r13, 16) -> 0, host_mem_free(r14, 6) -> 0
  code.push(...x64MovReg64(RDI, R13));
  code.push(...x64MovImm32(RSI, 16));
  code.push(...x64Call(code.length, slotOffset(5)));
  code.push(...x64CmpRaxImm32(0));
  failIf(CC_NE, 25);

  code.push(...x64MovReg64(RDI, R14));
  code.push(...x64MovImm32(RSI, 6));
  code.push(...x64Call(code.length, slotOffset(5)));
  code.push(...x64CmpRaxImm32(0));
  failIf(CC_NE, 26);

  // Also test wrong-length host_mem_free(ptr, 8) -> -EINVAL (-22) on a fresh 16-byte mapping (no double-free!)
  code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES + ro.offsets[0]!));
  code.push(...x64MovImm32(RSI, ro.lens[0]!));
  code.push(...x64MovImm32(RDX, HOST_OPEN_FLAGS.RDONLY));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(12)));
  code.push(0x48, 0x85, 0xc0);
  failIf(CC_S, 27);
  code.push(...x64MovReg64(R12, RAX));

  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64MovImm32(RSI, 0));
  code.push(...x64MovImm32(RDX, 16));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(APP_V1_MMAP_SLOT)));
  code.push(0x48, 0x85, 0xc0);
  failIf(CC_S, 28);
  code.push(...x64MovReg64(R13, RAX));

  code.push(...x64MovReg64(RDI, R13));
  code.push(...x64MovImm32(RSI, 8));
  code.push(...x64Call(code.length, slotOffset(5)));
  code.push(...x64CmpRaxImm32(-22));
  failIf(CC_NE, 24);

  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64Call(code.length, slotOffset(3)));
  code.push(...x64CmpRaxImm32(0));
  failIf(CC_NE, 29);

  // 10. Negative path confinement & flags checks (including symlink/junction at index 9!)
  const negOpens: readonly { readonly strIdx: number; readonly flags: number; readonly expect: number; readonly codeNum: number }[] = [
    { strIdx: 1, flags: HOST_OPEN_FLAGS.RDONLY, expect: -13, codeNum: 30 },
    { strIdx: 2, flags: HOST_OPEN_FLAGS.RDONLY, expect: -13, codeNum: 31 },
    { strIdx: 3, flags: HOST_OPEN_FLAGS.RDONLY, expect: -13, codeNum: 32 },
    { strIdx: 4, flags: HOST_OPEN_FLAGS.RDONLY, expect: -13, codeNum: 33 },
    { strIdx: 5, flags: HOST_OPEN_FLAGS.RDONLY, expect: -2, codeNum: 34 },
    { strIdx: 6, flags: HOST_OPEN_FLAGS.RDONLY, expect: -21, codeNum: 35 },
    { strIdx: 7, flags: HOST_OPEN_FLAGS.RDONLY, expect: -20, codeNum: 36 },
    { strIdx: 8, flags: HOST_OPEN_FLAGS.RDONLY, expect: -22, codeNum: 37 },
    { strIdx: 9, flags: HOST_OPEN_FLAGS.RDONLY, expect: -13, codeNum: 38 },
    { strIdx: 0, flags: HOST_OPEN_FLAGS.WRONLY, expect: -13, codeNum: 39 },
    { strIdx: 0, flags: HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.CREAT, expect: -13, codeNum: 40 },
    { strIdx: 0, flags: 0x8000, expect: -22, codeNum: 41 },
  ];
  for (const tc of negOpens) {
    code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES + ro.offsets[tc.strIdx]!));
    code.push(...x64MovImm32(RSI, ro.lens[tc.strIdx]!));
    code.push(...x64MovImm32(RDX, tc.flags));
    code.push(...x64MovImm32(RCX, 0));
    code.push(...x64Call(code.length, slotOffset(12)));
    code.push(...x64CmpRaxImm32(tc.expect));
    failIf(CC_NE, tc.codeNum);
  }

  // 11. Negative: host_seek on stdio (0) -> -EBADF (-9)
  code.push(...x64MovImm32(RDI, 0));
  code.push(...x64MovImm32(RSI, 0));
  code.push(...x64MovImm32(RDX, HOST_SEEK_WHENCE.SET));
  code.push(...x64Call(code.length, slotOffset(25)));
  code.push(...x64CmpRaxImm32(-9));
  failIf(CC_NE, 42);

  // 12. Bounded handles: open 64 concurrent handles in loop (rbx = 0..64), save first in r12; 65th -> -EMFILE (-24)!
  code.push(...x64MovImm32(RBX, 0));
  const loopTop = code.length;
  code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES + ro.offsets[0]!));
  code.push(...x64MovImm32(RSI, ro.lens[0]!));
  code.push(...x64MovImm32(RDX, HOST_OPEN_FLAGS.RDONLY));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(12)));
  code.push(0x48, 0x85, 0xc0);
  failIf(CC_S, 43);
  // if (rbx == 0) r12 = rax
  code.push(0x48, 0x85, 0xdb); // test rbx, rbx
  const skipSavePos = code.length;
  code.push(...x64JccRel32(CC_NE, code.length, 0));
  code.push(...x64MovReg64(R12, RAX));
  const afterSave = code.length;
  {
    const p = x64JccRel32(CC_NE, skipSavePos, afterSave);
    for (let k = 0; k < p.length; k++) code[skipSavePos + k] = p[k]!;
  }
  code.push(0x48, 0x83, 0xc3, 0x01); // add rbx, 1
  code.push(0x48, 0x83, 0xfb, 64);   // cmp rbx, 64
  code.push(...x64JccRel32(CC_L, code.length, loopTop));

  // 65th open -> -EMFILE (-24)
  code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES + ro.offsets[0]!));
  code.push(...x64MovImm32(RSI, ro.lens[0]!));
  code.push(...x64MovImm32(RDX, HOST_OPEN_FLAGS.RDONLY));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(12)));
  code.push(...x64CmpRaxImm32(-24));
  failIf(CC_NE, 44);

  // Close r12 -> open again succeeds!
  code.push(...x64MovReg64(RDI, R12));
  code.push(...x64Call(code.length, slotOffset(3)));
  code.push(...x64CmpRaxImm32(0));
  failIf(CC_NE, 45);

  code.push(...x64LeaRip(RDI, code.length, APP_PAYLOAD_MAX_CORE_BYTES + ro.offsets[0]!));
  code.push(...x64MovImm32(RSI, ro.lens[0]!));
  code.push(...x64MovImm32(RDX, HOST_OPEN_FLAGS.RDONLY));
  code.push(...x64MovImm32(RCX, 0));
  code.push(...x64Call(code.length, slotOffset(12)));
  code.push(0x48, 0x85, 0xc0);
  failIf(CC_S, 46);

  // Exit 0!
  code.push(...x64MovImm32(RDI, 0));
  code.push(...x64Call(code.length, slotOffset(0)));

  for (const fx of failFixups) {
    const stubOff = code.length;
    const p = x64JccRel32(fx.cc, fx.pos, stubOff);
    for (let k = 0; k < p.length; k++) code[fx.pos + k] = p[k]!;
    code.push(...x64MovImm32(RDI, fx.codeNum));
    code.push(...x64Call(code.length, slotOffset(0)));
  }

  return {
    coreBytes: code,
    rodataBytes: ro.bytes,
    slotIndices: [0, 1, 2, 3, 5, 12, 25, APP_V1_MMAP_SLOT],
  };
}

// ---- Test 4: Live Linux native template (`native/app-template-linux.c`) ----

test("native/app-template-linux.c live executes bundle-confined asset open/seek/read/close/host_mmap_ro and blocks symlink & traversal escapes", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip(`Linux live test runs on linux/x64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-linux-assets-"));
  try {
    const tplPath = join(tmp, "app-template-linux");
    const cc = spawnSync(
      "clang",
      ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", tplPath, join(ROOT, "native/app-template-linux.c")],
      { encoding: "utf8" },
    );
    assert.equal(cc.status, 0, `clang failed:\n${cc.stderr}`);

    // Create bundle layout: tmp/outside.txt (outside), tmp/bundle/<app> + assets/hello.bin + symlinks
    writeFileSync(join(tmp, "outside.txt"), "TOP_SECRET_OUTSIDE");
    const bundleDir = join(tmp, "bundle");
    mkdirSync(join(bundleDir, "assets", "sub"), { recursive: true });
    writeFileSync(join(bundleDir, "assets", "hello.bin"), "0123456789ABCDEF");
    symlinkSync(join(tmp, "outside.txt"), join(bundleDir, "assets", "escape_link"));

    const prog = buildEndToEndX64AssetCore("assets/escape_link");
    const packed = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: prog.coreBytes,
      rodataBytes: prog.rodataBytes,
      allowedSlotIndices: prog.slotIndices,
      strictReadSafety: true,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const patched = patchPinnedElfAppImage(new Uint8Array(readFileSync(tplPath)), packed.payload, {
      strictReadSafety: true,
    });
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    const appBin = join(bundleDir, "my-app");
    writeFileSync(appBin, patched.image, { mode: 0o755 });
    chmodSync(appBin, 0o755);

    // Run from a DIFFERENT working directory (tmp, NOT bundleDir) to prove resolution is relative to the app bundle, not cwd!
    const run = spawnSync(appBin, [], { cwd: tmp, encoding: "utf8", timeout: 10_000 });
    assert.equal(run.status, 0, `Linux app failed with exit=${String(run.status)} stderr=${run.stderr}`);
    assert.equal(run.stdout, "4567670123456789ABCDEF56789A");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---- Test 5: Live macOS native template (`native/app-template-macos.m`) ----

test("native/app-template-macos.m live executes bundle-confined asset open/seek/read/close/host_mmap_ro (standalone and .app/Contents/Resources)", (t) => {
  if (process.platform !== "darwin" || process.arch !== "arm64") {
    t.skip(`macOS live test runs on darwin/arm64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-macos-assets-"));
  try {
    const emptyPin = join(tmp, "pin.bin");
    const emptyPay = join(tmp, "pay.bin");
    writeFileSync(emptyPin, Buffer.alloc(32, 0xff));
    writeFileSync(emptyPay, Buffer.alloc(72 + 16 * 1024 * 1024 + 64 * 1024 * 1024, 0));
    const tplPath = join(tmp, "app-template-macos");
    const cc = spawnSync(
      "clang",
      [
        "-O2",
        "-fobjc-arc",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-parameter",
        "-framework", "Cocoa",
        "-framework", "Metal",
        "-framework", "QuartzCore",
        "-framework", "AudioToolbox",
        `-Wl,-sectcreate,__ZEROLANG,__pin,${emptyPin}`,
        `-Wl,-sectcreate,__ZEROLANG,__payload,${emptyPay}`,
        "-o", tplPath,
        join(ROOT, "native/app-template-macos.m"),
      ],
      { encoding: "utf8" },
    );
    assert.equal(cc.status, 0, `macOS clang failed:\n${cc.stderr}`);

    const prog = buildEndToEndArm64AssetCore("assets/escape_link");
    const packed = packAppPayloadV1({
      isa: "aarch64",
      coreBytes: prog.coreBytes,
      rodataBytes: prog.rodataBytes,
      allowedSlotIndices: prog.slotIndices,
      strictReadSafety: true,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const patched = patchPinnedMachOAppImage(new Uint8Array(readFileSync(tplPath)), packed.payload, {
      strictReadSafety: true,
    });
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    writeFileSync(join(tmp, "outside.txt"), "TOP_SECRET_OUTSIDE");

    // Case A: Standalone binary layout (`bundleDir/my-app` + `bundleDir/assets/hello.bin`)
    const standaloneDir = join(tmp, "standalone");
    mkdirSync(join(standaloneDir, "assets"), { recursive: true });
    writeFileSync(join(standaloneDir, "assets", "hello.bin"), "0123456789ABCDEF");
    symlinkSync(join(tmp, "outside.txt"), join(standaloneDir, "assets", "escape_link"));
    const standaloneBin = join(standaloneDir, "my-app");
    writeFileSync(standaloneBin, patched.image, { mode: 0o755 });
    chmodSync(standaloneBin, 0o755);

    const runA = spawnSync(standaloneBin, [], { cwd: tmp, encoding: "utf8", timeout: 15_000 });
    assert.equal(runA.status, 0, `macOS standalone failed exit=${String(runA.status)} stderr=${runA.stderr}`);
    assert.equal(runA.stdout, "4567670123456789ABCDEF56789A");

    // Case B: `.app` bundle layout (`Demo.app/Contents/MacOS/Demo` + `Demo.app/Contents/Resources/assets/hello.bin`)
    const macosDir = join(tmp, "Demo.app", "Contents", "MacOS");
    const resDir = join(tmp, "Demo.app", "Contents", "Resources");
    mkdirSync(macosDir, { recursive: true });
    mkdirSync(join(resDir, "assets"), { recursive: true });
    writeFileSync(join(resDir, "assets", "hello.bin"), "0123456789ABCDEF");
    symlinkSync(join(tmp, "outside.txt"), join(resDir, "assets", "escape_link"));
    const appBin = join(macosDir, "Demo");
    writeFileSync(appBin, patched.image, { mode: 0o755 });
    chmodSync(appBin, 0o755);

    const runB = spawnSync(appBin, [], { cwd: tmp, encoding: "utf8", timeout: 15_000 });
    assert.equal(runB.status, 0, `macOS .app bundle failed exit=${String(runB.status)} stderr=${runB.stderr}`);
    assert.equal(runB.stdout, "4567670123456789ABCDEF56789A");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---- Test 6: Live Windows native template (`native/app-template-win32.c`) ----

test("native/app-template-win32.c live executes bundle-confined asset open/seek/read/close/host_mmap_ro and blocks traversal & junction escapes", (t) => {
  if (process.platform !== "win32" || process.arch !== "x64") {
    t.skip(`Windows live test runs on win32/x64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-win32-assets-"));
  try {
    const tplPath = join(tmp, "app-template-win32.exe");
    const cc = spawnSync(
      "gcc",
      [
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-o", tplPath,
        join(ROOT, "native/app-template-win32.c"),
        "-luser32",
        "-lgdi32",
        "-lkernel32",
      ],
      { encoding: "utf8" },
    );
    assert.equal(cc.status, 0, `Windows gcc failed:\n${cc.stderr}`);

    const outsideDir = join(tmp, "outside_dir");
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(tmp, "outside.txt"), "TOP_SECRET_OUTSIDE");
    writeFileSync(join(outsideDir, "secret.txt"), "TOP_SECRET_JUNCTION");

    const bundleDir = join(tmp, "bundle");
    mkdirSync(join(bundleDir, "assets", "sub"), { recursive: true });
    writeFileSync(join(bundleDir, "assets", "hello.bin"), "0123456789ABCDEF");

    // Create an unprivileged directory junction inside bundle pointing outside!
    const junctionPath = join(bundleDir, "assets", "junc");
    const mk = spawnSync("cmd", ["/c", "mklink", "/J", junctionPath, outsideDir], { encoding: "utf8" });
    const escapeTarget = mk.status === 0 ? "assets/junc/secret.txt" : "../outside.txt";

    const prog = buildEndToEndX64AssetCore(escapeTarget);
    const packed = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: prog.coreBytes,
      rodataBytes: prog.rodataBytes,
      allowedSlotIndices: prog.slotIndices,
      strictReadSafety: true,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const patched = patchPinnedPeAppImage(new Uint8Array(readFileSync(tplPath)), packed.payload, {
      strictReadSafety: true,
    });
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    const appBin = join(bundleDir, "my-app.exe");
    writeFileSync(appBin, patched.image);

    const run = spawnSync(appBin, [], { cwd: tmp, encoding: "utf8", timeout: 15_000 });
    assert.equal(run.status, 0, `Windows app failed exit=${String(run.status)} stderr=${run.stderr}`);
    assert.equal(run.stdout, "4567670123456789ABCDEF56789A");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
