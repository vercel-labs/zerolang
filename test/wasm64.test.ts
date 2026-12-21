/**
 * memory64 (`wasm64`) decode, profile policy, validation, interpreter, verifier, and templates.
 *
 * Each accepted case has a refused case: a disallowed limits flag, the wrong index type for a
 * profile, an i32 address on a memory64 memory, an out-of-range access, and a WASI signature
 * from the other ABI.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { runCli } from "./harness.ts";
import {
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_CORE_TARGET,
  WASM64_LEAF_PROFILE,
  WASM64_WASI_PROFILE,
  WASI_PREVIEW1_MEMORY64_ALLOWLIST,
  WASI_PREVIEW1_MODULE,
  crossCheckWasmModule,
  decodeWasmModule,
  findWasmTemplate,
  formatWasmImmediate,
  materializeWasmTemplate,
  validateWasmImportForProfile,
  validateWasmMemoryLimits,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import {
  callExport,
  decodeWasmModule as decodeInterp,
  i64Val,
  instantiateModule,
  validateWasmModule as validateInterp,
} from "../src/wasm/interp/index.ts";

const I32 = 0x7f;
const I64 = 0x7e;

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function uleb64(value: bigint): number[] {
  const out: number[] = [];
  let n = value;
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) b |= 0x80;
    out.push(b);
  } while (n !== 0n);
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function wasm(parts: readonly (readonly number[])[]): number[] {
  const bytes: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const part of parts) bytes.push(...part);
  return bytes;
}

function bytesOf(bytes: readonly number[]): Uint8Array {
  return Uint8Array.from(bytes);
}

function expectOk<T extends { ok: boolean }>(result: T): asserts result is Extract<T, { ok: true }> {
  if (result.ok === false) {
    const rec = result as { message?: string; detail?: string; error?: string };
    assert.fail(rec.message ?? rec.detail ?? rec.error ?? "expected success");
  }
}

type WasmRuntime = {
  validate(bytes: Uint8Array): boolean;
  instantiate(bytes: Uint8Array): Promise<{ instance: { exports: Record<string, (...args: never[]) => unknown> } }>;
  RuntimeError: new () => Error;
};

function webAssembly(): WasmRuntime {
  return (globalThis as unknown as { WebAssembly: WasmRuntime }).WebAssembly;
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, params.length, ...params, results.length, ...results];
}

function memory64(min: number, max: number | null): number[] {
  const flags = max === null ? 0x04 : 0x05;
  const pages = max === null ? [flags, ...uleb(min)] : [flags, ...uleb(min), ...uleb(max)];
  return section(5, [1, ...pages]);
}

function code(body: readonly number[]): number[] {
  return section(10, [1, ...uleb(body.length), ...body]);
}

function exported(name: string): number[] {
  const raw = Array.from(Buffer.from(name, "utf8"));
  return section(7, [1, raw.length, ...raw, 0x00, 0]);
}

function leaf(memory: readonly number[], type: readonly number[], body: readonly number[], data?: readonly number[]): number[] {
  const parts: (readonly number[])[] = [
    section(1, [1, ...type]),
    section(3, [1, 0]),
    memory,
    exported("f"),
    code(body),
  ];
  if (data !== undefined) parts.push(section(11, data));
  return wasm(parts);
}

test("wasm64 profiles require memory64 and wasm32 profiles refuse it", () => {
  assert.equal(WASM64_CORE_TARGET.arch, "wasm64");
  assert.equal(WASM64_CORE_TARGET.defaultAbi, "zerolang-wasm64-leaf-v1");
  assert.equal(WASM64_LEAF_PROFILE.memory.indexType, "i64");
  assert.equal(WASM64_LEAF_PROFILE.maxSlotBytes, 256);
  assert.equal(WASM64_WASI_PROFILE.memory.allowMemoryGrow, true);
  assert.equal(WASM64_BROWSER_PROFILE.memory.allowMemoryGrow, false);
  assert.equal(WASI_PREVIEW1_MEMORY64_ALLOWLIST.length, 18);

  const i64Limits = { min: 1, max: 1, indexType: "i64" as const };
  const i32Limits = { min: 1, max: 1, indexType: "i32" as const };
  const refused64 = validateWasmMemoryLimits(i64Limits, WASM32_LEAF_PROFILE);
  assert.equal(refused64.ok, false);
  if (refused64.ok === false) assert.equal(refused64.code, "memory64-disallowed");
  const refused32 = validateWasmMemoryLimits(i32Limits, WASM64_LEAF_PROFILE);
  assert.equal(refused32.ok, false);
  if (refused32.ok === false) assert.equal(refused32.code, "memory64-required");
  assert.equal(validateWasmMemoryLimits(i64Limits, WASM64_LEAF_PROFILE).ok, true);

  const fdWrite64 = validateWasmImportForProfile(
    { module: WASI_PREVIEW1_MODULE, name: "fd_write", desc: { kind: "func", typeIndex: 0 } },
    { params: ["i32", "i64", "i64", "i64"], results: ["i32"] },
    WASM64_WASI_PROFILE,
  );
  assert.equal(fdWrite64.ok, true);
  const fdWrite32 = validateWasmImportForProfile(
    { module: WASI_PREVIEW1_MODULE, name: "fd_write", desc: { kind: "func", typeIndex: 0 } },
    { params: ["i32", "i32", "i32", "i32"], results: ["i32"] },
    WASM64_WASI_PROFILE,
  );
  assert.equal(fdWrite32.ok, false);
  if (fdWrite32.ok === false) assert.equal(fdWrite32.code, "import-signature-mismatch");

  const wrongModule = validateWasmImportForProfile(
    { module: "wasi_unstable", name: "fd_write", desc: { kind: "func", typeIndex: 0 } },
    { params: ["i32", "i64", "i64", "i64"], results: ["i32"] },
    WASM64_WASI_PROFILE,
  );
  assert.equal(wrongModule.ok, false);
  if (wrongModule.ok === false) assert.match(wrongModule.message, /^wasm64-wasi permits imports only/);
});

test("the decoder accepts memory64 limits and u64 memarg offsets and refuses shared or huge limits", () => {
  const mod = leaf(memory64(1, 1), funcType([I64], [I32]), [0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0b]);
  const decoded = decodeWasmModule(mod);
  expectOk(decoded);
  assert.equal(decoded.module.memories[0]?.limits.indexType, "i64");
  assert.equal(decoded.module.memories[0]?.limits.min, 1);
  assert.equal(decoded.module.memories[0]?.limits.max, 1);
  const load = decoded.module.codes[0]?.insns.find((insn) => insn.opcode === 0x28);
  assert.notEqual(load, undefined);
  if (load !== undefined && load.imm.kind === "memarg") {
    assert.equal(load.imm.offset, 0);
    assert.equal(load.imm.offsetHi, 0);
    assert.equal(formatWasmImmediate(load.imm), "align=2 offset=0");
  }
  const cross = crossCheckWasmModule(mod, decoded.module, { simd: true });
  assert.equal(cross.ok, true, cross.ok ? "" : cross.message);

  const highOff = leaf(
    memory64(1, 1),
    funcType([], [I32]),
    [0x00, 0x42, 0x00, 0x28, 0x02, ...uleb64(1n << 32n), 0x0b],
  );
  const high = decodeWasmModule(highOff);
  expectOk(high);
  const highLoad = high.module.codes[0]?.insns.find((insn) => insn.opcode === 0x28);
  assert.notEqual(highLoad, undefined);
  if (highLoad !== undefined && highLoad.imm.kind === "memarg") {
    assert.equal(highLoad.imm.offset, 0);
    assert.equal(highLoad.imm.offsetHi, 1);
    assert.equal(formatWasmImmediate(highLoad.imm), "align=2 offset=1:0");
  }
  assert.equal(crossCheckWasmModule(highOff, high.module, { simd: true }).ok, true);

  const shared = wasm([section(5, [1, 0x03, 1, 1])]);
  const sharedDec = decodeWasmModule(shared);
  assert.equal(sharedDec.ok, false);
  if (sharedDec.ok === false) assert.equal(sharedDec.code, "wasm-invalid-limits");

  const shared64 = wasm([section(5, [1, 0x07, 1, 1])]);
  const shared64Dec = decodeWasmModule(shared64);
  assert.equal(shared64Dec.ok, false);
  if (shared64Dec.ok === false) assert.equal(shared64Dec.code, "wasm-invalid-limits");

  const flag6 = wasm([section(5, [1, 0x06, 1])]);
  const flag6Dec = decodeWasmModule(flag6);
  assert.equal(flag6Dec.ok, false);
  if (flag6Dec.ok === false) assert.equal(flag6Dec.code, "wasm-invalid-limits");

  const huge = wasm([section(5, [1, 0x04, ...uleb64(1n << 32n)])]);
  const hugeDec = decodeWasmModule(huge);
  assert.equal(hugeDec.ok, false);
  if (hugeDec.ok === false) assert.equal(hugeDec.code, "wasm-invalid-limits");

  const table64 = wasm([section(4, [1, 0x70, 0x04, 1])]);
  const tableDec = decodeWasmModule(table64);
  assert.equal(tableDec.ok, false);
  if (tableDec.ok === false) assert.equal(tableDec.code, "wasm-invalid-limits");
});

test("validation uses the memory index type for addresses, size, grow, and data offsets", () => {
  const i64Addr = leaf(memory64(1, 1), funcType([I64], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const ok64 = validateWasmModuleBytes(i64Addr, { profile: WASM64_LEAF_PROFILE });
  assert.equal(ok64.ok, true, ok64.message);

  const i32Addr = leaf(memory64(1, 1), funcType([I32], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const badAddr = validateWasmModuleBytes(i32Addr, { profile: WASM64_LEAF_PROFILE });
  assert.equal(badAddr.ok, false);
  assert.equal(badAddr.code, "wasm-type-mismatch");

  const wasm32Mem = leaf(section(5, [1, 0x01, 1, 1]), funcType([I64], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const wrongProfile = validateWasmModuleBytes(wasm32Mem, { profile: WASM64_LEAF_PROFILE });
  assert.equal(wrongProfile.ok, false);
  assert.equal(wrongProfile.code, "memory64-required");
  const wasm32Ok = validateWasmModuleBytes(
    leaf(section(5, [1, 0x01, 1, 1]), funcType([I32], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]),
    { profile: WASM32_LEAF_PROFILE },
  );
  assert.equal(wasm32Ok.ok, true, wasm32Ok.message);

  const badAlign = leaf(memory64(1, 1), funcType([I64], [I32]), [0x00, 0x20, 0x00, 0x28, 0x03, 0x00, 0x0b]);
  const alignRes = validateWasmModuleBytes(badAlign, { profile: WASM64_LEAF_PROFILE });
  assert.equal(alignRes.ok, false);
  assert.equal(alignRes.code, "wasm-alignment-exceeded");

  const i32Data = leaf(
    memory64(1, 1),
    funcType([], []),
    [0x00, 0x0b],
    [1, 0x00, 0x41, 0x00, 0x0b, 1, 0x2a],
  );
  const dataMismatch = validateWasmModuleBytes(i32Data, { profile: WASM64_LEAF_PROFILE });
  assert.equal(dataMismatch.ok, false);
  assert.equal(dataMismatch.code, "wasm-type-mismatch");

  const i64Data = leaf(
    memory64(1, 1),
    funcType([], []),
    [0x00, 0x0b],
    [1, 0x00, 0x42, 0x00, 0x0b, 1, 0x2a],
  );
  const dataOk = validateWasmModuleBytes(i64Data, { profile: WASM64_LEAF_PROFILE });
  assert.equal(dataOk.ok, true, dataOk.message);

  const wideOffset = [...uleb64(1n << 32n)];
  const i32Mem = section(5, [1, 0x01, 1, 1]);
  const wasm32Wide = leaf(i32Mem, funcType([], [I32]), [0x00, 0x41, 0x00, 0x28, 0x02, ...wideOffset, 0x0b]);
  const widePrimary = validateWasmModuleBytes(wasm32Wide, { profile: WASM32_LEAF_PROFILE });
  assert.equal(widePrimary.ok, false);
  assert.equal(widePrimary.code, "wasm-invalid-immediate");
  const wideDecoded = decodeInterp(bytesOf(wasm32Wide));
  expectOk(wideDecoded);
  const wideInterp = validateInterp(wideDecoded.module);
  assert.equal(wideInterp.ok, false);
  if (wideInterp.ok === false) assert.match(wideInterp.detail, /32-bit index/);

  const V128 = 0x7b;
  const wasm32SimdWide = leaf(
    i32Mem,
    funcType([], [V128]),
    [0x00, 0x41, 0x00, 0xfd, 0x00, 0x00, ...wideOffset, 0x0b],
  );
  const simdPrimary = validateWasmModuleBytes(wasm32SimdWide, { profile: WASM32_SIMD_PROFILE });
  assert.equal(simdPrimary.ok, false);
  assert.equal(simdPrimary.code, "wasm-invalid-immediate");
  const simdDecoded = decodeInterp(bytesOf(wasm32SimdWide));
  expectOk(simdDecoded);
  assert.equal(validateInterp(simdDecoded.module).ok, false);

  const wasm64Wide = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x42, 0x00, 0x28, 0x02, ...wideOffset, 0x0b]);
  const wasm64WideOk = validateWasmModuleBytes(wasm64Wide, { profile: WASM64_LEAF_PROFILE });
  assert.equal(wasm64WideOk.ok, true, wasm64WideOk.message);

  const api = webAssembly();
  assert.equal(api.validate(Uint8Array.from(wasm32Wide)), false);
  assert.equal(api.validate(Uint8Array.from(wasm32SimdWide)), false);
  assert.equal(api.validate(Uint8Array.from(wasm64Wide)), true);
});

test("the interpreter traps memory64 address overflow and matches V8", async () => {
  const data = [1, 0x00, 0x42, 0x00, 0x0b, 1, 0x2a];
  const inBounds = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x42, 0x00, 0x2d, 0x00, 0x00, 0x0b], data);
  const overflow = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x42, 0x7f, 0x2d, 0x00, 0x01, 0x0b], data);
  const lowOverflow = leaf(
    memory64(1, 1),
    funcType([], [I32]),
    [0x00, 0x42, ...uleb64(0xffffffffn), 0x2d, 0x00, 0x01, 0x0b],
    data,
  );
  const far = leaf(
    memory64(1, 1),
    funcType([], [I32]),
    [0x00, 0x42, 0x10, 0x2d, 0x00, ...uleb64((1n << 64n) - 16n), 0x0b],
    data,
  );

  function trapKind(bytes: number[]): string {
    const decoded = decodeInterp(bytesOf(bytes));
    expectOk(decoded);
    const inst = instantiateModule(decoded.module, { limits: null, imports: null, hooks: null });
    expectOk(inst);
    const result = callExport(inst.instance, "f", []);
    assert.equal(result.status, "trapped");
    return result.status === "trapped" ? result.trap : "";
  }

  const decodedIn = decodeInterp(bytesOf(inBounds));
  expectOk(decodedIn);
  const instIn = instantiateModule(decodedIn.module, { limits: null, imports: null, hooks: null });
  expectOk(instIn);
  assert.equal(instIn.instance.memoryIndexType, "i64");
  const loaded = callExport(instIn.instance, "f", []);
  assert.equal(loaded.status, "returned");
  if (loaded.status === "returned") assert.equal(loaded.values[0]?.a, 0x2a);

  assert.equal(trapKind(overflow), "out-of-bounds-memory-access");
  assert.equal(trapKind(lowOverflow), "out-of-bounds-memory-access");
  assert.equal(trapKind(far), "out-of-bounds-memory-access");

  const api = webAssembly();
  const v8In = await api.instantiate(Uint8Array.from(inBounds));
  assert.equal((v8In.instance.exports.f as () => number)(), 0x2a);
  for (const bytes of [overflow, lowOverflow, far]) {
    assert.equal(api.validate(Uint8Array.from(bytes)), true);
    const v8 = await api.instantiate(Uint8Array.from(bytes));
    assert.throws(() => (v8.instance.exports.f as () => number)(), api.RuntimeError);
  }

  const fill = (body: readonly number[]) => leaf(memory64(1, 1), funcType([], []), body);
  const fillZero = fill([0x00, 0x42, 0x00, 0x41, 0x00, 0x42, 0x00, 0xfc, 0x0b, 0x00, 0x0b]);
  const fillEnd = fill([0x00, 0x42, 0x80, 0x80, 0x04, 0x41, 0x00, 0x42, 0x00, 0xfc, 0x0b, 0x00, 0x0b]);
  const fillHigh = fill([0x00, 0x42, 0x7f, 0x41, 0x00, 0x42, 0x00, 0xfc, 0x0b, 0x00, 0x0b]);
  const copyZero = fill([0x00, 0x42, 0x00, 0x42, 0x00, 0x42, 0x00, 0xfc, 0x0a, 0x00, 0x00, 0x0b]);
  const copyHigh = fill([0x00, 0x42, 0x00, 0x42, 0x7f, 0x42, 0x00, 0xfc, 0x0a, 0x00, 0x00, 0x0b]);
  const emptyHigh = leaf(memory64(1, 1), funcType([], []), [0x00, 0x0b], [1, 0x00, 0x42, 0x7f, 0x0b, 0]);

  for (const bytes of [fillZero, fillEnd, copyZero]) {
    const decoded = decodeInterp(bytesOf(bytes));
    expectOk(decoded);
    const inst = instantiateModule(decoded.module, { limits: null, imports: null, hooks: null });
    expectOk(inst);
    assert.equal(callExport(inst.instance, "f", []).status, "returned");
    const v8 = await api.instantiate(Uint8Array.from(bytes));
    assert.doesNotThrow(() => (v8.instance.exports.f as () => void)());
  }
  for (const bytes of [fillHigh, copyHigh]) {
    assert.equal(trapKind(bytes), "out-of-bounds-memory-access");
    const v8 = await api.instantiate(Uint8Array.from(bytes));
    assert.throws(() => (v8.instance.exports.f as () => void)(), api.RuntimeError);
  }
  const emptyDecoded = decodeInterp(bytesOf(emptyHigh));
  expectOk(emptyDecoded);
  const emptyInst = instantiateModule(emptyDecoded.module, { limits: null, imports: null, hooks: null });
  assert.equal(emptyInst.ok, false);
  if (emptyInst.ok === false) assert.equal(emptyInst.trap, "out-of-bounds-memory-access");
  await assert.rejects(api.instantiate(Uint8Array.from(emptyHigh)), api.RuntimeError);

  const sized = leaf(memory64(1, 2), funcType([], [I64]), [0x00, 0x3f, 0x00, 0x0b]);
  const decSize = decodeInterp(bytesOf(sized));
  expectOk(decSize);
  const instSize = instantiateModule(decSize.module, { limits: null, imports: null, hooks: null });
  expectOk(instSize);
  const sizeRes = callExport(instSize.instance, "f", []);
  assert.equal(sizeRes.status, "returned");
  if (sizeRes.status === "returned") {
    assert.equal(sizeRes.values[0]?.tag, 0x7e);
    assert.equal(sizeRes.values[0]?.a, 1);
    assert.equal(sizeRes.values[0]?.b, 0);
  }

  const grow = leaf(memory64(1, 2), funcType([I64], [I64]), [0x00, 0x20, 0x00, 0x40, 0x00, 0x0b]);
  const decGrow = decodeInterp(bytesOf(grow));
  expectOk(decGrow);
  const instGrow = instantiateModule(decGrow.module, { limits: null, imports: null, hooks: null });
  expectOk(instGrow);
  const grew = callExport(instGrow.instance, "f", [i64Val(1, 0)]);
  assert.equal(grew.status, "returned");
  if (grew.status === "returned") {
    assert.equal(grew.values[0]?.a, 1);
    assert.equal(grew.values[0]?.b, 0);
  }
  const failed = callExport(instGrow.instance, "f", [i64Val(0, 1)]);
  assert.equal(failed.status, "returned");
  if (failed.status === "returned") {
    assert.equal(failed.values[0]?.a, 0xffffffff);
    assert.equal(failed.values[0]?.b, 0xffffffff);
  }
});

test("the verifier proves narrow memory64 addresses and refuses unproven or disallowed ones", () => {
  const proven = leaf(memory64(1, 1), funcType([I64, I64], [I32]), [0x00, 0x42, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const provenRes = verifyWasmModuleLeaf(proven, { profile: WASM64_LEAF_PROFILE });
  assert.equal(provenRes.ok, true, provenRes.message);

  const extendedU = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x41, 0x00, 0xad, 0x2d, 0x00, 0x00, 0x0b]);
  const extendedURes = verifyWasmModuleLeaf(extendedU, { profile: WASM64_LEAF_PROFILE });
  assert.equal(extendedURes.ok, true, extendedURes.message);

  const extendedS = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x41, 0x00, 0xac, 0x2d, 0x00, 0x00, 0x0b]);
  const extendedSRes = verifyWasmModuleLeaf(extendedS, { profile: WASM64_LEAF_PROFILE });
  assert.equal(extendedSRes.ok, true, extendedSRes.message);

  const signBit = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x41, 0x7f, 0xac, 0x2d, 0x00, 0x00, 0x0b]);
  const signBitRes = verifyWasmModuleLeaf(signBit, { profile: WASM64_LEAF_PROFILE });
  assert.equal(signBitRes.ok, false);
  assert.equal(signBitRes.code, "memory-out-of-bounds");
  assert.match(signBitRes.message, /unbounded/);

  const added = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x42, 0x01, 0x42, 0x02, 0x7c, 0x2d, 0x00, 0x00, 0x0b]);
  const addedRes = verifyWasmModuleLeaf(added, { profile: WASM64_LEAF_PROFILE });
  assert.equal(addedRes.ok, true, addedRes.message);

  const addOverflow = leaf(
    memory64(1, 1),
    funcType([], [I32]),
    [0x00, 0x42, ...uleb64(0xffffffffn), 0x42, 0x01, 0x7c, 0x2d, 0x00, 0x00, 0x0b],
  );
  const addOverflowRes = verifyWasmModuleLeaf(addOverflow, { profile: WASM64_LEAF_PROFILE });
  assert.equal(addOverflowRes.ok, false);
  assert.equal(addOverflowRes.code, "memory-out-of-bounds");
  assert.match(addOverflowRes.message, /unbounded/);

  const subUnder = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x42, 0x00, 0x42, 0x01, 0x7d, 0x2d, 0x00, 0x00, 0x0b]);
  const subUnderRes = verifyWasmModuleLeaf(subUnder, { profile: WASM64_LEAF_PROFILE });
  assert.equal(subUnderRes.ok, false);
  assert.equal(subUnderRes.code, "memory-out-of-bounds");
  assert.match(subUnderRes.message, /unbounded/);

  const subOk = leaf(memory64(1, 1), funcType([], [I32]), [0x00, 0x42, 0x05, 0x42, 0x01, 0x7d, 0x2d, 0x00, 0x00, 0x0b]);
  const subOkRes = verifyWasmModuleLeaf(subOk, { profile: WASM64_LEAF_PROFILE });
  assert.equal(subOkRes.ok, true, subOkRes.message);

  // A bare `(i64, i64)` parameter is the pointer half of the leaf ABI, and a load still
  // needs a proven relation to `len`. The refusal names that relation.
  const abiLoad = leaf(memory64(1, 1), funcType([I64, I64], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const abiRes = verifyWasmModuleLeaf(abiLoad, { profile: WASM64_LEAF_PROFILE });
  assert.equal(abiRes.ok, false);
  assert.equal(abiRes.code, "memory-out-of-bounds");
  assert.match(abiRes.message, /\[ptr, ptr \+ len\)/);

  const i32Mem = section(5, [1, 0x01, 1, 1]);
  const wasm32I64 = leaf(i32Mem, funcType([I64, I64], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const wasm32Res = verifyWasmModuleLeaf(wasm32I64, { profile: WASM32_LEAF_PROFILE });
  assert.equal(wasm32Res.ok, false);
  assert.equal(wasm32Res.code, "wasm-type-mismatch");

  const unproven = leaf(memory64(1, 1), funcType([I64], [I32]), [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const unprovenRes = verifyWasmModuleLeaf(unproven, { profile: WASM64_LEAF_PROFILE });
  assert.equal(unprovenRes.ok, false);
  assert.equal(unprovenRes.code, "memory-out-of-bounds");

  const highConst = leaf(
    memory64(1, 1),
    funcType([], [I32]),
    [0x00, 0x42, ...uleb64(1n << 32n), 0x2d, 0x00, 0x00, 0x0b],
  );
  const highRes = verifyWasmModuleLeaf(highConst, { profile: WASM64_LEAF_PROFILE });
  assert.equal(highRes.ok, false);
  assert.equal(highRes.code, "memory-out-of-bounds");

  const grow = leaf(memory64(1, 1), funcType([], [I64]), [0x00, 0x42, 0x00, 0x40, 0x00, 0x0b]);
  const growRes = verifyWasmModuleLeaf(grow, { profile: WASM64_LEAF_PROFILE });
  assert.equal(growRes.ok, false);
  assert.equal(growRes.code, "memory-grow-disallowed");

  const missingEnd = leaf(memory64(1, 1), funcType([], []), [0x00]);
  const endRes = verifyWasmModuleLeaf(missingEnd, { profile: WASM64_LEAF_PROFILE });
  assert.equal(endRes.ok, false);
});

test("wasm64 templates instantiate and project commands stay unimplemented", async () => {
  const tpl = findWasmTemplate("wasm64-core");
  assert.notEqual(tpl, null);
  if (tpl === null) return;
  const image = materializeWasmTemplate(tpl);
  expectOk(image);
  const wasmApi = (globalThis as unknown as {
    WebAssembly: {
      validate(bytes: Uint8Array): boolean;
      instantiate(bytes: Uint8Array): Promise<{ instance: { exports: Record<string, unknown> } }>;
    };
  }).WebAssembly;
  assert.equal(wasmApi.validate(Uint8Array.from(image.bytes)), true);
  const inst = await wasmApi.instantiate(Uint8Array.from(image.bytes));
  const leafMain = inst.instance.exports.leaf_main as (ptr: bigint, len: bigint) => bigint;
  assert.equal(leafMain(0n, 42n), 42n);

  for (const target of ["wasm64-core", "wasm64-wasi", "wasm64-browser"]) {
    const res = runCli(["verify-leaf", "--target", target, "--hex", "00 0f"]);
    assert.equal(res.status, 1, target);
    const body = JSON.parse(res.stdout) as { ok: boolean; code: string; target: string };
    assert.equal(body.ok, false);
    assert.equal(body.code, "target-not-implemented");
    assert.equal(body.target, target);
  }

  const prove = runCli(["--experimental=prove", "prove", "--target", "wasm64-core", "--hex", "00 0b"]);
  assert.equal(prove.status, 2);
  assert.match(`${prove.stdout}\n${prove.stderr}`, /wasm32/);
});
