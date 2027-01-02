/**
 * Wave 0 tests for the WebAssembly (`wasm32`) target contract, types, WASI preview1
 * 18-function allowlist, fixed-size padded LEB128 function slots, and target
 * parameterization across project loading and CLI commands.
 */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  DEFAULT_TARGET,
  KNOWN_TARGETS,
  PROJECT_SCHEMA,
  defaultAbiForTarget,
  isKnownTarget,
  loadProject,
  parseRanges,
  rangeBoundsFor,
  trapByteForTarget,
} from "../src/project/project.ts";
import {
  MAX_U32,
  WASI_FIXTURE_FD,
  WASI_FIXTURE_PATH,
  WASI_PREVIEW1_ALLOWED_NAMES,
  WASI_PREVIEW1_ALLOWLIST,
  WASI_PREVIEW1_MODULE,
  WASM32_BROWSER_PROFILE,
  WASM32_BROWSER_TARGET,
  WASM32_CORE_TARGET,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_WASI_PROFILE,
  WASM32_WASI_TARGET,
  WASM64_BROWSER_PROFILE,
  WASM64_BROWSER_TARGET,
  WASM64_CORE_TARGET,
  WASM64_LEAF_PROFILE,
  WASM64_SIMD_PROFILE,
  WASM64_WASI_PROFILE,
  WASM64_WASI_TARGET,
  WASM_ARCH_ENTRIES,
  WASM_CORE_LEAF_MAX_BYTES,
  WASM_CORE_SIMD_MAX_BYTES,
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_PADDED_U32_LEB_BYTES,
  WASM_PAGE_BYTES,
  WASM_PROFILES,
  WASM_TARGETS,
  WASM_TRAP_BYTE,
  WASM_VERSION,
  checkWasiImport,
  decodePaddedU32Leb,
  decodeU32Leb,
  encodePaddedU32Leb,
  findWasiImport,
  isWasiModuleName,
  isWasm64Target,
  isWasmTarget,
  sectionName,
  valTypeCode,
  valTypeFromCode,
  validateWasmImportForProfile,
  validateWasmMemoryLimits,
  validateWasmSlotHeader,
  validateWasmTargetAndAbi,
  wasmProfileById,
  wasmProfilesForTarget,
  wasmSlotSlackProblem,
  wasmTargetById,
  type WasmFuncType,
  type WasmImport,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-target-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

test("wasm32 and wasm64 target descriptors, profiles, and ArchDescriptor plug-in entries match contract bounds", () => {
  assert.deepEqual(WASM_TARGETS, [
    "wasm32-core",
    "wasm32-wasi",
    "wasm32-browser",
    "wasm64-core",
    "wasm64-wasi",
    "wasm64-browser",
    "wasm32-core-threads",
    "wasm32-browser-threads",
    "wasm64-core-threads",
    "wasm64-browser-threads",
  ]);
  assert.equal(WASM_PROFILES.length, 14);
  assert.equal(WASM_ARCH_ENTRIES.length, 10);

  assert.equal(WASM32_CORE_TARGET.defaultAbi, "zerolang-wasm32-leaf-v1");
  assert.equal(WASM32_CORE_TARGET.runtime, "ts-interpreter");
  assert.equal(WASM32_CORE_TARGET.trapByte, 0x00);
  assert.equal(WASM32_CORE_TARGET.allowWasiImports, false);
  assert.equal(WASM32_CORE_TARGET.fixtureMountPath, null);

  assert.equal(WASM32_LEAF_PROFILE.maxSlotBytes, 4096);
  assert.equal(WASM32_LEAF_PROFILE.maxSlotBytes, WASM_CORE_LEAF_MAX_BYTES);
  assert.equal(WASM32_LEAF_PROFILE.simd, false);
  assert.equal(WASM32_LEAF_PROFILE.trapByte, 0x00);

  assert.equal(WASM32_SIMD_PROFILE.maxSlotBytes, 65536);
  assert.equal(WASM32_SIMD_PROFILE.maxSlotBytes, WASM_CORE_SIMD_MAX_BYTES);
  assert.equal(WASM32_SIMD_PROFILE.simd, true);
  assert.equal(WASM32_SIMD_PROFILE.target, "wasm32-core");

  assert.equal(WASM32_WASI_TARGET.defaultAbi, "zerolang-wasm32-wasi-v1");
  assert.equal(WASM32_WASI_TARGET.allowWasiImports, true);
  assert.equal(WASM32_WASI_TARGET.fixtureMountPath, "/fixture");
  assert.equal(WASM32_WASI_TARGET.fixtureReadOnly, true);
  assert.equal(WASM32_WASI_PROFILE.maxSlotBytes, 65536);
  assert.equal(WASM32_WASI_PROFILE.fixtureMountPath, WASI_FIXTURE_PATH);
  assert.equal(WASI_FIXTURE_FD, 3);

  assert.equal(WASM32_BROWSER_TARGET.defaultAbi, "zerolang-wasm32-browser-v1");
  assert.equal(WASM32_BROWSER_TARGET.allowWasiImports, false);
  assert.equal(WASM32_BROWSER_TARGET.requireBoundedMemory, true);
  assert.equal(WASM32_BROWSER_TARGET.fixtureMountPath, null);
  assert.equal(WASM32_BROWSER_PROFILE.memory.requireExplicitMax, true);
  assert.equal(WASM32_BROWSER_PROFILE.memory.allowMemoryGrow, false);

  assert.equal(wasmProfilesForTarget("wasm32-core").length, 2);
  assert.equal(wasmProfilesForTarget("wasm32-wasi").length, 1);
  assert.equal(wasmProfilesForTarget("wasm32-browser").length, 2);
  assert.equal(wasmProfilesForTarget("wasm32-browser-threads").length, 2);
  assert.equal(wasmProfilesForTarget("wasm64-core").length, 2);
  assert.equal(wasmProfilesForTarget("wasm64-wasi").length, 1);
  assert.equal(wasmProfilesForTarget("wasm64-browser").length, 1);
  assert.equal(wasmTargetById("wasm32-core"), WASM32_CORE_TARGET);
  assert.equal(wasmTargetById("wasm64-core"), WASM64_CORE_TARGET);
  assert.equal(wasmTargetById("wasm64-wasi"), WASM64_WASI_TARGET);
  assert.equal(wasmTargetById("wasm64-browser"), WASM64_BROWSER_TARGET);
  assert.equal(wasmTargetById("linux-x86_64"), null);
  assert.equal(wasmProfileById("zerolang-wasm32-simd-v1"), WASM32_SIMD_PROFILE);
  assert.equal(wasmProfileById("zerolang-wasm64-leaf-v1"), WASM64_LEAF_PROFILE);
  assert.equal(wasmProfileById("zerolang-wasm64-simd-v1"), WASM64_SIMD_PROFILE);
  assert.equal(wasmProfileById("zerolang-wasm64-wasi-v1"), WASM64_WASI_PROFILE);
  assert.equal(wasmProfileById("zerolang-wasm64-browser-v1"), WASM64_BROWSER_PROFILE);
  assert.equal(wasmProfileById("zerolang-leaf-v1"), null);

  for (const entry of WASM_ARCH_ENTRIES) {
    assert.equal(entry.arch, isWasm64Target(entry.target) ? "wasm64" : "wasm32");
    assert.equal(entry.container, "wasm");
    assert.equal(entry.trapByte, WASM_TRAP_BYTE);
    assert.equal(entry.runtime, "ts-interpreter");
  }
});

test("wasm32 binary value type and section ID helpers round-trip and fail closed on unknown bytes", () => {
  assert.deepEqual(WASM_MAGIC, [0x00, 0x61, 0x73, 0x6d]);
  assert.deepEqual(WASM_VERSION, [0x01, 0x00, 0x00, 0x00]);
  assert.equal(WASM_PAGE_BYTES, 65536);

  const types = ["i32", "i64", "f32", "f64", "v128", "funcref", "externref"] as const;
  for (const t of types) {
    assert.equal(valTypeFromCode(valTypeCode(t)), t);
  }
  assert.equal(valTypeFromCode(0x00), null);
  assert.equal(valTypeFromCode(0xff), null);

  assert.equal(sectionName(0), "custom");
  assert.equal(sectionName(1), "type");
  assert.equal(sectionName(10), "code");
  assert.equal(sectionName(12), "data_count");
  assert.equal(sectionName(13), null);
  assert.equal(sectionName(-1), null);
});

test("WASI preview1 allowlist holds exactly 22 unique functions and enforces exact signatures", () => {
  assert.equal(WASI_PREVIEW1_ALLOWLIST.length, 22);
  assert.equal(WASI_PREVIEW1_ALLOWED_NAMES.length, 22);
  assert.equal(new Set(WASI_PREVIEW1_ALLOWED_NAMES).size, 22);

  // Every allowlisted function passes with its exact signature on both wasm32-wasi and wasm64-wasi.
  for (const spec of WASI_PREVIEW1_ALLOWLIST) {
    assert.equal(spec.module, WASI_PREVIEW1_MODULE);
    assert.equal(findWasiImport(spec.name), spec);
    const ok = checkWasiImport(spec.module, spec.name, {
      params: spec.params,
      results: spec.results,
    });
    assert.equal(ok.ok, true, spec.name);

    const imp: WasmImport = {
      module: spec.module,
      name: spec.name,
      desc: { kind: "func", typeIndex: 0 },
    };
    const policy32 = validateWasmImportForProfile(
      imp,
      { params: spec.params, results: spec.results },
      WASM32_WASI_PROFILE,
    );
    assert.equal(policy32.ok, true, `wasm32-wasi ${spec.name}`);
    const policy64 = validateWasmImportForProfile(
      imp,
      { params: spec.params, results: spec.results },
      WASM64_WASI_PROFILE,
    );
    assert.equal(policy64.ok, true, `wasm64-wasi ${spec.name}`);
  }

  // Negative: signature mismatch is refused.
  const wrongSig = checkWasiImport(WASI_PREVIEW1_MODULE, "proc_exit", {
    params: ["i32"],
    results: ["i32"],
  });
  assert.equal(wrongSig.ok, false);
  if (wrongSig.ok === false) {
    assert.equal(wrongSig.code, "import-signature-mismatch");
  }

  // Negative: mutating, socket, poll, and signal WASI functions are refused without grants.
  const refusedNames = [
    "path_create_directory",
    "path_unlink_file",
    "path_remove_directory",
    "path_rename",
    "path_symlink",
    "path_link",
    "fd_pwrite",
    "fd_allocate",
    "fd_sync",
    "fd_datasync",
    "sock_accept",
    "sock_recv",
    "sock_send",
    "proc_raise",
    "poll_oneoff",
  ];
  const dummyType: WasmFuncType = { params: ["i32"], results: ["i32"] };
  for (const name of refusedNames) {
    assert.equal(findWasiImport(name), null, name);
    const res = checkWasiImport(WASI_PREVIEW1_MODULE, name, dummyType);
    assert.equal(res.ok, false, name);
    if (res.ok === false) {
      assert.equal(res.code, "import-not-allowed");
    }
  }

  // Negative: non-preview1 modules and non-func imports are refused on wasm32-wasi.
  const unstable = checkWasiImport("wasi_unstable", "fd_write", {
    params: ["i32", "i32", "i32", "i32"],
    results: ["i32"],
  });
  assert.equal(unstable.ok, false);

  const memImp: WasmImport = {
    module: WASI_PREVIEW1_MODULE,
    name: "memory",
    desc: { kind: "memory", memoryType: { limits: { min: 1, max: 4 } } },
  };
  const memPolicy = validateWasmImportForProfile(memImp, null, WASM32_WASI_PROFILE);
  assert.equal(memPolicy.ok, false);
  if (memPolicy.ok === false) {
    assert.equal(memPolicy.code, "import-not-allowed");
  }
});

test("wasm32-browser refuses all WASI and host imports and enforces bounded linear memory", () => {
  assert.equal(isWasiModuleName("wasi_snapshot_preview1"), true);
  assert.equal(isWasiModuleName("wasi_unstable"), true);
  assert.equal(isWasiModuleName("wasi:io/streams"), true);
  assert.equal(isWasiModuleName("env"), false);

  const fdWriteType: WasmFuncType = { params: ["i32", "i32", "i32", "i32"], results: ["i32"] };
  for (const mod of ["wasi_snapshot_preview1", "wasi_unstable", "wasi:cli/exit"]) {
    const res = validateWasmImportForProfile(
      { module: mod, name: "fd_write", desc: { kind: "func", typeIndex: 0 } },
      fdWriteType,
      WASM32_BROWSER_PROFILE,
    );
    assert.equal(res.ok, false);
    if (res.ok === false) {
      assert.equal(res.code, "wasi-import-disallowed");
    }
  }

  const hostImp = validateWasmImportForProfile(
    { module: "env", name: "log", desc: { kind: "func", typeIndex: 0 } },
    { params: ["i32"], results: [] },
    WASM32_BROWSER_PROFILE,
  );
  assert.equal(hostImp.ok, false);
  if (hostImp.ok === false) {
    assert.equal(hostImp.code, "import-not-allowed");
  }

  // wasm32-core also refuses all imports.
  const coreImp = validateWasmImportForProfile(
    { module: "env", name: "f", desc: { kind: "func", typeIndex: 0 } },
    { params: [], results: [] },
    WASM32_LEAF_PROFILE,
  );
  assert.equal(coreImp.ok, false);

  // Bounded memory checks: positive and negative.
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 1 }, WASM32_LEAF_PROFILE).ok, true);
  assert.equal(validateWasmMemoryLimits({ min: 0, max: 256 }, WASM32_BROWSER_PROFILE).ok, true);
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 16 }, WASM32_SIMD_PROFILE).ok, true);

  const unbounded = validateWasmMemoryLimits({ min: 1, max: null }, WASM32_BROWSER_PROFILE);
  assert.equal(unbounded.ok, false);
  if (unbounded.ok === false) assert.equal(unbounded.code, "memory-unbounded");

  const tooBig = validateWasmMemoryLimits({ min: 1, max: 257 }, WASM32_BROWSER_PROFILE);
  assert.equal(tooBig.ok, false);
  if (tooBig.ok === false) assert.equal(tooBig.code, "memory-limit-exceeded");

  const inverted = validateWasmMemoryLimits({ min: 4, max: 2 }, WASM32_BROWSER_PROFILE);
  assert.equal(inverted.ok, false);
  if (inverted.ok === false) assert.equal(inverted.code, "memory-limit-invalid");

  const leafTooBig = validateWasmMemoryLimits({ min: 1, max: 2 }, WASM32_LEAF_PROFILE);
  assert.equal(leafTooBig.ok, false);
  if (leafTooBig.ok === false) assert.equal(leafTooBig.code, "memory-limit-exceeded");
});

test("padded 5-byte u32 LEB128 encodes, decodes, and rejects unpadded, truncated, or overflowing bytes", () => {
  const values = [0, 1, 127, 128, 256, 4096, 8192, 65535, 1048576, 0x0fffffff, 0x80000000, MAX_U32];
  for (const v of values) {
    const enc = encodePaddedU32Leb(v);
    if (enc.ok === false) assert.fail(enc.message);
    assert.equal(enc.bytes.length, WASM_PADDED_U32_LEB_BYTES);
    assert.equal((enc.bytes[4] as number) <= 0x0f, true);

    const decPadded = decodePaddedU32Leb(enc.bytes, 0);
    if (decPadded.ok === false) assert.fail(decPadded.message);
    assert.equal(decPadded.value, v);
    assert.equal(decPadded.length, 5);

    const decGeneral = decodeU32Leb(enc.bytes, 0);
    if (decGeneral.ok === false) assert.fail(decGeneral.message);
    assert.equal(decGeneral.value, v);
    assert.equal(decGeneral.length, 5);
  }

  // Exact byte patterns documented in docs/wasm-contract.md.
  const enc256 = encodePaddedU32Leb(256);
  if (enc256.ok === false) assert.fail(enc256.message);
  assert.deepEqual(enc256.bytes, [0x80, 0x82, 0x80, 0x80, 0x00]);

  const enc8192 = encodePaddedU32Leb(8192);
  if (enc8192.ok === false) assert.fail(enc8192.message);
  assert.deepEqual(enc8192.bytes, [0x80, 0xc0, 0x80, 0x80, 0x00]);

  // Negative encode inputs.
  assert.equal(encodePaddedU32Leb(-1).ok, false);
  assert.equal(encodePaddedU32Leb(MAX_U32 + 1).ok, false);
  assert.equal(encodePaddedU32Leb(1.5).ok, false);

  // Negative decode inputs: minimal LEB128 is rejected by decodePaddedU32Leb, accepted by decodeU32Leb.
  const minimal = [0x05, 0x00, 0x00, 0x00, 0x00];
  const unpadded = decodePaddedU32Leb(minimal, 0);
  assert.equal(unpadded.ok, false);
  if (unpadded.ok === false) assert.equal(unpadded.code, "leb128-unpadded");
  const generalMin = decodeU32Leb(minimal, 0);
  assert.equal(generalMin.ok, true);
  if (generalMin.ok) {
    assert.equal(generalMin.value, 5);
    assert.equal(generalMin.length, 1);
  }

  // Truncated and overflowing 5th byte.
  const trunc = decodePaddedU32Leb([0x80, 0x80, 0x80], 0);
  assert.equal(trunc.ok, false);
  if (trunc.ok === false) assert.equal(trunc.code, "leb128-truncated");

  const overflow = decodePaddedU32Leb([0x80, 0x80, 0x80, 0x80, 0x10], 0);
  assert.equal(overflow.ok, false);
  if (overflow.ok === false) assert.equal(overflow.code, "leb128-overflow");

  const overflowCont = decodeU32Leb([0x80, 0x80, 0x80, 0x80, 0x80, 0x00], 0);
  assert.equal(overflowCont.ok, false);
  if (overflowCont.ok === false) assert.equal(overflowCont.code, "leb128-overflow");
});

test("fixed-size function slots with padded LEB128 and 0x00 slack validate in slot checker and V8 WebAssembly.validate", () => {
  const capacity = 256;
  const sizeHeader = encodePaddedU32Leb(capacity);
  if (sizeHeader.ok === false) assert.fail(sizeHeader.message);

  // Function body: 0 locals, local.get 0, local.get 1, i32.add, return (7 bytes)
  const used = [0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0f];
  const slotBody = new Array<number>(capacity).fill(WASM_TRAP_BYTE);
  for (let i = 0; i < used.length; i++) {
    slotBody[i] = used[i] as number;
  }
  slotBody[capacity - 1] = WASM_END_BYTE;

  // Empty second slot: 0 locals + 254 x unreachable (0x00) + end (0x0b)
  const emptyBody = new Array<number>(capacity).fill(WASM_TRAP_BYTE);
  emptyBody[capacity - 1] = WASM_END_BYTE;

  const typePayload = [0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f];
  const funcPayload = [0x02, 0x00, 0x00];
  const exportPayload = [0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00];
  const codePayload = [0x02, ...sizeHeader.bytes, ...slotBody, ...sizeHeader.bytes, ...emptyBody];

  const encType = encodePaddedU32Leb(typePayload.length);
  const encFunc = encodePaddedU32Leb(funcPayload.length);
  const encExport = encodePaddedU32Leb(exportPayload.length);
  const encCode = encodePaddedU32Leb(codePayload.length);
  assert.equal(encType.ok && encFunc.ok && encExport.ok && encCode.ok, true);
  if (!encType.ok || !encFunc.ok || !encExport.ok || !encCode.ok) return;

  const prefix: number[] = [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    0x01, ...encType.bytes, ...typePayload,
    0x03, ...encFunc.bytes, ...funcPayload,
    0x07, ...encExport.bytes, ...exportPayload,
    0x0a, ...encCode.bytes, 0x02,
  ];
  const slot0SizeOffset = prefix.length;
  const slot0BodyOffset = slot0SizeOffset + WASM_PADDED_U32_LEB_BYTES;
  const slot1SizeOffset = slot0BodyOffset + capacity;
  const slot1BodyOffset = slot1SizeOffset + WASM_PADDED_U32_LEB_BYTES;

  const moduleBytes = [
    ...prefix,
    ...sizeHeader.bytes, ...slotBody,
    ...sizeHeader.bytes, ...emptyBody,
  ];

  // Validate both fixed slots with our slot checker.
  assert.equal(
    validateWasmSlotHeader(moduleBytes, {
      funcIndex: 0,
      sizeOffset: slot0SizeOffset,
      bodyOffset: slot0BodyOffset,
      capacity,
      usedLength: used.length,
    }).ok,
    true,
  );
  assert.equal(
    validateWasmSlotHeader(moduleBytes, {
      funcIndex: 1,
      sizeOffset: slot1SizeOffset,
      bodyOffset: slot1BodyOffset,
      capacity,
      usedLength: 0,
    }).ok,
    true,
  );

  // Confirm standard WebAssembly 1.0 acceptance via V8's built-in validator.
  const wasmApi = (globalThis as unknown as { WebAssembly: { validate(bytes: Uint8Array): boolean } }).WebAssembly;
  assert.equal(wasmApi.validate(Uint8Array.from(moduleBytes)), true);

  // Editing func 0 in place (i32.add -> i32.sub, 0x6a -> 0x6b) shifts zero offsets.
  const editedBytes = moduleBytes.slice();
  editedBytes[slot0BodyOffset + 5] = 0x6b;
  assert.equal(wasmApi.validate(Uint8Array.from(editedBytes)), true);
  assert.equal(
    validateWasmSlotHeader(editedBytes, {
      funcIndex: 1,
      sizeOffset: slot1SizeOffset,
      bodyOffset: slot1BodyOffset,
      capacity,
      usedLength: 0,
    }).ok,
    true,
  );

  // Negative: non-0x00 byte in slack is refused.
  const badSlack = moduleBytes.slice();
  badSlack[slot0BodyOffset + used.length + 3] = 0x01; // nop in slack
  const slackRes = validateWasmSlotHeader(badSlack, {
    funcIndex: 0,
    sizeOffset: slot0SizeOffset,
    bodyOffset: slot0BodyOffset,
    capacity,
    usedLength: used.length,
  });
  assert.equal(slackRes.ok, false);
  if (slackRes.ok === false) assert.equal(slackRes.code, "outside-span-changed");

  // Negative: missing closing 0x0b end byte is refused.
  const badEnd = moduleBytes.slice();
  badEnd[slot0BodyOffset + capacity - 1] = 0x00;
  const endRes = validateWasmSlotHeader(badEnd, {
    funcIndex: 0,
    sizeOffset: slot0SizeOffset,
    bodyOffset: slot0BodyOffset,
    capacity,
    usedLength: used.length,
  });
  assert.equal(endRes.ok, false);
  if (endRes.ok === false) assert.equal(endRes.code, "slot-missing-end");

  // Negative: standalone range slack check refuses 0xcc where 0x00 is required.
  assert.equal(wasmSlotSlackProblem([0x0f, 0x00, 0x00, 0x00], "leaf", 0, 1, 4, false), null);
  const badStandalone = wasmSlotSlackProblem([0x0f, 0x00, 0xcc, 0x00], "leaf", 0, 1, 4, false);
  assert.notEqual(badStandalone, null);
  assert.equal(badStandalone?.code, "outside-span-changed");
});

test("project target parameterization resolves bounds, defaults, trap bytes, and rejects mismatches", () => {
  assert.deepEqual(KNOWN_TARGETS, [
    "linux-x86_64",
    "linux-aarch64",
    "wasm32-core",
    "wasm32-wasi",
    "wasm32-browser",
    "wasm64-core",
    "wasm64-wasi",
    "wasm64-browser",
    "wasm32-core-threads",
    "wasm32-browser-threads",
    "wasm64-core-threads",
    "wasm64-browser-threads",
  ]);
  assert.equal(isKnownTarget(DEFAULT_TARGET), true);
  assert.equal(isKnownTarget("wasm32-core"), true);
  assert.equal(isKnownTarget("wasm32-wasi"), true);
  assert.equal(isKnownTarget("wasm32-browser"), true);
  assert.equal(isKnownTarget("wasm64-core"), true);
  assert.equal(isKnownTarget("wasm64-wasi"), true);
  assert.equal(isKnownTarget("wasm64-browser"), true);
  assert.equal(isKnownTarget("wasm64-wasi-threads"), false);
  assert.equal(isKnownTarget("mips-linux"), false);
  assert.equal(isWasmTarget("linux-x86_64"), false);
  assert.equal(isWasmTarget("wasm32-browser"), true);
  assert.equal(isWasmTarget("wasm64-wasi"), true);
  assert.equal(isWasmTarget("wasm64-browser"), true);

  assert.equal(defaultAbiForTarget("linux-x86_64"), "zerolang-leaf-v1");
  assert.equal(defaultAbiForTarget("wasm32-core"), "zerolang-wasm32-leaf-v1");
  assert.equal(defaultAbiForTarget("wasm32-wasi"), "zerolang-wasm32-wasi-v1");
  assert.equal(defaultAbiForTarget("wasm32-browser"), "zerolang-wasm32-browser-v1");
  assert.equal(defaultAbiForTarget("wasm64-core"), "zerolang-wasm64-leaf-v1");
  assert.equal(defaultAbiForTarget("wasm64-wasi"), "zerolang-wasm64-wasi-v1");
  assert.equal(defaultAbiForTarget("wasm64-browser"), "zerolang-wasm64-browser-v1");
  assert.equal(defaultAbiForTarget("unknown"), null);

  assert.equal(trapByteForTarget("linux-x86_64"), 0xcc);
  assert.equal(trapByteForTarget("wasm32-core"), 0x00);
  assert.equal(trapByteForTarget("wasm32-wasi"), 0x00);
  assert.equal(trapByteForTarget("wasm32-browser"), 0x00);
  assert.equal(trapByteForTarget("wasm64-core"), 0x00);
  assert.equal(trapByteForTarget("wasm64-wasi"), 0x00);
  assert.equal(trapByteForTarget("wasm64-browser"), 0x00);

  // Range bounds for wasm32-core leaf (4096 B) and SIMD (65536 B).
  const leafOk = parseRanges(["fn0:0:4096"], "zerolang-wasm32-leaf-v1", "wasm32-core");
  assert.equal(Array.isArray(leafOk), true);
  const leafOver = parseRanges(["fn0:0:4097"], "zerolang-wasm32-leaf-v1", "wasm32-core");
  assert.equal(Array.isArray(leafOver), false);
  if (Array.isArray(leafOver) === false) assert.equal(leafOver.code, "capacity-overflow");

  const simdOk = parseRanges(["vec0:0:65536"], "zerolang-wasm32-simd-v1", "wasm32-core");
  assert.equal(Array.isArray(simdOk), true);
  const simdOver = parseRanges(["vec0:0:65537"], "zerolang-wasm32-simd-v1", "wasm32-core");
  assert.equal(Array.isArray(simdOver), false);
  if (Array.isArray(simdOver) === false) assert.equal(simdOver.code, "capacity-overflow");

  // Cross-target ABI mismatches are refused.
  assert.equal(validateWasmTargetAndAbi("wasm32-wasi", "zerolang-wasm32-browser-v1").ok, false);
  assert.equal(rangeBoundsFor("wasm32-core", "zerolang-leaf-v1").ok, false);
  assert.equal(rangeBoundsFor("linux-x86_64", "zerolang-wasm32-leaf-v1").ok, false);

  // loadProject validates project.json target and target/abi pairing.
  const dir = fresh();
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "intent.md"), "# Intent\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  writeFileSync(join(dir, "app"), Buffer.alloc(256, 0x00));
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: PROJECT_SCHEMA,
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      ranges: [{ range_id: "fn0", file_offset: 0, capacity: 256, used_length: 0, allowed_edges: [] }],
    }),
  );
  const loadedOk = loadProject(dir);
  assert.equal(loadedOk.ok, true);

  // Unknown target in project.json is refused as project-invalid.
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: PROJECT_SCHEMA,
      target: "no-such-target",
      abi: "zerolang-wasm32-leaf-v1",
      ranges: [{ range_id: "fn0", file_offset: 0, capacity: 256, used_length: 0, allowed_edges: [] }],
    }),
  );
  const badTarget = loadProject(dir);
  assert.equal(badTarget.ok, false);
  if (badTarget.ok === false) assert.equal(badTarget.code, "project-invalid");

  // Capacity past 4096 B in wasm32-core leaf project.json is refused as project-invalid.
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: PROJECT_SCHEMA,
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      ranges: [{ range_id: "fn0", file_offset: 0, capacity: 4097, used_length: 0, allowed_edges: [] }],
    }),
  );
  const badCap = loadProject(dir);
  assert.equal(badCap.ok, false);
  if (badCap.ok === false) assert.equal(badCap.code, "project-invalid");
});

test("CLI --target parameterization enforces target/abi bounds and fails closed for unimplemented wasm32 verification", () => {
  // verify-leaf --target linux-x86_64 matches default behavior.
  const okX64 = runCli(["verify-leaf", "--target", "linux-x86_64", "--hex", "31 c0 c3"]);
  assert.equal(okX64.status, 0, okX64.stdout + okX64.stderr);
  assert.equal(json(okX64).ok, true);

  // Unknown target exits 2.
  const badVerifyTarget = runCli(["verify-leaf", "--target", "bogus-arch", "--hex", "31 c0 c3"]);
  assert.equal(badVerifyTarget.status, 2);

  // Mismatched profile/target exits 2.
  const mismatch1 = runCli([
    "verify-leaf",
    "--target", "wasm32-core",
    "--profile", "zerolang-leaf-v1",
    "--hex", "00 0f",
  ]);
  assert.equal(mismatch1.status, 2);

  const mismatch2 = runCli([
    "verify-leaf",
    "--profile", "zerolang-wasm32-leaf-v1",
    "--hex", "00 0f",
  ]);
  assert.equal(mismatch2.status, 2);

  // wasm32-core leaf enforces 4096 B cap before failing closed.
  const overLeafCap = runCli([
    "verify-leaf",
    "--target", "wasm32-core",
    "--hex", "00 ".repeat(4097).trim(),
  ]);
  assert.equal(overLeafCap.status, 1);
  assert.equal(json(overLeafCap).code, "capacity-overflow");

  // Valid size on wasm32 targets fails closed with target-not-implemented.
  for (const target of ["wasm32-core", "wasm32-wasi", "wasm32-browser"]) {
    const res = runCli(["verify-leaf", "--target", target, "--hex", "00 0f"]);
    assert.equal(res.status, 1, target);
    const body = json(res);
    assert.equal(body.ok, false);
    assert.equal(body.code, "target-not-implemented");
    assert.equal(body.target, target);
  }

  // zero create --target enforces range bounds and never writes an unverified project.
  const dirOver = join(fresh(), "wasm-over");
  const createOver = runCli([
    "create", dirOver,
    "--target", "wasm32-core",
    "--range", "fn0:0:4097",
    "--leaf", "00 0f",
  ]);
  assert.equal(createOver.status, 1);
  assert.equal(json(createOver).code, "capacity-overflow");
  assert.equal(existsSync(dirOver), false);

  const dirSimdOver = join(fresh(), "wasm-simd-over");
  const createSimdOver = runCli([
    "create", dirSimdOver,
    "--target", "wasm32-core",
    "--abi", "zerolang-wasm32-simd-v1",
    "--range", "vec0:0:65537",
    "--leaf", "00 0f",
  ]);
  assert.equal(createSimdOver.status, 1);
  assert.equal(json(createSimdOver).code, "capacity-overflow");
  assert.equal(existsSync(dirSimdOver), false);

  const dirFailClosed = join(fresh(), "wasm-ok-cap");
  const createFailClosed = runCli([
    "create", dirFailClosed,
    "--target", "wasm32-core",
    "--range", "fn0:0:256",
    "--leaf", "00 0f",
  ]);
  assert.equal(createFailClosed.status, 1);
  assert.equal(json(createFailClosed).code, "target-not-implemented");
  assert.equal(existsSync(dirFailClosed), false);

  const badTemplateTarget = runCli([
    "create", join(fresh(), "tpl"),
    "--target", "wasm32-core",
    "--template", "elf64-pie",
  ]);
  assert.equal(badTemplateTarget.status, 2);

  // Explicit --target linux-x86_64 creates a project normally.
  const dirX64 = join(fresh(), "x64-explicit");
  const createX64 = runCli([
    "create", dirX64,
    "--target", "linux-x86_64",
    "--range", "leaf_main:0:64",
    "--leaf", "31 c0 c3",
  ]);
  assert.equal(createX64.status, 0, createX64.stdout + createX64.stderr);
  assert.equal(existsSync(join(dirX64, "project.json")), true);
});
