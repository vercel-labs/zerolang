/**
 * Tests for the WebAssembly (`wasm32`) module templates (`wasm32-core`, `wasm32-core-simd`,
 * `wasm32-wasi`, and `wasm32-browser`): fixed-size function slots, 5-byte padded u32 LEB128
 * section and `body_size` headers, `0x00` (`unreachable`) slack, closing `0x0b` (`end`),
 * V8 WebAssembly validation and instantiation, in-place edit offset invariance, and CLI
 * `--template` handling.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASI_PREVIEW1_MODULE,
  WASM_END_BYTE,
  WASM_PADDED_U32_LEB_BYTES,
  WASM_TEMPLATES,
  WASM_TRAP_BYTE,
  decodePaddedU32Leb,
  findWasmTemplate,
  materializeWasmTemplate,
  validatePaddedWasmContainer,
  validateWasmSlotHeader,
  validateWasmTargetAndAbi,
  wasmTemplateHeader,
  wasmTemplateStarter,
  wasmTemplatesForTarget,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-tpl-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

type WasmGlobal = {
  validate(bytes: Uint8Array): boolean;
  instantiate(
    bytes: Uint8Array,
    imports?: Record<string, Record<string, unknown>>,
  ): Promise<{ instance: { exports: Record<string, unknown> } }>;
};

const wasmApi = (globalThis as unknown as { WebAssembly: WasmGlobal }).WebAssembly;

test("all twelve wasm32, wasm64, and threads templates materialize valid padded-LEB128 modules with 0x00 slack and closing 0x0b", async () => {
  assert.equal(WASM_TEMPLATES.length, 12);
  assert.equal(wasmTemplatesForTarget("wasm32-core").length, 2);
  assert.equal(wasmTemplatesForTarget("wasm32-wasi").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm32-browser").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm64-core").length, 2);
  assert.equal(wasmTemplatesForTarget("wasm64-wasi").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm64-browser").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm32-core-threads").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm32-browser-threads").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm64-core-threads").length, 1);
  assert.equal(wasmTemplatesForTarget("wasm64-browser-threads").length, 1);

  for (const tpl of WASM_TEMPLATES) {
    assert.equal(findWasmTemplate(tpl.name)?.name, tpl.name);
    const pair = validateWasmTargetAndAbi(tpl.target, tpl.abi);
    if (pair.ok === false) assert.fail(pair.message);
    assert.equal(tpl.capacity <= pair.profile.maxSlotBytes, true);
    assert.equal(tpl.size_offset + WASM_PADDED_U32_LEB_BYTES, tpl.file_offset);

    const header = wasmTemplateHeader(tpl);
    const starter = wasmTemplateStarter(tpl);
    assert.notEqual(header, null);
    assert.notEqual(starter, null);
    assert.equal(header?.length, tpl.file_offset);

    const mat = materializeWasmTemplate(tpl);
    if (mat.ok === false) assert.fail(`${tpl.name}: ${mat.message}`);
    assert.equal(mat.bytes.length, tpl.file_offset + tpl.capacity);
    assert.equal(mat.usedLength, starter!.length);

    // Every section header in the container uses an exact 5-byte padded u32 LEB128.
    const containerCheck = validatePaddedWasmContainer(mat.bytes);
    if (containerCheck.ok === false) assert.fail(`${tpl.name}: ${containerCheck.message}`);
    assert.equal(containerCheck.sections >= 5, true);

    // Function body_size header at size_offset is a 5-byte padded u32 LEB128 equal to capacity.
    const bodySize = decodePaddedU32Leb(mat.bytes, tpl.size_offset);
    if (bodySize.ok === false) assert.fail(bodySize.message);
    assert.equal(bodySize.value, tpl.capacity);
    assert.equal(bodySize.length, 5);

    // Slack bytes [usedLength .. capacity - 2] are 0x00 (unreachable) and byte capacity - 1 is 0x0b (end).
    for (let i = mat.usedLength; i < tpl.capacity - 1; i++) {
      assert.equal(mat.bytes[tpl.file_offset + i], WASM_TRAP_BYTE, `${tpl.name} slack byte ${String(i)}`);
    }
    assert.equal(mat.bytes[tpl.file_offset + tpl.capacity - 1], WASM_END_BYTE);

    // Slot header validator and V8 WebAssembly.validate both accept the image.
    const slotOk = validateWasmSlotHeader(mat.bytes, mat.slot);
    if (slotOk.ok === false) assert.fail(`${tpl.name}: ${slotOk.message}`);
    assert.equal(wasmApi.validate(Uint8Array.from(mat.bytes)), true, `${tpl.name} failed V8 validate`);

    // Unpopulated slot (usedLength = 0) also validates and traps if called.
    const emptyMat = materializeWasmTemplate(tpl, []);
    if (emptyMat.ok === false) assert.fail(`${tpl.name} empty: ${emptyMat.message}`);
    assert.equal(wasmApi.validate(Uint8Array.from(emptyMat.bytes)), true, `${tpl.name} empty failed V8 validate`);
  }

  // Instantiate and execute each template's starter export under V8.
  const coreMat = materializeWasmTemplate(findWasmTemplate("wasm32-core")!);
  if (coreMat.ok === false) assert.fail(coreMat.message);
  const coreInst = await wasmApi.instantiate(Uint8Array.from(coreMat.bytes));
  const leafMain = coreInst.instance.exports.leaf_main as (ptr: number, len: number) => number;
  assert.equal(leafMain(0, 42), 42);
  assert.notEqual(coreInst.instance.exports.memory, undefined);

  const simdMat = materializeWasmTemplate(findWasmTemplate("wasm32-core-simd")!);
  if (simdMat.ok === false) assert.fail(simdMat.message);
  const simdInst = await wasmApi.instantiate(Uint8Array.from(simdMat.bytes));
  const simdMain = simdInst.instance.exports.simd_main as (ptr: number, len: number) => number;
  assert.equal(simdMain(16, 128), 128);

  const wasiMat = materializeWasmTemplate(findWasmTemplate("wasm32-wasi")!);
  if (wasiMat.ok === false) assert.fail(wasiMat.message);
  const wasiInst = await wasmApi.instantiate(Uint8Array.from(wasiMat.bytes), {
    [WASI_PREVIEW1_MODULE]: {
      fd_write: () => 0,
      proc_exit: () => undefined,
    },
  });
  const startFn = wasiInst.instance.exports._start as () => void;
  startFn();
  assert.notEqual(wasiInst.instance.exports.memory, undefined);

  const browserMat = materializeWasmTemplate(findWasmTemplate("wasm32-browser")!);
  if (browserMat.ok === false) assert.fail(browserMat.message);
  const browserInst = await wasmApi.instantiate(Uint8Array.from(browserMat.bytes));
  const runFn = browserInst.instance.exports.run as (ptr: number, len: number) => number;
  assert.equal(runFn(0, 77), 77);

  const core64Mat = materializeWasmTemplate(findWasmTemplate("wasm64-core")!);
  if (core64Mat.ok === false) assert.fail(core64Mat.message);
  const core64Inst = await wasmApi.instantiate(Uint8Array.from(core64Mat.bytes));
  const leaf64 = core64Inst.instance.exports.leaf_main as (ptr: bigint, len: bigint) => bigint;
  assert.equal(leaf64(0n, 42n), 42n);
  assert.notEqual(core64Inst.instance.exports.memory, undefined);

  const simd64Mat = materializeWasmTemplate(findWasmTemplate("wasm64-core-simd")!);
  if (simd64Mat.ok === false) assert.fail(simd64Mat.message);
  const simd64Inst = await wasmApi.instantiate(Uint8Array.from(simd64Mat.bytes));
  const simd64 = simd64Inst.instance.exports.simd_main as (ptr: bigint, len: bigint) => bigint;
  assert.equal(simd64(16n, 128n), 128n);

  const browser64Mat = materializeWasmTemplate(findWasmTemplate("wasm64-browser")!);
  if (browser64Mat.ok === false) assert.fail(browser64Mat.message);
  const browser64Inst = await wasmApi.instantiate(Uint8Array.from(browser64Mat.bytes));
  const run64 = browser64Inst.instance.exports.run as (ptr: bigint, len: bigint) => bigint;
  assert.equal(run64(0n, 77n), 77n);
});

test("in-place edits inside a fixed wasm32 slot keep every container offset invariant", async () => {
  const tpl = findWasmTemplate("wasm32-core")!;
  const before = materializeWasmTemplate(tpl);
  if (before.ok === false) assert.fail(before.message);

  // Replace starter (returns len) with (ptr + len): 0 locals, local.get 0, local.get 1, i32.add, return.
  const sumBody = [0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0f];
  const after = materializeWasmTemplate(tpl, sumBody);
  if (after.ok === false) assert.fail(after.message);

  assert.equal(after.bytes.length, before.bytes.length);
  for (let i = 0; i < tpl.file_offset; i++) {
    assert.equal(after.bytes[i], before.bytes[i], `header byte ${String(i)} shifted`);
  }
  assert.equal(wasmApi.validate(Uint8Array.from(after.bytes)), true);
  const inst = await wasmApi.instantiate(Uint8Array.from(after.bytes));
  const fn = inst.instance.exports.leaf_main as (a: number, b: number) => number;
  assert.equal(fn(13, 29), 42);
});

test("template materialization and container validation fail closed on negative fixtures", () => {
  const tpl = findWasmTemplate("wasm32-core")!;
  assert.equal(findWasmTemplate("no-such-wasm-template"), null);

  // Starter exceeding capacity - 1 (must reserve closing 0x0b).
  const over = materializeWasmTemplate(tpl, new Array<number>(tpl.capacity).fill(0x00));
  assert.equal(over.ok, false);
  if (over.ok === false) assert.equal(over.code, "capacity-overflow");

  // Non-0x00 slack byte (0x01 nop or 0xcc x86 int3) refused.
  const mat = materializeWasmTemplate(tpl);
  if (mat.ok === false) assert.fail(mat.message);

  const badSlack = mat.bytes.slice();
  badSlack[tpl.file_offset + mat.usedLength + 2] = 0x01;
  const slackRes = validateWasmSlotHeader(badSlack, mat.slot);
  assert.equal(slackRes.ok, false);
  if (slackRes.ok === false) assert.equal(slackRes.code, "outside-span-changed");

  // Missing closing 0x0b refused.
  const badEnd = mat.bytes.slice();
  badEnd[tpl.file_offset + tpl.capacity - 1] = 0x00;
  const endRes = validateWasmSlotHeader(badEnd, mat.slot);
  assert.equal(endRes.ok, false);
  if (endRes.ok === false) assert.equal(endRes.code, "slot-missing-end");

  // Unpadded minimal LEB128 section size refused by container validator.
  const badPadded = mat.bytes.slice();
  badPadded[9] = 0x07; // minimal LEB128 instead of 5-byte padded 0x87 0x80 0x80 0x80 0x00
  const padRes = validatePaddedWasmContainer(badPadded);
  assert.equal(padRes.ok, false);
  if (padRes.ok === false) assert.equal(padRes.code, "leb128-unpadded");
});

test("CLI --template accepts wasm32 templates, enforces target/abi/range rules, and fails closed without writing", () => {
  for (const tpl of WASM_TEMPLATES) {
    const dir = join(fresh(), tpl.name);
    const res = runCli(["create", dir, "--template", tpl.name]);
    assert.equal(res.status, 1, tpl.name + ": " + res.stdout + res.stderr);
    assert.equal(json(res).code, "target-not-implemented");
    assert.equal(existsSync(dir), false);

    // Matching explicit --target is accepted up to the fail-closed verifier gate.
    const dirWithTarget = join(fresh(), tpl.name + "-target");
    const resWithTarget = runCli(["create", dirWithTarget, "--template", tpl.name, "--target", tpl.target]);
    assert.equal(resWithTarget.status, 1);
    assert.equal(json(resWithTarget).code, "target-not-implemented");
    assert.equal(existsSync(dirWithTarget), false);
  }

  // Mismatched --target exits 2.
  const wrongTarget = runCli(["create", join(fresh(), "bad-t"), "--template", "wasm32-wasi", "--target", "wasm32-browser"]);
  assert.equal(wrongTarget.status, 2);

  // Passing --abi or --range with a wasm template exits 2.
  const withAbi = runCli(["create", join(fresh(), "bad-a"), "--template", "wasm32-core", "--abi", "zerolang-wasm32-leaf-v1"]);
  assert.equal(withAbi.status, 2);

  const withRange = runCli(["create", join(fresh(), "bad-r"), "--template", "wasm32-core", "--range", "x:0:64"]);
  assert.equal(withRange.status, 2);

  // Oversized --leaf override is refused with capacity-overflow before target-not-implemented.
  const overLeaf = runCli([
    "create",
    join(fresh(), "over-leaf"),
    "--template",
    "wasm32-core",
    "--leaf",
    "00 ".repeat(257).trim(),
  ]);
  assert.equal(overLeaf.status, 1);
  assert.equal(json(overLeaf).code, "capacity-overflow");
});
