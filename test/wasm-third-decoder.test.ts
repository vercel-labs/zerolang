/**
 * Tests for the CI-only `wasm-tools 1.264.0` WebAssembly decode cross-check harness
 * (`scripts/wasm-third-decoder/`).
 *
 * Unit tests for dump parsing and disagreement detection run everywhere. Live
 * `wasm-tools 1.264.0` corpus cross-checks run on Linux when `wasm-tools` 1.264.0 is
 * installed (or `ZEROLANG_WASM_TOOLS` is set) and skip otherwise so local `pnpm test`
 * stays dependency-free, matching `test/third-decoder.test.ts`.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  compareInsnsAgainstWasmTools,
  compareModuleAgainstWasmTools,
  normalizeWasmToolsOperands,
} from "../scripts/wasm-third-decoder/compare.ts";
import {
  buildCoreOpcodeCorpus,
  buildPaddedSlotCorpusModule,
  buildSimdOpcodeCorpus,
  collectWasmCorpus,
  runWasmCorpusCheck,
} from "../scripts/wasm-third-decoder/corpus.ts";
import {
  WASM_TOOLS_VERSION,
  dumpWasmInstructions,
  dumpWasmModule,
  parseWasmToolsDump,
  validateWasmModule,
  wasmToolsBinary,
  type WasmToolsInsn,
} from "../scripts/wasm-third-decoder/oracle.ts";
import { decodeWasmInstructions, decodeWasmModule } from "../src/wasm/decode.ts";

const bin = wasmToolsBinary();
const unavailable = bin.ok === false ? `wasm-tools ${WASM_TOOLS_VERSION} unavailable: ${bin.message}` : false;

test("wasm-tools dump parser and comparator catch count, offset, length, mnemonic, operand, and section mismatches", () => {
  const sampleDump = [
    "  0x0 | 00 61 73 6d | version 1 (Module)",
    "      | 01 00 00 00",
    "  0x8 | 01 84 80 80 | type section",
    "      | 80 00      ",
    " 0x12 | 03 82 80 80 | func section",
    "      | 80 00      ",
    " 0x1a | 0a 90 80 80 | code section",
    "      | 80 00      ",
    "============== func 0 ====================",
    " 0x21 | 8a 80 80 80 | size of function",
    "      | 00         ",
    " 0x26 | 00          | 0 local blocks",
    " 0x27 | 41 2a       | i32_const value:42",
    " 0x29 | 0f          | return",
    " 0x2a | 0b          | end",
  ].join("\n");

  const parsed = parseWasmToolsDump(sampleDump, WASM_TOOLS_VERSION);
  if (parsed.ok === false) assert.fail(parsed.message);
  assert.equal(parsed.sections.length, 3);
  assert.equal(parsed.functions.length, 1);
  assert.equal(parsed.functions[0]?.insns.length, 3);

  // Unknown opcode marker `??` fails closed.
  const badParsed = parseWasmToolsDump(
    "============== func 0 ====================\n 0x26 | 00 | 0 local blocks\n 0x27 | fd 9a 01 | ??\n",
    WASM_TOOLS_VERSION,
  );
  assert.equal(badParsed.ok, false);

  const ours = decodeWasmInstructions([0x41, 0x2a, 0x0f]);
  if (ours.ok === false) assert.fail(ours.message);

  const matching: WasmToolsInsn[] = [
    { offset: 0, length: 2, bytesHex: "41 2a", opName: "i32_const", rest: "value:42" },
    { offset: 2, length: 1, bytesHex: "0f", opName: "return", rest: "" },
  ];
  assert.deepEqual(compareInsnsAgainstWasmTools("t", ours.insns, matching), []);
  assert.equal(compareInsnsAgainstWasmTools("t", ours.insns, matching.slice(0, 1))[0]?.field, "insn-count");
  assert.equal(
    compareInsnsAgainstWasmTools("t", ours.insns, [{ ...matching[0]!, offset: 1 }, matching[1]!])[0]?.field,
    "offset",
  );
  assert.equal(
    compareInsnsAgainstWasmTools("t", ours.insns, [{ ...matching[0]!, length: 3 }, matching[1]!])[0]?.field,
    "length",
  );
  assert.equal(
    compareInsnsAgainstWasmTools("t", ours.insns, [{ ...matching[0]!, opName: "i64_const" }, matching[1]!])[0]?.field,
    "mnemonic",
  );
  assert.equal(
    compareInsnsAgainstWasmTools("t", ours.insns, [{ ...matching[0]!, rest: "value:99" }, matching[1]!])[0]?.field,
    "operands",
  );

  // Operand normalization handles signed i64, IEEE-754 bits, memarg+lane, and v128.
  assert.equal(normalizeWasmToolsOperands({ kind: "i64", lo: 0, hi: 0 }, "value:-1"), "0xffffffffffffffff");
  assert.equal(
    normalizeWasmToolsOperands({ kind: "f32", bits: 0 }, "value:Ieee32(1065353216)"),
    "f32:0x3f800000",
  );
  assert.equal(
    normalizeWasmToolsOperands(
      { kind: "memarg_lane", align: 2, offset: 4, offsetHi: 0, lane: 1, memIdx: 0 },
      "memarg:MemArg { align: 2, max_align: 2, offset: 4, target: Memory(0), ordering: None } lane:1",
    ),
    "align=2 offset=4 lane=1",
  );
  assert.equal(
    normalizeWasmToolsOperands(
      { kind: "memarg_lane", align: 2, offset: 4, offsetHi: 0, lane: 1, memIdx: 1 },
      "memarg:MemArg { align: 2, max_align: 2, offset: 4, target: Memory(1), ordering: None } lane:1",
    ),
    "mem=1 align=2 offset=4 lane=1",
  );
  assert.equal(
    normalizeWasmToolsOperands(
      { kind: "memarg", align: 0, offset: 0, offsetHi: 1, memIdx: 0 },
      "memarg:MemArg { align: 0, max_align: 3, offset: 4294967296, target: Memory(0), ordering: None }",
    ),
    "align=0 offset=0x0000000100000000",
  );
  assert.equal(
    normalizeWasmToolsOperands(
      { kind: "memarg", align: 2, offset: 16, offsetHi: 0, memIdx: 1 },
      "memarg:MemArg { align: 2, max_align: 2, offset: 16, target: Memory(1), ordering: None }",
    ),
    "mem=1 align=2 offset=16",
  );

  // Section mismatch detection.
  const modBytes = buildPaddedSlotCorpusModule();
  const decodedMod = decodeWasmModule(modBytes);
  if (decodedMod.ok === false) assert.fail(decodedMod.message);
  const badSecDump = {
    ok: true as const,
    version: WASM_TOOLS_VERSION,
    sections: [{ offset: 999, name: "type" }],
    functions: [],
  };
  assert.equal(compareModuleAgainstWasmTools("m", decodedMod.module, badSecDump)[0]?.field, "section-count");
});

test("wasm-tools 1.264.0 agrees with our decoders across all Core, 0xfc, SIMD opcodes, and the full corpus", { skip: unavailable }, async () => {
  const core = buildCoreOpcodeCorpus();
  const coreOurs = decodeWasmInstructions(core);
  if (coreOurs.ok === false) assert.fail(coreOurs.message);
  const coreDump = dumpWasmInstructions(core);
  if (coreDump.ok === false) assert.fail(coreDump.message);
  assert.deepEqual(compareInsnsAgainstWasmTools("core", coreOurs.insns, coreDump.insns), []);

  const simd = buildSimdOpcodeCorpus();
  const simdOurs = decodeWasmInstructions(simd);
  if (simdOurs.ok === false) assert.fail(simdOurs.message);
  const simdDump = dumpWasmInstructions(simd);
  if (simdDump.ok === false) assert.fail(simdDump.message);
  assert.deepEqual(compareInsnsAgainstWasmTools("simd", simdOurs.insns, simdDump.insns), []);

  const mod = buildPaddedSlotCorpusModule();
  const modVal = validateWasmModule(mod);
  if (modVal.ok === false) assert.fail(modVal.message);
  const modDump = dumpWasmModule(mod);
  if (modDump.ok === false) assert.fail(modDump.message);
  const modOurs = decodeWasmModule(mod);
  if (modOurs.ok === false) assert.fail(modOurs.message);
  assert.deepEqual(compareModuleAgainstWasmTools("padded", modOurs.module, modDump), []);

  const corpus = await collectWasmCorpus();
  const checked = await runWasmCorpusCheck(corpus);
  if (checked.ok === false) assert.fail(checked.message);
  assert.deepEqual(
    checked.summary.disagreements.map((d) => d.message),
    [],
  );
  assert.equal(checked.summary.version, WASM_TOOLS_VERSION);
  assert.equal(checked.summary.instructionsChecked > 400, true);
});
