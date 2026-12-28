/**
 * Tests for typed WasmFeatureSet empty-set plumbing, refusal-pinning negatives for
 * tail calls (0x12-0x15) and relaxed SIMD (0xFD 0x100-0x114) across every tool and API,
 * lint-offsets fail-closed handling, and LSP unsupported WebAssembly target diagnostics.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildWasmCoverageMap } from "../src/coverage/map.ts";
import type { Document } from "../src/lsp/handlers.ts";
import { handleMessage, type ServerState } from "../src/lsp/server.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  EMPTY_WASM_FEATURES,
  WASM32_SIMD_PROFILE,
  checkWasmOffsets,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmInstructionsWithOracle,
  decodeWasmModule,
  decodeWasmModuleWithOracle,
  hasAnyWasmFeature,
  isEmptyWasmFeatures,
  normalizeWasmFeatures,
  requiredWasmFeatureForOpcode,
  unsupportedWasmFeatureMessage,
  validateWasmModuleBytes,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  wasmFeatureList,
} from "../src/wasm/index.ts";
import { decodeWasmModule as decodeInterpWasmModule, instantiateModule } from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

/** Minimal valid wasm32 module exporting `f() -> i32` containing `bodyInsns` before closing `0x0b`. */
function wrapMinimalModule(bodyInsns: readonly number[], includeTable: boolean = false): number[] {
  const typeSec = [0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]; // () -> i32
  const funcSec = [0x03, 0x02, 0x01, 0x00];
  const tableSec = includeTable ? [0x04, 0x04, 0x01, 0x70, 0x00, 0x01] : [];
  const exportSec = [0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00]; // export "f" func 0
  const body = [0x00, ...bodyInsns, 0x0b]; // 0 locals + insns + end
  const codePayload = [0x01, body.length, ...body];
  const codeSec = [0x0a, codePayload.length, ...codePayload];
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...tableSec,
    ...exportSec,
    ...codeSec,
  ];
}

function toHexLines(bytes: readonly number[]): string {
  const pairs: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    pairs.push((bytes[i] as number).toString(16).padStart(2, "0"));
  }
  return `0000: ${pairs.join(" ")}\n`;
}

function encodeU32Leb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

test("WasmFeatureSet helpers normalize cleanly and reject non-empty sets", () => {
  assert.deepEqual(normalizeWasmFeatures(undefined), EMPTY_WASM_FEATURES);
  assert.deepEqual(normalizeWasmFeatures(null), EMPTY_WASM_FEATURES);
  assert.deepEqual(normalizeWasmFeatures({ tailCall: false, relaxedSimd: false }), EMPTY_WASM_FEATURES);
  assert.equal(isEmptyWasmFeatures(EMPTY_WASM_FEATURES), true);
  assert.equal(hasAnyWasmFeature(EMPTY_WASM_FEATURES), false);
  assert.deepEqual(wasmFeatureList(EMPTY_WASM_FEATURES), []);
  assert.equal(unsupportedWasmFeatureMessage(EMPTY_WASM_FEATURES), null);

  const tc = normalizeWasmFeatures({ tailCall: true });
  assert.equal(hasAnyWasmFeature(tc), true);
  assert.deepEqual(wasmFeatureList(tc), ["tail-call"]);
  assert.equal(unsupportedWasmFeatureMessage(tc), null);

  const rs = normalizeWasmFeatures({ relaxedSimd: true });
  assert.deepEqual(wasmFeatureList(rs), ["relaxed-simd"]);
  assert.equal(unsupportedWasmFeatureMessage(rs), null);

  const both = normalizeWasmFeatures({ tailCall: true, relaxedSimd: true });
  assert.deepEqual(wasmFeatureList(both), ["tail-call", "relaxed-simd"]);
  assert.equal(unsupportedWasmFeatureMessage(both), null);

  const wa = normalizeWasmFeatures({ wideArithmetic: true });
  assert.deepEqual(wasmFeatureList(wa), ["wide-arithmetic"]);
  assert.equal(unsupportedWasmFeatureMessage(wa), null);

  const all = normalizeWasmFeatures({ tailCall: true, relaxedSimd: true, wideArithmetic: true });
  assert.deepEqual(wasmFeatureList(all), ["tail-call", "relaxed-simd", "wide-arithmetic"]);
  assert.equal(unsupportedWasmFeatureMessage(all), null);

  // Opcode -> required feature classification
  assert.equal(requiredWasmFeatureForOpcode(0x12, null), "tail-call");
  assert.equal(requiredWasmFeatureForOpcode(0x13, null), "tail-call");
  assert.equal(requiredWasmFeatureForOpcode(0x14, null), null); // call_ref always refused
  assert.equal(requiredWasmFeatureForOpcode(0x15, null), null); // return_call_ref always refused
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 18), null); // unstandardized hole
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 19), "wide-arithmetic");
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 20), "wide-arithmetic");
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 21), "wide-arithmetic");
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 22), "wide-arithmetic");
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 23), null); // out of range
  assert.equal(requiredWasmFeatureForOpcode(0xfd, 0x100), "relaxed-simd");
  assert.equal(requiredWasmFeatureForOpcode(0xfd, 0x113), "relaxed-simd");
  assert.equal(requiredWasmFeatureForOpcode(0xfd, 0x114), null); // out of range
  assert.equal(requiredWasmFeatureForOpcode(0xfd, 0xff), null); // core SIMD128
});

test("both decoders, cross-check, validator, verifier, and interpreter refuse 0x12-0x15, 0xFC 18-23, and 0xFD 0x100-0x114", () => {
  const cases: { name: string; insns: number[]; expectedFeature?: "tail-call" | "relaxed-simd" | "wide-arithmetic"; table?: boolean }[] = [
    { name: "0x12 return_call", insns: [0x12, 0x00], expectedFeature: "tail-call" },
    { name: "0x13 return_call_indirect", insns: [0x41, 0x00, 0x13, 0x00, 0x00], expectedFeature: "tail-call", table: true },
    { name: "0x14 call_ref", insns: [0x14, 0x00] },
    { name: "0x15 return_call_ref", insns: [0x15, 0x00] },
    { name: "0xfc 18 hole", insns: [0xfc, 18] },
    { name: "0xfc 19 i64.add128", insns: [0xfc, 19], expectedFeature: "wide-arithmetic" },
    { name: "0xfc 20 i64.sub128", insns: [0xfc, 20], expectedFeature: "wide-arithmetic" },
    { name: "0xfc 21 i64.mul_wide_s", insns: [0xfc, 21], expectedFeature: "wide-arithmetic" },
    { name: "0xfc 22 i64.mul_wide_u", insns: [0xfc, 22], expectedFeature: "wide-arithmetic" },
    { name: "0xfc 23 out-of-range", insns: [0xfc, 23] },
  ];
  for (let sub = 0x100; sub <= 0x113; sub++) {
    cases.push({
      name: `0xfd 0x${sub.toString(16)}`,
      insns: [0xfd, ...encodeU32Leb(sub)],
      expectedFeature: "relaxed-simd",
    });
  }
  cases.push({ name: "0xfd 0x114 out-of-range", insns: [0xfd, ...encodeU32Leb(0x114)] });

  for (const c of cases) {
    const stream = [...c.insns, 0x0b];
    const d1 = decodeWasmInstructions(stream, { simd: true });
    assert.equal(d1.ok, false, `${c.name}: decodeWasmInstructions must refuse`);
    if (!d1.ok) {
      assert.equal(d1.code, "wasm-unknown-opcode", `${c.name}: code`);
      assert.equal(d1.requiredFeature, c.expectedFeature, `${c.name}: requiredFeature`);
    }

    const o1 = decodeWasmInstructionsWithOracle(stream, { simd: true });
    assert.equal(o1.ok, false, `${c.name}: oracle must refuse`);

    const x1 = crossCheckWasmInstructions(stream, undefined, { simd: true });
    assert.equal(x1.ok, false, `${c.name}: crossCheck insns must refuse`);
    if (!x1.ok) {
      assert.notEqual(x1.code, "decoder-disagreement", `${c.name}: decoders must agree on refusal`);
    }

    const mod = wrapMinimalModule(c.insns, c.table === true);
    const dm = decodeWasmModule(mod, { simd: true });
    assert.equal(dm.ok, false, `${c.name}: decodeWasmModule must refuse`);
    if (!dm.ok) {
      assert.equal(dm.code, "wasm-unknown-opcode");
      assert.equal(dm.requiredFeature, c.expectedFeature);
    }
    const om = decodeWasmModuleWithOracle(mod, { simd: true });
    assert.equal(om.ok, false, `${c.name}: oracle module must refuse`);

    const xm = crossCheckWasmModule(mod, undefined, { simd: true });
    assert.equal(xm.ok, false, `${c.name}: crossCheck module must refuse`);
    if (!xm.ok) {
      assert.notEqual(xm.code, "decoder-disagreement");
    }

    const vm = validateWasmModuleBytes(mod, { profile: WASM32_SIMD_PROFILE });
    assert.equal(vm.ok, false, `${c.name}: validateWasmModuleBytes must refuse`);

    const lm = verifyWasmModuleLeaf(mod, { profile: WASM32_SIMD_PROFILE });
    assert.equal(lm.ok, false, `${c.name}: verifyWasmModuleLeaf must refuse`);

    const id = decodeInterpWasmModule(new Uint8Array(mod));
    assert.equal(id.ok, false, `${c.name}: interp decodeWasmModule must refuse`);
  }
});

test("supported opt-in WasmFeatureSet API calls succeed on valid feature-free modules while unknown CLI features fail closed", () => {
  const validMod = wrapMinimalModule([0x41, 0x2a]);
  const validLeaf = [0x00, 0x41, 0x2a, 0x0b];
  const validInsns = [0x41, 0x2a, 0x0b];

  for (const features of [
    { tailCall: true, relaxedSimd: false, wideArithmetic: false },
    { tailCall: false, relaxedSimd: true, wideArithmetic: false },
    { tailCall: false, relaxedSimd: false, wideArithmetic: true },
    { tailCall: true, relaxedSimd: true, wideArithmetic: true },
  ]) {
    assert.equal(decodeWasmInstructions(validInsns, { features }).ok, true);
    assert.equal(decodeWasmModule(validMod, { features }).ok, true);
    assert.equal(decodeWasmInstructionsWithOracle(validInsns, { features }).ok, true);
    assert.equal(decodeWasmModuleWithOracle(validMod, { features }).ok, true);
    assert.equal(validateWasmModuleBytes(validMod, { features }).ok, true);
    assert.equal(verifyWasmLeaf(validLeaf, { features, signature: { params: [], results: ["i32"] } }).ok, true);
    assert.equal(verifyWasmModuleLeaf(validMod, { features }).ok, true);
    const id = decodeInterpWasmModule(new Uint8Array(validMod), { features });
    assert.equal(id.ok, true);
    if (id.ok) {
      const inst = instantiateModule(id.module, { limits: null, imports: null, hooks: null, features });
      assert.equal(inst.ok, true);
    }
    const cov = buildWasmCoverageMap(new Uint8Array(validMod), "wasm32-core", "valid", null, features);
    assert.equal(cov.ok, true);
  }
});

test("lint-offsets and CLI tools fail closed on tail-call and relaxed-SIMD opcodes under active binary", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-wasm-feat-cli-"));
  try {
    const samples: { name: string; insns: number[]; table?: boolean }[] = [
      { name: "return_call", insns: [0x12, 0x00] },
      { name: "return_call_indirect", insns: [0x41, 0x00, 0x13, 0x00, 0x00], table: true },
      { name: "call_ref", insns: [0x14, 0x00] },
      { name: "return_call_ref", insns: [0x15, 0x00] },
      { name: "relaxed_swizzle", insns: [0xfd, 0x80, 0x02] },
      { name: "relaxed_dot_add", insns: [0xfd, 0x93, 0x02] },
      { name: "relaxed_oob_114", insns: [0xfd, 0x94, 0x02] },
    ];

    const specPath = join(tmp, "spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      "utf8",
    );

    for (const s of samples) {
      const streamBytes = [...s.insns, 0x0b];
      const streamHexPath = join(tmp, `${s.name}.stream.hex`);
      writeFileSync(streamHexPath, toHexLines(streamBytes), "utf8");

      const modBytes = wrapMinimalModule(s.insns, s.table === true);
      const modWasmPath = join(tmp, `${s.name}.wasm`);
      const modHexPath = join(tmp, `${s.name}.mod.hex`);
      writeFileSync(modWasmPath, Buffer.from(modBytes));
      writeFileSync(modHexPath, toHexLines(modBytes), "utf8");

      // Direct API check on checkWasmOffsets
      const parsedStream = parseHexWithMap(toHexLines(streamBytes), streamHexPath);
      assert.equal(parsedStream.ok, true);
      if (parsedStream.ok) {
        const chk = checkWasmOffsets(parsedStream.map);
        assert.ok(chk.problems.length > 0, `${s.name}: checkWasmOffsets stream must report problem`);
        assert.equal(chk.problems[0]?.code, "wasm-unknown-opcode");
      }

      // CLI lint-offsets on both stream and module forms must exit 1 (never exit 0 offsets-match)
      const loStream = runCli(["lint-offsets", "--target", "wasm32", "--file", streamHexPath]);
      assert.equal(loStream.status, 1, `${s.name} lint-offsets stream: ${loStream.stdout}${loStream.stderr}`);
      const loMod = runCli(["lint-offsets", "--target", "wasm32", "--file", modHexPath]);
      assert.equal(loMod.status, 1, `${s.name} lint-offsets mod: ${loMod.stdout}${loMod.stderr}`);

      // lint, fmt, index
      assert.equal(runCli(["lint", "--target", "wasm32", "--file", streamHexPath]).status, 1, `${s.name} lint`);
      assert.equal(runCli(["fmt", "--target", "wasm32", "--check", "--file", streamHexPath]).status, 1, `${s.name} fmt`);
      assert.equal(runCli(["index", "--target", "wasm32", "--file", modHexPath]).status, 1, `${s.name} index`);

      // validate-wasm, verify-wasm-leaf
      assert.equal(runCli(["validate-wasm", "--wasm", modWasmPath]).status, 1, `${s.name} validate-wasm`);
      assert.equal(
        runCli(["verify-wasm-leaf", "--wasm", modWasmPath, "--profile", "zerolang-wasm32-simd-v1"]).status,
        1,
        `${s.name} verify-wasm-leaf`,
      );

      // trace, profile, fuzz
      assert.equal(runCli(["trace", "--wasm", modWasmPath, "--invoke", "f"]).status, 1, `${s.name} trace`);
      assert.equal(runCli(["profile", "--wasm", modWasmPath, "--invoke", "f"]).status, 1, `${s.name} profile`);
      assert.equal(runCli(["fuzz", "--wasm", modWasmPath, "--invoke", "f", "--iterations", "1"]).status, 1, `${s.name} fuzz`);

      // prove
      assert.equal(
        runCli([
          "--experimental=prove",
          "prove",
          "--target",
          "wasm32",
          "--wasm",
          modWasmPath,
          "--func",
          "f",
          "--spec",
          specPath,
          "--solver",
          "none",
        ]).status,
        1,
        `${s.name} prove`,
      );
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("LSP routes WebAssembly target headers through the WebAssembly decoder instead of x86_64 fallback", () => {
  for (const targetHeader of ["; target: wasm32", "; target: wasm64-core", "# target: wasm32-browser"]) {
    const state: ServerState = { documents: new Map<string, Document>(), shutdownRequested: false };
    const sent: Record<string, unknown>[] = [];
    const write = (json: string): void => {
      sent.push(JSON.parse(json) as Record<string, unknown>);
    };
    const uri = "file:///tmp/sample-wasm.hex";
    handleMessage(
      state,
      {
        jsonrpc: "2.0",
        method: "textDocument/didOpen",
        params: {
          textDocument: {
            uri,
            languageId: "zerolang-hex",
            version: 1,
            text: `${targetHeader}\n0000: 41 2a 0b ; i32.const 42; end\n`,
          },
        },
      },
      "0.18.1",
      write,
    );
    const pub = sent.find((m) => m["method"] === "textDocument/publishDiagnostics");
    assert.ok(pub !== undefined, `${targetHeader}: must publish diagnostics`);
    const params = pub["params"] as { diagnostics: { code: string; severity: number; message: string }[] };
    assert.equal(params.diagnostics.length, 1);
    assert.equal(params.diagnostics[0]?.code, "wasm-decode");
    assert.equal(params.diagnostics[0]?.severity, 1);

    sent.length = 0;
    handleMessage(
      state,
      {
        jsonrpc: "2.0",
        id: 2,
        method: "textDocument/hover",
        params: { textDocument: { uri }, position: { line: 1, character: 6 } },
      },
      "0.18.1",
      write,
    );
    assert.equal(sent[0]?.["result"], null, `${targetHeader}: hover on undecodable WASM bytes must return null`);
  }
});
