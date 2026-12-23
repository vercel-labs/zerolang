/**
 * Step 9 verifier soundness tests:
 *   1. Unified primary WebAssembly decoder (`src/wasm/decode.ts` + `src/wasm/interp/decode.ts`)
 *      with the independent oracle (`src/wasm/oracle.ts`) at 0 differential mismatches.
 *   2. WebAssembly verifier-vs-execution fuzzing across memory bounds/wraparound, bounded loops,
 *      control flow, memory sub-regions/bulk ops, and call graphs/tables (0 soundness bypasses).
 *   3. Negative control proving the execution oracle catches OOB traps, non-termination, and
 *      memory-isolation violations when a verifier fails open.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM_TEMPLATES,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmModule as decodePrimaryWasmModule,
  decodeWasmModuleWithOracle,
  isWasm64Target,
  isWasmThreadsTarget,
  materializeWasmTemplate,
  verifyWasmModuleLeaf,
  type WasmLeafVerifyResult,
  type WasmMemorySubRegion,
} from "../src/wasm/index.ts";
import {
  MAX_BLOCK_DEPTH,
  MAX_FUNC_LOCALS,
  decodeWasmModule as decodeInterpWasmModule,
  lowerDecodedWasmModule,
} from "../src/wasm/interp/decode.ts";
import {
  checkWasmCandidateSoundness,
  generateWasmFuzzCandidates,
  makeRng,
  runWasmFuzzCampaign,
  sleb,
  uleb,
  type WasmFuzzCandidate,
  type WasmVerifierFn,
} from "./wasm-verifier-soundness-harness.ts";

function buildMinimalModule(
  params: readonly number[],
  results: readonly number[],
  locals: readonly (readonly [number, number])[],
  body: readonly number[],
): Uint8Array {
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...uleb(payload.length), ...payload];
  const localBytes: number[] = [...uleb(locals.length)];
  for (const [c, vt] of locals) localBytes.push(...uleb(c), vt);
  const bodyPayload = [...localBytes, ...body, 0x0b];
  const code = [...uleb(bodyPayload.length), ...bodyPayload];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x01, 1, 1]),
    ...sec(7, [1, 5, 0x65, 0x6e, 0x74, 0x72, 0x79, 0x00, 0]),
    ...sec(10, [1, ...code]),
  ]);
}

test("step9 unified wasm decoder agrees with independent oracle and interpreter lowering with 0 mismatches", () => {
  const corpus: { id: string; bytes: Uint8Array; memory64: boolean; threads: boolean }[] = [];

  for (const tpl of WASM_TEMPLATES) {
    const mat = materializeWasmTemplate(tpl);
    assert.equal(mat.ok, true, `template ${tpl.name} should materialize`);
    if (mat.ok) {
      corpus.push({
        id: `template:${tpl.name}`,
        bytes: new Uint8Array(mat.bytes),
        memory64: isWasm64Target(tpl.target),
        threads: isWasmThreadsTarget(tpl.target),
      });
    }
  }

  const generated = generateWasmFuzzCandidates(0x9a55c0de);
  for (const c of generated) {
    corpus.push({ id: c.id, bytes: c.bytes, memory64: false, threads: false });
  }

  // Also mutate random bytes across generated modules to exercise error-path parity vs the oracle.
  const rng = makeRng(0xbad1dea5);
  for (let m = 0; m < 200; m++) {
    const base = generated[m % generated.length]!.bytes;
    const mutated = new Uint8Array(base);
    const pos = Math.floor(rng() * mutated.length);
    mutated[pos] = ((mutated[pos] as number) ^ (1 + Math.floor(rng() * 255))) & 0xff;
    corpus.push({ id: `mut-${String(m)}`, bytes: mutated, memory64: false, threads: false });
  }

  let checkedModules = 0;
  let checkedInsns = 0;
  let acceptedBoth = 0;
  let rejectedBoth = 0;

  for (const item of corpus) {
    checkedModules += 1;
    const arr = Array.from(item.bytes);
    const primary = decodePrimaryWasmModule(item.bytes, { simd: true, memory64: item.memory64, threads: item.threads });
    const oracle = decodeWasmModuleWithOracle(arr, { simd: true, memory64: item.memory64, threads: item.threads });
    assert.equal(
      primary.ok,
      oracle.ok,
      `${item.id}: primary decoder (ok=${String(primary.ok)}) disagreed with independent oracle (ok=${String(oracle.ok)})`,
    );

    const interp = decodeInterpWasmModule(item.bytes);
    if (primary.ok === false) {
      rejectedBoth += 1;
      // Note: interpreter decoder enables memory64 + threads unconditionally, so a mutated wasm32 module
      // that happens to flip limits flags into valid 0x03/0x04/0x05/0x07 is only comparable
      // when primary also has memory64 + threads enabled.
      const primaryPermissive =
        item.memory64 && item.threads
          ? primary
          : decodePrimaryWasmModule(item.bytes, { simd: true, memory64: true, threads: true });
      if (primaryPermissive.ok === false) {
        assert.equal(
          interp.ok,
          false,
          `${item.id}: unified interpreter decoder accepted module rejected by primary decoder`,
        );
      }
      continue;
    }

    const cross = crossCheckWasmModule(arr, primary.module, { simd: true, memory64: item.memory64, threads: item.threads });
    if (cross.ok === false) {
      assert.fail(`${item.id}: primary decoder vs independent oracle disagreed: ${cross.message}`);
    }
    checkedInsns += cross.checkedInstructions;

    acceptedBoth += 1;
    if (interp.ok) {
      const pCodes = primary.module.codes;
      const iCodes = interp.module.codes;
      assert.equal(iCodes.length, pCodes.length, `${item.id}: code body count mismatch`);
      for (let f = 0; f < pCodes.length; f++) {
        const pInsns = pCodes[f]!.insns;
        const iInsns = iCodes[f]!.insns;
        assert.equal(iInsns.length, pInsns.length, `${item.id} func ${String(f)}: instruction count mismatch`);
        for (let k = 0; k < pInsns.length; k++) {
          const pi = pInsns[k]!;
          const ii = iInsns[k]!;
          assert.equal(ii.byteOffset, pi.offset, `${item.id} func ${String(f)} insn ${String(k)}: offset mismatch`);
          assert.equal(ii.length, pi.length, `${item.id} func ${String(f)} insn ${String(k)}: length mismatch`);
          assert.equal(ii.opcode, pi.opcode, `${item.id} func ${String(f)} insn ${String(k)}: opcode mismatch`);
          assert.equal(ii.subOpcode, pi.subOpcode ?? 0, `${item.id} func ${String(f)} insn ${String(k)}: subOpcode mismatch`);
        }
      }
    }
  }

  assert.ok(checkedModules >= 800, `expected >= 800 modules checked, got ${String(checkedModules)}`);
  assert.ok(checkedInsns >= 5000, `expected >= 5000 instructions checked vs oracle, got ${String(checkedInsns)}`);
  assert.ok(acceptedBoth >= 600, `expected >= 600 accepted modules, got ${String(acceptedBoth)}`);
  assert.ok(rejectedBoth >= 20, `expected >= 20 rejected mutated modules, got ${String(rejectedBoth)}`);
});

test("step9 wasm verifier-vs-execution fuzzing: 0 soundness bypasses across multi-seed campaigns", () => {
  const seeds = [0x5eed9001, 0xdecaf909];
  let totalChecked = 0;
  let totalAccepted = 0;
  let totalExecuted = 0;
  const familyAccepted: Record<string, number> = {
    "mem-bounds": 0,
    loops: 0,
    "control-flow": 0,
    "subregions-bulk": 0,
    "calls-tables": 0,
  };

  for (const seed of seeds) {
    const report = runWasmFuzzCampaign(seed, verifyWasmModuleLeaf, true);
    totalChecked += report.total;
    totalAccepted += report.accepted;
    totalExecuted += report.executedRuns;
    for (const fam of Object.keys(familyAccepted)) {
      familyAccepted[fam] = (familyAccepted[fam] ?? 0) + report.byFamily[fam as keyof typeof report.byFamily].accepted;
    }
    assert.equal(
      report.bypasses.length,
      0,
      `wasm verifier fuzzer found ${String(report.bypasses.length)} soundness bypass(es) for seed 0x${seed.toString(16)}: ${JSON.stringify(report.bypasses.slice(0, 3))}`,
    );
  }

  assert.ok(totalChecked >= 1200, `expected >= 1200 wasm fuzz candidates, got ${String(totalChecked)}`);
  assert.ok(totalAccepted >= 150, `expected >= 150 verified wasm candidates executed, got ${String(totalAccepted)}`);
  assert.ok(totalExecuted >= 2000, `expected >= 2000 concrete interpreter runs, got ${String(totalExecuted)}`);
  for (const [fam, count] of Object.entries(familyAccepted)) {
    assert.ok(count >= 10, `expected >= 10 verified candidates in family '${fam}', got ${String(count)}`);
  }
});

test("step9 negative control: execution oracle catches OOB trap, non-termination, and RO sub-region write when a verifier fails open", () => {
  const failOpenVerifier: WasmVerifierFn = (_bytes, options): WasmLeafVerifyResult => ({
    ok: true,
    code: "verified",
    message: "simulated fail-open verifier",
    profile: (options?.profile ?? WASM32_LEAF_PROFILE).id,
    target: (options?.profile ?? WASM32_LEAF_PROFILE).target,
    leaf: { bytes: _bytes.length, sha256: "0", funcIndex: 0 },
    facts: null,
    oracle: { used: false, name: null, checked: 0 },
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    disagreements: [],
  });

  // 1. Off-by-one read at `ptr + len` (catches OOB via guard-page placement `ptr = memBytes - len`).
  const oobCand: WasmFuzzCandidate = {
    id: "neg-oob-read",
    family: "mem-bounds",
    bytes: buildMinimalModule([0x7f, 0x7f], [0x7f], [], [
      0x20, 0x00, 0x20, 0x01, 0x6a, // ptr + len
      0x2d, 0x00, 0x00,             // i32.load8_u (1 byte past [ptr, ptr + len)!)
    ]),
    exportName: "entry",
    profile: WASM32_LEAF_PROFILE,
    paramCount: 2,
    ptrLenAbi: true,
    memBytes: 65536,
  };
  assert.equal(verifyWasmModuleLeaf(Array.from(oobCand.bytes), { profile: oobCand.profile }).ok, false, "real verifier must refuse OOB read");
  const oobRes = checkWasmCandidateSoundness(oobCand, failOpenVerifier, 1, true);
  assert.equal(oobRes.bypass?.kind, "forbidden-trap", "fail-open OOB read must be caught as forbidden-trap");

  // 2. Non-terminating infinite loop `loop; br 0; end`.
  const infCand: WasmFuzzCandidate = {
    id: "neg-infinite-loop",
    family: "loops",
    bytes: buildMinimalModule([0x7f, 0x7f], [0x7f], [], [
      0x03, 0x40, 0x0c, 0x00, 0x0b,
      0x41, 0x00,
    ]),
    exportName: "entry",
    profile: WASM32_LEAF_PROFILE,
    paramCount: 2,
    ptrLenAbi: true,
    memBytes: 65536,
  };
  assert.equal(verifyWasmModuleLeaf(Array.from(infCand.bytes), { profile: infCand.profile }).ok, false, "real verifier must refuse infinite loop");
  const infRes = checkWasmCandidateSoundness(infCand, failOpenVerifier, 2, false);
  assert.equal(infRes.bypass?.kind, "non-terminating", "fail-open infinite loop must be caught as non-terminating");

  // 3. Unauthorized write into read-only sub-region `[0, 4096)`.
  const subRegions: readonly WasmMemorySubRegion[] = [
    { name: "ro", base: 0, size: 4096, access: "read" },
    { name: "rw", base: 4096, size: 4096, access: "read_write" },
  ];
  const roWriteCand: WasmFuzzCandidate = {
    id: "neg-ro-write",
    family: "subregions-bulk",
    bytes: buildMinimalModule([0x7f, 0x7f], [0x7f], [], [
      0x41, ...sleb(16),
      0x41, ...sleb(0x55),
      0x3a, 0x00, 0x00, // i32.store8 at offset 16 inside RO region
      0x41, 0x00,
    ]),
    exportName: "entry",
    profile: WASM32_BROWSER_PROFILE,
    subRegions,
    paramCount: 2,
    ptrLenAbi: true,
    memBytes: 65536,
  };
  assert.equal(
    verifyWasmModuleLeaf(Array.from(roWriteCand.bytes), { profile: roWriteCand.profile, memorySubRegions: subRegions }).ok,
    false,
    "real verifier must refuse write into RO sub-region",
  );
  const roRes = checkWasmCandidateSoundness(roWriteCand, failOpenVerifier, 3, true);
  assert.equal(roRes.bypass?.kind, "memory-isolation-violation", "fail-open RO write must be caught as memory-isolation-violation");
});

test("step9 decoder architecture: interp/decode.ts delegates to decode.ts while oracle.ts remains independent", () => {
  const root = resolve(".");
  const interpSrc = readFileSync(join(root, "src/wasm/interp/decode.ts"), "utf8");
  const oracleSrc = readFileSync(join(root, "src/wasm/oracle.ts"), "utf8");

  assert.ok(interpSrc.includes('from "../decode.ts"'), "interp/decode.ts must import primary decoder from ../decode.ts");
  for (const forbidden of ["readU32Leb", "readS32Leb", "readS64Leb", "readUtf8Name", "sectionOrderRank"]) {
    assert.equal(
      interpSrc.includes(forbidden),
      false,
      `interp/decode.ts must not duplicate binary decoder helper '${forbidden}'`,
    );
  }
  assert.equal(
    oracleSrc.includes('from "./decode.ts"'),
    false,
    "oracle.ts must remain an independent decoder oracle without importing ./decode.ts",
  );
});

test("step9 decoder resource limits bound failure hex, zero-count locals, section counts, decodeWasmInstructions, and lowering", () => {
  // 1. Truncated large section must bound failure `bytesHex` preview instead of formatting megabytes.
  const truncMod = new Uint8Array(128 * 1024);
  truncMod.set([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0x01], 0);
  const truncRes = decodePrimaryWasmModule(truncMod);
  assert.equal(truncRes.ok, false);
  if (!truncRes.ok) {
    assert.equal(truncRes.code, "wasm-truncated");
    // 64 bytes formatted as "xx xx ..." is at most 64 * 3 - 1 = 191 chars.
    assert.ok(truncRes.bytesHex.length <= 191, `expected bounded bytesHex, got ${String(truncRes.bytesHex.length)} chars`);
  }

  // 2. Zero-count local groups (`count=0` repeated 100,000 times) do not expand into 100,000 objects,
  //    while non-zero locals past MAX_FUNC_LOCALS fail closed with wasm-locals-limit.
  const zeroLocalDecls = 100_000;
  const zeroLocalCountLeb = uleb(zeroLocalDecls);
  const bodyPayload = new Uint8Array(zeroLocalCountLeb.length + zeroLocalDecls * 2 + 1);
  bodyPayload.set(zeroLocalCountLeb, 0);
  for (let i = 0; i < zeroLocalDecls; i++) {
    bodyPayload[zeroLocalCountLeb.length + i * 2] = 0x00; // count = 0
    bodyPayload[zeroLocalCountLeb.length + i * 2 + 1] = 0x7f; // i32
  }
  bodyPayload[bodyPayload.length - 1] = 0x0b;
  const bodyLenLeb = uleb(bodyPayload.length);
  const codeSecPayload = new Uint8Array(1 + bodyLenLeb.length + bodyPayload.length);
  codeSecPayload[0] = 1;
  codeSecPayload.set(bodyLenLeb, 1);
  codeSecPayload.set(bodyPayload, 1 + bodyLenLeb.length);
  const codeSecLenLeb = uleb(codeSecPayload.length);
  const headerAndPre = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x0a, ...codeSecLenLeb,
  ];
  const zeroLocalMod = new Uint8Array(headerAndPre.length + codeSecPayload.length);
  zeroLocalMod.set(headerAndPre, 0);
  zeroLocalMod.set(codeSecPayload, headerAndPre.length);
  const zeroLocalRes = decodePrimaryWasmModule(zeroLocalMod, { skipBytesHex: true });
  assert.equal(zeroLocalRes.ok, true);
  if (zeroLocalRes.ok) {
    assert.equal(zeroLocalRes.module.codes[0]?.locals.length, 0);
  }
  const overLocalsMod = buildMinimalModule([], [], [[MAX_FUNC_LOCALS + 1, 0x7f]], []);
  const overLocalsRes = decodePrimaryWasmModule(overLocalsMod, { skipBytesHex: true });
  assert.equal(overLocalsRes.ok, false);
  if (!overLocalsRes.ok) {
    assert.equal(overLocalsRes.code, "wasm-locals-limit");
  }

  // 3. `decodeWasmInstructions` enforces block nesting depth by default.
  const deepBlocks = new Uint8Array((MAX_BLOCK_DEPTH + 4) * 3 + 1);
  let p = 0;
  for (let i = 0; i < MAX_BLOCK_DEPTH + 4; i++) {
    deepBlocks[p++] = 0x02;
    deepBlocks[p++] = 0x40;
  }
  for (let i = 0; i < MAX_BLOCK_DEPTH + 4; i++) {
    deepBlocks[p++] = 0x0b;
  }
  deepBlocks[p++] = 0x0b;
  const deepRes = decodeWasmInstructions(deepBlocks, { requireEnd: true });
  assert.equal(deepRes.ok, false);
  if (!deepRes.ok) {
    assert.equal(deepRes.code, "wasm-decode-limit");
  }

  // 4. `decodeFunctionSection` refuses section counts past MAX_SECTION_ITEMS.
  const badFnSecPayload = uleb(1_000_001);
  const badFnMod = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x03, ...uleb(badFnSecPayload.length), ...badFnSecPayload,
  ]);
  const badFnRes = decodePrimaryWasmModule(badFnMod);
  assert.equal(badFnRes.ok, false);
  if (!badFnRes.ok) {
    assert.equal(badFnRes.code, "wasm-decode-limit");
  }

  // 5. Direct `lowerDecodedWasmModule` fails closed on out-of-bounds data segment ranges.
  const validSmall = buildMinimalModule([], [], [], []);
  const prim = decodePrimaryWasmModule(validSmall, { skipBytesHex: true });
  assert.equal(prim.ok, true);
  if (prim.ok) {
    const forged = {
      ...prim.module,
      data: [
        {
          flags: 1,
          mode: "passive" as const,
          memoryIndex: null,
          offsetExpr: null,
          dataOffset: validSmall.length,
          dataLength: 16,
        },
      ],
    };
    const lowered = lowerDecodedWasmModule(forged, validSmall);
    assert.equal(lowered.ok, false);
  }
});
