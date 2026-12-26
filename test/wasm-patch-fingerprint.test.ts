/**
 * Tests for `zero wasm-patch-check` and `src/wasm/fingerprint.ts`:
 *   - Unique structural + memory-offset matching across modules with imported functions
 *   - Exact 32-bit and 64-bit constant matching (signed, unsigned, hex)
 *   - Read-only fallback `call` relocation proposals (minimal and 5-byte padded LEB128)
 *   - Fail-closed refusals: drifted struct offsets, missing constants, ambiguous matches,
 *     missing fallback placeholder, empty/invalid fingerprint schema, and symlink rejection
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { checkWasmPatchFingerprint, parseWasmFingerprintJson } from "../src/wasm/fingerprint.ts";
import { runCli } from "./harness.ts";

function uleb(n: number): number[] {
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

function sleb64(val: bigint): number[] {
  const out: number[] = [];
  let v = val;
  while (true) {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (byte & 0x40) === 0) || (v === -1n && (byte & 0x40) !== 0);
    out.push(done ? byte : byte | 0x80);
    if (done) break;
  }
  return out;
}

function strBytes(s: string): number[] {
  const out: number[] = [s.length];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function bodyOf(raw: readonly number[]): number[] {
  return [...uleb(raw.length), ...raw];
}

/**
 * Host module with 1 imported function (`env.log`, func 0) and 3 defined functions:
 *   func 1 (type 0: (i32, i32) -> i32): distractor using offset=16 only
 *   func 2 (type 0: (i32, i32) -> i32): target using i32.load offset=24, i32.load16_u offset=208,
 *                                       i64.const 1099511627776 (1<<40), i64.const -8388608
 *   func 3 (type 0: (i32, i32) -> i32): optional duplicate of func 2 when `duplicateTarget=true`
 */
function buildHostModule(opts: { offset208?: number; duplicateTarget?: boolean } = {}): Uint8Array {
  const off208 = opts.offset208 ?? 208;
  const dup = opts.duplicateTarget === true;

  const types = [
    2,
    ...funcType([0x7f, 0x7f], [0x7f]), // type 0: (i32, i32) -> i32
    ...funcType([0x7f], []), // type 1: (i32) -> ()
  ];
  const imports = [
    1,
    ...strBytes("env"),
    ...strBytes("log"),
    0x00,
    0x01, // func type 1
  ];
  const funcs = dup ? [3, 0, 0, 0] : [2, 0, 0];
  const mem = [1, 0x01, 1, 2];
  const exportsPayload = [
    2,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes("target_fn"), 0x00, 0x02,
  ];

  // func 1 (distractor): i32.load offset=16
  const f1 = [0x00, 0x20, 0x00, 0x28, 0x02, ...uleb(16), 0x0b];
  // func 2 (target): load offset=24, load16_u offset=off208, i64.const 1<<40, i64.const -8388608
  const f2 = [
    0x00,
    0x20, 0x00, 0x28, 0x02, ...uleb(24), // i32.load align=2 offset=24
    0x2f, 0x01, ...uleb(off208), // i32.load16_u align=1 offset=off208
    0x42, ...sleb64(1099511627776n), 0x1a, // i64.const 1<<40; drop
    0x42, ...sleb64(-8388608n), 0x1a, // i64.const -8388608; drop
    0x20, 0x01, 0x6a, // i32.add
    0x0b,
  ];

  const bodies = dup ? [3, ...bodyOf(f1), ...bodyOf(f2), ...bodyOf(f2)] : [2, ...bodyOf(f1), ...bodyOf(f2)];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(2, imports),
    ...sec(3, funcs),
    ...sec(5, mem),
    ...sec(7, exportsPayload),
    ...sec(10, bodies),
  ]);
}

test("wasm-patch-check: unique match with imported functions, i64 consts, and minimal/padded5 relocations", () => {
  const host = Array.from(buildHostModule());
  const fpText = JSON.stringify({
    schema: "zerolang-wasm-fingerprint-v1",
    params: ["i32", "i32"],
    results: ["i32"],
    requiredConsts: [
      { type: "i64", value: "1099511627776" },
      { type: "i64", value: "18446744073701163008" }, // 2^64 - 8388608 == -8388608 as u64
    ],
    requiredMemOffsets: [
      { mnemonic: "i32.load", offset: 24 },
      { mnemonic: "i32.load16_u", offset: 208 },
    ],
  });
  const parsed = parseWasmFingerprintJson(fpText);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  // Replacement body with 1 minimal-LEB128 call 909 (3 bytes: 10 8d 07) and 1 padded-5 call 909 (6 bytes)
  const replBytes = [
    0x00, // 0 locals
    0x20, 0x00, 0x20, 0x01, 0x10, 0x8d, 0x07, 0x1a, // call 909 (minimal, offset 5)
    0x20, 0x00, 0x20, 0x01, 0x10, 0x8d, 0x87, 0x80, 0x80, 0x00, // call 909 (padded5, offset 13)
    0x0b,
  ];
  const res = checkWasmPatchFingerprint(host, parsed.spec, {
    replacementBytes: replBytes,
    fallbackCallPlaceholder: 909,
  });
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.importedFuncs, 1);
  assert.equal(res.definedFuncs, 2);
  assert.equal(res.targetFuncIndex, 2);
  assert.equal(res.fallbackFuncIndex, 3);
  assert.equal(res.fallbackCallBytesHex, "10 03");
  assert.equal(res.fallbackCallPaddedBytesHex, "10 83 80 80 80 00");
  assert.match(res.targetBodySha256, /^sha256:[0-9a-f]{64}$/);
  assert.equal(res.relocations.length, 2);
  assert.deepEqual(res.relocations[0], {
    byteOffset: 5,
    placeholderFuncIndex: 909,
    fallbackFuncIndex: 3,
    expectedHex: "10 8d 07",
    proposedHex: "10 03",
    lengthDelta: -1,
    inPlace: false,
    encoding: "minimal",
  });
  assert.deepEqual(res.relocations[1], {
    byteOffset: 13,
    placeholderFuncIndex: 909,
    fallbackFuncIndex: 3,
    expectedHex: "10 8d 87 80 80 00",
    proposedHex: "10 83 80 80 80 00",
    lengthDelta: 0,
    inPlace: true,
    encoding: "padded5",
  });
});

test("wasm-patch-check: fail-closed on drifted offset, missing const, ambiguity, missing placeholder, and bad schema", () => {
  const fpParsed = parseWasmFingerprintJson(
    JSON.stringify({
      schema: "zerolang-wasm-fingerprint-v1",
      params: ["i32", "i32"],
      results: ["i32"],
      requiredConsts: [{ type: "i64", value: "0x10000000000" }],
      requiredMemOffsets: [
        { mnemonic: "i32.load", offset: 24 },
        { mnemonic: "i32.load16_u", offset: 208 },
      ],
    }),
  );
  assert.equal(fpParsed.ok, true);
  if (!fpParsed.ok) return;

  // 1. Drifted struct offset (208 -> 212) must fail closed and report nearMiss
  const drifted = Array.from(buildHostModule({ offset208: 212 }));
  const rDrift = checkWasmPatchFingerprint(drifted, fpParsed.spec);
  assert.equal(rDrift.ok, false);
  if (!rDrift.ok) {
    assert.equal(rDrift.code, "fingerprint-no-match");
    assert.equal(rDrift.nearMisses.length >= 1, true);
    assert.equal(rDrift.nearMisses[0]?.funcIndex, 2);
    assert.deepEqual(rDrift.nearMisses[0]?.missingMemOffsets, ["i32.load16_u(offset=208)"]);
  }

  // 2. Ambiguous match (2 identical functions) must fail closed with both module indices
  const ambig = Array.from(buildHostModule({ duplicateTarget: true }));
  const rAmbig = checkWasmPatchFingerprint(ambig, fpParsed.spec);
  assert.equal(rAmbig.ok, false);
  if (!rAmbig.ok) {
    assert.equal(rAmbig.code, "fingerprint-ambiguous");
    assert.deepEqual(rAmbig.matchedFuncIndices, [2, 3]);
  }

  // 3. Missing placeholder call in replacement body fails closed
  const cleanHost = Array.from(buildHostModule());
  const noCallRepl = [0x00, 0x20, 0x00, 0x0b];
  const rNoCall = checkWasmPatchFingerprint(cleanHost, fpParsed.spec, {
    replacementBytes: noCallRepl,
    fallbackCallPlaceholder: 909,
  });
  assert.equal(rNoCall.ok, false);
  if (!rNoCall.ok) {
    assert.equal(rNoCall.code, "fallback-call-not-found");
  }

  // 4. Empty fingerprint and unknown property refused
  const emptyFp = parseWasmFingerprintJson(
    JSON.stringify({ schema: "zerolang-wasm-fingerprint-v1", params: ["i32"], results: ["i32"] }),
  );
  assert.equal(emptyFp.ok, false);
  if (!emptyFp.ok) assert.equal(emptyFp.code, "fingerprint-empty");

  const badProp = parseWasmFingerprintJson(
    JSON.stringify({
      schema: "zerolang-wasm-fingerprint-v1",
      params: ["i32"],
      results: ["i32"],
      extraKey: 1,
    }),
  );
  assert.equal(badProp.ok, false);
  if (!badProp.ok) assert.equal(badProp.code, "fingerprint-invalid");
});

test("zero wasm-patch-check CLI: end-to-end positive, negative, usage errors, and symlink refusal", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-fp-cli-"));
  try {
    const wasmPath = join(dir, "host.wasm");
    const driftedPath = join(dir, "drifted.wasm");
    const fpPath = join(dir, "fp.json");
    const replPath = join(dir, "repl.hex");
    const linkFp = join(dir, "fp-link.json");

    writeFileSync(wasmPath, buildHostModule());
    writeFileSync(driftedPath, buildHostModule({ offset208: 216 }));
    writeFileSync(
      fpPath,
      JSON.stringify({
        schema: "zerolang-wasm-fingerprint-v1",
        params: ["i32", "i32"],
        results: ["i32"],
        exportName: "target_fn",
        requiredConsts: [{ type: "i64", value: "1099511627776" }],
        requiredMemOffsets: [
          { mnemonic: "i32.load", offset: 24 },
          { mnemonic: "i32.load16_u", offset: 208 },
        ],
      }),
      "utf8",
    );
    writeFileSync(replPath, "00 20 00 20 01 10 8d 87 80 80 00 0b\n", "utf8");
    symlinkSync(fpPath, linkFp);

    // Positive CLI run
    const okRes = runCli([
      "wasm-patch-check",
      "--wasm", wasmPath,
      "--fingerprint", fpPath,
      "--replacement", replPath,
      "--fallback-call-placeholder", "909",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    const jOk = JSON.parse(okRes.stdout) as {
      ok: boolean;
      code: string;
      targetFuncIndex: number;
      fallbackFuncIndex: number;
      relocations: { proposedHex: string; inPlace: boolean }[];
    };
    assert.equal(jOk.ok, true);
    assert.equal(jOk.code, "matched");
    assert.equal(jOk.targetFuncIndex, 2);
    assert.equal(jOk.fallbackFuncIndex, 3);
    assert.equal(jOk.relocations[0]?.proposedHex, "10 83 80 80 80 00");
    assert.equal(jOk.relocations[0]?.inPlace, true);

    // Negative CLI run: drifted offset exits 1
    const driftRes = runCli(["wasm-patch-check", "--wasm", driftedPath, "--fingerprint", fpPath]);
    assert.equal(driftRes.status, 1);
    assert.equal((JSON.parse(driftRes.stdout) as { code: string }).code, "fingerprint-no-match");

    // Usage error: --replacement without --fallback-call-placeholder exits 2
    const usageRes = runCli([
      "wasm-patch-check",
      "--wasm", wasmPath,
      "--fingerprint", fpPath,
      "--replacement", replPath,
    ]);
    assert.equal(usageRes.status, 2);

    // Symlink --fingerprint refused with exit 2
    const symRes = runCli(["wasm-patch-check", "--wasm", wasmPath, "--fingerprint", linkFp]);
    assert.equal(symRes.status, 2);

    // Focused per-command help works via --help, -h, help <cmd>, and --help --json
    for (const argv of [
      ["wasm-patch-check", "--help"],
      ["wasm-patch-check", "-h"],
      ["help", "wasm-patch-check"],
    ]) {
      const hRes = runCli(argv);
      assert.equal(hRes.status, 0, `${argv.join(" ")} failed: ${hRes.stdout} ${hRes.stderr}`);
      assert.match(hRes.stdout, /zero wasm-patch-check/);
      assert.match(hRes.stdout, /--fingerprint/);
    }
    const hJson = runCli(["wasm-patch-check", "--help", "--json"]);
    assert.equal(hJson.status, 0, hJson.stdout + hJson.stderr);
    const hj = JSON.parse(hJson.stdout) as { ok: boolean; command: string; flags: string[] };
    assert.equal(hj.ok, true);
    assert.equal(hj.command, "wasm-patch-check");
    assert.equal(hj.flags.includes("--fingerprint"), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm-patch-check: bounded top-K near misses and work cap fail closed", () => {
  // Build a module with 200 tiny partial-match functions (func 0..199):
  //   funcs 0..194 match 1 mem offset (offset=24)
  //   funcs 195..199 match 2 checks (offset=24 + i32.const 77)
  // None satisfy the third check (offset=208).
  const numFuncs = 200;
  const types = [1, ...funcType([0x7f], [0x7f])];
  const funcs = [...uleb(numFuncs), ...new Array<number>(numFuncs).fill(0)];
  const mem = [1, 0x01, 1, 1];
  const body1 = [0x00, 0x20, 0x00, 0x28, 0x02, ...uleb(24), 0x0b];
  const body2 = [0x00, 0x20, 0x00, 0x28, 0x02, ...uleb(24), 0x41, 0x2a, 0x6a, 0x0b];
  const codePayload: number[] = [...uleb(numFuncs)];
  for (let i = 0; i < numFuncs; i++) {
    codePayload.push(...bodyOf(i >= 195 ? body2 : body1));
  }
  const bigMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(3, funcs),
    ...sec(5, mem),
    ...sec(10, codePayload),
  ];

  const parsed = parseWasmFingerprintJson(
    JSON.stringify({
      schema: "zerolang-wasm-fingerprint-v1",
      params: ["i32"],
      results: ["i32"],
      requiredConsts: [{ type: "i32", value: 42 }],
      requiredMemOffsets: [
        { mnemonic: "i32.load", offset: 24 },
        { mnemonic: "i32.load16_u", offset: 208 },
      ],
    }),
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  // 1. Bounded top-5 near misses picks the exact 5 highest-scoring partial matches (195..199)
  const rTop = checkWasmPatchFingerprint(bigMod, parsed.spec);
  assert.equal(rTop.ok, false);
  if (!rTop.ok) {
    assert.equal(rTop.code, "fingerprint-no-match");
    assert.equal(rTop.nearMisses.length, 5);
    assert.deepEqual(
      rTop.nearMisses.map((m) => m.funcIndex),
      [195, 196, 197, 198, 199],
    );
  }

  // 2. Scan work cap fails closed with fingerprint-work-limit
  const rCap = checkWasmPatchFingerprint(bigMod, parsed.spec, { maxScanInsns: 50 });
  assert.equal(rCap.ok, false);
  if (!rCap.ok) {
    assert.equal(rCap.code, "fingerprint-work-limit");
  }
});
