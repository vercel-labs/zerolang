import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  DATA_PACK_SCHEMA,
  PINNED_RODATA_TIER_MAX_BYTES,
  validateDataPack,
} from "../src/catalog/data-pack.ts";
import { parseJson } from "../src/catalog/json.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import {
  WASM_RODATA_MEM1_MAX_PAGES,
  verifyWasmReadOnlyMemory1,
} from "../src/wasm/rodata-memory.ts";

function checkRawPack(obj: unknown) {
  const parsed = parseJson(JSON.stringify(obj));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parse failed");
  return validateDataPack(parsed.value);
}

/** Encodes an unsigned LEB128 integer. */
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

/** Builds a minimal valid Wasm binary with 2 memories (mem0 + mem1) and one function body. */
function makeMultiMemWasm(opts: {
  readonly mem1Min?: number;
  readonly mem1Max?: number | null;
  readonly exportMem1?: boolean;
  readonly body: readonly number[];
}): number[] {
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...uleb(payload.length), ...payload];
  // Type section: () -> (i32)
  const typeSec = sec(1, [1, 0x60, 0, 1, 0x7f]);
  // Function section: 1 func of type 0
  const funcSec = sec(3, [1, 0]);
  // Memory section: mem0 (min=1, max=2), mem1 (min, max)
  const m1Min = opts.mem1Min ?? 1;
  const m1Max = opts.mem1Max === undefined ? 4 : opts.mem1Max;
  const mem1Enc = m1Max === null ? [0x00, ...uleb(m1Min)] : [0x01, ...uleb(m1Min), ...uleb(m1Max)];
  const memSec = sec(5, [2, 0x01, 1, 2, ...mem1Enc]);
  // Export section: export func 0 ("f"), optionally export mem 1 ("ro")
  const expEntries: number[] = [
    1, 0x66, 0x00, 0x00, // "f" -> func 0
  ];
  let expCount = 1;
  if (opts.exportMem1 === true) {
    expEntries.push(2, 0x72, 0x6f, 0x02, 0x01); // "ro" -> mem 1
    expCount += 1;
  }
  const expSec = sec(7, [expCount, ...expEntries]);
  // Code section: 1 body with 0 locals + body + 0x0b
  const bodyFull = [0, ...opts.body, 0x0b];
  const codeSec = sec(10, [1, ...uleb(bodyFull.length), ...bodyFull]);

  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ];
}

test("validateDataPack and validateBundleDir seal kind:data packs (122.8 KB table) and fail closed on tamper or unsealed files", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-datapack-"));
  try {
    const packDir = join(tmp, "brotli_dict@0.0.0");
    mkdirSync(join(packDir, "data"), { recursive: true });

    // Real 122,784 B table (Brotli RFC 7932 static dictionary size).
    const dictBuf = Buffer.alloc(122_784);
    for (let i = 0; i < dictBuf.length; i++) dictBuf[i] = (i * 131 + 17) & 0xff;
    const dictSha = sha256Buffer(dictBuf);
    writeFileSync(join(packDir, "data/static_dict.bin"), dictBuf);

    const intentBuf = Buffer.from("# Brotli static dictionary data pack\n", "utf8");
    writeFileSync(join(packDir, "intent.md"), intentBuf);

    const packJsonObj = {
      schema: DATA_PACK_SCHEMA,
      id: "data/brotli_dict",
      version: "0.0.0",
      format: "raw-table",
      license: "MIT",
      upstream_source: "RFC 7932 Appendix A",
      tables: [
        {
          name: "static_dict",
          path: "data/static_dict.bin",
          sha256: dictSha,
          bytes: 122_784,
          align: 16,
          record_bytes: 16,
        },
      ],
    };
    assert.equal(checkRawPack(packJsonObj).ok, true);
    const packBuf = Buffer.from(JSON.stringify(packJsonObj, null, 2) + "\n", "utf8");
    writeFileSync(join(packDir, "data-pack.json"), packBuf);

    const filesMap: Record<string, string> = {
      "intent.md": sha256Buffer(intentBuf),
      "data-pack.json": sha256Buffer(packBuf),
      "data/static_dict.bin": dictSha,
    };
    const fileEntries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
    const manifestObj = {
      schema: "zerolang-manifest-v2",
      kind: "data",
      id: "data/brotli_dict",
      version: "0.0.0",
      files: filesMap,
      bundle_digest: computeBundleDigest(fileEntries, "data"),
    };
    writeFileSync(join(packDir, "manifest.json"), JSON.stringify(manifestObj, null, 2) + "\n", "utf8");

    // Positive: validateBundleDir accepts the sealed 122.8 KB data pack!
    const okRes = validateBundleDir(packDir);
    assert.equal(okRes.ok, true, okRes.ok ? "" : JSON.stringify(okRes.errors));

    // Negative 1: 1-byte tamper in data/static_dict.bin MUST fail closed.
    dictBuf[0] = (dictBuf[0]! ^ 0xff) & 0xff;
    writeFileSync(join(packDir, "data/static_dict.bin"), dictBuf);
    assert.equal(validateBundleDir(packDir).ok, false);
    dictBuf[0] = (dictBuf[0]! ^ 0xff) & 0xff;
    writeFileSync(join(packDir, "data/static_dict.bin"), dictBuf);

    // Negative 2: unsealed data-pack.json (removed from manifest.files) MUST fail closed.
    const unsealedEntries = fileEntries.filter((e) => e.path !== "data-pack.json");
    const unsealedFiles: Record<string, string> = {
      "intent.md": filesMap["intent.md"]!,
      "data/static_dict.bin": filesMap["data/static_dict.bin"]!,
    };
    writeFileSync(
      join(packDir, "manifest.json"),
      JSON.stringify(
        {
          schema: "zerolang-manifest-v2",
          kind: "data",
          id: "data/brotli_dict",
          version: "0.0.0",
          files: unsealedFiles,
          bundle_digest: computeBundleDigest(unsealedEntries, "data"),
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    assert.equal(validateBundleDir(packDir).ok, false);

    // Negative 3: schema refusals (path traversal, .hex code path, bad record_bytes, > 16 MiB).
    assert.equal(
      checkRawPack({
        ...packJsonObj,
        tables: [{ name: "bad", path: "data/../evil.bin", sha256: dictSha, bytes: 16, align: 8 }],
      }).ok,
      false,
    );
    assert.equal(
      checkRawPack({
        ...packJsonObj,
        tables: [{ name: "bad", path: "data/code.hex", sha256: dictSha, bytes: 16, align: 8 }],
      }).ok,
      false,
    );
    assert.equal(
      checkRawPack({
        ...packJsonObj,
        tables: [{ name: "bad", path: "data/t.bin", sha256: dictSha, bytes: 17, align: 8, record_bytes: 4 }],
      }).ok,
      false,
    );
    assert.equal(
      checkRawPack({
        ...packJsonObj,
        tables: [{ name: "huge", path: "data/t.bin", sha256: dictSha, bytes: 17 * 1024 * 1024, align: 16 }],
      }).ok,
      false,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("256 KiB (262,144 B) pinned rodata bundle validates and verifies cleanly on x86-64 and AArch64", () => {
  assert.equal(PINNED_RODATA_TIER_MAX_BYTES, 262_144);
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-rodata-256k-"));
  try {
    // 256 KiB read-only table!
    const roBytes = Buffer.alloc(PINNED_RODATA_TIER_MAX_BYTES);
    for (let i = 0; i < roBytes.length; i++) roBytes[i] = i & 0xff;
    const roSha = sha256Buffer(roBytes);
    const roHexLines: string[] = [];
    for (let off = 0; off < roBytes.length; off += 32) {
      roHexLines.push(roBytes.subarray(off, off + 32).toString("hex").match(/../g)!.join(" "));
    }
    const roHexBuf = Buffer.from(roHexLines.join("\n") + "\n", "utf8");

    // 1. x86-64 bundle reading byte at index `rsi` from pinned 256 KiB `rodata` (`rdi`):
    //    `movzx eax, byte ptr [rdi + rsi]; ret` -> `0f b6 04 37 c3` (5 B)
    const x64Dir = join(tmp, "x64_256k@0.0.0");
    mkdirSync(join(x64Dir, "x86_64"), { recursive: true });
    mkdirSync(join(x64Dir, "tests"), { recursive: true });
    const x64Code = Buffer.from([0x0f, 0xb6, 0x04, 0x37, 0xc3]);
    const x64HexBuf = Buffer.from("0f b6 04 37 c3\n", "utf8");
    const x64Contract = {
      schema: "zerolang-contract-v1",
      id: "table/lookup_256k",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(x64Code),
      code_bytes: x64Code.length,
      rodata: { sha256: roSha, bytes: PINNED_RODATA_TIER_MAX_BYTES, align: 16 },
      allowed_entry_offsets: [0],
      abi: {
        params: [
          {
            reg: "rdi",
            name: "tbl",
            kind: "ptr",
            access: "read",
            regions: ["rodata"],
            span_bytes: { op: "const", value: PINNED_RODATA_TIER_MAX_BYTES },
            align: 16,
            nullable: false,
            exact_rodata_digest: roSha,
          },
          {
            reg: "rsi",
            name: "idx",
            kind: "int",
            width: 64,
            signed: false,
            min: 0,
            max: PINNED_RODATA_TIER_MAX_BYTES - 1,
          },
        ],
        returns: [
          { reg: "rax", name: "val", kind: "int", width: 64, signed: false, min: 0, max: 255 },
        ],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rsp", "rbp", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };
    const intentBuf = Buffer.from("# 256 KiB rodata lookup\n", "utf8");
    const convBuf = Buffer.from("# Convention\n", "utf8");
    const cardBuf = Buffer.from("# Proof card\n", "utf8");
    const testsBuf = Buffer.from(JSON.stringify({ schema: "zerolang-cases-v1", cases: [] }) + "\n", "utf8");
    const cBuf = Buffer.from(JSON.stringify(x64Contract, null, 2) + "\n", "utf8");
    writeFileSync(join(x64Dir, "intent.md"), intentBuf);
    writeFileSync(join(x64Dir, "contract.json"), cBuf);
    writeFileSync(join(x64Dir, "tests/public.json"), testsBuf);
    writeFileSync(join(x64Dir, "x86_64/code.hex"), x64HexBuf);
    writeFileSync(join(x64Dir, "x86_64/rodata.hex"), roHexBuf);
    writeFileSync(join(x64Dir, "x86_64/convention.md"), convBuf);
    writeFileSync(join(x64Dir, "x86_64/proof-card.md"), cardBuf);
    const x64Files: Record<string, string> = {
      "intent.md": sha256Buffer(intentBuf),
      "contract.json": sha256Buffer(cBuf),
      "tests/public.json": sha256Buffer(testsBuf),
      "x86_64/code.hex": sha256Buffer(x64HexBuf),
      "x86_64/rodata.hex": sha256Buffer(roHexBuf),
      "x86_64/convention.md": sha256Buffer(convBuf),
      "x86_64/proof-card.md": sha256Buffer(cardBuf),
    };
    const x64Entries = Object.entries(x64Files).map(([path, sha256]) => ({ path, sha256 }));
    writeFileSync(
      join(x64Dir, "manifest.json"),
      JSON.stringify(
        {
          schema: "zerolang-manifest-v1",
          id: "table/lookup_256k",
          version: "0.0.0",
          files: x64Files,
          bundle_digest: computeBundleDigest(x64Entries),
          tests_digest: computeTestsDigest(x64Entries),
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const x64Val = validateBundleDir(x64Dir);
    assert.equal(x64Val.ok, true, x64Val.ok ? "" : JSON.stringify(x64Val.errors));
    const x64Ver = verifyCatalogBundle(x64Dir, false);
    assert.equal(x64Ver.ok, true, x64Ver.ok ? "" : x64Ver.message);

    // 2. AArch64 bundle reading byte at index `x1` from pinned 256 KiB `rodata` (`x0`):
    //    `ldrb w0, [x0, x1]; ret` -> `00 68 61 38 c0 03 5f d6` (8 B)
    const armDir = join(tmp, "arm_256k@0.0.0");
    mkdirSync(join(armDir, "aarch64"), { recursive: true });
    mkdirSync(join(armDir, "tests"), { recursive: true });
    const armCode = Buffer.from([0x00, 0x68, 0x61, 0x38, 0xc0, 0x03, 0x5f, 0xd6]);
    const armHexBuf = Buffer.from("00 68 61 38 c0 03 5f d6\n", "utf8");
    const armContract = {
      schema: "zerolang-contract-v1",
      id: "table-arm64/lookup_256k",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(armCode),
      code_bytes: armCode.length,
      rodata: { sha256: roSha, bytes: PINNED_RODATA_TIER_MAX_BYTES, align: 16 },
      allowed_entry_offsets: [0],
      abi: {
        params: [
          {
            reg: "x0",
            name: "tbl",
            kind: "ptr",
            access: "read",
            regions: ["rodata"],
            span_bytes: { op: "const", value: PINNED_RODATA_TIER_MAX_BYTES },
            align: 16,
            nullable: false,
            exact_rodata_digest: roSha,
          },
          {
            reg: "x1",
            name: "idx",
            kind: "int",
            width: 64,
            signed: false,
            min: 0,
            max: PINNED_RODATA_TIER_MAX_BYTES - 1,
          },
        ],
        returns: [
          { reg: "x0", name: "val", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
        ],
        clobbers: [
          "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "flags",
        ],
        preserves: [
          "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
          "x26", "x27", "x28", "x29", "x30", "sp",
        ],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };
    const armCBuf = Buffer.from(JSON.stringify(armContract, null, 2) + "\n", "utf8");
    writeFileSync(join(armDir, "intent.md"), intentBuf);
    writeFileSync(join(armDir, "contract.json"), armCBuf);
    writeFileSync(join(armDir, "tests/public.json"), testsBuf);
    writeFileSync(join(armDir, "aarch64/code.hex"), armHexBuf);
    writeFileSync(join(armDir, "aarch64/rodata.hex"), roHexBuf);
    writeFileSync(join(armDir, "aarch64/convention.md"), convBuf);
    writeFileSync(join(armDir, "aarch64/proof-card.md"), cardBuf);
    const armFiles: Record<string, string> = {
      "intent.md": sha256Buffer(intentBuf),
      "contract.json": sha256Buffer(armCBuf),
      "tests/public.json": sha256Buffer(testsBuf),
      "aarch64/code.hex": sha256Buffer(armHexBuf),
      "aarch64/rodata.hex": sha256Buffer(roHexBuf),
      "aarch64/convention.md": sha256Buffer(convBuf),
      "aarch64/proof-card.md": sha256Buffer(cardBuf),
    };
    const armEntries = Object.entries(armFiles).map(([path, sha256]) => ({ path, sha256 }));
    writeFileSync(
      join(armDir, "manifest.json"),
      JSON.stringify(
        {
          schema: "zerolang-manifest-v1",
          id: "table-arm64/lookup_256k",
          version: "0.0.0",
          files: armFiles,
          bundle_digest: computeBundleDigest(armEntries),
          tests_digest: computeTestsDigest(armEntries),
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const armVal = validateBundleDir(armDir);
    assert.equal(armVal.ok, true, armVal.ok ? "" : JSON.stringify(armVal.errors));
    const armVer = verifyCatalogBundle(armDir, false);
    assert.equal(armVer.ok, true, armVer.ok ? "" : armVer.message);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("verifyWasmReadOnlyMemory1 proves mem1 store-free up to 256 KiB and refuses every mutation or export vector", () => {
  assert.equal(WASM_RODATA_MEM1_MAX_PAGES, 4);

  // Positive: load from mem1 (`i32.load align=2, memidx=1, offset=0`), copy mem1->mem0 (`memory.copy dst=0 src=1`), return result.
  const okWasm = makeMultiMemWasm({
    mem1Min: 2,
    mem1Max: 4,
    body: [
      // memory.copy dst=0, src=1 (dst_off=0, src_off=0, len=16)
      0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01,
      // i32.load memidx=1 (alignFlags = 0x42, memidx = 1, offset = 0)
      0x41, 0x00, 0x28, 0x42, 0x01, 0x00,
    ],
  });
  const okRes = verifyWasmReadOnlyMemory1(okWasm);
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
  if (okRes.ok) {
    assert.equal(okRes.mem1MaxPages, 4);
    assert.equal(okRes.mem1Loads, 1);
    assert.equal(okRes.mem1CopySources, 1);
  }

  // Negative 1: `i32.store memidx=1` MUST refuse (`wasm-rodata-mem1-store`).
  const storeBad = verifyWasmReadOnlyMemory1(
    makeMultiMemWasm({
      body: [0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x01, 0x00, 0x41, 0x00],
    }),
  );
  assert.equal(storeBad.ok, false);
  if (!storeBad.ok) assert.equal(storeBad.code, "wasm-rodata-mem1-store");

  // Negative 2: `memory.fill memidx=1` MUST refuse (`wasm-rodata-mem1-bulk-write`).
  const fillBad = verifyWasmReadOnlyMemory1(
    makeMultiMemWasm({
      body: [0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0b, 0x01, 0x41, 0x00],
    }),
  );
  assert.equal(fillBad.ok, false);
  if (!fillBad.ok) assert.equal(fillBad.code, "wasm-rodata-mem1-bulk-write");

  // Negative 3: `memory.copy dst=1 src=0` MUST refuse (`wasm-rodata-mem1-bulk-write`).
  const copyDstBad = verifyWasmReadOnlyMemory1(
    makeMultiMemWasm({
      body: [0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x01, 0x00, 0x41, 0x00],
    }),
  );
  assert.equal(copyDstBad.ok, false);
  if (!copyDstBad.ok) assert.equal(copyDstBad.code, "wasm-rodata-mem1-bulk-write");

  // Negative 4: `memory.grow 1` MUST refuse (`wasm-rodata-mem1-grow`).
  const growBad = verifyWasmReadOnlyMemory1(
    makeMultiMemWasm({
      body: [0x41, 0x01, 0x40, 0x01],
    }),
  );
  assert.equal(growBad.ok, false);
  if (!growBad.ok) assert.equal(growBad.code, "wasm-rodata-mem1-grow");

  // Negative 5: exporting memory #1 MUST refuse (`wasm-rodata-mem1-exported`).
  const exportBad = verifyWasmReadOnlyMemory1(
    makeMultiMemWasm({
      exportMem1: true,
      body: [0x41, 0x00],
    }),
  );
  assert.equal(exportBad.ok, false);
  if (!exportBad.ok) assert.equal(exportBad.code, "wasm-rodata-mem1-exported");

  // Negative 6: memory #1 exceeding 4 pages (5 pages = 320 KiB > 256 KiB) MUST refuse (`wasm-rodata-mem1-limit`).
  const limitBad = verifyWasmReadOnlyMemory1(
    makeMultiMemWasm({
      mem1Min: 1,
      mem1Max: 5,
      body: [0x41, 0x00],
    }),
  );
  assert.equal(limitBad.ok, false);
  if (!limitBad.ok) assert.equal(limitBad.code, "wasm-rodata-mem1-limit");

  // Negative 7: multi-byte typed-reference local (`0x63 <s33 heaptype>`) desyncing the body
  // scanner to disguise a `mem1` store (`0x36 0x42 0x01 0x00`) MUST fail closed!
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...uleb(payload.length), ...payload];
  // Local decl: 1 group of 1 local of type `0x63 0x41` (ref null type 65); if scanned as 1-byte
  // valtype `0x63`, the next byte `0x41` is misread as `i32.const` whose LEB128 consumes `0x36`!
  const typedRefLocalBody = [
    1, 1, 0x63, 0x41, // 1 local: (ref null 65); 0x41 followed by 0x36 (i32.store) looks like `i32.const 0x36` if desynced!
    0x36, 0x42, 0x01, 0x00, // real i32.store memidx=1!
    0x0b,
  ];
  const typedRefLocalWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 0, 1, 0x7f]),
    ...sec(3, [1, 0]),
    ...sec(5, [2, 0x01, 1, 2, 0x01, 1, 4]),
    ...sec(10, [1, ...uleb(typedRefLocalBody.length), ...typedRefLocalBody]),
  ];
  const typedRefLocalRes = verifyWasmReadOnlyMemory1(typedRefLocalWasm);
  assert.equal(typedRefLocalRes.ok, false, "typed-reference local must fail closed instead of desyncing body scan");

  // Negative 8: typed-reference global import (`0x63 0x00`, mut 0x00) before an imported mem1
  // MUST fail closed instead of mis-parsing the import section and skipping mem1 ownership!
  const impEntryGlobalTypedRef = [
    1, 0x6d, 1, 0x67, 0x03, // "m"."g" global
    0x63, 0x00, 0x00, // (ref null 0), const (3 bytes; 1-byte scanner only consumes 2 bytes!)
  ];
  // Carefully crafted second import whose bytes would be misread as a harmless func import if desynced,
  // plus a genuine imported mem0 + imported mem1 (total 2 imported memories -> mem1 is imported!).
  const impMem0 = [1, 0x6d, 2, 0x6d, 0x30, 0x02, 0x01, 1, 2];
  const impMem1 = [1, 0x6d, 2, 0x6d, 0x31, 0x02, 0x01, 1, 4];
  const typedRefImportWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 0, 1, 0x7f]),
    ...sec(2, [3, ...impEntryGlobalTypedRef, ...impMem0, ...impMem1]),
    ...sec(3, [1, 0]),
    ...sec(10, [1, 4, 0, 0x41, 0x00, 0x0b]),
  ];
  const typedRefImportRes = verifyWasmReadOnlyMemory1(typedRefImportWasm);
  assert.equal(typedRefImportRes.ok, false, "typed-reference global import must fail closed");

  // Negative 9: typed-reference table import (`0x63 0x00`, limits 0x00 0x01) with valid module-owned mem0+mem1
  // MUST ALSO fail closed!
  const impTableTypedRef = [
    1, 0x6d, 1, 0x74, 0x01, // "m"."t" table
    0x63, 0x00, // (ref null 0)
    0x00, 0x01, // limits min=1
  ];
  const typedRefTableWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 0, 1, 0x7f]),
    ...sec(2, [1, ...impTableTypedRef]),
    ...sec(3, [1, 0]),
    ...sec(5, [2, 0x01, 1, 2, 0x01, 1, 4]),
    ...sec(10, [1, 4, 0, 0x41, 0x00, 0x0b]),
  ];
  const typedRefTableRes = verifyWasmReadOnlyMemory1(typedRefTableWasm);
  assert.equal(typedRefTableRes.ok, false, "typed-reference table import must fail closed");
});
