import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { readBundle } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule } from "../src/wasm/interp/decode.ts";
import { callExport, instantiateModule } from "../src/wasm/interp/engine.ts";
import { VAL_I32, VAL_I64, type WasmValue } from "../src/wasm/interp/types.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { ROOT } from "./harness.ts";

const NEW_ARENA_ROUTINES = [
  "capacity",
  "align_up_u64",
  "pages_for_bytes",
  "alloc_aligned",
  "slab_init",
  "slab_alloc",
  "slab_free",
  "gen_handle_idx",
  "gen_handle_gen",
  "gen_handle_pack",
  "gen_slot_acquire",
  "gen_slot_release",
  "gen_slot_is_live",
  "buddy_peer_offset",
  "buddy_order_for_size",
  "size_class_index",
  "freelist_block_split",
  "freelist_block_coalesce",
] as const;

const EXISTING_WASM_PARITY_ROUTINES = [
  "init",
  "alloc",
  "reset",
  "checkpoint",
  "remaining",
  "rewind",
  "pool64_init",
  "pool64_alloc",
  "pool64_free",
  "pool64_used",
  "pool64_is_live",
] as const;

function i32Val(v: number): WasmValue {
  return { tag: VAL_I32, a: v >>> 0, b: 0, c: 0, d: 0 };
}

function i64Val(v: bigint): WasmValue {
  const u = BigInt.asUintN(64, v);
  return { tag: VAL_I64, a: Number(u & 0xffffffffn), b: Number((u >> 32n) & 0xffffffffn), c: 0, d: 0 };
}

function readI64(v: WasmValue): bigint {
  return BigInt(v.a >>> 0) | (BigInt(v.b >>> 0) << 32n);
}

test("all 18 new Area 5 arena routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of NEW_ARENA_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "arena", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 11 existing arena routines have verified wasm32 parity bundles", () => {
  for (const name of EXISTING_WASM_PARITY_ROUTINES) {
    const dir = join(ROOT, "catalog", "arena", `${name}@0.0.0`, "wasm32");
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${name}/wasm32 validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${name}/wasm32 verify failed: ${ver.ok ? "" : ver.message}`);
  }
});

test("all new native Area 5 arena routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_ARENA_ROUTINES) {
    assert.equal(qualIds.has(`arena/${name}`), true, `arena/${name} must be qualified`);
    assert.equal(qualIds.has(`arena-arm64/${name}`), true, `arena-arm64/${name} must be qualified`);
  }
});

test("wasm32 generational handle lifecycle rejects stale handles after release and re-acquire", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "arena", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };

  const acq = loadInst("gen_slot_acquire");
  const rel = loadInst("gen_slot_release");
  const live = loadInst("gen_slot_is_live");

  const r1 = callExport(acq, "gen_slot_acquire", [i32Val(64), i64Val(4n), i64Val(1n)]);
  assert.equal(r1.status, "returned");
  if (r1.status !== "returned") return;
  const h1 = readI64(r1.values[0]!);
  assert.equal(h1, 0x100000001n);

  const memAcq = acq.memories[0]!.bytes;
  live.memories[0]!.bytes.set(memAcq.subarray(64, 80), 64);
  rel.memories[0]!.bytes.set(memAcq.subarray(64, 80), 64);

  const l1 = callExport(live, "gen_slot_is_live", [i32Val(64), i64Val(4n), i64Val(h1)]);
  assert.equal(l1.status === "returned" && readI64(l1.values[0]!) === 1n, true);

  const rel1 = callExport(rel, "gen_slot_release", [i32Val(64), i64Val(4n), i64Val(h1)]);
  assert.equal(rel1.status === "returned" && readI64(rel1.values[0]!) === 0n, true);

  acq.memories[0]!.bytes.set(rel.memories[0]!.bytes.subarray(64, 80), 64);
  const r2 = callExport(acq, "gen_slot_acquire", [i32Val(64), i64Val(4n), i64Val(1n)]);
  assert.equal(r2.status, "returned");
  if (r2.status !== "returned") return;
  const h2 = readI64(r2.values[0]!);
  assert.equal(h2, 0x200000001n);

  live.memories[0]!.bytes.set(acq.memories[0]!.bytes.subarray(64, 80), 64);
  rel.memories[0]!.bytes.set(acq.memories[0]!.bytes.subarray(64, 80), 64);
  const lStale = callExport(live, "gen_slot_is_live", [i32Val(64), i64Val(4n), i64Val(h1)]);
  assert.equal(lStale.status === "returned" && readI64(lStale.values[0]!) === 0n, true);
  const relStale = callExport(rel, "gen_slot_release", [i32Val(64), i64Val(4n), i64Val(h1)]);
  assert.equal(
    relStale.status === "returned" && BigInt.asIntN(64, readI64(relStale.values[0]!)) === -22n,
    true,
  );
});

test("calling arena/slab_init enforces 16-byte writable slab_hdr_v1 (short or read-only fails closed)", () => {
  const loaded = readBundle(join("catalog", "arena/slab_init@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (0x401000): mov esi, 16; call arena/slab_init@0x401100; ret
  const callerBytes = [0xbe, 0x10, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCaller = (span: number, access: "readwrite" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/slab_init_caller_${String(span)}_${access}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "hdr",
          kind: "struct_ptr" as const,
          struct_type: "slab_hdr_v1",
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: span },
          align: 8 as const,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "slab_init",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCaller(16, "readwrite", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCaller(8, "readwrite", "scratch"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCaller(16, "read", "rodata"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
