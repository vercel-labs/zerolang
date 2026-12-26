import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";

import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseExceptionsJson } from "../src/audit/exceptions.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { readHexFile, runCli } from "./harness.ts";

const ROOT = resolve(".");

const PREVIOUSLY_FAILING_NOW_VERIFIED: readonly string[] = [
  "arena/alloc@0.0.0",
  "core/fmt_i64_dec@0.0.0",
  "core/fmt_u64_dec@0.0.0",
  "core/sort_u64@0.0.0",
  "geom/bvh_build_sah@0.0.0",
  "geom/bvh_traverse@0.0.0",
  "geom/grid_traverse@0.0.0",
  "img/aa_resolve@0.0.0",
  "img/denoise_atrous@0.0.0",
  "img/fmt_ppm_header@0.0.0",
  "img/write_png_stored@0.0.0",
  "rast/clip_tri_frustum@0.0.0",
  "rast/tri_raster_z@0.0.0",
];

const AUDITED_L2_EXCEPTIONS: ReadonlyMap<string, string> = new Map([
  ["core/fmt_u64_hex@0.0.0", "illegal-memory-access"],
]);

function loadBundle(rel: string): { contract: RoutineContract; code: number[] } {
  const dir = join(ROOT, "catalog", rel);
  const raw = readFileSync(join(dir, "contract.json"), "utf8");
  const parsed = parseJson(raw);
  assert.equal(parsed.ok, true, `${rel}: contract JSON parse failed`);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, `${rel}: contract validation failed`);
  const bin = Array.from(readHexFile(join(dir, "x86_64", "code.hex")));
  return { contract: val.value, code: bin };
}

function withCodeDigest(contract: RoutineContract, code: readonly number[]): RoutineContract {
  return {
    ...contract,
    code_bytes: code.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
  };
}

function nopOut(code: readonly number[], offset: number, length: number): number[] {
  const out = code.slice();
  for (let i = 0; i < length; i++) {
    out[offset + i] = 0x90;
  }
  return out;
}

function findAllBundles(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) {
      if (existsSync(join(p, "manifest.json"))) out.push(p);
      else findAllBundles(p, out);
    }
  }
  return out;
}

test("catalog bundles pass verifyCatalogBundle and CLI catalog verify except pinned audited exceptions", () => {
  const bundles = findAllBundles(join(ROOT, "catalog")).sort();
  assert.ok(bundles.length >= 108, `expected at least 108 catalog bundles, got ${bundles.length}`);
  let verified = 0;
  let refused = 0;
  for (const abs of bundles) {
    const rel = abs.slice(join(ROOT, "catalog").length + 1);
    let wasmFeats: string[] | null = null;
    try {
      const parsed = JSON.parse(readFileSync(join(abs, "contract.json"), "utf8")) as { wasm_features?: string[] };
      if (Array.isArray(parsed.wasm_features) && parsed.wasm_features.length > 0) {
        wasmFeats = parsed.wasm_features;
      }
    } catch {
      // Ignore bundles without contract.json
    }
    if (wasmFeats !== null) {
      const unauth = verifyCatalogBundle(abs);
      assert.equal(unauth.ok, false, `${rel}: must fail closed without --wasm-features`);
      assert.equal(unauth.code, "wasm-feature-unauthorized", `${rel}: got ${unauth.code}`);
    }
    const rep = wasmFeats !== null
      ? verifyCatalogBundle(abs, true, {
          tailCall: wasmFeats.includes("tail-call"),
          relaxedSimd: wasmFeats.includes("relaxed-simd"),
        })
      : verifyCatalogBundle(abs);
    const expectedRefusal = AUDITED_L2_EXCEPTIONS.get(rel);
    if (expectedRefusal !== undefined) {
      assert.equal(rep.ok, false, `${rel}: must fail closed without exception`);
      assert.equal(rep.code, expectedRefusal, `${rel}: got ${rep.code}: ${rep.message}`);
      refused += 1;
    } else {
      assert.equal(rep.ok, true, `${abs}: ${rep.code}: ${rep.message}`);
      verified += 1;
    }
  }
  assert.equal(verified + refused, bundles.length, `verified (${verified}) + refused (${refused}) != total (${bundles.length})`);
  assert.equal(refused, AUDITED_L2_EXCEPTIONS.size, `expected ${AUDITED_L2_EXCEPTIONS.size} refused catalog bundles, got ${refused}`);

  for (const rel of PREVIOUSLY_FAILING_NOW_VERIFIED) {
    const abs = join(ROOT, "catalog", rel);
    const cli = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(cli.status, 0, `${rel} CLI failed: ${cli.stdout}${cli.stderr}`);
    const parsed = JSON.parse(cli.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, true, `${rel}: CLI JSON ok !== true`);
    assert.equal(parsed.code, "verified", `${rel}: CLI JSON code !== verified`);
  }

  for (const [rel, expectedCode] of AUDITED_L2_EXCEPTIONS) {
    const abs = join(ROOT, "catalog", rel);
    const cli = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(cli.status, 1, `${rel} CLI must exit 1 without exception`);
    const parsed = JSON.parse(cli.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, false, `${rel}: CLI JSON ok !== false`);
    assert.equal(parsed.code, expectedCode, `${rel}: expected ${expectedCode}, got ${parsed.code}`);
  }

  // Validate catalog/exceptions.json covers exactly the 1 refused bundle with live SHA-256 digest.
  const ledgerText = readFileSync(join(ROOT, "catalog", "exceptions.json"), "utf8");
  const ledgerRes = parseExceptionsJson(ledgerText);
  assert.equal(ledgerRes.ok, true, ledgerRes.ok ? "" : `${ledgerRes.code}: ${ledgerRes.message}`);
  if (ledgerRes.ok) {
    assert.equal(ledgerRes.ledger.max_exceptions, 1);
    assert.equal(ledgerRes.ledger.exceptions.length, 1);
    const seen = new Set<string>();
    for (const ex of ledgerRes.ledger.exceptions) {
      assert.equal(AUDITED_L2_EXCEPTIONS.has(ex.range_id), true, `unexpected catalog exception ${ex.range_id}`);
      assert.ok(ex.mitigation.includes("proofs L2"), `${ex.id} mitigation must note proofs L2`);
      const codeBin = readHexFile(join(ROOT, "catalog", ex.range_id, "x86_64", "code.hex"));
      const slice = codeBin.subarray(ex.offset, ex.offset + ex.length);
      const actualSha = "sha256:" + createHash("sha256").update(slice).digest("hex");
      assert.equal(ex.bytes_sha256, actualSha, `${ex.id} digest must match live code.hex bytes`);
      seen.add(ex.range_id);
    }
    assert.equal(seen.size, 1);
  }
});

test("negative: arena/alloc fails closed when capacity or overflow guard is removed", () => {
  const { contract, code } = loadBundle("arena/alloc@0.0.0");
  // Positive baseline
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Verify exact guard bytes before mutating: 0x28 = `jb +0x0b`, 0x2a = `cmp r8, [rdi+0x10]; ja +0x05`.
  assert.deepEqual(code.slice(0x28, 0x30), [0x72, 0x0b, 0x4c, 0x3b, 0x47, 0x10, 0x77, 0x05]);
  // NOP out the `cmp r8, [rdi+0x10]; ja fail` capacity check at 0x2a..0x30
  const noCap = nopOut(code, 0x2a, 6);
  const capRes = verifyContractBytes(withCodeDigest(contract, noCap), noCap);
  assert.equal(capRes.ok, false, "arena/alloc without capacity guard must fail closed");
  assert.equal(capRes.code, "return-range-violation", `expected return-range-violation, got ${capRes.code}: ${capRes.message}`);
  // NOP out the `jb fail` overflow check after `add r8, rsi` at 0x28..0x2a
  const noOv = nopOut(code, 0x28, 2);
  const ovRes = verifyContractBytes(withCodeDigest(contract, noOv), noOv);
  assert.equal(ovRes.ok, false, "arena/alloc without overflow guard must fail closed");
  assert.equal(ovRes.code, "return-range-violation", `expected return-range-violation, got ${ovRes.code}: ${ovRes.message}`);
});

test("negative: decimal formatters fail closed when output span is shrunk by 1 byte", () => {
  const cases: readonly [string, number][] = [
    ["core/fmt_u64_dec@0.0.0", 9],
    ["core/fmt_i64_dec@0.0.0", 19],
    ["img/fmt_ppm_header@0.0.0", 18],
  ];
  for (const [rel, shrunkSpan] of cases) {
    const { contract, code } = loadBundle(rel);
    assert.equal(verifyContractBytes(contract, code).ok, true, `${rel} baseline must verify`);
    const shrunk: RoutineContract = structuredClone(contract);
    const ptrParam = shrunk.abi.params.find((p) => p.kind === "ptr");
    assert.ok(ptrParam !== undefined && ptrParam.kind === "ptr", rel);
    ptrParam.span_bytes = { op: "const", value: shrunkSpan };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, `${rel} with span_bytes=${shrunkSpan} must fail closed`);
    assert.equal(res.code, "illegal-memory-access", `${rel}: got ${res.code}`);
  }
});

test("negative: img/denoise_atrous fails closed when dst span shrinks or inner loop guard is removed", () => {
  const { contract, code } = loadBundle("img/denoise_atrous@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Shrinking dst span from n_pixels*16 to n_pixels*12 must fail closed.
  const shrunk: RoutineContract = structuredClone(contract);
  const dstParam = shrunk.abi.params.find((p) => p.name === "dst");
  assert.ok(dstParam !== undefined && dstParam.kind === "ptr");
  dstParam.span_bytes = {
    op: "mul",
    a: { op: "param", reg: "r9" },
    b: { op: "const", value: 12 },
  };
  const shrunkRes = verifyContractBytes(shrunk, code);
  assert.equal(shrunkRes.ok, false, "denoise_atrous with n_pixels*12 dst span must fail closed");
  assert.equal(shrunkRes.code, "illegal-memory-access");
  // Removing the `inc r15d` induction step at 0x27f..0x282 must fail closed.
  assert.deepEqual(code.slice(0x27f, 0x282), [0x41, 0xff, 0xc7]);
  const noStep = nopOut(code, 0x27f, 3);
  const stepRes = verifyContractBytes(withCodeDigest(contract, noStep), noStep);
  assert.equal(stepRes.ok, false, "denoise_atrous without inner induction step must fail closed");
  assert.equal(stepRes.code, "non-monotone-back-edge");
});

test("negative: rast/clip_tri_frustum fails closed when output span shrinks or write guard is removed", () => {
  const { contract, code } = loadBundle("rast/clip_tri_frustum@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Shrinking verts_out span from 64 bytes to 48 bytes must fail closed.
  const shrunk: RoutineContract = structuredClone(contract);
  const outParam = shrunk.abi.params.find((p) => p.name === "verts_out");
  assert.ok(outParam !== undefined && outParam.kind === "ptr");
  outParam.span_bytes = { op: "const", value: 48 };
  const shrunkRes = verifyContractBytes(shrunk, code);
  assert.equal(shrunkRes.ok, false, "clip_tri_frustum with 48-byte verts_out must fail closed");
  assert.equal(shrunkRes.code, "illegal-memory-access");
  // Removing the `cmp eax, 4; jae` guard at 0x51..0x56 must fail closed.
  assert.deepEqual(code.slice(0x51, 0x56), [0x83, 0xf8, 0x04, 0x73, 0x0c]);
  const noGuard = nopOut(code, 0x51, 5);
  const guardRes = verifyContractBytes(withCodeDigest(contract, noGuard), noGuard);
  assert.equal(guardRes.ok, false, "clip_tri_frustum without count guard must fail closed");
  assert.equal(guardRes.code, "illegal-memory-access");
});

test("negative: bvh_traverse fails closed when DFS stack push limit exceeds scratch capacity", () => {
  const { contract, code } = loadBundle("geom/bvh_traverse@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Raise `cmp r9d, 0x3e` (41 83 f9 3e) push guard to `0x41` so stack can overflow 64-entry scratch.
  const idx = code.findIndex(
    (_, i) => code[i] === 0x41 && code[i + 1] === 0x83 && code[i + 2] === 0xf9 && code[i + 3] === 0x3e,
  );
  assert.ok(idx >= 0, "expected `cmp r9d, 0x3e` stack depth check in bvh_traverse");
  const bad = code.slice();
  bad[idx + 3] = 0x41;
  const res = verifyContractBytes(withCodeDigest(contract, bad), bad);
  assert.equal(res.ok, false, "bvh_traverse with oversized stack push limit must fail closed");
  assert.equal(res.code, "illegal-memory-access", `expected illegal-memory-access, got ${res.code}: ${res.message}`);
});

test("negative: geom/bvh_build_sah fails closed when worklist guards or nodes_out span are violated", () => {
  const { contract, code } = loadBundle("geom/bvh_build_sah@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // NOP out both `cmp r13d, 0x40; jae` (0x87..0x91) and `cmp r13d, 0x3e; ja` (0x53a..0x544)
  // so worklist index r13d can exceed the 2048 B scratch buffer.
  assert.deepEqual(code.slice(0x87, 0x8b), [0x41, 0x83, 0xfd, 0x40]);
  assert.deepEqual(code.slice(0x53a, 0x53e), [0x41, 0x83, 0xfd, 0x3e]);
  const bad = nopOut(nopOut(code, 0x87, 10), 0x53a, 10);
  const pushRes = verifyContractBytes(withCodeDigest(contract, bad), bad);
  assert.equal(pushRes.ok, false, "bvh_build_sah without worklist bounds guards must fail closed");
  assert.equal(pushRes.code, "illegal-memory-access");
  // Shrink nodes_out span from n_tris*64 to n_tris*32 -> child writes must fail closed.
  const shrunk: RoutineContract = structuredClone(contract);
  const nodesParam = shrunk.abi.params.find((p) => p.name === "nodes_out");
  assert.ok(nodesParam !== undefined && nodesParam.kind === "ptr");
  nodesParam.span_bytes = {
    op: "mul",
    a: { op: "param", reg: "rsi" },
    b: { op: "const", value: 32 },
  };
  const shrunkRes = verifyContractBytes(shrunk, code);
  assert.equal(shrunkRes.ok, false, "bvh_build_sah with n_tris*32 nodes_out span must fail closed");
  assert.equal(shrunkRes.code, "illegal-memory-access");
});

test("negative: 2D and polynomial span routines fail closed when declared span shrinks", () => {
  // img/write_png_stored: shrink out_buf constant from 63 to 60 -> IEND write exceeds span.
  {
    const { contract, code } = loadBundle("img/write_png_stored@0.0.0");
    assert.equal(verifyContractBytes(contract, code).ok, true);
    const shrunk: RoutineContract = structuredClone(contract);
    const outParam = shrunk.abi.params.find((p) => p.name === "out_buf");
    assert.ok(outParam !== undefined && outParam.kind === "ptr");
    assert.ok(typeof outParam.span_bytes === "object" && outParam.span_bytes.op === "add");
    outParam.span_bytes = {
      op: "add",
      a: { op: "const", value: 60 },
      b: outParam.span_bytes.b,
    };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, "write_png_stored with 60-byte header constant must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // img/aa_resolve: shrink output span from 4*w*h to 3*w*h.
  {
    const { contract, code } = loadBundle("img/aa_resolve@0.0.0");
    assert.equal(verifyContractBytes(contract, code).ok, true);
    const shrunk: RoutineContract = structuredClone(contract);
    const outParam = shrunk.abi.params.find((p) => p.kind === "ptr" && p.access === "write");
    assert.ok(outParam !== undefined && outParam.kind === "ptr");
    const wParam = shrunk.abi.params.find((p) => p.name === "w");
    const hParam = shrunk.abi.params.find((p) => p.name === "h");
    assert.ok(wParam !== undefined && hParam !== undefined);
    outParam.span_bytes = {
      op: "mul",
      a: { op: "mul", a: { op: "param", reg: wParam.reg }, b: { op: "param", reg: hParam.reg } },
      b: { op: "const", value: 3 },
    };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, "aa_resolve with 3*w*h span must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // rast/tri_raster_z: shrink color output span from 4*w*h to 2*w*h.
  {
    const { contract, code } = loadBundle("rast/tri_raster_z@0.0.0");
    assert.equal(verifyContractBytes(contract, code).ok, true);
    const shrunk: RoutineContract = structuredClone(contract);
    const outParam = shrunk.abi.params.find((p) => p.kind === "ptr" && p.access === "write");
    assert.ok(outParam !== undefined && outParam.kind === "ptr");
    const wParam = shrunk.abi.params.find((p) => p.name === "w");
    const hParam = shrunk.abi.params.find((p) => p.name === "h");
    assert.ok(wParam !== undefined && hParam !== undefined);
    outParam.span_bytes = {
      op: "mul",
      a: { op: "mul", a: { op: "param", reg: wParam.reg }, b: { op: "param", reg: hParam.reg } },
      b: { op: "const", value: 2 },
    };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, "tri_raster_z with 2*w*h color_buf span must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }
});

function makeSmallContract(
  code: readonly number[],
  params: readonly Record<string, unknown>[],
  returns: readonly Record<string, unknown>[],
): RoutineContract {
  const sha = createHash("sha256").update(Buffer.from(code)).digest("hex");
  const raw = {
    schema: "zerolang-contract-v1",
    id: "test/repro",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + sha,
    code_bytes: code.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded_loop", max_iterations: { op: "const", value: 16 } },
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.errors));
  return val.value;
}

test("negative: event-counter postpass refuses untrusted input before reset and post-loop zeroing", () => {
  // Case A: zeroing `xor esi, esi` occurs AFTER the loop; untrusted rsi (0..1000) reads 16-byte rdi at offset 0.
  //   00: 0f b6 04 37  movzx eax, byte ptr [rdi + rsi]
  //   04: 31 c9        xor ecx, ecx
  //   06: ff c6        inc esi
  //   08: ff c1        inc ecx
  //   0a: 83 f9 04     cmp ecx, 4
  //   0d: 72 f7        jb 0x06
  //   0f: 31 f6        xor esi, esi
  //   11: c3           ret
  const postZero = [
    0x0f, 0xb6, 0x04, 0x37,
    0x31, 0xc9,
    0xff, 0xc6,
    0xff, 0xc1,
    0x83, 0xf9, 0x04,
    0x72, 0xf7,
    0x31, 0xf6,
    0xc3,
  ];
  const params = [
    {
      reg: "rdi",
      name: "buf",
      kind: "ptr",
      access: "readwrite",
      regions: ["scratch"],
      span_bytes: { op: "const", value: 16 },
      align: 1,
      nullable: false,
    },
    { reg: "rsi", name: "idx", kind: "int", width: 32, signed: false, min: 0, max: 1000 },
  ];
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];
  const cA = makeSmallContract(postZero, params, returns);
  const resA = verifyContractBytes(cA, postZero);
  assert.equal(resA.ok, false, "post-loop zeroing must not narrow pre-loop untrusted index");
  assert.equal(resA.code, "illegal-memory-access");

  // Case B: zeroing `xor esi, esi` dominates the loop, but occurs AFTER the OOB read at offset 0.
  const midZero = [
    0x0f, 0xb6, 0x04, 0x37, // 00: movzx eax, [rdi + rsi] (OOB!)
    0x31, 0xf6,             // 04: xor esi, esi
    0x31, 0xc9,             // 06: xor ecx, ecx
    0xff, 0xc6,             // 08: inc esi
    0xff, 0xc1,             // 0a: inc ecx
    0x83, 0xf9, 0x04,       // 0c: cmp ecx, 4
    0x72, 0xf7,             // 0f: jb 0x08
    0xc3,                   // 11: ret
  ];
  const cB = makeSmallContract(midZero, params, returns);
  const resB = verifyContractBytes(cB, midZero);
  assert.equal(resB.ok, false, "event-counter bound must not apply to instructions before its zeroing");
  assert.equal(resB.code, "illegal-memory-access");
});

test("negative: 64-bit arithmetic transfers never clamp maxima down to 32-bit MAX_TRACKED", () => {
  const params = [
    {
      reg: "rdi",
      name: "buf",
      kind: "ptr",
      access: "write",
      regions: ["scratch"],
      span_bytes: { op: "const", value: 16 },
      align: 1,
      nullable: false,
    },
    { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
  ];
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];

  // Case A: `shl rsi, 8; shr rsi, 32; mov byte ptr [rdi + rsi], 1` (real rsi can be 255 > 16!)
  const shlCase = [
    0x48, 0xc1, 0xe6, 0x08, // shl rsi, 8
    0x48, 0xc1, 0xee, 0x20, // shr rsi, 32
    0xc6, 0x04, 0x37, 0x01, // mov byte ptr [rdi + rsi], 1
    0x31, 0xc0,             // xor eax, eax
    0xc3,                   // ret
  ];
  const resShl = verifyContractBytes(makeSmallContract(shlCase, params, returns), shlCase);
  assert.equal(resShl.ok, false, "64-bit shl must not clamp upper bound to MAX_TRACKED");
  assert.equal(resShl.code, "illegal-memory-access");

  // Case B: `imul rax, rsi, 256; shr rax, 32; mov byte ptr [rdi + rax], 1`
  const imulCase = [
    0x48, 0x69, 0xc6, 0x00, 0x01, 0x00, 0x00, // imul rax, rsi, 256
    0x48, 0xc1, 0xe8, 0x20,                   // shr rax, 32
    0xc6, 0x04, 0x07, 0x01,                   // mov byte ptr [rdi + rax], 1
    0x31, 0xc0,                               // xor eax, eax
    0xc3,                                     // ret
  ];
  const resImul = verifyContractBytes(makeSmallContract(imulCase, params, returns), imulCase);
  assert.equal(resImul.ok, false, "64-bit imul must not clamp upper bound to MAX_TRACKED");
  assert.equal(resImul.code, "illegal-memory-access");

  // Case C: `lea rax, [rsi + rsi*8]; add rax, rax; add rax, rax; add rax, rax; shr rax, 32; mov [rdi+rax], 1` (real max 71 > 16!)
  const addLeaCase = [
    0x48, 0x8d, 0x04, 0xf6, // lea rax, [rsi + rsi*8]  (max 9*(2^32-1))
    0x48, 0x01, 0xc0,       // add rax, rax            (max 18*(2^32-1))
    0x48, 0x01, 0xc0,       // add rax, rax            (max 36*(2^32-1))
    0x48, 0x01, 0xc0,       // add rax, rax            (max 72*(2^32-1))
    0x48, 0xc1, 0xe8, 0x20, // shr rax, 32             (max 71!)
    0xc6, 0x04, 0x07, 0x01, // mov byte ptr [rdi + rax], 1
    0x31, 0xc0,             // xor eax, eax
    0xc3,                   // ret
  ];
  const resAddLea = verifyContractBytes(makeSmallContract(addLeaCase, params, returns), addLeaCase);
  assert.equal(resAddLea.ok, false, "64-bit lea/add must not clamp upper bound to MAX_TRACKED");
  assert.equal(resAddLea.code, "illegal-memory-access");

  // Case D: `profile.max_u64` entry parameter shifted right by 32 into 16-byte buffer!
  const u64Params = [
    params[0]!,
    { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];
  const u64Case = [
    0x48, 0xc1, 0xee, 0x20, // shr rsi, 32 (real max 0xffffffff!)
    0xc6, 0x04, 0x37, 0x01, // mov byte ptr [rdi + rsi], 1
    0x31, 0xc0,
    0xc3,
  ];
  const resU64 = verifyContractBytes(makeSmallContract(u64Case, u64Params, returns), u64Case);
  assert.equal(resU64.ok, false, "profile.max_u64 parameter must not clamp upper bound to MAX_TRACKED");
  assert.equal(resU64.code, "illegal-memory-access");
});

function withSha(contract: RoutineContract, code: readonly number[]): RoutineContract {
  const copy: RoutineContract = structuredClone(contract);
  copy.code_sha256 = "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex");
  copy.code_bytes = code.length;
  return copy;
}

test("negative: loopMaxTrips refuses conditional inc that does not dominate loop back-edge", () => {
  // Exact repro: `r8d` only increments when `r8d < 1`, while `ecx` runs 100 iterations incrementing `edx`.
  // `edx` reaches 100 and writes `[rdi + rdx]` into a 16-byte buffer!
  //   00: 31 c9          xor ecx, ecx
  //   02: 31 d2          xor edx, edx
  //   04: 45 31 c0       xor r8d, r8d
  //   07: 41 83 f8 01    cmp r8d, 1
  //   0b: 73 03          jae 0x10
  //   0d: 41 ff c0       inc r8d
  //   10: ff c2          inc edx
  //   12: ff c1          inc ecx
  //   14: 83 f9 64       cmp ecx, 100
  //   17: 72 ee          jb 0x07
  //   19: c6 04 17 01    mov byte ptr [rdi + rdx], 1
  //   1d: 31 c0          xor eax, eax
  //   1f: c3             ret
  const repro = [
    0x31, 0xc9, 0x31, 0xd2, 0x45, 0x31, 0xc0,
    0x41, 0x83, 0xf8, 0x01, 0x73, 0x03, 0x41, 0xff, 0xc0,
    0xff, 0xc2, 0xff, 0xc1, 0x83, 0xf9, 0x64, 0x72, 0xee,
    0xc6, 0x04, 0x17, 0x01, 0x31, 0xc0, 0xc3,
  ];
  const params = [
    {
      reg: "rdi",
      name: "buf",
      kind: "ptr",
      access: "write",
      regions: ["scratch"],
      span_bytes: { op: "const", value: 16 },
      align: 1,
      nullable: false,
    },
  ];
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];
  const res = verifyContractBytes(makeSmallContract(repro, params, returns), repro);
  assert.equal(res.ok, false, "conditional inc that does not dominate back-edge must not bound loop trips");
  assert.equal(res.code, "illegal-memory-access");

  // Variant B: header-only counter executes once MORE than the back-edge induction increment (`16` vs `15`),
  // writing at offset 16 of a 16-byte buffer!
  //   00: 31 c9          xor ecx, ecx
  //   02: 31 d2          xor edx, edx
  //   04: ff c2          inc edx        ; runs on exiting header pass too -> reaches 16!
  //   06: 83 f9 0f       cmp ecx, 15
  //   09: 73 04          jae 0x0f
  //   0b: ff c1          inc ecx        ; runs 15 times (0..14)
  //   0d: eb f5          jmp 0x04
  //   0f: c6 04 17 01    mov byte ptr [rdi + rdx], 1  ; OOB write at offset 16!
  //   13: 31 c0          xor eax, eax
  //   15: c3             ret
  const headerRepro = [
    0x31, 0xc9, 0x31, 0xd2, 0xff, 0xc2, 0x83, 0xf9, 0x0f, 0x73, 0x04,
    0xff, 0xc1, 0xeb, 0xf5, 0xc6, 0x04, 0x17, 0x01, 0x31, 0xc0, 0xc3,
  ];
  const resB = verifyContractBytes(makeSmallContract(headerRepro, params, returns), headerRepro);
  assert.equal(resB.ok, false, "header counter executing on exiting pass must be bounded by backEdges + 1");
  assert.equal(resB.code, "illegal-memory-access");
});

test("negative: tampered geom/bvh_build_sah and rast/clip_tri_frustum fail closed", () => {
  const bvh = loadBundle("geom/bvh_build_sah@0.0.0");
  assert.equal(verifyContractBytes(bvh.contract, bvh.code).ok, true);
  // Removing the outer fuel decrement (`dec r10d` at 0x7f..0x82) must fail closed.
  assert.deepEqual(bvh.code.slice(0x7f, 0x82), [0x41, 0xff, 0xca]);
  const noFuel = nopOut(bvh.code, 0x7f, 3);
  assert.equal(verifyContractBytes(withSha(bvh.contract, noFuel), noFuel).ok, false);

  const clip = loadBundle("rast/clip_tri_frustum@0.0.0");
  assert.equal(verifyContractBytes(clip.contract, clip.code).ok, true);
  // Raising the second `cmp eax, 4` guard at 0x7f to `cmp eax, 5` must fail closed.
  assert.deepEqual(clip.code.slice(0x7f, 0x84), [0x83, 0xf8, 0x04, 0x73, 0x0c]);
  const widened = clip.code.slice();
  widened[0x81] = 0x05;
  assert.equal(verifyContractBytes(withSha(clip.contract, widened), widened).ok, false);
});

test("negative: alternate entry offsets, 64-bit sentinel cmp, counter-copy join, and zero-disp jcc fail closed", () => {
  const bufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 16 },
    align: 1,
    nullable: false,
  };
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];

  // (a) Alternate entry offset at byte 2 skips `xor edx, edx` at byte 0 -> attacker `rdx` must not be narrowed!
  const altEntryCode = [
    0x31, 0xd2, 0x31, 0xc9, 0x83, 0xf9, 0x08, 0x73, 0x06,
    0xff, 0xc2, 0xff, 0xc1, 0xeb, 0xf5,
    0xc6, 0x04, 0x17, 0x01, 0x31, 0xc0, 0xc3,
  ];
  const altContract = makeSmallContract(
    altEntryCode,
    [bufParam, { reg: "rdx", name: "x", kind: "int", width: 32, signed: false, min: 0, max: 4294967295 }],
    returns,
  );
  altContract.allowed_entry_offsets = [0, 2];
  const resA = verifyContractBytes(altContract, altEntryCode);
  assert.equal(resA.ok, false, "alternate entry skipping counter init must not apply dominance counter bound");
  assert.equal(resA.code, "illegal-memory-access");

  // (b) 64-bit comparison against UNBOUNDED_HI sentinel (`cmp rdx, rsi; jae exit; shr rdx, 53`):
  // must NEVER subtract 1 from MAX_SAFE_INTEGER to turn unbounded u64 into a finite value <= 2^53 - 2!
  const sentinelCode = [
    0x48, 0x85, 0xd2, 0x78, 0x13,
    0x48, 0x85, 0xf6, 0x78, 0x0e,
    0x48, 0x39, 0xf2, 0x73, 0x09,
    0x48, 0xc1, 0xea, 0x35,
    0xc6, 0x44, 0x17, 0x0f, 0x01,
    0x31, 0xc0, 0xc3,
  ];
  const sentinelContract = makeSmallContract(
    sentinelCode,
    [
      bufParam,
      { reg: "rdx", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      { reg: "rsi", name: "b", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
    ],
    returns,
  );
  sentinelContract.termination = { kind: "straight_line", max_iterations: null };
  const resB = verifyContractBytes(sentinelContract, sentinelCode);
  assert.equal(resB.ok, false, "64-bit comparison against unbounded sentinel must not yield finite upper bound");
  assert.equal(resB.code, "illegal-memory-access");

  // (b2) 64-bit `sub reg, reg` and `lea [base+idx*scale+disp]` touching UNBOUNDED_HI sentinel:
  // `test rdx, rdx; js exit; cmp rdx, 1; jb exit; mov ecx, 1; sub rdx, rcx; shr rdx, 53; mov [rdi+rdx+15], 1`
  const subSentinelCode = [
    0x48, 0x85, 0xd2, 0x78, 0x17,
    0x48, 0x83, 0xfa, 0x01, 0x72, 0x11,
    0xb9, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x29, 0xca,
    0x48, 0xc1, 0xea, 0x35,
    0xc6, 0x44, 0x17, 0x0f, 0x01,
    0x31, 0xc0, 0xc3,
  ];
  const subSentinelContract = makeSmallContract(
    subSentinelCode,
    [bufParam, { reg: "rdx", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    returns,
  );
  subSentinelContract.termination = { kind: "straight_line", max_iterations: null };
  const resB2 = verifyContractBytes(subSentinelContract, subSentinelCode);
  assert.equal(resB2.ok, false, "sub reg, reg touching UNBOUNDED_HI sentinel must stay unbounded");
  assert.equal(resB2.code, "illegal-memory-access");

  // (b3) 64-bit `lea rdx, [rdx + rcx - 1]` touching UNBOUNDED_HI sentinel:
  // `test rdx, rdx; js exit; cmp rdx, 1; jb exit; xor ecx, ecx; lea rdx, [rdx + rcx - 1]; shr rdx, 53; mov [rdi+rdx+15], 1`
  const leaSentinelCode = [
    0x48, 0x85, 0xd2, 0x78, 0x16,
    0x48, 0x83, 0xfa, 0x01, 0x72, 0x10,
    0x31, 0xc9,
    0x48, 0x8d, 0x54, 0x0a, 0xff,
    0x48, 0xc1, 0xea, 0x35,
    0xc6, 0x44, 0x17, 0x0f, 0x01,
    0x31, 0xc0, 0xc3,
  ];
  const leaSentinelContract = makeSmallContract(
    leaSentinelCode,
    [bufParam, { reg: "rdx", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    returns,
  );
  leaSentinelContract.termination = { kind: "straight_line", max_iterations: null };
  const resB3 = verifyContractBytes(leaSentinelContract, leaSentinelCode);
  assert.equal(resB3.ok, false, "lea touching UNBOUNDED_HI sentinel must stay unbounded");
  assert.equal(resB3.code, "illegal-memory-access");

  // (c) Counter-copy propagation across CFG join where one incoming branch overwrites `eax = 100`:
  // must require ALL incoming paths to preserve the copy (MUST-analysis).
  const copyJoinCode = [
    0x31, 0xd2, 0x31, 0xc9,
    0xff, 0xc2, 0xff, 0xc1, 0x83, 0xf9, 0x08, 0x72, 0xf7,
    0x89, 0xd0,                   // mov eax, edx
    0x48, 0x85, 0xf6,             // test rsi, rsi
    0x74, 0x05,                   // je join
    0xb8, 0x64, 0x00, 0x00, 0x00, // mov eax, 100
    0xc6, 0x04, 0x07, 0x01,       // mov byte [rdi+rax], 1
    0x31, 0xc0, 0xc3,
  ];
  const copyJoinContract = makeSmallContract(
    copyJoinCode,
    [bufParam, { reg: "rsi", name: "flag", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    returns,
  );
  const resC = verifyContractBytes(copyJoinContract, copyJoinCode);
  assert.equal(resC.ok, false, "counter-copy bound must not cross CFG join where another path overwrote dst");
  assert.equal(resC.code, "illegal-memory-access");

  // (d) Zero-displacement conditional branches (`jne +0` and `je +0`) where taken target == fallthrough:
  // impossible taken/fall condition must never prune the real fallthrough edge!
  const jcc0Code1 = [0x31, 0xc0, 0x85, 0xc0, 0x75, 0x00, 0xc6, 0x47, 0x64, 0x01, 0xc3];
  const jcc0C1 = makeSmallContract(jcc0Code1, [bufParam], returns);
  jcc0C1.termination = { kind: "straight_line", max_iterations: null };
  const resD1 = verifyContractBytes(jcc0C1, jcc0Code1);
  assert.equal(resD1.ok, false, "jne +0 with impossible taken branch must still verify fallthrough");
  assert.equal(resD1.code, "illegal-memory-access");

  const jcc0Code2 = [0x31, 0xc0, 0x85, 0xc0, 0x74, 0x00, 0xc6, 0x47, 0x64, 0x01, 0xc3];
  const jcc0C2 = makeSmallContract(jcc0Code2, [bufParam], returns);
  jcc0C2.termination = { kind: "straight_line", max_iterations: null };
  const resD2 = verifyContractBytes(jcc0C2, jcc0Code2);
  assert.equal(resD2.ok, false, "je +0 with impossible fallthrough branch must still verify fallthrough");
  assert.equal(resD2.code, "illegal-memory-access");

  // (e) Unsigned comparison pushing an unbounded u64 input's lower bound to MAX_SAFE_INTEGER
  // must NOT prune a reachable branch when compared against another unbounded u64 input.
  // mov eax, 0x7fffffff; shl rax, 22; add rax, 0x3ffffe  (= 2^53 - 2 = MAX_SAFE_INTEGER - 1)
  // cmp rdx, rax; jbe exit; cmp rcx, rdx; jbe exit; mov byte [rdi + 100], 1; exit: xor eax, eax; ret
  const unboundedCmpCode = [
    0xb8, 0xff, 0xff, 0xff, 0x7f,       // mov eax, 0x7fffffff
    0x48, 0xc1, 0xe0, 0x16,             // shl rax, 22
    0x48, 0x05, 0xfe, 0xff, 0x3f, 0x00, // add rax, 0x3ffffe  (rax == MAX_SAFE_INTEGER - 1)
    0x48, 0x39, 0xc2,                   // cmp rdx, rax
    0x76, 0x09,                         // jbe exit (+9 -> 0x1d)
    0x48, 0x39, 0xd1,                   // cmp rcx, rdx
    0x76, 0x04,                         // jbe exit (+4 -> 0x1d)
    0xc6, 0x47, 0x64, 0x01,             // mov byte [rdi + 100], 1  (out of 16-byte span!)
    0x31, 0xc0, 0xc3,                   // exit: xor eax, eax; ret
  ];
  const unboundedCmpContract = makeSmallContract(
    unboundedCmpCode,
    [
      bufParam,
      { reg: "rdx", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      { reg: "rcx", name: "b", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
    ],
    returns,
  );
  unboundedCmpContract.termination = { kind: "straight_line", max_iterations: null };
  const resE1 = verifyContractBytes(unboundedCmpContract, unboundedCmpCode);
  assert.equal(resE1.ok, false, "unbounded comparison with lower bound at MAX_SAFE_INTEGER must not prune reachable store (ja)");
  assert.equal(resE1.code, "illegal-memory-access");

  // Same with `jb` (`cmp rdx, rcx; jae exit` -> fallthrough `rdx < rcx` refines rcx.lo = rdx.lo + 1)
  const unboundedCmpJbCode = [
    0xb8, 0xff, 0xff, 0xff, 0x7f,       // mov eax, 0x7fffffff
    0x48, 0xc1, 0xe0, 0x16,             // shl rax, 22
    0x48, 0x05, 0xfe, 0xff, 0x3f, 0x00, // add rax, 0x3ffffe
    0x48, 0x39, 0xc2,                   // cmp rdx, rax
    0x76, 0x09,                         // jbe exit
    0x48, 0x39, 0xca,                   // cmp rdx, rcx
    0x73, 0x04,                         // jae exit
    0xc6, 0x47, 0x64, 0x01,             // mov byte [rdi + 100], 1
    0x31, 0xc0, 0xc3,                   // exit: xor eax, eax; ret
  ];
  const unboundedCmpJbContract = makeSmallContract(
    unboundedCmpJbCode,
    [
      bufParam,
      { reg: "rdx", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      { reg: "rcx", name: "b", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
    ],
    returns,
  );
  unboundedCmpJbContract.termination = { kind: "straight_line", max_iterations: null };
  const resE2 = verifyContractBytes(unboundedCmpJbContract, unboundedCmpJbCode);
  assert.equal(resE2.ok, false, "unbounded comparison with lower bound at MAX_SAFE_INTEGER must not prune reachable store (jb)");
  assert.equal(resE2.code, "illegal-memory-access");

  // (f) Stack load at unchanged rsp-relative offset after push must NOT reuse stale slot fact.
  // xor eax, eax; mov [rsp - 8], rax; push rbx; mov rax, [rsp - 8]; pop rbx; mov byte [rdi + rax], 1; xor eax, eax; ret
  const pushSlotCode = [
    0x31, 0xc0,                         // xor eax, eax
    0x48, 0x89, 0x44, 0x24, 0xf8,       // mov qword [rsp - 8], rax
    0x53,                               // push rbx
    0x48, 0x8b, 0x44, 0x24, 0xf8,       // mov rax, qword [rsp - 8] (now uninitialized!)
    0x5b,                               // pop rbx
    0xc6, 0x04, 0x07, 0x01,             // mov byte [rdi + rax], 1
    0x31, 0xc0, 0xc3,                   // xor eax, eax; ret
  ];
  const pushSlotContract = makeSmallContract(pushSlotCode, [bufParam], returns);
  pushSlotContract.abi.stack_bytes = 8;
  pushSlotContract.termination = { kind: "straight_line", max_iterations: null };
  const resF = verifyContractBytes(pushSlotContract, pushSlotCode);
  assert.equal(resF.ok, false, "stack load after push must not reuse stale rsp-relative slot fact");
  assert.equal(resF.code, "illegal-memory-access");

  // (g) Negating an unknown 64-bit operand must NOT prove a nonzero result or <= 19 decimal digits.
  // mov rax, rsi; neg rax; ret  (rsi is unknown signed i64, may be 0!)
  const negUnknownCode = [0x48, 0x89, 0xf0, 0x48, 0xf7, 0xd8, 0xc3];
  const negUnknownContract = makeSmallContract(
    negUnknownCode,
    [{ reg: "rsi", name: "val", kind: "int", width: 64, signed: true, min: -9007199254740991, max: "profile.max_tracked" }],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 1, max: "profile.max_u64" }],
  );
  negUnknownContract.termination = { kind: "straight_line", max_iterations: null };
  const resG = verifyContractBytes(negUnknownContract, negUnknownCode);
  assert.equal(resG.ok, false, "negating an unknown 64-bit value must not prove nonzero return");
  assert.equal(resG.code, "return-value");
});

test("negative: ucomiss comparison facts are invalidated when either XMM operand is overwritten", () => {
  const bufParam = {
    reg: "rdi",
    name: "dst",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 16 },
    align: 1,
    nullable: false,
  };
  const returns = [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: false, min: 0, max: 0 },
  ];

  // Overwriting LHS xmm0 after `ucomiss xmm0, xmm2` must invalidate the comparison flags
  // so the following `ja` fallthrough cannot clamp the new xmm0 to <= 15.
  const staleLhsCode = [
    0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, 15
    0xf3, 0x0f, 0x2a, 0xd0,       // cvtsi2ss xmm2, eax   (xmm2 = 15.0)
    0x0f, 0x57, 0xc0,             // xorps xmm0, xmm0     (xmm0 = 0.0)
    0x0f, 0x2e, 0xc2,             // ucomiss xmm0, xmm2   (0.0 <= 15.0)
    0xf3, 0x0f, 0x2a, 0xc6,       // cvtsi2ss xmm0, esi   (overwrite xmm0 with 0..1000000!)
    0x77, 0x08,                   // ja exit (+8)         (fallthrough must NOT refine new xmm0 <= 15)
    0xf3, 0x0f, 0x2c, 0xc0,       // cvttss2si eax, xmm0
    0xc6, 0x04, 0x07, 0x01,       // mov byte [rdi + rax], 1
    0x31, 0xc0, 0xc3,             // exit: xor eax, eax; ret
  ];
  const staleLhsContract = makeSmallContract(
    staleLhsCode,
    [bufParam, { reg: "rsi", name: "n", kind: "int", width: 32, signed: false, min: 0, max: 1000000 }],
    returns,
  );
  staleLhsContract.isa_profile = "zerolang-simd-v1";
  staleLhsContract.abi.clobbers.push("xmm0", "xmm1", "xmm2");
  staleLhsContract.termination = { kind: "straight_line", max_iterations: null };
  const resLhs = verifyContractBytes(staleLhsContract, staleLhsCode);
  assert.equal(resLhs.ok, false, "overwriting ucomiss LHS xmm0 must invalidate comparison flags");
  assert.equal(resLhs.code, "illegal-memory-access");

  // Overwriting RHS xmm2 after `ucomiss xmm0, xmm2` with a smaller constant (15.0) must also invalidate flags:
  // ucomiss(xmm0, xmm2=1000000); cvtsi2ss xmm2, 15; ja exit -> fallthrough must NOT refine xmm0 <= 15!
  const staleRhsCode = [
    0xb8, 0x40, 0x42, 0x0f, 0x00, // mov eax, 1000000
    0xf3, 0x0f, 0x2a, 0xd0,       // cvtsi2ss xmm2, eax   (xmm2 = 1000000.0)
    0xf3, 0x0f, 0x2a, 0xc6,       // cvtsi2ss xmm0, esi   (xmm0 = 0..1000000)
    0x0f, 0x2e, 0xc2,             // ucomiss xmm0, xmm2   (xmm0 <= 1000000.0)
    0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, 15
    0xf3, 0x0f, 0x2a, 0xd0,       // cvtsi2ss xmm2, eax   (overwrite RHS xmm2 = 15.0!)
    0x77, 0x08,                   // ja exit (+8)         (fallthrough must NOT refine xmm0 <= new xmm2 = 15)
    0xf3, 0x0f, 0x2c, 0xc0,       // cvttss2si eax, xmm0
    0xc6, 0x04, 0x07, 0x01,       // mov byte [rdi + rax], 1
    0x31, 0xc0, 0xc3,             // exit: xor eax, eax; ret
  ];
  const staleRhsContract = makeSmallContract(
    staleRhsCode,
    [bufParam, { reg: "rsi", name: "n", kind: "int", width: 32, signed: false, min: 0, max: 1000000 }],
    returns,
  );
  staleRhsContract.isa_profile = "zerolang-simd-v1";
  staleRhsContract.abi.clobbers.push("xmm0", "xmm1", "xmm2");
  staleRhsContract.termination = { kind: "straight_line", max_iterations: null };
  const resRhs = verifyContractBytes(staleRhsContract, staleRhsCode);
  assert.equal(resRhs.ok, false, "overwriting ucomiss RHS xmm2 must invalidate comparison flags");
  assert.equal(resRhs.code, "illegal-memory-access");
});

test("negative: arena allocation proof binds certified span only to the exact checked cursor", () => {
  const arenaAllocPath = join(ROOT, "catalog/arena/alloc@0.0.0/contract.json");
  const parsed = parseJson(readFileSync(arenaAllocPath, "utf8"));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true);

  // Case 1: `r8 = arena.cur`, then `rax = arena.cur + 4096` (shifted!).
  // `add r8, rsi; jb fail; cmp r8, [rdi+16]; ja fail` checks `arena.cur + size <= arena.end`,
  // NOT `rax + size <= arena.end`. Returning `rax` must fail closed!
  const shiftedCursorCode = [
    0x48, 0x8b, 0x47, 0x08,             // mov rax, [rdi+8]
    0x48, 0x85, 0xc0,                   // test rax, rax
    0x74, 0x1b,                         // je fail (+27 -> 0x24)
    0x49, 0x89, 0xc0,                   // mov r8, rax
    0xb9, 0x00, 0x10, 0x00, 0x00,       // mov ecx, 4096
    0x48, 0x01, 0xc8,                   // add rax, rcx        (shift rax by +4096!)
    0x49, 0x01, 0xf0,                   // add r8, rsi         (checks unshifted r8 + size)
    0x72, 0x0b,                         // jb fail (+11 -> 0x24)
    0x4c, 0x3b, 0x47, 0x10,             // cmp r8, [rdi+16]
    0x77, 0x05,                         // ja fail (+5 -> 0x24)
    0x4c, 0x89, 0x47, 0x08,             // mov [rdi+8], r8
    0xc3,                               // ret                 (returns shifted rax!)
    0x31, 0xc0, 0xc3,                   // fail: xor eax, eax; ret
  ];
  const c1: RoutineContract = {
    ...val.value,
    code_bytes: shiftedCursorCode.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(shiftedCursorCode)).digest("hex"),
  };
  const res1 = verifyContractBytes(c1, shiftedCursorCode);
  assert.equal(res1.ok, false, "shifted arena cursor must not be certified by checking an unshifted cursor");
  assert.equal(res1.code, "return-range-violation");

  // Case 2: `r8 = unaligned arena.cur`, `rax = aligned arena.cur` (larger than r8!).
  // Checking `r8 + rsi <= arena.end` must NOT certify `rax`!
  const wrongCursorCode = [
    0x48, 0x85, 0xd2,                   // test rdx, rdx
    0x74, 0x30,                         // je fail (+48 -> 0x35)
    0x48, 0x8d, 0x4a, 0xff,             // lea rcx, [rdx-1]
    0x48, 0x85, 0xd1,                   // test rcx, rdx
    0x75, 0x27,                         // jne fail (+39 -> 0x35)
    0x48, 0x8b, 0x47, 0x08,             // mov rax, [rdi+8]
    0x48, 0x85, 0xc0,                   // test rax, rax
    0x74, 0x1e,                         // je fail (+30 -> 0x35)
    0x49, 0x89, 0xc0,                   // mov r8, rax         (r8 = UNALIGNED cur!)
    0x48, 0x01, 0xc8,                   // add rax, rcx        (align rax UP)
    0x72, 0x16,                         // jb fail (+22 -> 0x35)
    0x48, 0xf7, 0xd1,                   // not rcx
    0x48, 0x21, 0xc8,                   // and rax, rcx        (rax = aligned_cur >= r8!)
    0x49, 0x01, 0xf0,                   // add r8, rsi         (checks UNALIGNED r8 + size!)
    0x72, 0x0b,                         // jb fail (+11 -> 0x35)
    0x4c, 0x3b, 0x47, 0x10,             // cmp r8, [rdi+16]
    0x77, 0x05,                         // ja fail (+5 -> 0x35)
    0x4c, 0x89, 0x47, 0x08,             // mov [rdi+8], r8
    0xc3,                               // ret                 (returns aligned rax!)
    0x31, 0xc0, 0xc3,                   // fail: xor eax, eax; ret
  ];
  const c2: RoutineContract = {
    ...val.value,
    code_bytes: wrongCursorCode.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(wrongCursorCode)).digest("hex"),
  };
  const res2 = verifyContractBytes(c2, wrongCursorCode);
  assert.equal(res2.ok, false, "aligned cursor rax must not be certified by checking unaligned cursor r8");
  assert.equal(res2.code, "return-range-violation");
});

test("negative: arithmetic domain invalidates symbolic register variables on reassignment and never cancels stale terms", () => {
  // Buffer `rdi` has length `rsi` (0..4096), `rdx` is unknown runtime int (0..4096).
  // 1. mov r8, rsi          ; r8 = N (symExact = rsi)
  // 2. sub r8, rdx          ; r8 = N - R_rdx (requires rdx <= N, so cmp rdx, rsi; ja exit)
  // 3. mov r9, r8           ; r9 = N - R_rdx
  // 4. add rdx, 1000        ; REASSIGN rdx to rdx + 1000! (MUST invalidate R_rdx in r8 and r9!)
  // 5. add r9, rdx          ; r9 = (N - old_rdx) + (old_rdx + 1000) = N + 1000 (OUT OF BOUNDS!)
  // 6. cmp r9, 0            ; (non-op) -> mov byte [rdi + r9], 1 MUST fail closed!
  const bufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "param", reg: "rsi" },
    align: 1,
    nullable: false,
  };
  const lenParam = {
    reg: "rsi",
    name: "len",
    kind: "int",
    width: 64,
    signed: false,
    min: 1,
    max: 4096,
  };
  const xParam = {
    reg: "rdx",
    name: "x",
    kind: "int",
    width: 32,
    signed: false,
    min: 0,
    max: 4096,
  };
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 },
  ];

  // Note: use `ecx = edx & 15` (so ecx has no symExact -> triggers `R_rcx` on `sub r8, rcx`)!
  //   00: 89 d1                mov ecx, edx
  //   02: 83 e1 0f             and ecx, 15          (ecx = [0..15], symExact = null!)
  //   05: 48 39 f1             cmp rcx, rsi
  //   08: 73 19                jae exit (+25 -> 0x23)
  //   0a: 49 89 f0             mov r8, rsi          (r8 = N)
  //   0d: 49 29 c8             sub r8, rcx          (r8 = N - R_rcx)
  //   10: 48 81 c1 e8 03 00 00 add rcx, 1000        (OVERWRITE rcx! Now rcx = old_rcx + 1000)
  //   17: 49 01 c8             add r8, rcx          (r8 = N + 1000! Must NOT cancel R_rcx!)
  //   1a: 49 83 e8 01          sub r8, 1            (r8 = N + 999)
  //   1e: 42 c6 04 07 01       mov byte [rdi+r8], 1 (OUT OF BOUNDS by 1000 bytes!)
  //   23: 31 c0 c3             exit: xor eax, eax; ret
  const staleSymCode = [
    0x89, 0xd1,
    0x83, 0xe1, 0x0f,
    0x48, 0x39, 0xf1,
    0x73, 0x19,
    0x49, 0x89, 0xf0,
    0x49, 0x29, 0xc8,
    0x48, 0x81, 0xc1, 0xe8, 0x03, 0x00, 0x00,
    0x49, 0x01, 0xc8,
    0x49, 0x83, 0xe8, 0x01,
    0x42, 0xc6, 0x04, 0x07, 0x01,
    0x31, 0xc0, 0xc3,
  ];
  const staleSymContract = makeSmallContract(staleSymCode, [bufParam, lenParam, xParam], returns);
  staleSymContract.termination = { kind: "straight_line", max_iterations: null };
  const res = verifyContractBytes(staleSymContract, staleSymCode);
  assert.equal(res.ok, false, "reassigned register must not cancel stale R_<reg> polynomial term");
  assert.equal(res.code, "illegal-memory-access");
});

test("negative: div10 loop termination rule requires q > 0 on the back edge or a zero exit", () => {
  const nParam = {
    reg: "rsi",
    name: "n",
    kind: "int",
    width: 64,
    signed: false,
    min: 0,
    max: "profile.max_tracked",
  };
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 },
  ];

  // Case 1: `div10` loop with wrong-sense back edge `je loop` (spins forever when r10 == 0!):
  //   00: 49 89 f2       mov r10, rsi
  //   03: 4d 89 d0       loop: mov r8, r10
  //   06: 49 c1 e8 04    shr r8, 4         (r8 <= r10 / 16 <= r10 / 10 => div10Of)
  //   0a: 4d 89 c2       mov r10, r8
  //   0d: 4d 85 d2       test r10, r10
  //   10: 74 f1          je 0x03           (-15 -> 0x03, INFINITE LOOP on r10 == 0!)
  //   12: 31 c0 c3       xor eax, eax; ret
  const spinZeroCode = [
    0x49, 0x89, 0xf2,
    0x4d, 0x89, 0xd0,
    0x49, 0xc1, 0xe8, 0x04,
    0x4d, 0x89, 0xc2,
    0x4d, 0x85, 0xd2,
    0x74, 0xf1,
    0x31, 0xc0, 0xc3,
  ];
  const spinZeroContract = makeSmallContract(spinZeroCode, [nParam], returns);
  const res1 = verifyContractBytes(spinZeroContract, spinZeroCode);
  assert.equal(res1.ok, false, "div10 loop jumping back on q == 0 must fail closed");
  assert.equal(res1.code, "non-monotone-back-edge");

  // Case 2: `div10` loop with conditional exit on unrelated register `rdx` (never excludes r10 == 0!):
  //   00: 49 89 f2       mov r10, rsi
  //   03: 4d 89 d0       loop: mov r8, r10
  //   06: 49 c1 e8 04    shr r8, 4
  //   0a: 4d 89 c2       mov r10, r8
  //   0d: 48 85 d2       test rdx, rdx
  //   10: 75 f1          jne 0x03          (when rdx != 0, spins forever once r10 hits 0!)
  //   12: 31 c0 c3       xor eax, eax; ret
  const unguardedZeroCode = [
    0x49, 0x89, 0xf2,
    0x4d, 0x89, 0xd0,
    0x49, 0xc1, 0xe8, 0x04,
    0x4d, 0x89, 0xc2,
    0x48, 0x85, 0xd2,
    0x75, 0xf1,
    0x31, 0xc0, 0xc3,
  ];
  const flagParam = {
    reg: "rdx",
    name: "flag",
    kind: "int",
    width: 64,
    signed: false,
    min: 0,
    max: "profile.max_u64",
  };
  const unguardedZeroContract = makeSmallContract(unguardedZeroCode, [nParam, flagParam], returns);
  const res2 = verifyContractBytes(unguardedZeroContract, unguardedZeroCode);
  assert.equal(res2.ok, false, "div10 loop without q > 0 back-edge or q == 0 exit must fail closed");
  assert.equal(res2.code, "non-monotone-back-edge");

  // Positive control: `test r10, r10; jne loop` exits on q == 0 and proves q >= 1 on the back edge.
  const validDiv10Code = [
    0x49, 0x89, 0xf2,
    0x4d, 0x89, 0xd0,
    0x49, 0xc1, 0xe8, 0x04,
    0x4d, 0x89, 0xc2,
    0x4d, 0x85, 0xd2,
    0x75, 0xf1,
    0x31, 0xc0, 0xc3,
  ];
  const validDiv10Contract = makeSmallContract(validDiv10Code, [nParam], returns);
  const resOk = verifyContractBytes(validDiv10Contract, validDiv10Code);
  assert.equal(resOk.ok, true, `div10 loop with jne zero exit must verify: ${resOk.code} ${resOk.message}`);
});

test("negative: guardZeroOn requires a full 4-byte zero write at guardDisp before treating a conditional slot as vacuous", () => {
  const bufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 16 },
    align: 1,
    nullable: false,
  };
  const flagParam = {
    reg: "rsi",
    name: "flag",
    kind: "int",
    width: 32,
    signed: false,
    min: 0,
    max: 1,
  };
  const returns = [
    { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 },
  ];

  // Path B writes only 1 byte 0 to [rsp+0] over 0x100, leaving dword [rsp+0] == 0x100 != 0
  // while [rsp+4] == 100 (OOB for 16-byte buf). Join must NOT treat Path B as guard == 0!
  const byteZeroGuardCode = [
    0x48, 0x83, 0xec, 0x10,                         // 00: sub rsp, 16
    0xc7, 0x04, 0x24, 0x00, 0x01, 0x00, 0x00,       // 04: mov dword [rsp+0], 0x100
    0xc7, 0x44, 0x24, 0x04, 0x64, 0x00, 0x00, 0x00, // 0b: mov dword [rsp+4], 100
    0x85, 0xf6,                                     // 13: test esi, esi
    0x74, 0x11,                                     // 15: je byte_zero_path (+17 -> 0x28)
    0xc7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, // 17: mov dword [rsp+4], 0
    0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,       // 1f: mov dword [rsp+0], 1
    0xeb, 0x04,                                     // 26: jmp join (+4 -> 0x2c)
    0xc6, 0x04, 0x24, 0x00,                         // 28: mov byte [rsp+0], 0
    0x8b, 0x04, 0x24,                               // 2c: mov eax, dword [rsp+0]
    0x85, 0xc0,                                     // 2f: test eax, eax
    0x74, 0x08,                                     // 31: je exit (+8 -> 0x3b)
    0x8b, 0x44, 0x24, 0x04,                         // 33: mov eax, dword [rsp+4]
    0xc6, 0x04, 0x07, 0x01,                         // 37: mov byte [rdi+rax], 1
    0x48, 0x83, 0xc4, 0x10,                         // 3b: add rsp, 16
    0x31, 0xc0, 0xc3,                               // 3f: xor eax, eax; ret
  ];
  const contract = makeSmallContract(byteZeroGuardCode, [bufParam, flagParam], returns);
  contract.abi.stack_bytes = 16;
  contract.termination = { kind: "straight_line", max_iterations: null };
  const res = verifyContractBytes(contract, byteZeroGuardCode);
  assert.equal(res.ok, false, "1-byte zero at guardDisp must not satisfy 4-byte guardZeroOn vacuous join");
  assert.equal(res.code, "illegal-memory-access");

  // Positive control: writing a full 4-byte zero (`mov dword [rsp+0], 0`) makes the guard vacuous and verifies.
  const dwordZeroGuardCode = [
    0x48, 0x83, 0xec, 0x10,                         // 00: sub rsp, 16
    0xc7, 0x04, 0x24, 0x00, 0x01, 0x00, 0x00,       // 04: mov dword [rsp+0], 0x100
    0xc7, 0x44, 0x24, 0x04, 0x64, 0x00, 0x00, 0x00, // 0b: mov dword [rsp+4], 100
    0x85, 0xf6,                                     // 13: test esi, esi
    0x74, 0x11,                                     // 15: je dword_zero_path (+17 -> 0x28)
    0xc7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, // 17: mov dword [rsp+4], 0
    0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,       // 1f: mov dword [rsp+0], 1
    0xeb, 0x07,                                     // 26: jmp join (+7 -> 0x2f)
    0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,       // 28: mov dword [rsp+0], 0
    0x8b, 0x04, 0x24,                               // 2f: mov eax, dword [rsp+0]
    0x85, 0xc0,                                     // 32: test eax, eax
    0x74, 0x08,                                     // 34: je exit (+8 -> 0x3e)
    0x8b, 0x44, 0x24, 0x04,                         // 36: mov eax, dword [rsp+4]
    0xc6, 0x04, 0x07, 0x01,                         // 3a: mov byte [rdi+rax], 1
    0x48, 0x83, 0xc4, 0x10,                         // 3e: add rsp, 16
    0x31, 0xc0, 0xc3,                               // 42: xor eax, eax; ret
  ];
  const okContract = makeSmallContract(dwordZeroGuardCode, [bufParam, flagParam], returns);
  okContract.abi.stack_bytes = 16;
  okContract.termination = { kind: "straight_line", max_iterations: null };
  const okRes = verifyContractBytes(okContract, dwordZeroGuardCode);
  assert.equal(okRes.ok, true, `full 4-byte zero at guardDisp must verify: ${okRes.code} ${okRes.message}`);
});

test("negative: arena descriptor writes, cursor paramReg aliasing, pointer join span widening, and spilled cursor IDs fail closed", () => {
  const arenaAllocPath = join(ROOT, "catalog/arena/alloc@0.0.0/contract.json");
  const parsed = parseJson(readFileSync(arenaAllocPath, "utf8"));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true);
  const arenaBase = val.value;

  // (1) Overwriting `[rdi+16]` (`arena.end`) before `cmp r8, [rdi+16]` must untrust the arena descriptor.
  const forgeEndCode = [
    0x48, 0xc7, 0xc0, 0x00, 0x00, 0xff, 0x7f, // 00: mov rax, 0x7fff0000
    0x48, 0x89, 0x47, 0x10,                   // 07: mov [rdi+16], rax  (forges arena.end!)
    0x48, 0x8b, 0x47, 0x08,                   // 0b: mov rax, [rdi+8]
    0x48, 0x85, 0xc0,                         // 0f: test rax, rax
    0x74, 0x13,                               // 12: je fail (+19 -> 0x27)
    0x49, 0x89, 0xc0,                         // 14: mov r8, rax
    0x49, 0x01, 0xf0,                         // 17: add r8, rsi
    0x72, 0x0b,                               // 1a: jb fail (+11 -> 0x27)
    0x4c, 0x3b, 0x47, 0x10,                   // 1c: cmp r8, [rdi+16]
    0x77, 0x05,                               // 20: ja fail (+5 -> 0x27)
    0x4c, 0x89, 0x47, 0x08,                   // 22: mov [rdi+8], r8
    0xc3,                                     // 26: ret
    0x31, 0xc0, 0xc3,                         // 27: fail: xor eax, eax; ret
  ];
  const res1 = verifyContractBytes(withCodeDigest(arenaBase, forgeEndCode), forgeEndCode);
  assert.equal(res1.ok, false, "forging arena.end in descriptor must invalidate arena bounds certification");
  assert.equal(res1.code, "return-value");

  // (2) Subtracting descriptor `rdi` from loaded arena cursor `rax = [rdi+8]` must NOT treat them as same base (0).
  const subAliasCode = [
    0x48, 0x8b, 0x47, 0x08, // 00: mov rax, [rdi+8]
    0x48, 0x29, 0xf8,       // 04: sub rax, rdi      (arena_cur - arena_v1_desc != 0!)
    0xc6, 0x04, 0x06, 0x01, // 07: mov byte [rsi+rax], 1
    0x31, 0xc0, 0xc3,       // 0b: xor eax, eax; ret
  ];
  const subAliasContract = makeSmallContract(
    subAliasCode,
    [
      { reg: "rdi", name: "arena", kind: "struct_ptr", struct_type: "arena_v1", access: "readwrite", regions: ["arena"], span_bytes: { op: "const", value: 24 }, align: 8, nullable: false },
      { reg: "rsi", name: "buf", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
  );
  subAliasContract.termination = { kind: "straight_line", max_iterations: null };
  const res2 = verifyContractBytes(subAliasContract, subAliasCode);
  assert.equal(res2.ok, false, "arena cursor must not share descriptor paramReg in pointer subtraction");
  assert.equal(res2.code, "illegal-memory-access");

  // (3) Pointer join across certified branch and uncertified branch must NOT keep the first branch's span.
  const joinSpanCode = [
    0x48, 0x8b, 0x47, 0x08, // 00: mov rax, [rdi+8]
    0x48, 0x85, 0xc0,       // 04: test rax, rax
    0x74, 0x18,             // 07: je fail (+24 -> 0x21)
    0x49, 0x89, 0xc0,       // 09: mov r8, rax
    0x49, 0x01, 0xf0,       // 0c: add r8, rsi
    0x72, 0x10,             // 0f: jb fail (+16 -> 0x21)
    0x83, 0xfa, 0x01,       // 11: cmp edx, 1
    0x74, 0x06,             // 14: je skip_cmp (+6 -> 0x1c, bypasses capacity check!)
    0x4c, 0x3b, 0x47, 0x10, // 16: cmp r8, [rdi+16]
    0x77, 0x05,             // 1a: ja fail (+5 -> 0x21)
    0x4c, 0x89, 0x47, 0x08, // 1c: skip_cmp: mov [rdi+8], r8 (join of certified + uncertified rax!)
    0xc3,                   // 20: ret
    0x31, 0xc0, 0xc3,       // 21: fail: xor eax, eax; ret
  ];
  const res3 = verifyContractBytes(withCodeDigest(arenaBase, joinSpanCode), joinSpanCode);
  assert.equal(res3.ok, false, "pointer join must not keep certified span when another branch is uncertified");
  assert.equal(res3.code, "return-range-violation");

  // (6) Spilled prior-iteration arena cursor (carried across loop header via guarded condSlot)
  // must lose its cursorId when the same load PC re-executes.
  const spilledCursorCode = [
    0x48, 0x83, 0xec, 0x10,                         // 00: sub rsp, 16
    0x31, 0xc9,                                     // 04: xor ecx, ecx
    0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00, // 06: mov dword [rsp+8], 0  (guard = 0 on entry)
    0x48, 0x8b, 0x47, 0x08,                         // 0e: loop: mov rax, [rdi+8] (cursorId = 0x0f)
    0x48, 0x85, 0xc0,                               // 12: test rax, rax
    0x74, 0x33,                                     // 15: je fail (+51 -> 0x4a)
    0x85, 0xc9,                                     // 17: test ecx, ecx
    0x75, 0x10,                                     // 19: jne iter2 (+16 -> 0x2b)
    0x48, 0x89, 0x04, 0x24,                         // 1b: mov [rsp+0], rax      (spill iter-1 cursor!)
    0xc7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, // 1f: mov dword [rsp+8], 1  (creates condSlot 8 -> 0!)
    0xff, 0xc1,                                     // 27: inc ecx
    0xeb, 0xe3,                                     // 29: jmp loop (-29 -> 0x0e)
    0x49, 0x89, 0xc0,                               // 2b: iter2: mov r8, rax    (r8 = iter-2 cursor)
    0x49, 0x01, 0xf0,                               // 2e: add r8, rsi           (checks iter-2 cursor + size!)
    0x72, 0x17,                                     // 31: jb fail (+23 -> 0x4a)
    0x8b, 0x54, 0x24, 0x08,                         // 33: mov edx, [rsp+8]      (load guard!)
    0x85, 0xd2,                                     // 37: test edx, edx
    0x74, 0x0f,                                     // 39: je fail (+15 -> 0x4a) (instantiates condSlot 8 -> 0!)
    0x48, 0x8b, 0x04, 0x24,                         // 3b: mov rax, [rsp+0]      (reload iter-1 cursor into rax!)
    0x4c, 0x3b, 0x47, 0x10,                         // 3f: cmp r8, [rdi+16]      (must NOT certify iter-1 rax!)
    0x77, 0x05,                                     // 43: ja fail (+5 -> 0x4a)
    0x48, 0x83, 0xc4, 0x10,                         // 45: add rsp, 16
    0xc3,                                           // 49: ret
    0x48, 0x83, 0xc4, 0x10,                         // 4a: fail: add rsp, 16
    0x31, 0xc0, 0xc3,                               // 4e: xor eax, eax; ret
  ];
  const spillContract: RoutineContract = {
    ...withCodeDigest(arenaBase, spilledCursorCode),
    abi: { ...arenaBase.abi, clobbers: [...arenaBase.abi.clobbers, "rdx"], stack_bytes: 16 },
    termination: { kind: "bounded_loop", max_iterations: { op: "const", value: 4 } },
  };
  const res6 = verifyContractBytes(spillContract, spilledCursorCode);
  assert.equal(res6.ok, false, "spilled prior-iteration arena cursor must not inherit new iteration cursorId");
  assert.ok(res6.code === "return-range-violation" || res6.code === "return-value", `got ${res6.code}: ${res6.message}`);
});

test("negative: pushed register symbols are invalidated on write and 8-byte spill reloads clear stale fromStackDisp", () => {
  // (5) `push r8` saves `N - R_rcx_64` in `state.pushed`; overwriting `rcx` must scrub `state.pushed`
  // so `pop r8; add r8, rcx` cannot cancel the stale `-R_rcx_64` term.
  const bufLenParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "param", reg: "rsi" },
    align: 1,
    nullable: false,
  };
  const lenParam = { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 1, max: 4096 };
  const xParam = { reg: "rdx", name: "x", kind: "int", width: 32, signed: false, min: 0, max: 4096 };
  const returns = [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }];

  const pushSymCode = [
    0x53,                                     // 00: push rbx              (save callee-saved rbx)
    0x89, 0xd1,                               // 01: mov ecx, edx
    0x83, 0xe1, 0x0f,                         // 03: and ecx, 15
    0x48, 0x39, 0xf1,                         // 06: cmp rcx, rsi
    0x73, 0x1a,                               // 09: jae exit (+26 -> 0x25)
    0x48, 0x89, 0xf3,                         // 0b: mov rbx, rsi
    0x48, 0x29, 0xcb,                         // 0e: sub rbx, rcx          (rbx = N - R_rcx_64)
    0x53,                                     // 11: push rbx              (saves N - R_rcx_64 in state.pushed)
    0x48, 0x81, 0xc1, 0xe8, 0x03, 0x00, 0x00, // 12: add rcx, 1000         (must scrub R_rcx_* from state.pushed!)
    0x5b,                                     // 19: pop rbx               (must NOT restore stale R_rcx_64)
    0x48, 0x01, 0xcb,                         // 1a: add rbx, rcx
    0x48, 0x83, 0xeb, 0x01,                   // 1d: sub rbx, 1
    0xc6, 0x04, 0x1f, 0x01,                   // 21: mov byte [rdi+rbx], 1 (OOB!)
    0x5b,                                     // 25: exit: pop rbx
    0x31, 0xc0, 0xc3,                         // 26: xor eax, eax; ret
  ];
  const pushSymContract = makeSmallContract(pushSymCode, [bufLenParam, lenParam, xParam], returns);
  pushSymContract.isa_profile = "zerolang-catalog-v1";
  pushSymContract.abi.stack_bytes = 16;
  pushSymContract.termination = { kind: "straight_line", max_iterations: null };
  const res5 = verifyContractBytes(pushSymContract, pushSymCode);
  assert.equal(res5.ok, false, "overwriting rcx must invalidate R_rcx_* symbols saved in state.pushed");
  assert.equal(res5.code, "illegal-memory-access");

  // (7) 8-byte spill reload from `[rsp+8]` must clear stale `fromStackDisp = 0` copied from an earlier 4-byte load of `[rsp+0]`.
  const fixedBufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 16 },
    align: 1,
    nullable: false,
  };
  const flagParam = { reg: "rsi", name: "flag", kind: "int", width: 32, signed: false, min: 0, max: 1 };
  const spillDispCode = [
    0x48, 0x83, 0xec, 0x18,                         // 00: sub rsp, 24
    0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,       // 04: mov dword [rsp+0], 1
    0xc7, 0x44, 0x24, 0x04, 0x64, 0x00, 0x00, 0x00, // 0b: mov dword [rsp+4], 100
    0x8b, 0x04, 0x24,                               // 13: mov eax, dword [rsp+0] (fromStackDisp = 0)
    0x48, 0x89, 0x44, 0x24, 0x08,                   // 16: mov qword [rsp+8], rax (spills val=1 to [rsp+8])
    0x85, 0xf6,                                     // 1b: test esi, esi
    0x74, 0x11,                                     // 1d: je path_b (+17 -> 0x30)
    0xc7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, // 1f: mov dword [rsp+4], 0
    0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,       // 27: mov dword [rsp+0], 1
    0xeb, 0x07,                                     // 2e: jmp join (+7 -> 0x37)
    0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,       // 30: path_b: mov dword [rsp+0], 0
    0x48, 0x8b, 0x44, 0x24, 0x08,                   // 37: join: mov rax, qword [rsp+8] (8-byte reload; must clear fromStackDisp!)
    0x85, 0xc0,                                     // 3c: test eax, eax
    0x74, 0x08,                                     // 3e: je exit (+8 -> 0x48)
    0x8b, 0x44, 0x24, 0x04,                         // 40: mov eax, dword [rsp+4]
    0xc6, 0x04, 0x07, 0x01,                         // 44: mov byte [rdi+rax], 1 (OOB at rdi + 100!)
    0x48, 0x83, 0xc4, 0x18,                         // 48: exit: add rsp, 24
    0x31, 0xc0, 0xc3,                               // 4c: xor eax, eax; ret
  ];
  const spillDispContract = makeSmallContract(spillDispCode, [fixedBufParam, flagParam], returns);
  spillDispContract.isa_profile = "zerolang-catalog-v1";
  spillDispContract.abi.stack_bytes = 24;
  spillDispContract.termination = { kind: "straight_line", max_iterations: null };
  const res7 = verifyContractBytes(spillDispContract, spillDispCode);
  assert.equal(res7.ok, false, "8-byte spill reload must not retain stale fromStackDisp from another slot");
  assert.equal(res7.code, "illegal-memory-access");
});

test("negative: 32-bit sign test, child-index overwrite, unguarded div10 inc, and stale pre-loop div10Of all fail closed", () => {
  const returns = [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }];

  // (4) 32-bit `test esi, esi; js exit` must NOT bound full 64-bit `rsi` when upper 32 bits are unknown
  // (e.g. rsi = 0x1_0000_0000 passes `test esi, esi; js` and `cmp esi, 16; jae` yet indexes 4 GiB OOB!).
  const bufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 16 },
    align: 1,
    nullable: false,
  };
  const u64Param = { reg: "rsi", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" };
  const sign32Code = [
    0x85, 0xf6,             // 00: test esi, esi
    0x78, 0x09,             // 02: js exit (+9 -> 0x0d)
    0x83, 0xfe, 0x10,       // 04: cmp esi, 16
    0x73, 0x04,             // 07: jae exit (+4 -> 0x0d)
    0xc6, 0x04, 0x37, 0x01, // 09: mov byte [rdi+rsi], 1 (4 GiB OOB when rsi = 0x1_0000_0000!)
    0x31, 0xc0, 0xc3,       // 0d: exit: xor eax, eax; ret
  ];
  const sign32Contract = makeSmallContract(sign32Code, [bufParam, u64Param], returns);
  sign32Contract.termination = { kind: "straight_line", max_iterations: null };
  const res4 = verifyContractBytes(sign32Contract, sign32Code);
  assert.equal(res4.ok, false, "32-bit sign test must not narrow full 64-bit register with unknown upper bits");
  assert.equal(res4.code, "illegal-memory-access");

  // (8) Child-index loop overwriting `rcx` after header `lea rcx, [r10+r10+1]` is an infinite loop and must fail closed.
  const nParam = { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 1, max: 1000 };
  const childOverwriteCode = [
    0x45, 0x31, 0xd2,             // 00: xor r10d, r10d
    0x4b, 0x8d, 0x4c, 0x12, 0x01, // 03: loop: lea rcx, [r10+r10*1+1]
    0xb9, 0x01, 0x00, 0x00, 0x00, // 08: mov ecx, 1 (clobbers header child index!)
    0x48, 0x39, 0xf1,             // 0d: cmp rcx, rsi
    0x73, 0x05,                   // 10: jae exit (+5 -> 0x17)
    0x49, 0x89, 0xca,             // 12: mov r10, rcx (r10 = 1 forever!)
    0xeb, 0xec,                   // 15: jmp loop (-20 -> 0x03)
    0x31, 0xc0, 0xc3,             // 17: exit: xor eax, eax; ret
  ];
  const childOverwriteContract = makeSmallContract(childOverwriteCode, [nParam], returns);
  const res8 = verifyContractBytes(childOverwriteContract, childOverwriteCode);
  assert.equal(res8.ok, false, "child-index loop clobbering srcReg after header lea must fail closed");
  assert.equal(res8.code, "non-monotone-back-edge");

  // (9) Unguarded `inc r8` after `shr r8, 4` must NOT preserve `div10Of` (for r10 = 1, floor(1/16)+1 = 1 spins forever!).
  const trackedParam = { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" };
  const unguardedIncCode = [
    0x49, 0x89, 0xf2,       // 00: mov r10, rsi
    0x4d, 0x89, 0xd0,       // 03: loop: mov r8, r10
    0x49, 0xc1, 0xe8, 0x04, // 06: shr r8, 4
    0x49, 0xff, 0xc0,       // 0a: inc r8 (unguarded!)
    0x4d, 0x89, 0xc2,       // 0d: mov r10, r8
    0x4d, 0x85, 0xd2,       // 10: test r10, r10
    0x75, 0xee,             // 13: jne loop (-18 -> 0x03)
    0x31, 0xc0, 0xc3,       // 15: xor eax, eax; ret
  ];
  const unguardedIncContract = makeSmallContract(unguardedIncCode, [trackedParam], returns);
  const res9 = verifyContractBytes(unguardedIncContract, unguardedIncCode);
  assert.equal(res9.ok, false, "unguarded inc must drop div10Of so non-shrinking loop fails closed");
  assert.equal(res9.code, "non-monotone-back-edge");

  // (10) Pre-loop `div10Of` quotient must be invalidated when the counter register is overwritten
  // so `loop: mov r10, r8; test r10, r10; jne loop` cannot spin forever on a stale quotient.
  const staleDiv10Code = [
    0x49, 0x89, 0xf2,             // 00: mov r10, rsi
    0x4d, 0x89, 0xd0,             // 03: mov r8, r10
    0x49, 0xc1, 0xe8, 0x04,       // 06: shr r8, 4       (pre-loop r8.div10Of = r10.ratioId)
    0xb8, 0x0a, 0x00, 0x00, 0x00, // 0a: mov eax, 10
    0x49, 0x89, 0xc2,             // 0f: mov r10, rax    (overwrites r10 -> must clear r8.div10Of!)
    0x4d, 0x89, 0xc2,             // 12: loop: mov r10, r8 (spins forever if r8 != 0!)
    0x4d, 0x85, 0xd2,             // 15: test r10, r10
    0x75, 0xf8,                   // 18: jne loop (-8 -> 0x12)
    0x31, 0xc0, 0xc3,             // 1a: xor eax, eax; ret
  ];
  const staleDiv10Contract = makeSmallContract(staleDiv10Code, [trackedParam], returns);
  const res10 = verifyContractBytes(staleDiv10Contract, staleDiv10Code);
  assert.equal(res10.ok, false, "overwriting counter must invalidate stale pre-loop div10Of");
  assert.equal(res10.code, "non-monotone-back-edge");
});

test("negative: arena align mask pairing, low32 zero-extension, spilled rem10Of consumption, stale arena base sub, and stack-counter CFG checks fail closed", () => {
  const returns = [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }];
  const bufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 16 },
    align: 1,
    nullable: false,
  };

  // (1) Arena alignment using mismatched addend (0 from align=1) and AND mask (~(rdx-1)) rounds below arena.cur/base!
  const arenaAllocPath = join(ROOT, "catalog/arena/alloc@0.0.0/contract.json");
  const parsed = parseJson(readFileSync(arenaAllocPath, "utf8"));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true);
  const arenaBase = val.value;
  const mismatchAlignCode = [
    0x48, 0x8b, 0x47, 0x08,       // 00: mov rax, [rdi+8]
    0x48, 0x85, 0xc0,             // 04: test rax, rax
    0x74, 0x2a,                   // 07: je fail (+42 -> 0x33)
    0xb9, 0x01, 0x00, 0x00, 0x00, // 09: mov ecx, 1
    0x4c, 0x8d, 0x41, 0xff,       // 0e: lea r8, [rcx-1]     (mask1 = 0, unchecked pow2!)
    0x4c, 0x01, 0xc0,             // 12: add rax, r8         (adds 0!)
    0x72, 0x1c,                   // 15: jb fail (+28 -> 0x33)
    0x48, 0x8d, 0x4a, 0xff,       // 17: lea rcx, [rdx-1]    (mask2 = rdx - 1, different & unchecked!)
    0x48, 0xf7, 0xd1,             // 1b: not rcx             (~(rdx - 1))
    0x48, 0x21, 0xc8,             // 1e: and rax, rcx        (ROUNDS DOWN below arena.cur/base!)
    0x49, 0x89, 0xc0,             // 21: mov r8, rax
    0x49, 0x01, 0xf0,             // 24: add r8, rsi
    0x72, 0x0a,                   // 27: jb fail (+10 -> 0x33)
    0x4c, 0x3b, 0x47, 0x10,       // 29: cmp r8, [rdi+16]
    0x77, 0x04,                   // 2d: ja fail (+4 -> 0x33)
    0x4c, 0x89, 0x47, 0x08,       // 2f: mov [rdi+8], r8
    0xc3,                         // 33? wait: 2f+4=33! adjust!
  ];
  // Fix offsets: 2f+4=33 (ret at 33, fail at 34):
  mismatchAlignCode[8] = 0x2b;  // 09 + 2b = 34
  mismatchAlignCode[22] = 0x1d; // 17 + 1d = 34
  mismatchAlignCode[40] = 0x0b; // 29 + 0b = 34
  mismatchAlignCode[46] = 0x05; // 2f + 05 = 34
  mismatchAlignCode.push(0x31, 0xc0, 0xc3);
  const res1 = verifyContractBytes(withCodeDigest(arenaBase, mismatchAlignCode), mismatchAlignCode);
  assert.equal(res1.ok, false, "arena alignment with mismatched or unproven pow2 addend/mask must fail closed");
  assert.equal(res1.code, "return-value");

  // (2) 32-bit `dec eax` of 0 zero-extends to 0xffffffff in 64-bit `rax`, NEVER -1!
  // `xor eax, eax; dec eax; add rax, 2; mov byte [rdi+rax], 1` writes at rdi + 0x100000001 (4 GiB OOB!).
  const negLow32Code = [
    0x31, 0xc0,             // 00: xor eax, eax
    0xff, 0xc8,             // 02: dec eax             (hardware: rax = 0x00000000ffffffff!)
    0x48, 0x83, 0xc0, 0x02, // 04: add rax, 2          (hardware: rax = 0x0000000100000001!)
    0xc6, 0x04, 0x07, 0x01, // 08: mov byte [rdi+rax], 1 (4 GiB OOB!)
    0x31, 0xc0, 0xc3,       // 0c: xor eax, eax; ret
  ];
  const negLow32Contract = makeSmallContract(negLow32Code, [bufParam], returns);
  negLow32Contract.termination = { kind: "straight_line", max_iterations: null };
  const res2 = verifyContractBytes(negLow32Contract, negLow32Code);
  assert.equal(res2.ok, false, "low32 write must zero-extend to u32 and never store a negative value in 64-bit state");
  assert.equal(res2.code, "illegal-memory-access");

  // (3) Spilled `rem10Of` reloaded after `inc r8` must be consumed so a second `inc r8` drops `div10Of`.
  const trackedParam = { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" };
  const spillRem10Code = [
    0x48, 0x83, 0xec, 0x10,       // 00: sub rsp, 16
    0x49, 0x89, 0xf2,             // 04: mov r10, rsi
    0x4d, 0x89, 0xd0,             // 07: loop: mov r8, r10
    0x49, 0xc1, 0xe8, 0x04,       // 0a: shr r8, 4           (r8.div10Of = id(r10))
    0x4f, 0x8d, 0x0c, 0x80,       // 0e: lea r9, [r8+r8*4]   (r9.mul5Of = id(r10))
    0x4d, 0x01, 0xc9,             // 12: add r9, r9          (r9.mul10Of = id(r10))
    0x4c, 0x89, 0xd2,             // 15: mov rdx, r10
    0x4c, 0x29, 0xca,             // 18: sub rdx, r9         (rdx.rem10Of = id(r10))
    0x83, 0xfa, 0x0a,             // 1b: cmp edx, 10
    0x72, 0x0e,                   // 1e: jb skip (+14 -> 0x2e)
    0x48, 0x89, 0x14, 0x24,       // 20: mov [rsp+0], rdx    (spill rem10Of!)
    0x49, 0xff, 0xc0,             // 24: inc r8              (must consume rem10Of in stackSlots too!)
    0x48, 0x8b, 0x14, 0x24,       // 27: mov rdx, [rsp+0]    (reload must NOT have rem10Of!)
    0x49, 0xff, 0xc0,             // 2b: inc r8              (second inc MUST drop div10Of!)
    0x4d, 0x89, 0xc2,             // 2e: skip: mov r10, r8
    0x4d, 0x85, 0xd2,             // 31: test r10, r10
    0x75, 0xd1,                   // 34: jne loop (-47 -> 0x07)
    0x48, 0x83, 0xc4, 0x10,       // 36: add rsp, 16
    0x31, 0xc0, 0xc3,             // 3a: xor eax, eax; ret
  ];
  const spillRem10Contract = makeSmallContract(spillRem10Code, [trackedParam], returns);
  spillRem10Contract.abi.stack_bytes = 16;
  const res3 = verifyContractBytes(spillRem10Contract, spillRem10Code);
  assert.equal(res3.ok, false, "inc r8 must consume rem10Of in stackSlots so reloaded remainder cannot certify a second inc");
  assert.equal(res3.code, "non-monotone-back-edge");

  // (4) Arena cursor subtraction across two loads (same synthetic base name) must NOT model difference as 0.
  const crossIterSubCode = [
    0x48, 0x8b, 0x47, 0x08, // 00: mov rax, [rdi+8]
    0x48, 0x89, 0xc1,       // 04: mov rcx, rax
    0x48, 0x29, 0xc8,       // 07: sub rax, rcx  (synthetic $arena base must not support pointer subtraction)
    0xc6, 0x04, 0x06, 0x01, // 0a: mov byte [rsi+rax], 1
    0x31, 0xc0, 0xc3,       // 0e: xor eax, eax; ret
  ];
  const crossIterSubContract = makeSmallContract(
    crossIterSubCode,
    [
      { reg: "rdi", name: "arena", kind: "struct_ptr", struct_type: "arena_v1", access: "readwrite", regions: ["arena"], span_bytes: { op: "const", value: 24 }, align: 8, nullable: false },
      { reg: "rsi", name: "buf", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    returns,
  );
  crossIterSubContract.termination = { kind: "straight_line", max_iterations: null };
  const res4 = verifyContractBytes(crossIterSubContract, crossIterSubCode);
  assert.equal(res4.ok, false, "pointer subtraction must fail closed on synthetic arena cursor bases");
  assert.equal(res4.code, "illegal-memory-access");

  // (5) Stack-counter rule must check that `je` actually exits the loop and `dec` dominates the store.
  // Here `je +2` skips `dec eax` and jumps to `mov [rsp+0], eax` INSIDE the loop, spinning forever when esi != 0!
  const flagParam = { reg: "rsi", name: "flag", kind: "int", width: 32, signed: false, min: 0, max: 1 };
  const badStackCtrCode = [
    0x48, 0x83, 0xec, 0x10,                         // 00: sub rsp, 16
    0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,       // 04: mov dword [rsp+0], 0
    0x8b, 0x04, 0x24,                               // 0b: loop: mov eax, dword [rsp+0]
    0x85, 0xc0,                                     // 0e: test eax, eax
    0x74, 0x02,                                     // 10: je +2 (-> 0x14, skips dec INSIDE loop!)
    0xff, 0xc8,                                     // 12: dec eax
    0x89, 0x04, 0x24,                               // 14: mov dword [rsp+0], eax
    0x85, 0xf6,                                     // 17: test esi, esi
    0x75, 0xf0,                                     // 19: jne loop (-16 -> 0x0b)
    0x48, 0x83, 0xc4, 0x10,                         // 1b: add rsp, 16
    0x31, 0xc0, 0xc3,                               // 1f: xor eax, eax; ret
  ];
  const badStackCtrContract = makeSmallContract(badStackCtrCode, [flagParam], returns);
  badStackCtrContract.abi.stack_bytes = 16;
  const res5 = verifyContractBytes(badStackCtrContract, badStackCtrCode);
  assert.equal(res5.ok, false, "stack-counter rule must refuse je jumping inside loop and bypassing dec");
  assert.equal(res5.code, "non-monotone-back-edge");
});

test("negative: AL/AH stack-counter aliasing, stale mul10Of rem10Of rebuild, and 32-bit not arena mask fail closed", () => {
  const returns = [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }];

  // (1) Stack-counter rule must not alias AL (`low8`) and AH (`high8`)!
  // Loads/tests/stores AL (`[rsp+0]`) while decrementing AH -> infinite loop whenever `[rsp+0] != 0`!
  const alAhLoopCode = [
    0x48, 0x83, 0xec, 0x10,             // 00: sub rsp, 16
    0xc6, 0x04, 0x24, 0x01,             // 04: mov byte [rsp+0], 1
    0x8a, 0x04, 0x24,                   // 08: loop: mov al, byte [rsp+0]
    0x84, 0xc0,                         // 0b: test al, al
    0x74, 0x07,                         // 0d: je exit (+7 -> 0x16)
    0xfe, 0xcc,                         // 0f: dec ah              (decrements AH, NOT AL!)
    0x88, 0x04, 0x24,                   // 11: mov byte [rsp+0], al (stores unchanged 1 back!)
    0xeb, 0xf2,                         // 14: jmp loop (-14 -> 0x08)
    0x48, 0x83, 0xc4, 0x10,             // 16: exit: add rsp, 16
    0x31, 0xc0, 0xc3,                   // 1a: xor eax, eax; ret
  ];
  const alAhContract = makeSmallContract(alAhLoopCode, [], returns);
  alAhContract.abi.stack_bytes = 16;
  const res1 = verifyContractBytes(alAhContract, alAhLoopCode);
  assert.equal(res1.ok, false, "stack-counter rule must reject AL/AH sub-register mismatch");
  assert.equal(res1.code, "non-monotone-back-edge");

  // (2) Stale `mul10Of` in r9 must be invalidated on `inc r8` so `sub rdx, r9` cannot rebuild `rem10Of`
  // for a second `inc r8` (which could increment r8 past floor(r10/10) and spin forever!).
  const trackedParam = { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" };
  const staleMul10Code = [
    0x49, 0x89, 0xf2,             // 00: mov r10, rsi
    0x4d, 0x89, 0xd0,             // 03: loop: mov r8, r10
    0x49, 0xc1, 0xe8, 0x04,       // 06: shr r8, 4           (r8.div10Of = id(r10))
    0x4f, 0x8d, 0x0c, 0x80,       // 0a: lea r9, [r8+r8*4]   (r9.mul5Of = id(r10))
    0x4d, 0x01, 0xc9,             // 0e: add r9, r9          (r9.mul10Of = id(r10))
    0x4c, 0x89, 0xd2,             // 11: mov rdx, r10
    0x4c, 0x29, 0xca,             // 14: sub rdx, r9         (rdx.rem10Of = id(r10))
    0x83, 0xfa, 0x0a,             // 17: cmp edx, 10
    0x72, 0x11,                   // 1a: jb skip (+17 -> 0x2d)
    0x49, 0xff, 0xc0,             // 1c: inc r8              (must invalidate r9.mul10Of too!)
    0x4c, 0x89, 0xd2,             // 1f: mov rdx, r10
    0x4c, 0x29, 0xca,             // 22: sub rdx, r9         (reuses stale r9 = 10 * old_r8!)
    0x83, 0xfa, 0x0a,             // 25: cmp edx, 10
    0x72, 0x03,                   // 28: jb skip (+3 -> 0x2d)
    0x49, 0xff, 0xc0,             // 2a: inc r8              (second inc using stale mul10Of MUST drop div10Of!)
    0x4d, 0x89, 0xc2,             // 2d: skip: mov r10, r8
    0x4d, 0x85, 0xd2,             // 30: test r10, r10
    0x75, 0xce,                   // 33: jne loop (-50 -> 0x03)
    0x31, 0xc0, 0xc3,             // 35: xor eax, eax; ret
  ];
  const staleMul10Contract = makeSmallContract(staleMul10Code, [trackedParam], returns);
  const res2 = verifyContractBytes(staleMul10Contract, staleMul10Code);
  assert.equal(res2.ok, false, "inc r8 must invalidate stale mul10Of so remainder cannot be rebuilt for a second inc");
  assert.equal(res2.code, "non-monotone-back-edge");

  // (3) 32-bit `not ecx` zero-extends upper 32 bits to 0, so `and rax, rcx` truncates high 32 bits of the
  // 64-bit arena pointer! `notPow2MaskOf` must require 64-bit `not`.
  const arenaAllocPath = join(ROOT, "catalog/arena/alloc@0.0.0/contract.json");
  const parsed = parseJson(readFileSync(arenaAllocPath, "utf8"));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true);
  const arenaBase = val.value;
  const not32AlignCode = [
    0x48, 0x85, 0xd2,       // 00: test rdx, rdx
    0x74, 0x2f,             // 03: je fail (+47 -> 0x34)
    0x48, 0x8d, 0x4a, 0xff, // 05: lea rcx, [rdx-1]
    0x48, 0x85, 0xd1,       // 09: test rcx, rdx
    0x75, 0x26,             // 0c: jne fail (+38 -> 0x34)
    0x48, 0x8b, 0x47, 0x08, // 0e: mov rax, [rdi+8]
    0x48, 0x85, 0xc0,       // 12: test rax, rax
    0x74, 0x1d,             // 15: je fail (+29 -> 0x34)
    0x48, 0x01, 0xc8,       // 17: add rax, rcx
    0x72, 0x18,             // 1a: jb fail (+24 -> 0x34)
    0xf7, 0xd1,             // 1c: not ecx             (32-bit NOT zero-extends upper 32 bits!)
    0x48, 0x21, 0xc8,       // 1e: and rax, rcx        (TRUNCATES upper 32 bits of 64-bit pointer rax!)
    0x49, 0x89, 0xc0,       // 21: mov r8, rax
    0x49, 0x01, 0xf0,       // 24: add r8, rsi
    0x72, 0x0b,             // 27: jb fail (+11 -> 0x34)
    0x4c, 0x3b, 0x47, 0x10, // 29: cmp r8, [rdi+16]
    0x77, 0x05,             // 2d: ja fail (+5 -> 0x34)
    0x4c, 0x89, 0x47, 0x08, // 2f: mov [rdi+8], r8
    0xc3,                   // 33: ret
    0x31, 0xc0, 0xc3,       // 34: fail: xor eax, eax; ret
  ];
  const res3 = verifyContractBytes(withCodeDigest(arenaBase, not32AlignCode), not32AlignCode);
  assert.equal(res3.ok, false, "32-bit not ecx must not produce a 64-bit arena alignment mask");
  assert.equal(res3.code, "return-value");
});
