import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";

import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { runCli } from "./harness.ts";

const ROOT = resolve(".");

const PREVIOUSLY_FAILING: readonly string[] = [
  "arena/alloc@0.0.0",
  "core/fmt_i64_dec@0.0.0",
  "core/fmt_u64_dec@0.0.0",
  "core/fmt_u64_hex@0.0.0",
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

function loadBundle(rel: string): { contract: RoutineContract; code: number[] } {
  const dir = join(ROOT, "catalog", rel);
  const raw = readFileSync(join(dir, "contract.json"), "utf8");
  const parsed = parseJson(raw);
  assert.equal(parsed.ok, true, `${rel}: contract JSON parse failed`);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, `${rel}: contract validation failed`);
  const bin = Array.from(readFileSync(join(dir, "x86_64", "code.bin")));
  return { contract: val.value, code: bin };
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

test("all 88 catalog bundles pass verifyCatalogBundle and CLI catalog verify", () => {
  const bundles = findAllBundles(join(ROOT, "catalog")).sort();
  assert.ok(bundles.length >= 88, `expected at least 88 catalog bundles, got ${bundles.length}`);
  for (const abs of bundles) {
    const rep = verifyCatalogBundle(abs);
    assert.equal(rep.ok, true, `${abs}: ${rep.code}: ${rep.message}`);
  }
  for (const rel of PREVIOUSLY_FAILING) {
    const abs = join(ROOT, "catalog", rel);
    const cli = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(cli.status, 0, `${rel} CLI failed: ${cli.stdout}${cli.stderr}`);
    const parsed = JSON.parse(cli.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, true, `${rel}: CLI JSON ok !== true`);
    assert.equal(parsed.code, "verified", `${rel}: CLI JSON code !== verified`);
  }
});

test("negative: arena/alloc fails closed when capacity or overflow guard is removed", () => {
  const { contract, code } = loadBundle("arena/alloc@0.0.0");
  // Positive baseline
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // NOP out the `cmp r8, [rdi+0x10]; ja fail` capacity check at 0x3b..0x41
  const noCap = nopOut(code, 0x3b, 6);
  const capRes = verifyContractBytes(contract, noCap);
  assert.equal(capRes.ok, false, "arena/alloc without capacity guard must fail closed");
  // NOP out the `jb fail` overflow check after `add r8, rsi` at 0x39..0x3b
  const noOv = nopOut(code, 0x39, 2);
  const ovRes = verifyContractBytes(contract, noOv);
  assert.equal(ovRes.ok, false, "arena/alloc without overflow guard must fail closed");
});

test("negative: decimal and hex formatters fail closed when output span is shrunk by 1 byte", () => {
  const cases: readonly [string, number][] = [
    ["core/fmt_u64_hex@0.0.0", 15],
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

test("negative: clip_tri_frustum fails closed when 3-cycle wrap check is broken", () => {
  const { contract, code } = loadBundle("rast/clip_tri_frustum@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Corrupt `cmp r9d, 3` (0x41 0x83 0xf9 0x03) to `cmp r9d, 4` so wrap allows index 3 -> OOB.
  const idx = code.findIndex(
    (_, i) => code[i] === 0x41 && code[i + 1] === 0x83 && code[i + 2] === 0xf9 && code[i + 3] === 0x03,
  );
  assert.ok(idx >= 0, "expected `cmp r9d, 3` in clip_tri_frustum");
  const bad = code.slice();
  bad[idx + 3] = 0x04;
  const res = verifyContractBytes(contract, bad);
  assert.equal(res.ok, false, "clip_tri_frustum with wrap limit 4 must fail closed");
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
  const res = verifyContractBytes(contract, bad);
  assert.equal(res.ok, false, "bvh_traverse with oversized stack push limit must fail closed");
});

test("negative: bvh_build_sah fails closed when max depth guard exceeds scratch capacity", () => {
  const { contract, code } = loadBundle("geom/bvh_build_sah@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Find `cmp ebp, 0x3e` (0x83 0xfd 0x3e) and raise it to `0x42` (exceeds 64-entry DFS stack).
  const idx = code.findIndex(
    (_, i) => code[i] === 0x83 && code[i + 1] === 0xfd && code[i + 2] === 0x3e,
  );
  assert.ok(idx >= 0, "expected `cmp ebp, 0x3e` depth guard in bvh_build_sah");
  const bad = code.slice();
  bad[idx + 2] = 0x42;
  const res = verifyContractBytes(contract, bad);
  assert.equal(res.ok, false, "bvh_build_sah with depth guard 66 must fail closed");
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

test("negative: DFS BVH certificate rejects forged worklist child indices and corrupted push depth", () => {
  const { contract, code } = loadBundle("geom/bvh_build_sah@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);

  // Case A: patch `lea eax, [r12 + 1]` (41 8d 44 24 01 at 0x50a) -> `lea eax, [r12 + 0x7f]`
  // so worklist pushes an out-of-bounds child node index past `2*n - 1`!
  const leaIdx = code.findIndex(
    (_, i) =>
      code[i] === 0x41 &&
      code[i + 1] === 0x8d &&
      code[i + 2] === 0x44 &&
      code[i + 3] === 0x24 &&
      code[i + 4] === 0x01,
  );
  assert.ok(leaIdx >= 0, "expected `lea eax, [r12 + 1]` at BVH push site");
  const badChild1 = code.slice();
  badChild1[leaIdx + 4] = 0x7f;
  const resA = verifyContractBytes(withSha(contract, badChild1), badChild1);
  assert.equal(resA.ok, false, "BVH builder pushing out-of-bounds child node index must fail closed");

  // Case B: patch `mov [r11+0x10], r12d` (45 89 63 10 at 0x516) -> `mov [r11+0x10], r14d` (45 89 73 10)
  // so worklist pushes arbitrary primitive index `r14d` instead of allocated `nodeCount`!
  const pushIdx = code.findIndex(
    (_, i) =>
      code[i] === 0x45 &&
      code[i + 1] === 0x89 &&
      code[i + 2] === 0x63 &&
      code[i + 3] === 0x10,
  );
  assert.ok(pushIdx >= 0, "expected `mov [r11+0x10], r12d` at BVH push site");
  const badChild0 = code.slice();
  badChild0[pushIdx + 2] = 0x73;
  const resB = verifyContractBytes(withSha(contract, badChild0), badChild0);
  assert.equal(resB.ok, false, "BVH builder pushing non-allocated child index must fail closed");
});

test("negative: clipping certificate rejects overwritten setcc predicates and mismatched vertex extraction", () => {
  const { contract, code } = loadBundle("rast/clip_tri_frustum@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);

  // Case A: insert `mov r10b, 1; mov r11b, 0` (6 bytes: 41 b2 01 41 b3 00) right after `0047: setae r11b`
  // (offset 0x4b), forcing b0=1 and b1=0 on all 3 edges -> 6 emissions (96 bytes into 64-byte buffer!).
  // Adjust `000d: jae 0x83` (+6 -> 0x7a) and `0081: jmp 0x0a` (-6 -> 0x81) to keep CFG intact.
  const injected = [
    ...code.slice(0, 0x4b),
    0x41, 0xb2, 0x01, // mov r10b, 1
    0x41, 0xb3, 0x00, // mov r11b, 0
    ...code.slice(0x4b),
  ];
  injected[0x0e] = (injected[0x0e] as number) + 6; // jae exit
  injected[injected.length - 2] = ((injected[injected.length - 2] as number) - 6) & 0xff; // jmp header
  const resA = verifyContractBytes(withSha(contract, injected), injected);
  assert.equal(resA.ok, false, "clipping loop overwriting setcc predicates must fail closed");

  // Case B: corrupt `0031: movhlps xmm2, xmm0` (0f 12 d0) -> `movhlps xmm2, xmm1` (0f 12 d1)
  // so both predicates read vertex (i+1)%3 instead of (i, (i+1)%3), breaking the 3-cycle invariant!
  const wrongVert = code.slice();
  assert.equal(wrongVert[0x31], 0x0f);
  assert.equal(wrongVert[0x32], 0x12);
  assert.equal(wrongVert[0x33], 0xd0);
  wrongVert[0x33] = 0xd1;
  const resB = verifyContractBytes(withSha(contract, wrongVert), wrongVert);
  assert.equal(resB.ok, false, "clipping loop comparing wrong vertex coordinate must fail closed");

  // Case C: advance `outPtrReg` (`add rdx, 64` = 48 83 c2 40) BEFORE loop header (offset 0x0a),
  // adjusting `jae 0x83` (+4) and `jmp 0x0a` (unchanged relative offset since loop body didn't move!).
  // Loop now enters with `rdx = rsi + 64` -> every store is out-of-bounds!
  const preAdvance = [
    ...code.slice(0, 0x0a),
    0x48, 0x83, 0xc2, 0x40, // add rdx, 64 before loop header!
    ...code.slice(0x0a),
  ];
  const resC = verifyContractBytes(withSha(contract, preAdvance), preAdvance);
  assert.equal(resC.ok, false, "clipping loop with non-zero initial outPtr offset must fail closed");

  // Case D: swap emission 1's `movaps [rdx], xmm0` (0076: 0f 29 02) and `add rdx, 16` (0079: 48 83 c2 10)
  // so `add rdx, 16` runs BEFORE the store -> 4th emission writes at [rdx + 64..80) past 64-byte buffer!
  const swappedEmit1 = code.slice();
  assert.equal(swappedEmit1[0x76], 0x0f);
  assert.equal(swappedEmit1[0x77], 0x29);
  assert.equal(swappedEmit1[0x78], 0x02);
  assert.equal(swappedEmit1[0x79], 0x48);
  assert.equal(swappedEmit1[0x7a], 0x83);
  assert.equal(swappedEmit1[0x7b], 0xc2);
  assert.equal(swappedEmit1[0x7c], 0x10);
  swappedEmit1.splice(0x76, 7, 0x48, 0x83, 0xc2, 0x10, 0x0f, 0x29, 0x02);
  const resD = verifyContractBytes(withSha(contract, swappedEmit1), swappedEmit1);
  assert.equal(resD.ok, false, "clipping emission advancing outPtr before store must fail closed");

  // Case E: replace `movhlps` (`0f 12`) at 0031 and 0034 with `movlhps` (`0f 16`), which does NOT overwrite lane 0!
  const movlhps = code.slice();
  assert.equal(movlhps[0x31], 0x0f);
  assert.equal(movlhps[0x32], 0x12);
  assert.equal(movlhps[0x34], 0x0f);
  assert.equal(movlhps[0x35], 0x12);
  movlhps[0x32] = 0x16;
  movlhps[0x35] = 0x16;
  const resE = verifyContractBytes(withSha(contract, movlhps), movlhps);
  assert.equal(resE.ok, false, "clipping loop using movlhps (leaves lane 0 stale) must fail closed");
});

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

test("negative: DFS BVH certificate refuses clobbered split counts and stack-spill pointer alias writes", () => {
  const { contract, code } = loadBundle("geom/bvh_build_sah@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);

  // Helper to insert `patchBytes` at `insertAt` (0x4cc, strictly after all backward jumps except the
  // final `0x526: jmp 0x56` and after `0x4c6: je 0x56`, and before `0x52b: exit`!).
  // Only `0x59: je 0x52b` (at 0x59..0x5e, rel32 at 0x5b..0x5e) and `0x526: jmp 0x56` (rel32 at 0x527..0x52a)
  // cross `0x4cc`! Adjust both rel32 displacements by `+delta` / `-delta`.
  function injectAt0x4cc(patchBytes: readonly number[]): number[] {
    const out = [...code.slice(0, 0x4cc), ...patchBytes, ...code.slice(0x4cc)];
    const delta = patchBytes.length;
    // Patch `0059: 0f 84 cc 04 00 00` (je 0x52b): rel32 at 0x5b..0x5e += delta
    const jeRel =
      (out[0x5b] as number) |
      ((out[0x5c] as number) << 8) |
      ((out[0x5d] as number) << 16) |
      ((out[0x5e] as number) << 24);
    const newJe = jeRel + delta;
    out[0x5b] = newJe & 0xff;
    out[0x5c] = (newJe >>> 8) & 0xff;
    out[0x5d] = (newJe >>> 16) & 0xff;
    out[0x5e] = (newJe >>> 24) & 0xff;
    // Patch `0526: e9 2b fb ff ff` (jmp 0x56) now at `0x526 + delta`: rel32 -= delta
    const jmpAt = 0x526 + delta;
    const jmpRel =
      (out[jmpAt + 1] as number) |
      ((out[jmpAt + 2] as number) << 8) |
      ((out[jmpAt + 3] as number) << 16) |
      ((out[jmpAt + 4] as number) << 24);
    const newJmp = jmpRel - delta;
    out[jmpAt + 1] = newJmp & 0xff;
    out[jmpAt + 2] = (newJmp >>> 8) & 0xff;
    out[jmpAt + 3] = (newJmp >>> 16) & 0xff;
    out[jmpAt + 4] = (newJmp >>> 24) & 0xff;
    return out;
  }

  // Case A: clobber `r9d` (leftCount) after non-zero check and before child-node store:
  //   `41 b9 00 ff 7f 00` -> `mov r9d, 0x7fff00`
  const clobberCount = injectAt0x4cc([0x41, 0xb9, 0x00, 0xff, 0x7f, 0x00]);
  const resA = verifyContractBytes(withSha(contract, clobberCount), clobberCount);
  assert.equal(resA.ok, false, "clobbering leftCount between non-zero check and child store must fail closed");

  // Case B: spill `rcx` (worklist pointer) into `[rsp+0x50]`, reload into `rax`, and corrupt `worklist[0]`:
  //   `48 89 4c 24 50`          mov [rsp+0x50], rcx
  //   `48 8b 44 24 50`          mov rax, [rsp+0x50]
  //   `c7 00 00 ff 7f 00`       mov dword ptr [rax], 0x7fff00
  const spillCorrupt = injectAt0x4cc([
    0x48, 0x89, 0x4c, 0x24, 0x50,
    0x48, 0x8b, 0x44, 0x24, 0x50,
    0xc7, 0x00, 0x00, 0xff, 0x7f, 0x00,
  ]);
  const resB = verifyContractBytes(withSha(contract, spillCorrupt), spillCorrupt);
  assert.equal(resB.ok, false, "corrupting worklist[0] via stack-spill pointer alias must fail closed");

  // Helper to inject pre-loop bytes at 0x56 (right before loopHeader `0056: test r13d, r13d`):
  // No branches cross 0x56 from before (0x02: jne 0x7 lands at 0x7 < 0x56; all loop jumps stay >= 0x56)!
  function injectBeforeLoopHeader(patchBytes: readonly number[]): number[] {
    return [...code.slice(0, 0x56), ...patchBytes, ...code.slice(0x56)];
  }

  // Case C: overwrite root node count `[rdx + 0x1c]` before loopHeader (`c7 42 1c 00 ff 7f 00`).
  const corruptRootCount = injectBeforeLoopHeader([0xc7, 0x42, 0x1c, 0x00, 0xff, 0x7f, 0x00]);
  const resC = verifyContractBytes(withSha(contract, corruptRootCount), corruptRootCount);
  assert.equal(resC.ok, false, "overwriting root node count before loopHeader must fail closed");

  // Case D: inflate `spReg` (`add r13d, 0x3c` = `41 83 c5 3c`) before loopHeader so sp != 1 on entry!
  const inflateSp = injectBeforeLoopHeader([0x41, 0x83, 0xc5, 0x3c]);
  const resD = verifyContractBytes(withSha(contract, inflateSp), inflateSp);
  assert.equal(resD.ok, false, "non-1 spReg entering BVH worklist loop must fail closed");

  // Case E: write `nodeCountReg` into root node's `count` field inside the loop (`44 89 62 1c` = `mov [rdx+0x1c], r12d` at 0x4cc)!
  const corruptNodeCount = injectAt0x4cc([0x44, 0x89, 0x62, 0x1c]);
  const resE = verifyContractBytes(withSha(contract, corruptNodeCount), corruptNodeCount);
  assert.equal(resE.ok, false, "writing nodeCountReg into arbitrary node count field must fail closed");
});
