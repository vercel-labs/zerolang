import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { liftAndCheckArm64 } from "../src/verify/lift-arm64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
import { SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseJson } from "../src/catalog/json.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

type Wave6bRoutine = {
  readonly area: "phys" | "anim";
  readonly name: string;
};

const WAVE6B_ROUTINES: readonly Wave6bRoutine[] = [
  // catalog/phys/ (17)
  { area: "phys", name: "rigid_body_step_3d" },
  { area: "phys", name: "spring_damper_3d" },
  { area: "phys", name: "grid_hash3d_cell" },
  { area: "phys", name: "sap_aabb3d_pairs" },
  { area: "phys", name: "epa_min_face_3d" },
  { area: "phys", name: "gjk_simplex3d_step" },
  { area: "phys", name: "contact_impulse_step_3d" },
  { area: "phys", name: "xpbd_distance_solve" },
  { area: "phys", name: "xpbd_tetra_volume_solve" },
  { area: "phys", name: "sph_density_pressure_3d" },
  { area: "phys", name: "grid2d_advect_f32" },
  { area: "phys", name: "grid2d_project_jacobi_f32" },
  { area: "phys", name: "ocean_tessendorf_hkt" },
  { area: "phys", name: "particle_step_trail_3d" },
  { area: "phys", name: "vortex_force_3d" },
  { area: "phys", name: "voronoi_fracture_cell_3d" },
  { area: "phys", name: "curl_noise_3d" },
  // catalog/anim/ (12)
  { area: "anim", name: "keyframe_spline_f32" },
  { area: "anim", name: "ease_eval_f32" },
  { area: "anim", name: "quat_slerp_squad" },
  { area: "anim", name: "pose_blend_layers" },
  { area: "anim", name: "ik_two_bone_3d" },
  { area: "anim", name: "ik_chain_fabrik_ccd" },
  { area: "anim", name: "skin_lbs_3d" },
  { area: "anim", name: "skin_dqs_3d" },
  { area: "anim", name: "morph_target_blend_3d" },
  { area: "anim", name: "bvh_header_parse" },
  { area: "anim", name: "retarget_pose_map" },
  { area: "anim", name: "spring_damper_crit_f32" },
];

type NativeCase = {
  readonly name: string;
  readonly returns?: Record<string, number | string>;
  readonly post?: Record<string, string>;
};

type WasmCase = {
  readonly name: string;
  readonly steps: ReadonlyArray<{ readonly expected: string }>;
  readonly mem_checks: ReadonlyArray<{ readonly hex: string }>;
};

test("Wave 6b: all 29 phys/ + anim/ v3 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  for (const r of WAVE6B_ROUTINES) {
    const routineDir = join(ROOT, "catalog", r.area, `${r.name}@0.0.0`);
    const manifest = JSON.parse(readFileSync(join(routineDir, "manifest.json"), "utf8")) as {
      schema: string;
      area: string;
      name: string;
      arches: Record<string, unknown>;
    };
    assert.equal(manifest.schema, "zerolang-manifest-v3", `${r.area}/${r.name}: manifest schema`);
    assert.equal(manifest.area, r.area, `${r.area}/${r.name}: manifest area`);
    assert.equal(manifest.name, r.name, `${r.area}/${r.name}: manifest name`);
    assert.deepEqual(Object.keys(manifest.arches).sort(), ["arm64", "wasm32", "x86_64"]);

    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const archDir = join(routineDir, arch);
      const val = validateBundleDir(archDir);
      assert.equal(val.ok, true, `${r.area}/${r.name}/${arch} validate: ${val.code}: ${val.message}`);

      const ver = verifyCatalogBundle(archDir);
      assert.equal(ver.ok, true, `${r.area}/${r.name}/${arch} verify: ${ver.code}: ${ver.message}`);
      assert.equal(ver.code, "verified", `${r.area}/${r.name}/${arch} verify code`);
      const cases = ver.cases;
      assert.ok(cases !== undefined && cases !== null && cases.failed === 0, `${r.area}/${r.name}/${arch} cases failed`);
      if (arch === "arm64" || arch === "wasm32") {
        assert.ok(cases.executed >= 1, `${r.area}/${r.name}/${arch} must execute >= 1 case`);
      }
    }
  }
});

test("Wave 6b: Tier-0 pinned-FP cross-arch test fixtures agree bit-for-bit between native (x86_64/arm64) and wasm32", () => {
  for (const r of WAVE6B_ROUTINES) {
    const routineDir = join(ROOT, "catalog", r.area, `${r.name}@0.0.0`);
    const nativeJson = JSON.parse(readFileSync(join(routineDir, "tests", "public.json"), "utf8")) as {
      cases: readonly NativeCase[];
    };
    const wasmJson = JSON.parse(readFileSync(join(routineDir, "wasm32", "tests", "public.json"), "utf8")) as {
      cases: readonly WasmCase[];
    };
    const wasmByName = new Map<string, WasmCase>();
    for (const wc of wasmJson.cases) {
      wasmByName.set(wc.name, wc);
    }
    assert.ok(nativeJson.cases.length >= 1, `${r.area}/${r.name}: missing native cases`);
    for (const nc of nativeJson.cases) {
      const wc = wasmByName.get(nc.name);
      assert.ok(wc !== undefined, `${r.area}/${r.name}: wasm32 missing shared case "${nc.name}"`);
      if (nc.post !== undefined) {
        const expectedHexes = Object.values(nc.post).map((h) => h.toLowerCase());
        const wasmHexes = wc.mem_checks.map((m) => m.hex.toLowerCase());
        for (const hex of expectedHexes) {
          assert.ok(
            wasmHexes.includes(hex),
            `${r.area}/${r.name} case "${nc.name}": wasm32 mem_checks must match native post hex bit-for-bit`,
          );
        }
      }
      if (nc.returns !== undefined) {
        const retVals = Object.values(nc.returns);
        if (retVals.length === 1 && wc.steps.length === 1) {
          assert.equal(
            wc.steps[0]!.expected,
            `i32:${String(retVals[0])}`,
            `${r.area}/${r.name} case "${nc.name}": return value mismatch`,
          );
        }
      }
    }
  }
});

test("Wave 6b: tampering code.hex in a v3 bundle fails closed with catalog-digest-mismatch", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-w6b-tamper-"));
  try {
    const copy = join(dir, "rigid_body_step_3d@0.0.0");
    cpSync(join(ROOT, "catalog", "phys", "rigid_body_step_3d@0.0.0"), copy, { recursive: true });
    const hexPath = join(copy, "x86_64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");
    const rep = verifyCatalogBundle(join(copy, "x86_64"));
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Wave 6b: catalog search discovers phys and anim routines", () => {
  const physRes = runCli(["catalog", "search", "--domain", "phys", "--q", "xpbd", "--json"]);
  assert.equal(physRes.status, 0, physRes.stderr);
  const physJson = JSON.parse(physRes.stdout) as { ok: boolean; matches: ReadonlyArray<{ id: string }> };
  assert.equal(physJson.ok, true);
  assert.ok(physJson.matches.some((m) => m.id.includes("xpbd_distance_solve")));

  const animRes = runCli(["catalog", "search", "--domain", "anim", "--q", "fabrik", "--json"]);
  assert.equal(animRes.status, 0, animRes.stderr);
  const animJson = JSON.parse(animRes.stdout) as { ok: boolean; matches: ReadonlyArray<{ id: string }> };
  assert.equal(animJson.ok, true);
  assert.ok(animJson.matches.some((m) => m.id.includes("ik_chain_fabrik_ccd")));
});

test("Wave 6b verifier regressions: arm64 fcsel condition, ldr q scale=16, and shl scaledMaxMinusLen positive & negative", () => {
  // 1. AArch64 fcsel (condition=ge) and ldr q, [x0, x6, lsl #4] (scale=16) lift with 0 decoder mismatches.
  const armHex = [
    "0000: 08 20 20 1e", // fcmp s0, #0.0
    "0004: 00 ae 21 1e", // fcsel s0, s0, s1, ge
    "0008: 01 78 e6 3c", // ldr q1, [x0, x6, lsl #4]
    "000c: c0 03 5f d6", // ret
  ].join("\n");
  const armParsed = parseHexInput(armHex);
  assert.equal(armParsed.ok, true);
  const armDec = decodeArm64Leaf(armParsed.ok ? armParsed.bytes : []);
  assert.equal(armDec.ok, true);
  if (armDec.ok) {
    const lifted = liftAndCheckArm64(armDec.insns);
    assert.equal(lifted.ok, true, lifted.ok ? "" : lifted.mismatches.join("; "));
  }

  // 2. x86-64 shl-scaled index: positive in-bounds access (disp 12 + width 4 <= 16*count) passes both old and IR,
  // while negative 4-byte OOB access (disp 16 + width 4 > 16*count) fails closed in both old and IR.
  const rawContract = {
    schema: "zerolang-contract-v2",
    id: "test/shl_scale_check",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-simd-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 32,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "mul", a: { op: "param", reg: "rsi" }, b: { op: "const", value: 16 } }, align: 4, nullable: false },
        { reg: "rsi", name: "count", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      ],
      returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      clobbers: ["rax", "r8", "r9", "xmm0", "flags"],
      preserves: [
        "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r10", "r11", "r12", "r13", "r14", "r15",
        "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
      ],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded_loop", max_iterations: { op: "param", reg: "rsi" } },
  };
  const cj = parseJson(JSON.stringify(rawContract));
  assert.equal(cj.ok, true);
  const cv = cj.ok ? validateContract(cj.value) : null;
  assert.ok(cv !== null && cv.ok);
  const contract = cv.ok ? cv.value : null;

  // Positive: r8 < rsi, r9 = r8 << 4, movss xmm0, [rdi+r9+12]
  const posBytes = [
    0x48, 0x85, 0xf6,             // test rsi, rsi
    0x74, 0x19,                   // jz done (0x1e)
    0x45, 0x31, 0xc0,             // xor r8d, r8d
    0x4d, 0x89, 0xc1,             // loop: mov r9, r8
    0x49, 0xc1, 0xe1, 0x04,       // shl r9, 4
    0xf3, 0x42, 0x0f, 0x10, 0x44, 0x0f, 0x0c, // movss xmm0, [rdi+r9+12]
    0x49, 0xff, 0xc0,             // inc r8
    0x49, 0x39, 0xf0,             // cmp r8, rsi
    0x72, 0xea,                   // jb loop
    0x31, 0xc0,                   // done: xor eax, eax
    0xc3,                         // ret
  ];
  const posShadow = verifyLeafShadow("shl-scale-pos", posBytes, SIMD_PROFILE, null, contract);
  assert.equal(posShadow.diff, null);
  assert.equal(posShadow.oldResult.ok, true);
  assert.equal(posShadow.irResult.ok, true);

  // Negative: disp +16 reaches byte 16*count + 4 (out of bounds) -> refused by both old and IR.
  const negBytes = [...posBytes];
  negBytes[21] = 0x10;
  const negShadow = verifyLeafShadow("shl-scale-neg", negBytes, SIMD_PROFILE, null, contract);
  assert.equal(negShadow.diff, null);
  assert.equal(negShadow.oldResult.ok, false);
  assert.equal(negShadow.irResult.ok, false);
  assert.equal(negShadow.irResult.code, "illegal-memory-access");
});
