import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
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
