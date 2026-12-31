import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const BUNDLES = [
  "dcid_len",
  "frame_kind",
  "is_initial_v1",
  "is_long_hdr",
  "is_retry_v1",
  "is_short_hdr",
  "key_phase_bit",
  "long_hdr_cid_end",
  "long_pkt_type",
  "pkt_num_len",
  "scid_len",
  "spin_bit",
  "stream_id_kind",
  "stun_has_cookie",
  "varint_decode_u64",
  "varint_len",
  "version_kind",
  "wg_msg_type_valid",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("quic-final-proofs: all 18 catalog/quic bundles validate in v3 layout with 54/54 specs and pass qualifyCatalog", () => {
  for (const name of BUNDLES) {
    const dir = join("catalog", "quic", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const hasSpec = existsSync(join(dir, "spec.json")) || existsSync(join(dir, arch, "spec.json"));
      assert.equal(hasSpec, true, `${dir}/${arch} missing spec.json`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("quic-final-proofs: is_long_hdr proves live across all 3 archs when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  const targets: ReadonlyArray<readonly [string, string]> = [
    ["x86_64", "linux-x86_64"],
    ["arm64", "linux-aarch64"],
    ["wasm32", "wasm32"],
  ];

  for (const [arch, target] of targets) {
    const dir = join("catalog", "quic", "is_long_hdr@0.0.0", arch);
    const args = [
      "src/cli.ts",
      "prove",
      "--target",
      target,
      "--dir",
      dir,
      "--solver",
      "z3",
      "--timeout-ms",
      "60000",
      "--json",
    ];
    if (target === "wasm32") args.push("--func", "is_long_hdr");
    const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
    assert.equal(out.verdict, "PROVED", `quic/is_long_hdr/${arch} expected PROVED, got ${out.verdict}`);
  }
});
