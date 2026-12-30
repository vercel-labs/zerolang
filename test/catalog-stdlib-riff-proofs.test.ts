import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const RIFF_DIR = join(ROOT, "catalog", "riff");

test("Stdlib Area (riff-proofs): all 14 bundles validate and verify across x86_64, arm64, wasm32", () => {
  const entries = readdirSync(RIFF_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 14, "expected 14 catalog/riff bundles");

  for (const entry of entries) {
    const dir = join(RIFF_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(RIFF_DIR);
  assert.equal(qual.unqualified, 0, "all 14 catalog/riff bundles must qualify cleanly");
});

test("Stdlib Area (riff-proofs): aiff_comm_parse/arm64 guards load_u8 on short spans via spec-eval", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-rf-se-"));
  try {
    const dir = join(RIFF_DIR, "aiff_comm_parse@0.0.0");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const cp = join(tmp, "contract.json");
    const sp = join(tmp, "cases.json");
    const z16 = "00".repeat(16);
    writeFileSync(cp, JSON.stringify(m.arches.arm64.contract, null, 2));
    writeFileSync(
      sp,
      JSON.stringify(
        {
          cases: [
            { id: "short_0", inputs: { buf_hex: "", len: 0, out_hex: z16 }, expected: { status: "0xffffffffffffffff" } },
            { id: "short_17", inputs: { buf_hex: "0002000001000010400eac440000000000", len: 17, out_hex: z16 }, expected: { status: "0xffffffffffffffff" } },
            { id: "bad_ch_0", inputs: { buf_hex: "0000000001000010400eac44000000000000", len: 18, out_hex: z16 }, expected: { status: "0xffffffffffffffff" } },
          ],
        },
        null,
        2,
      ),
    );
    const r = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "spec-eval",
          "--spec",
          join(dir, "arm64", "spec.json"),
          "--contract",
          cp,
          "--target",
          "linux-aarch64",
          "--cases",
          sp,
          "--json",
        ],
        { cwd: ROOT, encoding: "utf8" },
      ),
    );
    assert.equal(r.ok, true);
    assert.equal(r.failed, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (riff-proofs): aiff_comm_parse/arm64 proves live with frame_outside + exact 16-byte post struct when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const dir = join(RIFF_DIR, "aiff_comm_parse@0.0.0", "arm64");
  const out = JSON.parse(
    execFileSync("node", ["src/cli.ts", "prove", "--target", "linux-aarch64", "--dir", dir, "--solver", "z3", "--json"], {
      cwd: ROOT,
      encoding: "utf8",
    }),
  );
  assert.equal(out.verdict, "PROVED");
});
