import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const ROOT = process.cwd();
const DEMO_DIR = join(ROOT, "examples/bevy-mesh-load");

function toolExists(cmd: string): boolean {
  const r = spawnSync("which", [cmd], { encoding: "utf8" });
  return r.status === 0;
}

test("bevy-mesh-load: hostile-asset safety (corrupt LZ4, BC1, and mesh indices) and parity pass", (t) => {
  if (!toolExists("clang") || !toolExists("rustc") || !toolExists("ar")) {
    t.skip("clang, ar, or rustc not available on PATH");
    return;
  }
  const arch = process.arch;
  const tmp = mkdtempSync(join(tmpdir(), "zl-bevy-demo-"));
  try {
    const cFlags = arch === "x64" ? ["-O3", "-fno-math-errno", "-msse2", "-mno-avx"] : ["-O3", "-fno-math-errno"];
    const cc = spawnSync("clang", [...cFlags, "-c", join(DEMO_DIR, "bevy_mesh_c.c"), "-o", join(tmp, "bevy_mesh_c.o")], {
      encoding: "utf8",
    });
    assert.equal(cc.status, 0, cc.stderr);

    const ar = spawnSync("ar", ["rcs", join(tmp, "libbevy_mesh_c.a"), join(tmp, "bevy_mesh_c.o")], { encoding: "utf8" });
    assert.equal(ar.status, 0, ar.stderr);

    const rustcFlags = arch === "x64" ? ["-C", "opt-level=3", "-C", "target-cpu=x86-64"] : ["-C", "opt-level=3"];
    const bin = join(tmp, "bevy_mesh_bench");
    const rc = spawnSync(
      "rustc",
      [...rustcFlags, join(DEMO_DIR, "bevy_mesh_bench.rs"), "-L", tmp, "-l", "static=bevy_mesh_c", "-l", "m", "-o", bin],
      { encoding: "utf8" },
    );
    assert.equal(rc.status, 0, rc.stderr);

    const run = spawnSync(bin, ["--root", ROOT, "--safety"], { encoding: "utf8" });
    assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`);
    assert.match(run.stdout, /SAFETY PASS: 5\/5 corrupt LZ4 refused, 4\/4 corrupt BC1 refused, 7\/7 corrupt mesh index\/span attacks refused/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
