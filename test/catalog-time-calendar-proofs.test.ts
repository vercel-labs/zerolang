import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";

const ROOT = resolve(import.meta.dirname, "..");

const NEW_PROOFS: ReadonlyArray<{
  routine: string;
  arch: "arm64";
}> = [
  { routine: "civil_from_days", arch: "arm64" },
  { routine: "tzif_lookup_utc_offset", arch: "arm64" },
  { routine: "tzif_v2_offset", arch: "arm64" },
];

describe("catalog/time arm64 live Z3 proofs", () => {
  it("proves all 3 newly specced catalog/time arm64 bundles under CI rlimit", () => {
    for (const { routine, arch } of NEW_PROOFS) {
      const dir = join(ROOT, "catalog", "time", `${routine}@0.0.0`, arch);
      const out = execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "linux-aarch64",
          "--dir",
          dir,
          "--solver",
          "z3",
          "--rlimit",
          "100000000",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { cwd: ROOT, encoding: "utf8" },
      );
      const receipt = JSON.parse(out);
      assert.equal(receipt.verdict, "PROVED", `expected PROVED for time/${routine}/${arch}`);
    }
  });
});
