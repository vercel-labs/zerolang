import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const TARGETS = [
  { arch: "x86_64" as const, target: "linux-x86_64" },
  { arch: "arm64" as const, target: "linux-aarch64" },
];

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("Stdlib Area (net-ipv6-fmt-100pct-closure): final 2 catalog/net bundles seal and validate", () => {
  const dir = join(ROOT, "catalog", "net", "ipv6_fmt_hextet@0.0.0");
  const v = validateBundleDir(dir);
  assert.equal(v.ok, true, `net/ipv6_fmt_hextet failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
    arches: Record<string, { files: Record<string, string> }>;
  };
  for (const { arch } of TARGETS) {
    const entry = manifest.arches[arch];
    assert.ok(entry !== undefined, `net/ipv6_fmt_hextet/${arch} missing manifest entry`);
    assert.ok(`${arch}/spec.json` in entry.files, `net/ipv6_fmt_hextet/${arch} missing sealed spec.json`);
    assert.ok(`${arch}/proof.json` in entry.files, `net/ipv6_fmt_hextet/${arch} missing sealed proof.json`);
  }
});

test("Stdlib Area (net-ipv6-fmt-100pct-closure): final 2 catalog/net proofs pass live under CI rlimit when Z3 is available", { timeout: 180_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-net-100-"));
  try {
    const dir = join(ROOT, "catalog", "net", "ipv6_fmt_hextet@0.0.0");
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: unknown }>;
    };
    const zeroBin = process.env.ZERO_BIN;
    const cmd = zeroBin && zeroBin.length > 0 ? resolve(ROOT, zeroBin) : process.execPath;
    for (const { arch, target } of TARGETS) {
      const entry = manifest.arches[arch];
      assert.ok(entry !== undefined, `net/ipv6_fmt_hextet/${arch} missing manifest entry`);
      const cp = join(tmp, `${arch}.contract.json`);
      writeFileSync(cp, JSON.stringify(entry.contract, null, 2));
      const args = [
        "prove",
        "--target", target,
        "--hex", join(dir, `${arch}/code.hex`),
        "--contract", cp,
        "--spec", join(dir, `${arch}/spec.json`),
        "--hints", join(dir, `${arch}/proof.json`),
        "--solver", "z3",
        "--rlimit", "100000000",
        "--timeout-ms", "60000",
        "--json",
      ];
      const argv = zeroBin && zeroBin.length > 0 ? args : [join(ROOT, "src/cli.ts"), ...args];
      const out = execFileSync(cmd, argv, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const receipt = JSON.parse(out) as { ok?: boolean; verdict?: string };
      assert.equal(receipt.ok, true, `net/ipv6_fmt_hextet/${arch} receipt.ok !== true`);
      assert.equal(receipt.verdict, "PROVED", `net/ipv6_fmt_hextet/${arch} verdict !== PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
