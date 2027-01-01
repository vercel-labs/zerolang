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
  { name: "civil_from_days", arch: "arm64" as const, hasHints: true },
  { name: "civil_from_days", arch: "wasm32" as const, hasHints: false },
  { name: "iso8601_fmt_date", arch: "wasm32" as const, hasHints: false },
  { name: "iso8601_fmt_offset", arch: "wasm32" as const, hasHints: false },
  { name: "iso8601_fmt_time", arch: "wasm32" as const, hasHints: false },
  { name: "tzif_hdr_parse", arch: "wasm32" as const, hasHints: false },
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function hexToBytes(text: string): Uint8Array {
  const bytes: number[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.replace(/;.*$/, "").replace(/^[0-9a-fA-F]+:/, "").trim();
    if (!line) continue;
    for (const tok of line.split(/\s+/)) bytes.push(parseInt(tok, 16));
  }
  return Uint8Array.from(bytes);
}

test("Stdlib Area (time-wave-a-proofs): all 5 touched catalog/time bundles seal and validate", () => {
  const seen = new Set<string>();
  for (const { name, arch, hasHints } of TARGETS) {
    const dir = join(ROOT, "catalog", "time", `${name}@0.0.0`);
    if (!seen.has(name)) {
      seen.add(name);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `time/${name} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    }
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { files: Record<string, string> }>;
    };
    const entry = manifest.arches[arch];
    assert.ok(entry !== undefined, `time/${name}/${arch} missing manifest entry`);
    assert.ok(`${arch}/spec.json` in entry.files, `time/${name}/${arch} missing sealed spec.json`);
    if (hasHints) assert.ok(`${arch}/proof.json` in entry.files, `time/${name}/${arch} missing sealed proof.json`);
  }
});

test("Stdlib Area (time-wave-a-proofs): all 5 hardened [WB] + civil_from_days/arm64 catalog/time obligations prove live under CI rlimit when Z3 is available", { timeout: 300_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-time-wa-"));
  try {
    for (const { name, arch, hasHints } of TARGETS) {
      const dir = join(ROOT, "catalog", "time", `${name}@0.0.0`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { contract: { isa_profile?: string } }>;
      };
      let args: string[];
      if (arch === "wasm32") {
        const wp = join(tmp, `${name}.wasm`);
        writeFileSync(wp, hexToBytes(readFileSync(join(dir, "wasm32/code.hex"), "utf8")));
        args = [
          join(ROOT, "src/cli.ts"), "prove",
          "--target", "wasm32",
          "--wasm", wp,
          "--func", name,
          "--spec", join(dir, "wasm32/spec.json"),
          ...(hasHints ? ["--hints", join(dir, "wasm32/proof.json")] : []),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--timeout-ms", "60000",
          "--json",
        ];
      } else {
        const archEntry = manifest.arches[arch];
        assert.ok(archEntry !== undefined, `time/${name}/${arch} missing manifest entry`);
        const cp = join(tmp, `${name}_${arch}_contract.json`);
        writeFileSync(cp, JSON.stringify(archEntry.contract));
        const extra = archEntry.contract.isa_profile ? ["--profile", archEntry.contract.isa_profile] : [];
        args = [
          join(ROOT, "src/cli.ts"), "prove",
          "--target", "linux-aarch64",
          ...extra,
          "--hex", join(dir, arch, "code.hex"),
          "--contract", cp,
          "--spec", join(dir, arch, "spec.json"),
          ...(hasHints ? ["--hints", join(dir, arch, "proof.json")] : []),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--timeout-ms", "60000",
          "--json",
        ];
      }
      const out = execFileSync(process.execPath, args, { encoding: "utf8" });
      const parsed = JSON.parse(out) as { verdict: string };
      assert.equal(parsed.verdict, "PROVED", `time/${name}/${arch} verdict: ${parsed.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
