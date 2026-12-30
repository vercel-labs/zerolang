import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");

const MIDI_BUNDLES: readonly string[] = [
  "event_parse",
  "event_write",
  "smf_hdr_parse",
  "smf_hdr_write",
  "vlq_decode",
  "vlq_encode",
];

test("midi-proofs: all 6 catalog/midi/ bundles validate in v3 layout with specs and pass qualifyCatalog", () => {
  assert.equal(MIDI_BUNDLES.length, 6);
  for (const name of MIDI_BUNDLES) {
    const rel = `catalog/midi/${name}@0.0.0`;
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `validateBundleDir failed for ${rel}: ${v.message}`);
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
      schema: string;
      arches: Record<string, { files: Record<string, string> }>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const sec = m.arches[arch];
      assert.ok(sec, `missing ${arch} in ${rel}`);
      assert.ok(
        sec.files["spec.json"] || sec.files[`${arch}/spec.json`],
        `missing spec digest for ${name}/${arch}`,
      );
    }
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("midi-proofs: all 6 routines (18/18 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-midi-z3-"));
  try {
    for (const name of MIDI_BUNDLES) {
      const dir = join(ROOT, `catalog/midi/${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync(
            "node",
            ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--timeout-ms", "60000", "--json"],
            {
              cwd: ROOT,
              encoding: "utf8",
            },
          ),
        ) as { verdict: string };
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const wArgs = [
        "src/cli.ts",
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wasmPath,
        "--func",
        name,
        "--spec",
        join(dir, "wasm32", "spec.json"),
        "--solver",
        "z3",
        "--timeout-ms",
        "60000",
        "--json",
      ];
      const wHints = join(dir, "wasm32", "proof.json");
      if (existsSync(wHints)) wArgs.push("--hints", wHints);
      const outW = JSON.parse(execFileSync("node", wArgs, { cwd: ROOT, encoding: "utf8" })) as { verdict: string };
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
