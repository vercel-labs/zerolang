import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

const PATH_BUNDLES = [
  { id: "path/basename_off", dir: "catalog/path/basename_off@0.0.0", hex: "src/x86_64/basename_off.hex", bytes: 46 },
  { id: "path/dirname_len", dir: "catalog/path/dirname_len@0.0.0", hex: "src/x86_64/dirname_len.hex", bytes: 89 },
  { id: "path/ext_off", dir: "catalog/path/ext_off@0.0.0", hex: "src/x86_64/ext_off.hex", bytes: 58 },
  { id: "path/has_dotdot", dir: "catalog/path/has_dotdot@0.0.0", hex: "src/x86_64/has_dotdot.hex", bytes: 73 },
] as const;

function refBasenameOff(s: string): bigint {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x2f) end -= 1;
  if (end === 0) return 0n;
  let i = end;
  while (i > 0 && s.charCodeAt(i - 1) !== 0x2f) i -= 1;
  return BigInt(i);
}

function refDirnameLen(s: string): bigint {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x2f) end -= 1;
  if (end === 0) return s.length > 0 ? 1n : 0n;
  while (end > 0 && s.charCodeAt(end - 1) !== 0x2f) end -= 1;
  if (end === 0) return 0n;
  while (end > 1 && s.charCodeAt(end - 1) === 0x2f) end -= 1;
  return BigInt(end);
}

function refExtOff(s: string): bigint {
  let compStart = 0;
  let ext = -1;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x2f) {
      ext = -1;
      compStart = i + 1;
    } else if (c === 0x2e && i > compStart) {
      ext = i;
    }
  }
  return BigInt(ext);
}

function refHasDotdot(s: string): bigint {
  return s.split("/").includes("..") ? 1n : 0n;
}

test("Phase 1 W1: all 4 catalog/path bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of PATH_BUNDLES) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    assert.equal((JSON.parse(ver.stdout) as { ok: boolean }).ok, true);

    const hexRel = join(b.dir, b.hex);
    const fmt = runCli(["fmt", "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", "linux-x86_64", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const parsed = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.equal(parsed.bytes.length, b.bytes);
  }

  // Negative: 1-byte tamper in sealed hex fails catalog validate closed.
  const tmp = mkdtempSync(join(tmpdir(), "zl-path-tamper-"));
  try {
    const copyDir = join(tmp, "has_dotdot@0.0.0");
    cpSync(join(ROOT, "catalog/path/has_dotdot@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "src/x86_64/has_dotdot.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 1 W1: all 4 catalog/path bundles execute their v2 public cases and match reference oracles natively", () => {
  const refById: Record<string, (s: string) => bigint> = {
    "path/basename_off": refBasenameOff,
    "path/dirname_len": refDirnameLen,
    "path/ext_off": refExtOff,
    "path/has_dotdot": refHasDotdot,
  };
  const corpus = [
    "", "/", "//", "///", ".", "..", "...", "a", "/a", "a/", "/a/", "/a//b///c////",
    ".bashrc", "/etc/.env", "/etc/.env.local", "a.b/c", "a.tar.gz", "a/b.", "a.txt/",
    "../a", "a/..", "a/../b", "a/..b", "a/b..", "/../", "dir/../..", "dir/./file.rs",
    "//a//..//b", "..a/b..", "foo/bar/baz.min.js",
  ];

  for (const b of PATH_BUNDLES) {
    const absDir = join(ROOT, b.dir);
    const cRaw = parseJson(readFileSync(join(absDir, "contract.json"), "utf8"));
    const tRaw = parseJson(readFileSync(join(absDir, "tests/public.json"), "utf8"));
    const hRaw = parseHexInput(readFileSync(join(absDir, b.hex), "utf8"));
    assert.equal(cRaw.ok && tRaw.ok && hRaw.ok, true);
    if (!cRaw.ok || !tRaw.ok || !hRaw.ok) continue;
    const contract = validateContract(cRaw.value);
    assert.equal(contract.ok, true);
    if (!contract.ok) continue;

    const report = runPublicCases(b.id, hRaw.bytes, tRaw.value, "linux-x86_64", contract.value);
    if (report.host !== "") continue; // guest unavailable on this host
    assert.equal(report.failed, 0, `${b.id}: ${JSON.stringify(report.cases)}`);
    assert.equal(report.skipped, 0, `${b.id}: skipped cases`);
    assert.ok(report.executed >= 10, `${b.id}: expected >=10 executed cases`);

    const refFn = refById[b.id] as (s: string) => bigint;
    const code = Uint8Array.from(hRaw.bytes);
    for (const s of corpus) {
      const rep = runGuest({
        code,
        stdin: Buffer.from(s, "utf8"),
        limits: DEFAULT_LIMITS,
        trace: false,
        maxSteps: 0,
        unverified: false,
        requireNamespaces: false,
        targetArch: "linux-x86_64",
        profileId: "zerolang-leaf-v1",
      });
      assert.equal(rep.error, "", `${b.id}(${JSON.stringify(s)}): ${rep.error}`);
      assert.equal(rep.run.ok, true);
      const actual = BigInt.asIntN(64, BigInt(rep.run.resultDec));
      assert.equal(actual, refFn(s), `${b.id}(${JSON.stringify(s)}): got ${actual}, want ${refFn(s)}`);
    }
  }
});

test("path specs distinguish public answers from other offsets, lengths and flags", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-path-spec-"));
  try {
    const targets = PATH_BUNDLES.flatMap(b => [
      { ...b, target: "linux-x86_64" },
      { ...b, dir: b.dir.replace("catalog/path/", "catalog/path-arm64/"), target: "linux-aarch64" },
    ]);
    for (const b of targets) {
      const fixtures = JSON.parse(readFileSync(join(ROOT, b.dir, "tests/public.json"), "utf8")) as {
        cases: { name: string; buffers: { path: string }; returns: Record<string, number> }[];
      };
      const cases = [];
      const wanted: boolean[] = [];
      for (const example of fixtures.cases) {
        const [key, answer] = Object.entries(example.returns)[0]!;
        const inputs = { path_hex: example.buffers.path, len: example.buffers.path.length / 2 };
        const min = b.id === "path/ext_off" ? -1 : 0;
        const max = b.id === "path/has_dotdot" ? 1 : inputs.len + 1;
        assert.ok(answer >= min && answer <= max);
        for (let value = min; value <= max; value++) {
          const expected = { [key]: value === -1 ? "0xffffffffffffffff" : value };
          cases.push({ name: example.name + "_" + value, inputs, expected });
          wanted.push(value === answer);
        }
      }
      const file = join(tmp, "cases.json");
      writeFileSync(file, JSON.stringify({ cases }));
      const result = runCli([
        "--experimental=prove", "spec-eval", "--target", b.target,
        "--spec", join(b.dir, "spec.json"), "--contract", join(b.dir, "contract.json"), "--cases", file,
      ]);
      // Each batch intentionally includes wrong answers. Only a false postcondition
      // counts as rejection, never an invalid input, evaluation error or timeout.
      assert.equal(result.status, 1, b.dir + ": " + result.stderr);
      const report = JSON.parse(result.stdout) as { cases: { name: string; ok: boolean; code: string }[] };
      assert.equal(report.cases.length, cases.length);
      for (const [i, actual] of report.cases.entries()) {
        const context = b.dir + " " + actual.name;
        assert.equal(actual.name, cases[i]!.name, context);
        assert.equal(actual.ok, wanted[i], context);
        assert.equal(actual.code, wanted[i] ? "ok" : "ensures-failed", context);
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
