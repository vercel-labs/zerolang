import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const PILOT_BUNDLES = [
  { id: "cli/opt_classify", dir: "catalog/cli/opt_classify@0.0.0/x86_64", hex: "src/x86_64/opt_classify.hex", profile: "zerolang-leaf-v1", expectedBytes: 49, leafDirect: true },
  { id: "cli/opt_split_eq", dir: "catalog/cli/opt_split_eq@0.0.0/x86_64", hex: "src/x86_64/opt_split_eq.hex", profile: "zerolang-leaf-v1", expectedBytes: 32, leafDirect: true },
  { id: "cli/opt_short_has", dir: "catalog/cli/opt_short_has@0.0.0/x86_64", hex: "src/x86_64/opt_short_has.hex", profile: "zerolang-leaf-v1", expectedBytes: 55, leafDirect: false },
  { id: "cli/exit_status_from_err", dir: "catalog/cli/exit_status_from_err@0.0.0/x86_64", hex: "src/x86_64/exit_status_from_err.hex", profile: "zerolang-leaf-v1", expectedBytes: 59, leafDirect: false },
  { id: "cli/env_split_eq", dir: "catalog/cli/env_split_eq@0.0.0/x86_64", hex: "src/x86_64/env_split_eq.hex", profile: "zerolang-leaf-v1", expectedBytes: 85, leafDirect: true },
  { id: "utf8/count_codepoints", dir: "catalog/utf8/count_codepoints@0.0.0/x86_64", hex: "src/x86_64/count_codepoints.hex", profile: "zerolang-leaf-v1", expectedBytes: 39, leafDirect: true },
  { id: "utf8/validate", dir: "catalog/utf8/validate@0.0.0/x86_64", hex: "src/x86_64/validate.hex", profile: "zerolang-func-v2", expectedBytes: 201, leafDirect: true },
  { id: "utf8/decode_one", dir: "catalog/utf8/decode_one@0.0.0/x86_64", hex: "src/x86_64/decode_one.hex", profile: "zerolang-func-v2", expectedBytes: 321, leafDirect: true },
  { id: "utf8/is_boundary", dir: "catalog/utf8/is_boundary@0.0.0/x86_64", hex: "src/x86_64/is_boundary.hex", profile: "zerolang-leaf-v1", expectedBytes: 43, leafDirect: false },
  { id: "utf8/encode_one", dir: "catalog/utf8/encode_one@0.0.0/x86_64", hex: "src/x86_64/encode_one.hex", profile: "zerolang-func-v2", expectedBytes: 206, leafDirect: false },
] as const;

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const CAN_RUN_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

function codeHexRaw(relDir: string, relHex: string): string {
  const parsed = parseHexInput(readFileSync(join(ROOT, relDir, relHex), "utf8"));
  if (!parsed.ok) {
    assert.fail(parsed.error.message);
  }
  return Buffer.from(parsed.bytes).toString("hex");
}

function refUtf8Validate(buf: Uint8Array): number {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(buf);
    return 0;
  } catch {
    return -1;
  }
}

function refUtf8DecodeOne(buf: Uint8Array): number {
  if (buf.length === 0) return -1;
  const b0 = buf[0] as number;
  if (b0 <= 0x7f) return (b0 << 3) | 1;
  if (b0 >= 0xc2 && b0 <= 0xdf) {
    if (buf.length < 2) return -1;
    const b1 = buf[1] as number;
    if (b1 < 0x80 || b1 > 0xbf) return -1;
    return ((((b0 & 0x1f) << 6) | (b1 & 0x3f)) << 3) | 2;
  }
  if (b0 >= 0xe0 && b0 <= 0xef) {
    if (buf.length < 3) return -1;
    const b1 = buf[1] as number;
    const b2 = buf[2] as number;
    if (b1 < 0x80 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf) return -1;
    if (b0 === 0xe0 && b1 < 0xa0) return -1;
    if (b0 === 0xed && b1 > 0x9f) return -1;
    return ((((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f)) << 3) | 3;
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    if (buf.length < 4) return -1;
    const b1 = buf[1] as number;
    const b2 = buf[2] as number;
    const b3 = buf[3] as number;
    if (b1 < 0x80 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf) return -1;
    if (b0 === 0xf0 && b1 < 0x90) return -1;
    if (b0 === 0xf4 && b1 > 0x8f) return -1;
    return ((((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)) << 3) | 4;
  }
  return -1;
}

test("Phase 0 pilot: all 6 cli/ and utf8/ bundles validate, verify statically, pass fmt/lint, and fail closed on tampering", () => {
  for (const b of PILOT_BUNDLES) {
    const abs = join(ROOT, b.dir);
    const val = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout} ${val.stderr}`);
    const valRep = JSON.parse(val.stdout) as { ok: boolean; codeBytes: number; kind: string };
    assert.equal(valRep.ok, true);
    assert.equal(valRep.kind, "routine");
    assert.equal(valRep.codeBytes, b.expectedBytes);

    const ver = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout} ${ver.stderr}`);
    const verRep = JSON.parse(ver.stdout) as { ok: boolean; code: string };
    assert.equal(verRep.ok, true);
    assert.equal(verRep.code, "verified");

    const fmt = runCli(["fmt", "--file", join(abs, "code.hex"), "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt: ${fmt.stdout}`);

    const lint = runCli(["lint", "--file", join(abs, "code.hex")]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}`);
    const lintRep = JSON.parse(lint.stdout) as { ok: boolean; problems: unknown[] };
    assert.equal(lintRep.ok, true);
    assert.equal(lintRep.problems.length, 0);
  }

  // Negative: 1-byte tamper in src/x86_64/validate.hex fails closed.
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-pilot-tamper-"));
  const copy = join(tmp, "validate@0.0.0");
  try {
    copyCatalogBundle(join(ROOT, "catalog/utf8/validate@0.0.0/x86_64"), copy);
    const hexPath = join(copy, "src/x86_64/validate.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "; tampered\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    const badRep = JSON.parse(bad.stdout) as { ok: boolean; code: string };
    assert.equal(badRep.ok, false);
    assert.equal(badRep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test(
  "Phase 0 pilot: all public cases and differential UTF-8/CLI vectors execute natively in guest-exec",
  { skip: !CAN_RUN_LINUX_X64 },
  () => {
    for (const b of PILOT_BUNDLES) {
      if (!b.leafDirect) continue;
      const rawHex = codeHexRaw(b.dir, "code.hex");
      const pub = JSON.parse(
        readFileSync(resolveBundleFileOnDisk(join(ROOT, b.dir), "tests/public.json")!.path, "utf8"),
      ) as {
        schema?: string;
        cases: {
          name: string;
          arg_hex?: string;
          buf_hex?: string;
          expected_rax?: number;
          buffers?: Record<string, string>;
          returns?: Record<string, number>;
        }[];
      };
      assert.ok(pub.cases.length >= 8, `${b.id} must have >= 8 public cases`);

      for (const tc of pub.cases) {
        /* The cases moved to a schema keyed by contract names: the bytes live in the one
         * buffer the routine reads, and the expectation is its one integer return. */
        const buffer = tc.buffers === undefined ? undefined : Object.values(tc.buffers)[0];
        const inputHex = tc.buf_hex ?? tc.arg_hex ?? buffer ?? "";
        const expected = tc.expected_rax ?? (tc.returns === undefined ? undefined : Object.values(tc.returns)[0]);
        assert.ok(expected !== undefined, `${b.id}/${tc.name} states no expectation`);
        const res = runCli([
          "run-leaf",
          "--profile",
          b.profile,
          "--code-hex",
          rawHex,
          "--stdin-hex",
          inputHex,
        ]);
        assert.equal(res.status, 0, `${b.id}/${tc.name}: ${res.stdout} ${res.stderr}`);
        const rep = JSON.parse(res.stdout) as { ok: boolean; outcome: string; resultDec: string };
        assert.equal(rep.ok, true);
        assert.equal(rep.outcome, "returned");
        assert.equal(Number(rep.resultDec), expected, `${b.id}/${tc.name}`);
      }
    }

    // Differential check: utf8/validate vs TextDecoder and utf8/decode_one vs refUtf8DecodeOne
    // across tricky RFC 3629 boundary vectors.
    const valHex = codeHexRaw("catalog/utf8/validate@0.0.0/x86_64", "src/x86_64/validate.hex");
    const decHex = codeHexRaw("catalog/utf8/decode_one@0.0.0/x86_64", "src/x86_64/decode_one.hex");
    const edgeVectors = [
      "00", "7f", "80", "bf", "c080", "c1bf", "c280", "dfbf",
      "e08080", "e09fbf", "e0a080", "ed9fbf", "eda080", "edbfbf", "ee8080", "efbfbf",
      "f0808080", "f08fbfbf", "f0908080", "f3bfbfbf", "f4808080", "f48fbfbf", "f4908080", "f5808080",
      "c2", "e0a0", "f09080",
    ];
    for (const v of edgeVectors) {
      const bytes = Buffer.from(v, "hex");
      const rVal = runCli(["run-leaf", "--profile", "zerolang-func-v2", "--code-hex", valHex, "--stdin-hex", v]);
      assert.equal(rVal.status, 0);
      assert.equal(Number((JSON.parse(rVal.stdout) as { resultDec: string }).resultDec), refUtf8Validate(bytes), `validate ${v}`);

      const rDec = runCli(["run-leaf", "--profile", "zerolang-func-v2", "--code-hex", decHex, "--stdin-hex", v]);
      assert.equal(rDec.status, 0);
      assert.equal(Number((JSON.parse(rDec.stdout) as { resultDec: string }).resultDec), refUtf8DecodeOne(bytes), `decode_one ${v}`);
    }

    // Exercise cli/opt_short_has placed in a project and called with flag 'a' (0x61).
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-pilot-place-"));
    const proj = join(tmp, "app");
    try {
      const created = runCli([
        "create",
        proj,
        "--range",
        "caller:4096:64",
        "--range",
        "opt_short_has:4160:64",
        "--leaf",
        "31 c0 c3",
      ]);
      assert.equal(created.status, 0, created.stdout + created.stderr);

      const placed = runCli([
        "catalog",
        "place",
        "--project",
        proj,
        "--bundle",
        join(ROOT, "catalog/cli/opt_short_has@0.0.0/x86_64"),
        "--range",
        "opt_short_has",
      ]);
      assert.equal(placed.status, 0, placed.stdout + placed.stderr);

      // mov edx, 0x61 ('a') ; call +0x36 (0x1040) ; ret
      const written = runCli([
        "write",
        "--project",
        proj,
        "--range",
        "caller",
        "--leaf-hex",
        "ba 61 00 00 00 e8 36 00 00 00 c3",
      ]);
      assert.equal(written.status, 0, written.stdout + written.stderr);

      const tested = runCli(["test", "--project", proj]);
      assert.equal(tested.status, 0, tested.stdout + tested.stderr);
      const testedRep = JSON.parse(tested.stdout) as { ok: boolean };
      assert.equal(testedRep.ok, true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  },
);

test(
  "Phase 0 pilot: all 6 cli/ and utf8/ bundles prove functionally under Z3",
  { skip: !HAS_Z3 },
  () => {
    for (const b of PILOT_BUNDLES) {
      const abs = join(ROOT, b.dir);
      const res = runCli([
        "--experimental=prove",
        "prove",
        "--dir",
        abs,
        "--solver",
        "z3",
        "--timeout-ms",
        "30000",
      ]);
      assert.equal(res.status, 0, `${b.id} prove: ${res.stdout} ${res.stderr}`);
      const rep = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: unknown[] };
      assert.equal(rep.ok, true, `${b.id} prove ok`);
      assert.equal(rep.verdict, "PROVED", `${b.id} verdict`);
      assert.ok(rep.vcs.length >= 2, `${b.id} non-trivial VCs`);
    }
  },
);
