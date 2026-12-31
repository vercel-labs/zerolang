import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { findTool, toolArgv } from "../src/mcp/tools.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P2_W5_WASM_BUNDLES = [
  { id: "wasm/opt_split_eq", dir: "catalog/wasm/opt_split_eq@0.0.0/wasm32", hex: "src/wasm32/opt_split_eq.hex", target: "wasm32-core", func: "opt_split_eq", bytes: 105, proved: true },
  { id: "wasm/json_skip_ws", dir: "catalog/wasm/json_skip_ws@0.0.0/wasm32", hex: "src/wasm32/json_skip_ws.hex", target: "wasm32-core", func: "json_skip_ws", bytes: 130, proved: false },
  { id: "wasm/hex_is_valid", dir: "catalog/wasm/hex_is_valid@0.0.0/wasm32", hex: "src/wasm32/hex_is_valid.hex", target: "wasm32-core", func: "hex_is_valid", bytes: 145, proved: false },
  { id: "wasm/ct_memeq", dir: "catalog/wasm/ct_memeq@0.0.0/wasm32", hex: "src/wasm32/ct_memeq.hex", target: "wasm32-core", func: "ct_memeq", bytes: 146, proved: true },
  { id: "wasm/is_leap_year", dir: "catalog/wasm/is_leap_year@0.0.0/wasm32", hex: "src/wasm32/is_leap_year.hex", target: "wasm32-core", func: "is_leap_year", bytes: 85, proved: true },
  { id: "wasm/json_skip_ws64", dir: "catalog/wasm/json_skip_ws64@0.0.0/wasm64", hex: "src/wasm64/json_skip_ws64.hex", target: "wasm64-core", func: "json_skip_ws64", bytes: 129, proved: false },
] as const;

test("Phase 2 W5: all 6 wasm32-core and wasm64-core stdlib bundles validate, verify, execute cases, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of P2_W5_WASM_BUNDLES) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    const verRep = JSON.parse(ver.stdout) as { ok: boolean; code: string; cases: { executed: number; failed: number } };
    assert.equal(verRep.ok, true);
    assert.equal(verRep.code, "verified");
    assert.ok(verRep.cases.executed >= 1, `${b.id} executed cases`);
    assert.equal(verRep.cases.failed, 0, `${b.id} failed cases`);

    const hexRel = join(b.dir, "code.hex");
    const fmt = runCli(["fmt", "--target", b.target, "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", b.target, "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const parsed = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.equal(parsed.bytes.length, b.bytes);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w5-wasm-tamper-"));
  try {
    const copyDir = join(tmp, "opt_split_eq@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/wasm/opt_split_eq@0.0.0/wasm32"), copyDir);
    const hexPath = join(copyDir, "src/wasm32/opt_split_eq.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 2 W5: Tier P2 wasm32-core stdlib bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w5-wasm-z3-"));
  try {
    for (const b of P2_W5_WASM_BUNDLES) {
      if (!b.proved) continue;
      const parsed = parseHexInput(readFileSync(join(ROOT, b.dir, "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      if (!parsed.ok) continue;
      const wasmPath = join(tmp, `${b.func}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const pr = runCli([
        "--experimental=prove",
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wasmPath,
        "--func",
        b.func,
        "--spec",
        join(b.dir, "spec.json"),
        "--hints",
        join(b.dir, "proof/wasm32/proof.json"),
        "--solver",
        "z3",
        "--no-cache",
      ]);
      assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
      const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
      assert.equal(rep.ok, true);
      assert.equal(rep.verdict, "PROVED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 2 W5: catalog search, catalog show, and MCP zero_catalog_search/show work across wasm32-core and wasm64-core", () => {
  const searchSpec = findTool("zero_catalog_search");
  const showSpec = findTool("zero_catalog_show");
  assert.notEqual(searchSpec, null);
  assert.notEqual(showSpec, null);

  // Search wasm32-core via MCP argv
  const s32 = runCli(toolArgv(searchSpec!, { q: "json_ws", target: "wasm32-core", limit: 3 }));
  assert.equal(s32.status, 0, s32.stdout + s32.stderr);
  const s32Rep = JSON.parse(s32.stdout) as { ok: boolean; matches: { id: string; target: string }[] };
  assert.equal(s32Rep.ok, true);
  assert.equal(s32Rep.matches[0]?.target, "wasm32-core");
  assert.equal(
    s32Rep.matches.some((m) => m.id === "wasm/json_skip_ws@0.0.0" && m.target === "wasm32-core"),
    true,
    `expected wasm/json_skip_ws@0.0.0 in wasm32-core matches: ${JSON.stringify(s32Rep.matches)}`,
  );

  // Search wasm64-core via MCP argv
  const s64 = runCli(toolArgv(searchSpec!, { q: "json_ws", target: "wasm64-core", limit: 3 }));
  assert.equal(s64.status, 0, s64.stdout + s64.stderr);
  const s64Rep = JSON.parse(s64.stdout) as { ok: boolean; matches: { id: string; target: string }[] };
  assert.equal(s64Rep.ok, true);
  assert.equal(s64Rep.matches[0]?.id, "wasm/json_skip_ws64@0.0.0");
  assert.equal(s64Rep.matches[0]?.target, "wasm64-core");

  // Show wasm64-core via MCP argv
  const show64 = runCli(toolArgv(showSpec!, { id: "wasm/json_skip_ws64", target: "wasm64-core" }));
  assert.equal(show64.status, 0, show64.stdout + show64.stderr);
  const show64Rep = JSON.parse(show64.stdout) as { ok: boolean; id: string; target: string; params: string[] };
  assert.equal(show64Rep.ok, true);
  assert.equal(show64Rep.id, "wasm/json_skip_ws64@0.0.0");
  assert.equal(show64Rep.target, "wasm64-core");
  assert.deepEqual(show64Rep.params, ["0:buf(i64)", "1:len(i64)"]);

  // Positive: limit=20 (CLI max) succeeds against live CLI; limit=21 is rejected by MCP schema.
  const lim20 = runCli(toolArgv(searchSpec!, { domain: "wasm", limit: 20 }));
  assert.equal(lim20.status, 0, lim20.stdout + lim20.stderr);
  assert.equal((JSON.parse(lim20.stdout) as { ok: boolean }).ok, true);
  assert.throws(() => toolArgv(searchSpec!, { domain: "wasm", limit: 21 }), /limit must be <= 20/);

  // Negative: umbrella WebAssembly aliases are rejected so catalog filters only pass concrete target IDs.
  for (const alias of ["wasm32", "wasm64", "wasm32-threads", "wasm64-threads"]) {
    assert.throws(() => toolArgv(searchSpec!, { q: "json_ws", target: alias }), /target must be one of/);
    assert.throws(() => toolArgv(showSpec!, { id: "wasm/json_skip_ws", target: alias }), /target must be one of/);
  }

  // Negative: unknown flag `out` rejected by MCP schema (strictly read-only)
  assert.throws(() => toolArgv(showSpec!, { id: "wasm/json_skip_ws", out: "/tmp/nope.hex" }), /unknown argument/);
});
