import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  evaluateCatalogSpecStrengthRatchet,
  scanCatalogSpecStrength,
  validateBaseRef,
} from "../../scripts/check-spec-strength.ts";
import { evaluateCase } from "../../src/experimental/prove/eval.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import {
  SPEC_STRENGTH_SCHEMA,
  buildSpecStrengthQueries,
  checkHintRetExprSoundness,
  classifySpecMemoryCoupling,
  evaluateSpecStrength,
  type SpecStrengthReport,
} from "../../src/experimental/prove/spec-strength.ts";
import { classifyRawSpecMemoryCoupling } from "../../src/verify/strong-spec-coverage.ts";
import { ROOT } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function mustParseSpec(obj: unknown) {
  const res = parseAndValidateSpec(JSON.stringify(obj), null);
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  return res.spec;
}

const F0_CONSTANT_SPEC = {
  schema: "zerolang-spec-v1",
  params: [],
  returns: [{ name: "ptr", sort: "u32" }],
  requires: [],
  ensures: [
    { op: "mem_unchanged_all" },
    { op: "eq", a: { op: "result", name: "ptr" }, b: { op: "lit", sort: "u32", v: 32768 } },
  ],
};

const MEMCPY_TAUTOLOGY_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "dst", kind: "ptr", elem: "u8", access: "write", span_param: "len" },
    { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [],
  requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1024 } }],
  ensures: [{ op: "eq", a: { op: "param", name: "len" }, b: { op: "param", name: "len" } }],
};

const MEMCPY_FULL_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "dst", kind: "ptr", elem: "u8", access: "write", span_param: "len" },
    { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [],
  requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1024 } }],
  ensures: [
    { op: "frame_outside", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "param", name: "len" } },
    {
      op: "forall_u64",
      var: "j",
      lo: { op: "lit", sort: "u64", v: 0 },
      hi: { op: "param", name: "len" },
      body: {
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "var", name: "j" } },
        b: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "var", name: "j" } },
      },
    },
  ],
};

const WRITE_BLIND_FMT_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "val", kind: "int", sort: "u64" },
    { name: "buf", kind: "ptr", elem: "u8", access: "write", fixed_span: 32 },
  ],
  returns: [{ name: "start_off", sort: "u64" }],
  requires: [],
  ensures: [
    { op: "uge", a: { op: "result", name: "start_off" }, b: { op: "lit", sort: "u64", v: 12 } },
    { op: "ule", a: { op: "result", name: "start_off" }, b: { op: "lit", sort: "u64", v: 31 } },
  ],
};

const READ_BLIND_MEMEQ_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "a", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
    { name: "b", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [{ name: "eq", sort: "u64" }],
  requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1024 } }],
  ensures: [
    { op: "mem_unchanged_all" },
    { op: "ule", a: { op: "result", name: "eq" }, b: { op: "lit", sort: "u64", v: 1 } },
  ],
};

const PARTIAL_FIND_LF_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
    { name: "len", kind: "int", sort: "u64" },
  ],
  returns: [{ name: "index", sort: "u64" }],
  requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1024 } }],
  ensures: [
    { op: "mem_unchanged_all" },
    { op: "ule", a: { op: "result", name: "index" }, b: { op: "param", name: "len" } },
    {
      op: "ite",
      cond: { op: "ult", a: { op: "result", name: "index" }, b: { op: "param", name: "len" } },
      then: {
        op: "eq",
        a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "result", name: "index" } },
        b: { op: "lit", sort: "u8", v: 10 },
      },
      else: { op: "eq", a: { op: "result", name: "index" }, b: { op: "param", name: "len" } },
    },
  ],
};

const RELATIONAL_TEDDY_SPEC = {
  schema: "zerolang-spec-v1",
  params: [
    { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 64 },
  ],
  returns: [
    { name: "mask", sort: "u64" },
    { name: "next_p", sort: "u64" },
  ],
  requires: [],
  ensures: [
    { op: "mem_unchanged_all" },
    { op: "eq", a: { op: "result", name: "next_p" }, b: { op: "add", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 64 } } },
    {
      op: "ite",
      cond: {
        op: "exists_u64",
        var: "j",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "lit", sort: "u64", v: 64 },
        body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 65 } },
      },
      then: { op: "ne", a: { op: "result", name: "mask" }, b: { op: "lit", sort: "u64", v: 0 } },
      else: { op: "eq", a: { op: "result", name: "mask" }, b: { op: "lit", sort: "u64", v: 0 } },
    },
  ],
};

test("S0 detects ret_exprs hint bypasses (1-byte ret exploit against has_nul spec)", () => {
  const hasNulSpec = mustParseSpec({
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "has_nul", sort: "u64" }],
    requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4096 } }],
    ensures: [
      { op: "mem_unchanged_all" },
      {
        op: "eq",
        a: { op: "result", name: "has_nul" },
        b: {
          op: "ite",
          cond: {
            op: "exists_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "param", name: "len" },
            body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
          },
          then: { op: "lit", sort: "u64", v: 1 },
          else: { op: "lit", sort: "u64", v: 0 },
        },
      },
    ],
  });

  const maliciousHintsJson = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    ret_exprs: {
      has_nul: {
        op: "ite",
        cond: {
          op: "exists_u64",
          var: "j",
          lo: { op: "lit", sort: "u64", v: 0 },
          hi: { op: "param", name: "len" },
          body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
        },
        then: { op: "lit", sort: "u64", v: 1 },
        else: { op: "lit", sort: "u64", v: 0 },
      },
    },
  });
  const parsedHints = parseProofHints(maliciousHintsJson, hasNulSpec);
  if (parsedHints.ok) {
    const errs = checkHintRetExprSoundness(parsedHints.hints);
    assert.ok(errs.length > 0, "malicious ret_exprs with exists/pre-load must be caught by S0");
    const rep = evaluateSpecStrength({ spec: hasNulSpec, hints: parsedHints.hints, solver: "none" });
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "spec-strength-hint-result-bypass");
    assert.equal(rep.classification, "hint-bypass");
  }
});

test("S1 + S3 static checks catch tautology, write-blind, and read-blind specs while accepting F0 and full memcpy", () => {
  // F0 constant spec accepted statically and emits determinacy query
  const f0Rep = evaluateSpecStrength({ spec: mustParseSpec(F0_CONSTANT_SPEC), solver: "none" });
  assert.equal(f0Rep.ok, true);
  assert.equal(f0Rep.schema, SPEC_STRENGTH_SCHEMA);
  assert.equal(f0Rep.queries.some((q) => q.name === "spec_determinacy"), true);

  // memcpy_neon_64 tautology `len == len` refused as spec-tautology
  const tautRep = evaluateSpecStrength({ spec: mustParseSpec(MEMCPY_TAUTOLOGY_SPEC), solver: "none" });
  assert.equal(tautRep.ok, false);
  assert.equal(tautRep.code, "spec-tautology");
  assert.equal(tautRep.classification, "vacuous");

  // Full memcpy passes static coupling and emits write-span determinacy query
  const fullMemcpy = mustParseSpec(MEMCPY_FULL_SPEC);
  const fullRep = evaluateSpecStrength({ spec: fullMemcpy, solver: "none" });
  assert.equal(fullRep.ok, true);
  assert.deepEqual(fullRep.coupling.unreferencedReadPtrs, []);
  assert.deepEqual(fullRep.coupling.unreferencedWritePtrs, []);
  const builtMemcpy = buildSpecStrengthQueries(fullMemcpy);
  assert.equal(builtMemcpy.ok, true);
  if (builtMemcpy.ok) {
    const det = builtMemcpy.queries.find((q) => q.name === "spec_determinacy");
    assert.ok(det !== undefined && det.smt2.includes("diff_addr_dst"));
  }

  // fmt_u64_dec write-blind refused
  const wbRep = evaluateSpecStrength({ spec: mustParseSpec(WRITE_BLIND_FMT_SPEC), solver: "none" });
  assert.equal(wbRep.ok, false);
  assert.equal(wbRep.code, "spec-write-blind");
  assert.deepEqual(wbRep.coupling.unreferencedWritePtrs, ["buf"]);

  // memeq read-blind refused
  const rbRep = evaluateSpecStrength({ spec: mustParseSpec(READ_BLIND_MEMEQ_SPEC), solver: "none" });
  assert.equal(rbRep.ok, false);
  assert.equal(rbRep.code, "spec-read-blind");
  assert.deepEqual(rbRep.coupling.unreferencedReadPtrs, ["a", "b"]);

  // Multi-output relational teddy emits per-output determinacy queries for BOTH `mask` and `next_p`
  const builtTeddy = buildSpecStrengthQueries(mustParseSpec(RELATIONAL_TEDDY_SPEC));
  assert.equal(builtTeddy.ok, true);
  if (builtTeddy.ok) {
    const names = builtTeddy.queries.map((q) => q.name);
    assert.equal(names.includes("spec_determinacy_ret_mask"), true);
    assert.equal(names.includes("spec_determinacy_ret_next_p"), true);
  }
});

test("zero spec-strength CLI runs cleanly on top-level command without --experimental=prove", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-spec-strength-cli-"));
  try {
    const f0Path = join(tmp, "f0.spec.json");
    const badPath = join(tmp, "taut.spec.json");
    writeFileSync(f0Path, JSON.stringify(F0_CONSTANT_SPEC), "utf8");
    writeFileSync(badPath, JSON.stringify(MEMCPY_TAUTOLOGY_SPEC), "utf8");

    const okRes = spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), "spec-strength", "--spec", f0Path, "--solver", "none"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(okRes.status, 0, `expected exit 0: ${okRes.stdout}${okRes.stderr}`);
    const okJson = JSON.parse(okRes.stdout) as SpecStrengthReport;
    assert.equal(okJson.ok, true);
    assert.equal(okJson.schema, SPEC_STRENGTH_SCHEMA);

    const badRes = spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), "spec-strength", "--spec", badPath, "--solver", "none"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(badRes.status, 1, `expected exit 1 on tautology: ${badRes.stdout}${badRes.stderr}`);
    const badJson = JSON.parse(badRes.stdout) as SpecStrengthReport;
    assert.equal(badJson.ok, false);
    assert.equal(badJson.code, "spec-tautology");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("dynamic catalog spec-strength ratchet rejects newly added safety-only specs and accepts burn-downs", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-spec-ratchet-"));
  try {
    const baseCat = join(tmp, "base");
    const headCat = join(tmp, "head");
    const writeBundle = (root: string, name: string, specObj: unknown) => {
      const bdir = join(root, "demo", `${name}@0.0.0`);
      mkdirSync(bdir, { recursive: true });
      writeFileSync(bdir + "/contract.json", JSON.stringify({ id: `demo/${name}`, version: "0.0.0", target: "linux-x86_64" }), "utf8");
      writeFileSync(bdir + "/spec.json", JSON.stringify(specObj), "utf8");
    };

    writeBundle(baseCat, "legacy_weak", READ_BLIND_MEMEQ_SPEC);
    writeBundle(baseCat, "strong_one", F0_CONSTANT_SPEC);
    writeBundle(headCat, "legacy_weak", READ_BLIND_MEMEQ_SPEC);
    writeBundle(headCat, "strong_one", F0_CONSTANT_SPEC);

    // Same set: passes
    const same = evaluateCatalogSpecStrengthRatchet(scanCatalogSpecStrength(headCat), scanCatalogSpecStrength(baseCat));
    assert.equal(same.ok, true);
    assert.equal(same.newSafetyOnlyIds.length, 0);

    // Adding a new safety-only obligation: MUST FAIL
    writeBundle(headCat, "new_weak", WRITE_BLIND_FMT_SPEC);
    const regressed = evaluateCatalogSpecStrengthRatchet(scanCatalogSpecStrength(headCat), scanCatalogSpecStrength(baseCat));
    assert.equal(regressed.ok, false);
    assert.deepEqual(regressed.newSafetyOnlyIds, ["demo/new_weak@0.0.0:linux-x86_64"]);

    // Strengthening legacy_weak and removing new_weak: passes with burnedDown == 1
    rmSync(join(headCat, "demo", "new_weak@0.0.0"), { recursive: true, force: true });
    writeBundle(headCat, "legacy_weak", MEMCPY_FULL_SPEC);
    const improved = evaluateCatalogSpecStrengthRatchet(scanCatalogSpecStrength(headCat), scanCatalogSpecStrength(baseCat));
    assert.equal(improved.ok, true);
    assert.deepEqual(improved.burnedDownSafetyOnlyIds, ["demo/legacy_weak@0.0.0:linux-x86_64"]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("S0 catches let-aliased pre-memory bypass in ret_exprs and standalone spec.json + contract.json bundles", () => {
  const aliasedSpecObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
    ],
    returns: [{ name: "out", sort: "u8" }],
    lets: {
      hidden_b0: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
      alias_b0: { op: "let", name: "hidden_b0" },
    },
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "out" }, b: { op: "let", name: "alias_b0" } },
    ],
  };
  const aliasedSpec = mustParseSpec(aliasedSpecObj);
  const maliciousHintsJson = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    ret_exprs: { out: { op: "let", name: "alias_b0" } },
  });
  const parsedHints = parseProofHints(maliciousHintsJson, aliasedSpec);
  assert.equal(parsedHints.ok, false);
  if (!parsedHints.ok) {
    assert.equal(parsedHints.code, "hints-ret-expr-disallowed-op");
  }
  // Defense-in-depth: S0 also rejects synthetic ProofHints with a spec.lets pre-memory alias.
  const syntheticAliasedHints = {
    schema: "zerolang-proof-hints-v1" as const,
    target: "linux-x86_64" as const,
    regBindings: [],
    retBindings: [],
    retExprs: [{ result: "out", expr: { op: "let" as const, name: "alias_b0" } }],
    invariants: [],
    autoFrame: true,
  };
  const errs = checkHintRetExprSoundness(syntheticAliasedHints, aliasedSpec);
  assert.ok(errs.length > 0, "expected S0 to reject pre-memory read hidden behind spec.lets alias");
  assert.ok(errs.some((e) => e.includes("alias_b0") && e.includes("hidden_b0")));

  // Calling without spec also fails closed on unresolved let reference
  const noSpecErrs = checkHintRetExprSoundness(syntheticAliasedHints);
  assert.ok(noSpecErrs.length > 0);

  // Raw classifier also handles object-keyed `lets` (so aliasedSpec is NOT misclassified as safety-only!)
  const rawCoupling = classifyRawSpecMemoryCoupling(JSON.stringify(aliasedSpecObj), null);
  assert.equal(rawCoupling.safetyOnly, false);
  assert.equal(rawCoupling.readBlind, false);

  // Standalone spec.json alongside a contract.json still runs hint-bypass checks in scanCatalogSpecStrength
  const tmp = mkdtempSync(join(tmpdir(), "zl-spec-standalone-hints-"));
  try {
    const bdir = join(tmp, "demo", "aliased@0.0.0");
    mkdirSync(bdir, { recursive: true });
    writeFileSync(
      join(bdir, "contract.json"),
      JSON.stringify({ id: "demo/aliased", version: "0.0.0", target: "linux-x86_64" }),
      "utf8",
    );
    writeFileSync(join(bdir, "spec.json"), JSON.stringify(aliasedSpecObj), "utf8");
    writeFileSync(join(bdir, "proof.json"), maliciousHintsJson, "utf8");
    const scan = scanCatalogSpecStrength(tmp);
    assert.ok(scan.hintBypassErrors.length > 0, "standalone spec.json + contract.json must not skip hint-bypass check");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("spec-strength shares deep repeated let chains in O(|lets|) and fails closed on work budget overflow", () => {
  // 32-deep doubling chain (2^32 naive expansion): shared SMT constants keep lowering linear & fast.
  const lets: Record<string, unknown> = {
    l0: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } },
  };
  for (let i = 1; i <= 31; i++) {
    const prev = `l${String(i - 1)}`;
    lets[`l${String(i)}`] = { op: "add", a: { op: "let", name: prev }, b: { op: "let", name: prev } };
  }
  const deepLetSpec = mustParseSpec({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    lets,
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "let", name: "l31" } },
    ],
  });
  const t0 = Date.now();
  const rep = evaluateSpecStrength({ spec: deepLetSpec, solver: "none" });
  const elapsedMs = Date.now() - t0;
  assert.equal(rep.ok, true, rep.message);
  assert.ok(elapsedMs < 2000, `expected linear shared lowering, took ${String(elapsedMs)}ms`);
  assert.ok(rep.queries.some((q) => q.kind === "post_satisfiable"));

  // Tight budget fails closed with spec-strength-budget-exceeded (even under --solver none path)
  const over = buildSpecStrengthQueries(deepLetSpec, { maxSteps: 10 });
  assert.equal(over.ok, false);
  if (!over.ok) {
    assert.equal(over.code, "spec-strength-budget-exceeded");
  }

  // Deep doubling let DAG seeded by a pre-memory load reached from ret_exprs:
  // must stay linear in DAG size with bounded diagnostic count and fail closed on tight step budget.
  const dagLets: Record<string, unknown> = {
    d0: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
  };
  for (let i = 1; i <= 31; i++) {
    const prev = `d${String(i - 1)}`;
    dagLets[`d${String(i)}`] = { op: "add", a: { op: "let", name: prev }, b: { op: "let", name: prev } };
  }
  const dagSpec = mustParseSpec({
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 }],
    returns: [{ name: "r", sort: "u64" }],
    lets: dagLets,
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "let", name: "d31" } },
    ],
  });
  const dagHintsParsed = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      ret_exprs: { r: { op: "let", name: "d31" } },
    }),
    dagSpec,
  );
  assert.equal(dagHintsParsed.ok, false);
  if (!dagHintsParsed.ok) {
    assert.equal(dagHintsParsed.code, "hints-ret-expr-disallowed-op");
  }
  const syntheticDagHints = {
    schema: "zerolang-proof-hints-v1" as const,
    target: "linux-x86_64" as const,
    regBindings: [],
    retBindings: [],
    retExprs: [{ result: "r", expr: { op: "let" as const, name: "d31" } }],
    invariants: [],
    autoFrame: true,
  };
  {
    const tDag = Date.now();
    const dagErrs = checkHintRetExprSoundness(syntheticDagHints, dagSpec);
    const dagMs = Date.now() - tDag;
    assert.ok(dagMs < 1000, `expected linear S0 DAG check, took ${String(dagMs)}ms`);
    assert.equal(dagErrs.length, 1, `expected bounded single diagnostic per ret_expr, got ${String(dagErrs.length)}`);
    assert.ok(dagErrs[0]!.includes("reads entry ('pre') memory"));

    const dagRep = evaluateSpecStrength({ spec: dagSpec, hints: syntheticDagHints, solver: "none" });
    assert.equal(dagRep.ok, false);
    assert.equal(dagRep.code, "spec-strength-hint-result-bypass");
    assert.equal(dagRep.hintBypassErrors.length, 1);

    // Tight walker step budget fails closed cleanly
    const budgetErrs = checkHintRetExprSoundness(syntheticDagHints, dagSpec, 5);
    assert.equal(budgetErrs.length, 1);
    assert.ok(budgetErrs[0]!.includes("step budget"));
  }
});

test("S0 rejects post-state memory reads in ret_exprs (direct and hint-let-aliased) on read-only specs", () => {
  const readOnlySpecObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
    ],
    returns: [{ name: "out", sort: "u8" }],
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "out" }, b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } } },
    ],
  };
  const readOnlySpec = mustParseSpec(readOnlySpecObj);

  const directPostHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      ret_exprs: {
        out: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
      },
    }),
    readOnlySpec,
  );
  assert.equal(directPostHints.ok, true);
  if (directPostHints.ok) {
    const errs = checkHintRetExprSoundness(directPostHints.hints, readOnlySpec);
    assert.ok(errs.length > 0, "direct post-memory load in ret_exprs must be rejected by S0");
    const rep = evaluateSpecStrength({ spec: readOnlySpec, hints: directPostHints.hints, solver: "none" });
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "spec-strength-hint-result-bypass");
    assert.equal(rep.classification, "hint-bypass");
  }

  const aliasedPostHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      lets: {
        post_b0: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
      },
      ret_exprs: {
        out: { op: "let", name: "post_b0" },
      },
    }),
    readOnlySpec,
  );
  assert.equal(aliasedPostHints.ok, true);
  if (aliasedPostHints.ok) {
    const errs = checkHintRetExprSoundness(aliasedPostHints.hints, readOnlySpec);
    assert.ok(errs.length > 0, "hint-let-aliased post-memory load in ret_exprs must be rejected by S0");
    const rep = evaluateSpecStrength({ spec: readOnlySpec, hints: aliasedPostHints.hints, solver: "none" });
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "spec-strength-hint-result-bypass");
    assert.equal(rep.classification, "hint-bypass");
  }

  // Positive control: pure register expression in ret_exprs remains allowed by S0
  const regHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      ret_exprs: {
        out: { op: "reg", name: "al", sort: "u8" },
      },
    }),
    readOnlySpec,
  );
  assert.equal(regHints.ok, true);
  if (regHints.ok) {
    const errs = checkHintRetExprSoundness(regHints.hints, readOnlySpec);
    assert.deepEqual(errs, []);
  }
});

test("S1 syntactic tautology complement search runs in linear time and enforces work budget under --solver none", () => {
  // Build a wide OR of 1,500 negated comparisons plus a single complement at the end.
  // A quadratic complement search would serialize > 2.25M subtrees before SMT lowering.
  const args: unknown[] = [];
  for (let i = 0; i < 1500; i++) {
    args.push({
      op: "not",
      x: {
        op: "eq",
        a: { op: "add", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: i } },
        b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: i + 1 } },
      },
    });
  }
  const wideNonTautSpec = mustParseSpec({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "or", args }],
  });

  const t0 = Date.now();
  const wideRep = evaluateSpecStrength({ spec: wideNonTautSpec, solver: "none" });
  const elapsedMs = Date.now() - t0;
  assert.equal(wideRep.ok, true, wideRep.message);
  assert.ok(elapsedMs < 1500, `expected linear-time complement check, took ${String(elapsedMs)}ms`);

  // Positive tautology detection: complement pair `[!P, P]` in wide OR must still be caught as spec-tautology.
  const wideTautSpec = mustParseSpec({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "or",
        args: [
          ...args,
          {
            op: "eq",
            a: { op: "add", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 7 } },
            b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 8 } },
          },
        ],
      },
    ],
  });
  const tautRep = evaluateSpecStrength({ spec: wideTautSpec, solver: "none" });
  assert.equal(tautRep.ok, false);
  assert.equal(tautRep.code, "spec-tautology");

  // Tight syntactic budget must fail closed BEFORE tautology/SMT phases even with --solver none.
  const budgeted = evaluateSpecStrength({
    spec: wideTautSpec,
    solver: "none",
    budgetLimits: { maxSteps: 200 },
  });
  assert.equal(budgeted.ok, false);
  assert.equal(budgeted.code, "spec-strength-budget-exceeded");
  assert.equal(budgeted.classification, "inconclusive");
});

test("shift-count masking parity across spec-eval, prover SMT, and spec-strength SMT (u8, u32, u64)", () => {
  const cases: readonly {
    readonly sort: "u8" | "u32" | "u64";
    readonly width: number;
    readonly maskHex: string;
    readonly sampleVal: number;
  }[] = [
    { sort: "u8", width: 8, maskHex: "#x07", sampleVal: 0xa5 },
    { sort: "u32", width: 32, maskHex: "#x0000001f", sampleVal: 0xdeadbeef },
    { sort: "u64", width: 64, maskHex: "#x000000000000003f", sampleVal: 0x12345678 },
  ];
  const ops: readonly { readonly op: "shl" | "lshr" | "ashr"; readonly smtOp: string }[] = [
    { op: "shl", smtOp: "bvshl" },
    { op: "lshr", smtOp: "bvlshr" },
    { op: "ashr", smtOp: "bvashr" },
  ];

  for (const tc of cases) {
    for (const opInfo of ops) {
      // `op(r, width) == r`: tautology under masked shift semantics (`width & (width - 1) == 0`),
      // whereas unmasked SMT-LIB2 `bvshl`/`bvlshr`/`bvashr` collapses to 0 or sign-fill.
      const spec = mustParseSpec({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: tc.sort }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: {
              op: opInfo.op,
              a: { op: "result", name: "r" },
              b: { op: "lit", sort: tc.sort, v: tc.width },
            },
            b: { op: "result", name: "r" },
          },
        ],
      });

      // 1. spec-eval: masked shift means arbitrary non-zero `r` satisfies `op(r, width) == r`.
      const evalRes = evaluateCase(spec, {
        name: `${tc.sort}_${opInfo.op}_tautology`,
        scalars: [],
        buffers: [],
        outputs: [{ name: "r", sort: tc.sort, value: { lo: tc.sampleVal >>> 0, hi: 0, bit64: 0 }, boolValue: false }],
      });
      assert.equal(evalRes.ok, true, `spec-eval should satisfy masked ${tc.sort} ${opInfo.op}: ${evalRes.message}`);

      // 2. Prover SMT lowering (x86-64): emits `(bvand <rhs> <maskHex>)`.
      const proveRes = emitX64ProofVcs([0xc3], spec, null);
      assert.equal(proveRes.ok, true, proveRes.ok ? "" : proveRes.message);
      if (proveRes.ok) {
        const postVc = proveRes.vcs.find((v) => v.name !== "vc_non_vacuity");
        assert.ok(postVc !== undefined, "expected prover postcondition VC");
        assert.ok(
          postVc.smt2.includes(`(${opInfo.smtOp} `) && postVc.smt2.includes(` ${tc.maskHex})`),
          `expected prover SMT to mask ${tc.sort} ${opInfo.op} by ${tc.maskHex}`,
        );
      }

      // 3. spec-strength SMT lowering: must mask identically with `(bvand <rhs> <maskHex>)`.
      const strengthQueries = buildSpecStrengthQueries(spec);
      assert.equal(strengthQueries.ok, true, strengthQueries.ok ? "" : strengthQueries.message);
      if (strengthQueries.ok) {
        const tautQ = strengthQueries.queries.find((q) => q.kind === "tautology");
        assert.ok(tautQ !== undefined, "expected tautology query");
        assert.ok(
          tautQ.smt2.includes(`(${opInfo.smtOp} `) && tautQ.smt2.includes(`(bvand `) && tautQ.smt2.includes(` ${tc.maskHex})`),
          `expected spec-strength SMT to mask ${tc.sort} ${opInfo.op} by ${tc.maskHex}, got:\n${tautQ.smt2}`,
        );
      }
    }
  }
});

test("zero spec-strength --require-trusted-solver refuses unpinned PATH solver", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-spec-trusted-cli-"));
  try {
    const specPath = join(tmp, "f0.spec.json");
    writeFileSync(specPath, JSON.stringify(F0_CONSTANT_SPEC), "utf8");
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: tmp };
    delete env["ZEROLANG_SOLVER_CONFIG"];
    const res = spawnSync(
      process.execPath,
      [join(ROOT, "src/cli.ts"), "spec-strength", "--spec", specPath, "--solver", "z3", "--require-trusted-solver"],
      { cwd: ROOT, env, encoding: "utf8" },
    );
    assert.equal(res.status, 1, `expected exit 1: ${res.stdout}${res.stderr}`);
    const out = JSON.parse(res.stdout) as { ok: boolean; code: string };
    assert.equal(out.ok, false);
    assert.equal(out.code, "prove-untrusted-solver");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("validateBaseRef rejects option-injection refs and accepts valid refs", () => {
  assert.equal(validateBaseRef("--orphan").ok, false);
  assert.equal(validateBaseRef("-f").ok, false);
  assert.equal(validateBaseRef("a..b").ok, false);
  assert.equal(validateBaseRef("main;id").ok, false);
  assert.equal(validateBaseRef("origin/main").ok, true);
  assert.equal(validateBaseRef("f1e28cf52963e5a2b9dcbcdb4663bfc10e683c18").ok, true);
});

test(
  "S1+S2 live Z3 determinacy accepts F0 and full memcpy, rejects unsatisfiable postcondition, partial neon_find_lf, and unreviewed slim_teddy_4b",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    const f0 = evaluateSpecStrength({ spec: mustParseSpec(F0_CONSTANT_SPEC), solver: "z3" });
    assert.equal(f0.ok, true, f0.message);
    assert.equal(f0.classification, "deterministic-functional");

    const memcpyOk = evaluateSpecStrength({ spec: mustParseSpec(MEMCPY_FULL_SPEC), solver: "z3" });
    assert.equal(memcpyOk.ok, true, memcpyOk.message);
    assert.equal(memcpyOk.classification, "deterministic-functional");

    // Unsatisfiable postcondition (`r == 0 && r == 1`) must NOT pass as deterministic-functional!
    const unsatPost = evaluateSpecStrength({
      spec: mustParseSpec({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 1 } },
        ],
      }),
      solver: "z3",
    });
    assert.equal(unsatPost.ok, false);
    assert.equal(unsatPost.code, "spec-unsatisfiable-postcondition");
    assert.equal(unsatPost.classification, "vacuous");

    const findLf = evaluateSpecStrength({ spec: mustParseSpec(PARTIAL_FIND_LF_SPEC), solver: "z3" });
    assert.equal(findLf.ok, false);
    assert.equal(findLf.code, "spec-nondeterministic");

    const teddyDenied = evaluateSpecStrength({ spec: mustParseSpec(RELATIONAL_TEDDY_SPEC), solver: "z3" });
    assert.equal(teddyDenied.ok, false);
    assert.equal(teddyDenied.code, "spec-nondeterministic");

    const teddyAllowed = evaluateSpecStrength({ spec: mustParseSpec(RELATIONAL_TEDDY_SPEC), solver: "z3", allowRelational: true });
    assert.equal(teddyAllowed.ok, true, teddyAllowed.message);
    assert.equal(teddyAllowed.classification, "reviewed-relational");

    // Semantic tautology: requires len <= 10, ensures len <= 20
    const semTaut = evaluateSpecStrength({
      spec: mustParseSpec({
        schema: "zerolang-spec-v1",
        params: [{ name: "len", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 10 } }],
        ensures: [{ op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 20 } }],
      }),
      solver: "z3",
    });
    assert.equal(semTaut.ok, false);
    assert.equal(semTaut.code, "spec-tautology");

    // Masked-shift tautology: `shl(r, 64) == r` must be rejected as spec-tautology (never deterministic-functional)
    const shiftTaut = evaluateSpecStrength({
      spec: mustParseSpec({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "shl", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 64 } },
            b: { op: "result", name: "r" },
          },
        ],
      }),
      solver: "z3",
    });
    assert.equal(shiftTaut.ok, false);
    assert.equal(shiftTaut.code, "spec-tautology");
    assert.equal(shiftTaut.classification, "vacuous");
  },
);

test("S3 classifies a return-code-only Wasm writer with integer address params as safety-only (write-blind)", () => {
  const wasmWriteContract = {
    schema: "zerolang-wasm-contract-v1",
    id: "img-wasm/pixel_convert",
    version: "0.0.0",
    target: "wasm32-browser",
    isa_profile: "zerolang-wasm32-browser-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 64,
    export: "pixel_convert",
    memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
    abi: {
      params: [
        { index: 0, name: "dst", type: "i32" },
        { index: 1, name: "src", type: "i32" },
        { index: 2, name: "count", type: "i32" },
      ],
      results: [{ index: 0, name: "rc", type: "i32" }],
    },
    termination: { kind: "bounded_loop", max_iterations: 4096 },
  };
  const returnCodeOnlyWasmSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "dst", kind: "int", sort: "u32" },
      { name: "src", kind: "int", sort: "u32" },
      { name: "count", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "rc", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } }],
  };

  // Raw JSON classifier used by scripts/check-spec-strength.ts and strong-spec-coverage.ts
  const parsedContract = parseAndValidateSpec(JSON.stringify(returnCodeOnlyWasmSpec), null);
  assert.equal(parsedContract.ok, true);
  const rawContractObj = {
    kind: "obj" as const,
    keys: ["schema", "memory", "abi"],
    values: [
      { kind: "str" as const, value: "zerolang-wasm-contract-v1" },
      {
        kind: "obj" as const,
        keys: ["side_effect_class"],
        values: [{ kind: "str" as const, value: "mem_write" }],
      },
      { kind: "obj" as const, keys: [], values: [] },
    ],
  };
  const raw = classifyRawSpecMemoryCoupling(JSON.stringify(returnCodeOnlyWasmSpec), rawContractObj);
  assert.equal(raw.writeBlind, true, "return-code-only Wasm writer must be write-blind");
  assert.equal(raw.safetyOnly, true, "return-code-only Wasm writer must be classified safety-only");

  // Parsed RoutineSpec classifier + evaluateSpecStrength
  const parsed = mustParseSpec(returnCodeOnlyWasmSpec);
  const coupling = classifySpecMemoryCoupling(parsed, null, wasmWriteContract.memory.side_effect_class);
  assert.equal(coupling.safetyOnly, true);
  assert.ok(coupling.unreferencedWritePtrs.includes("dst"), "integer address param must be flagged");

  const strength = evaluateSpecStrength({
    spec: parsed,
    solver: "none",
    contractSideEffectClass: wasmWriteContract.memory.side_effect_class,
  });
  assert.equal(strength.ok, false);
  assert.equal(strength.code, "spec-write-blind");
  assert.equal(strength.classification, "safety-only");

  // Positive control: Wasm writer whose spec constrains post-memory at dst is memory-coupled.
  const coupledWasmSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "dst", kind: "ptr", elem: "u8", access: "write", span_param: "count" },
      { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "count" },
      { name: "count", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "rc", sort: "u32" }],
    requires: [],
    ensures: [
      { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
      {
        op: "forall_u64",
        var: "j",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "zext", target: "u64", x: { op: "param", name: "count" } },
        body: {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "var", name: "j" } },
          b: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "var", name: "j" } },
        },
      },
    ],
  };
  const rawOk = classifyRawSpecMemoryCoupling(JSON.stringify(coupledWasmSpec), rawContractObj);
  assert.equal(rawOk.writeBlind, false);
  assert.equal(rawOk.safetyOnly, false);

  const strengthOk = evaluateSpecStrength({
    spec: mustParseSpec(coupledWasmSpec),
    solver: "none",
    contractSideEffectClass: wasmWriteContract.memory.side_effect_class,
  });
  assert.equal(strengthOk.ok, true);
  assert.equal(strengthOk.classification, "memory-coupled");

  // End-to-end CLI check: `zero spec-strength --spec ... --contract ... --solver none`
  const cliDir = mkdtempSync(join(tmpdir(), "zerolang-wasm-writer-cli-"));
  try {
    const specFile = join(cliDir, "spec.json");
    const contractFile = join(cliDir, "contract.json");
    writeFileSync(specFile, JSON.stringify(returnCodeOnlyWasmSpec, null, 2), "utf8");
    writeFileSync(contractFile, JSON.stringify(wasmWriteContract, null, 2), "utf8");
    const cliRun = spawnSync(
      process.execPath,
      [join(ROOT, "src/cli.ts"), "spec-strength", "--spec", specFile, "--contract", contractFile, "--solver", "none", "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.notEqual(cliRun.status, 0, "CLI spec-strength must refuse return-code-only Wasm writer");
    const parsedCli = JSON.parse(cliRun.stdout) as SpecStrengthReport;
    assert.equal(parsedCli.ok, false);
    assert.equal(parsedCli.code, "spec-write-blind");
    assert.equal(parsedCli.classification, "safety-only");

    // Negative control: malformed Wasm contract containing only schema MUST fail closed on both spec-strength and spec-check.
    const badContractFile = join(cliDir, "bad-wasm-contract.json");
    writeFileSync(badContractFile, JSON.stringify({ schema: "zerolang-wasm-contract-v1" }), "utf8");
    for (const cmd of ["spec-strength", "spec-check"] as const) {
      const args =
        cmd === "spec-strength"
          ? [join(ROOT, "src/cli.ts"), cmd, "--spec", specFile, "--contract", badContractFile, "--solver", "none", "--json"]
          : [join(ROOT, "src/cli.ts"), cmd, "--spec", specFile, "--contract", badContractFile, "--json"];
      const badRun = spawnSync(process.execPath, args, { cwd: ROOT, encoding: "utf8" });
      assert.notEqual(badRun.status, 0, `${cmd} must refuse malformed zerolang-wasm-contract-v1`);
      const badParsed = JSON.parse(badRun.stdout) as { ok: boolean; code: string };
      assert.equal(badParsed.ok, false);
      assert.equal(badParsed.code, "contract-invalid");
    }

    // Threaded Wasm target check: --target wasm32-threads accepts matching wasm32-browser-threads contract and rejects non-threaded wasm32-browser.
    const threadedContractFile = join(cliDir, "threaded-wasm-contract.json");
    writeFileSync(
      threadedContractFile,
      JSON.stringify({
        ...wasmWriteContract,
        target: "wasm32-browser-threads",
        isa_profile: "zerolang-wasm32-browser-threads-v1",
        worker_only: true,
        memory: { shared: true, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
      }),
      "utf8",
    );
    const threadedOk = spawnSync(
      process.execPath,
      [join(ROOT, "src/cli.ts"), "spec-check", "--target", "wasm32-threads", "--spec", specFile, "--contract", threadedContractFile, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(threadedOk.status, 0, `spec-check --target wasm32-threads should accept matching threaded contract: ${threadedOk.stdout}`);
    const threadedMismatch = spawnSync(
      process.execPath,
      [join(ROOT, "src/cli.ts"), "spec-check", "--target", "wasm32-threads", "--spec", specFile, "--contract", contractFile, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.notEqual(threadedMismatch.status, 0, "spec-check --target wasm32-threads must reject non-threaded wasm32-browser contract");
    assert.equal((JSON.parse(threadedMismatch.stdout) as { code: string }).code, "spec-target-mismatch");

    // Reject test: post-memory reference through a read-only pointer must NOT bypass the contract-write fallback
    // when destination is still integer-typed (no declared writable pointer), and determinacy must cover linear memory.
    const readonlyPostBypassSpec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "dst", kind: "int", sort: "u32" },
        { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "count" },
        { name: "count", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [{ op: "ugt", a: { op: "param", name: "count" }, b: { op: "lit", sort: "u32", v: 0 } }],
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
        {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
          b: { op: "load_u8", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
        },
      ],
    };

    const rawBypass = classifyRawSpecMemoryCoupling(JSON.stringify(readonlyPostBypassSpec), rawContractObj);
    assert.equal(rawBypass.writeBlind, true, "post load on read-only ptr must not satisfy mem_write coupling");
    assert.equal(rawBypass.safetyOnly, true, "writer without declared writable ptr must be safety-only");

    const parsedBypass = mustParseSpec(readonlyPostBypassSpec);
    const bypassCoupling = classifySpecMemoryCoupling(parsedBypass, null, "mem_write");
    assert.equal(bypassCoupling.safetyOnly, true);
    assert.ok(bypassCoupling.unreferencedWritePtrs.includes("dst"), "integer dst param must be flagged as unreferenced");

    const bypassQueries = buildSpecStrengthQueries(parsedBypass, undefined, "mem_write");
    assert.equal(bypassQueries.ok, true);
    if (bypassQueries.ok) {
      assert.ok(
        bypassQueries.queries.some((q) => q.name === "spec_determinacy_mem_linear_memory"),
        "determinacy must emit linear-memory output query when contract writes memory with no declared write pointer",
      );
      const detQ = bypassQueries.queries.find((q) => q.name === "spec_determinacy");
      assert.ok(detQ !== undefined && detQ.smt2.includes("diff_addr_linear_memory"));
    }

    const bypassStrength = evaluateSpecStrength({
      spec: parsedBypass,
      solver: HAS_Z3 ? "z3" : "none",
      contractSideEffectClass: "mem_write",
    });
    assert.equal(bypassStrength.ok, false);
    assert.equal(bypassStrength.code, "spec-write-blind");
    assert.equal(bypassStrength.classification, "safety-only");
    if (HAS_Z3) {
      const memDet = bypassStrength.queries.find((q) => q.name === "spec_determinacy_mem_linear_memory");
      assert.ok(memDet !== undefined, "live Z3 run must execute spec_determinacy_mem_linear_memory");
      assert.equal(memDet.status, "sat", "unconstrained linear memory output must be nondeterministic (sat)");
      assert.equal(memDet.ok, false);
    }

    const bypassSpecFile = join(cliDir, "readonly-post-bypass-spec.json");
    writeFileSync(bypassSpecFile, JSON.stringify(readonlyPostBypassSpec, null, 2), "utf8");
    const bypassCli = spawnSync(
      process.execPath,
      [join(ROOT, "src/cli.ts"), "spec-strength", "--spec", bypassSpecFile, "--contract", contractFile, "--solver", "none", "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.notEqual(bypassCli.status, 0, "CLI spec-strength must refuse read-only-ptr post-memory bypass");
    const bypassCliParsed = JSON.parse(bypassCli.stdout) as SpecStrengthReport;
    assert.equal(bypassCliParsed.ok, false);
    assert.equal(bypassCliParsed.code, "spec-write-blind");
    assert.equal(bypassCliParsed.classification, "safety-only");

    // Omitted ABI result control: a Wasm spec declaring fewer returns than contract abi.results
    // must be rejected on both CLI (spec-check & spec-strength) and direct evaluateSpecStrength,
    // never classified as deterministic-functional.
    const pureWasmContract = {
      ...wasmWriteContract,
      memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
      abi: {
        params: [{ index: 0, name: "x", type: "i32" }],
        results: [
          { index: 0, name: "r0", type: "i32" },
          { index: 1, name: "r1", type: "i32" },
        ],
      },
    };
    const omittedResultSpec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r0", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r0" }, b: { op: "param", name: "x" } }],
    };
    const pureContractFile = join(cliDir, "pure-two-result-contract.json");
    const omittedSpecFile = join(cliDir, "omitted-result-spec.json");
    writeFileSync(pureContractFile, JSON.stringify(pureWasmContract, null, 2), "utf8");
    writeFileSync(omittedSpecFile, JSON.stringify(omittedResultSpec, null, 2), "utf8");

    for (const cmd of ["spec-strength", "spec-check"] as const) {
      const args =
        cmd === "spec-strength"
          ? [join(ROOT, "src/cli.ts"), cmd, "--spec", omittedSpecFile, "--contract", pureContractFile, "--solver", "none", "--json"]
          : [join(ROOT, "src/cli.ts"), cmd, "--spec", omittedSpecFile, "--contract", pureContractFile, "--json"];
      const res = spawnSync(process.execPath, args, { cwd: ROOT, encoding: "utf8" });
      assert.notEqual(res.status, 0, `${cmd} must refuse Wasm spec omitting a contract abi.results entry`);
      const parsedOut = JSON.parse(res.stdout) as { ok: boolean; code: string };
      assert.equal(parsedOut.ok, false);
      assert.equal(parsedOut.code, "spec-contract-return-mismatch");
    }

    const parsedOmitted = mustParseSpec(omittedResultSpec);
    const directOmitted = evaluateSpecStrength({
      spec: parsedOmitted,
      solver: "none",
      contractSideEffectClass: "pure",
      contractResultCount: 2,
    });
    assert.equal(directOmitted.ok, false);
    assert.equal(directOmitted.code, "spec-contract-return-mismatch");
    assert.equal(directOmitted.classification, "nondeterministic");

    // Positive control: covering both ABI results passes spec-check cleanly.
    const fullResultSpecFile = join(cliDir, "full-result-spec.json");
    writeFileSync(
      fullResultSpecFile,
      JSON.stringify(
        {
          ...omittedResultSpec,
          returns: [
            { name: "r0", sort: "u32" },
            { name: "r1", sort: "u32" },
          ],
          ensures: [
            { op: "eq", a: { op: "result", name: "r0" }, b: { op: "param", name: "x" } },
            { op: "eq", a: { op: "result", name: "r1" }, b: { op: "param", name: "x" } },
          ],
        },
        null,
        2,
      ),
      "utf8",
    );
    const fullCheck = spawnSync(
      process.execPath,
      [join(ROOT, "src/cli.ts"), "spec-check", "--spec", fullResultSpecFile, "--contract", pureContractFile, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(fullCheck.status, 0, `spec-check should accept matching Wasm return arity: ${fullCheck.stdout}`);
  } finally {
    rmSync(cliDir, { recursive: true, force: true });
  }
});
