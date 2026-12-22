/**
 * Delta bindings: a prover ABI bridge for kernels that pass an end pointer and return a
 * pointer while the portable spec speaks in offsets.
 *
 *   reg_bindings: { "len": { "reg": "r12", "minus_reg": "rdi" } }   len = r12 - rdi at entry
 *   ret_bindings: { "index": { "reg": "rdi", "minus_param": "p" } } index = rdi - p at return
 *
 * `entry_reg` names a register's value at routine entry inside a hint invariant, which a
 * prover needs when a routine pushes its own frame before the loop it wants to certify.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { ROOT, runCli } from "../harness.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/index.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";

const FIXTURES = resolve(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

function hexBytes(hex: string): number[] {
  const bytes: number[] = [];
  for (const line of hex.split("\n")) {
    const m = /^([0-9a-f]{4}):\s*(.*)$/.exec(line.trim());
    if (m === null) continue;
    const addr = Number.parseInt(m[1] as string, 16);
    const body = ((m[2] as string).split(";")[0] as string).replace(/[^0-9a-f]/gi, "").toLowerCase();
    for (let i = 0; i + 1 < body.length; i += 2) bytes[addr + i / 2] = Number.parseInt(body.slice(i, i + 2), 16);
  }
  return bytes;
}

function specOf(name: string) {
  const parsed = parseAndValidateSpec(readFixture(name), null);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  return (parsed as { ok: true; spec: Parameters<typeof parseProofHints>[1] }).spec;
}

test("delta bindings: a pointer-returning ABi proves a spec written in offsets", () => {
  const spec = specOf("bindings-delta.spec.json");
  const hintsText = readFixture("bindings-delta.x86_64.proof.json");
  const parsed = parseProofHints(hintsText, spec);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  const hints = (parsed as { ok: true; hints: NonNullable<Parameters<typeof emitX64ProofVcs>[2]> }).hints;
  assert.deepEqual(hints.regBindings, [
    { param: "p", reg: "rdi" },
    { param: "len", reg: "r12", minusReg: "rdi" },
  ]);
  assert.deepEqual(hints.retBindings, [{ result: "index", loc: "rdi", minusParam: "p" }]);

  // The lowering must apply the subtraction: `len` is `r12 - rdi` and the result is `rdi - p`.
  const emitted = emitX64ProofVcs(hexBytes(readFixture("bindings-delta.hex")), spec, hints, false, true);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  const vcs = (emitted as { ok: true; vcs: { name: string; smt2: string }[] }).vcs;
  const entry = vcs.find((v) => v.name === "vc_entry_0_ret");
  assert.ok(entry !== undefined);
  assert.match(entry.smt2, /\(bvsub s0_r12 s0_rdi\)/, "parameter `len` must lower to r12 - rdi");
  assert.match(entry.smt2, /\(bvsub s0_rdi s0_rdi\)/, "result `index` must lower to rdi - p");

  if (HAS_Z3) {
    const run = runCli([
      "--experimental=prove", "prove",
      "--smt-only", "--target", "linux-x86_64",
      "--hex", join(FIXTURES, "bindings-delta.hex"),
      "--spec", join(FIXTURES, "bindings-delta.spec.json"),
      "--hints", join(FIXTURES, "bindings-delta.x86_64.proof.json"),
      "--timeout-ms", "20000",
    ]);
    assert.equal(run.status, 0, run.stdout + run.stderr);
    const rec = JSON.parse(run.stdout) as { ok: boolean; verdict: string };
    assert.equal(rec.ok, true);
    assert.equal(rec.verdict, "PROVED");
  }
});

test("delta bindings: the same spec is not provable without the deltas", () => {
  // Without `minus_param` the result would be the raw pointer in rdi, so `index == 0` cannot hold.
  const spec = specOf("bindings-delta.spec.json");
  const plain = JSON.parse(readFixture("bindings-delta.x86_64.proof.json")) as {
    ret_bindings: Record<string, unknown>;
  };
  plain.ret_bindings = { index: "rax" };
  const parsed = parseProofHints(JSON.stringify(plain), spec);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  const hints = (parsed as { ok: true; hints: NonNullable<Parameters<typeof emitX64ProofVcs>[2]> }).hints;
  const emitted = emitX64ProofVcs(hexBytes(readFixture("bindings-delta.hex")), spec, hints, false, true);
  assert.equal(emitted.ok, true);
  const vcs = (emitted as { ok: true; vcs: { name: string; smt2: string }[] }).vcs;
  const entry = vcs.find((v) => v.name === "vc_entry_0_ret");
  assert.ok(entry !== undefined);
  assert.doesNotMatch(entry.smt2, /\(bvsub s0_rdi s0_rdi\)/);
});

test("delta bindings: header validation refuses bindings that would misdescribe the ABI", () => {
  const spec = specOf("bindings-delta.spec.json");
  const base = JSON.parse(readFixture("bindings-delta.x86_64.proof.json")) as Record<string, unknown>;
  const cases: { name: string; mutate: (h: Record<string, unknown>) => void; code: string }[] = [
    {
      name: "minus_reg equal to reg",
      mutate: (h) => {
        h["reg_bindings"] = { p: "rdi", len: { reg: "r12", minus_reg: "r12" } };
      },
      code: "hints-invalid-reg",
    },
    {
      name: "minus_reg names a non-register",
      mutate: (h) => {
        h["reg_bindings"] = { p: "rdi", len: { reg: "r12", minus_reg: "r12z" } };
      },
      code: "hints-invalid-reg",
    },
    {
      name: "unknown key in the binding object",
      mutate: (h) => {
        h["ret_bindings"] = { index: { reg: "rdi", minus_param: "p", scale: 2 } };
      },
      code: "hints-invalid-reg",
    },
    {
      name: "minus_param names an undeclared parameter",
      mutate: (h) => {
        h["ret_bindings"] = { index: { reg: "rdi", minus_param: "q" } };
      },
      code: "hints-invalid-reg",
    },
    {
      name: "minus_param on a flag",
      mutate: (h) => {
        h["ret_bindings"] = { index: { reg: "cf", minus_param: "p" } };
      },
      code: "hints-invalid-reg",
    },
    {
      name: "minus_reg on a non-x86-64 target",
      mutate: (h) => {
        h["target"] = "linux-aarch64";
        h["reg_bindings"] = { p: "x0", len: { reg: "x1", minus_reg: "x0" } };
        h["ret_bindings"] = { index: "x0" };
      },
      code: "hints-invalid-reg",
    },
  ];
  for (const c of cases) {
    const hints = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
    c.mutate(hints);
    const parsed = parseProofHints(JSON.stringify(hints), spec);
    assert.equal(parsed.ok, false, `${c.name}: expected a refusal`);
    assert.equal((parsed as { code: string }).code, c.code, `${c.name}: ${JSON.stringify(parsed)}`);
  }
});

test("entry_reg: header accepts the hints-only entry-state reference and portable specs refuse it", () => {
  const spec = specOf("bindings-delta.spec.json");
  const hints = JSON.parse(readFixture("bindings-delta.x86_64.proof.json")) as Record<string, unknown>;
  hints["invariants"] = [
    {
      label: "frame",
      offset: "0x00",
      expr: {
        op: "eq",
        a: { op: "reg", name: "rsp", sort: "u64" },
        b: { op: "entry_reg", name: "rsp", sort: "u64" },
      },
    },
  ];
  const parsed = parseProofHints(JSON.stringify(hints), spec);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);

  // The same expression in a portable spec.json is refused: it names machine state.
  const portable = JSON.parse(readFixture("bindings-delta.spec.json")) as Record<string, unknown>;
  portable["ensures"] = [
    {
      op: "eq",
      a: { op: "reg", name: "rsp", sort: "u64" },
      b: { op: "entry_reg", name: "rsp", sort: "u64" },
    },
  ];
  const refused = parseAndValidateSpec(JSON.stringify(portable), null);
  assert.equal(refused.ok, false);
});

test("delta bindings: a contract-pinned result refuses minus_param", () => {
  const spec = specOf("bindings-delta.spec.json");
  const pinned = { ...spec, returns: [{ name: "index", sort: "u64" as const, abiReg: "rax" }] };
  const hints = JSON.parse(readFixture("bindings-delta.x86_64.proof.json")) as Record<string, unknown>;
  hints["ret_bindings"] = { index: { reg: "rax", minus_param: "p" } };
  const parsed = parseProofHints(JSON.stringify(hints), pinned as typeof spec);
  assert.equal(parsed.ok, false, "a pinned result must not be redefined as a difference");
  assert.equal((parsed as { code: string }).code, "hints-contract-mismatch");
});

test("delta bindings: emitX64ProofVcs itself refuses a delta on a contract-pinned result", () => {
  // A programmatic caller can build ProofHints without the hints parser, so the refusal has to
  // live in the VC builder too.
  const spec = specOf("bindings-delta.spec.json");
  const pinned = { ...spec, returns: [{ name: "index", sort: "u64" as const, abiReg: "rax" }] };
  const hints = {
    schema: "zerolang-proof-hints-v1" as const,
    target: "linux-x86_64" as const,
    regBindings: [{ param: "p", reg: "rdi" }],
    retBindings: [{ result: "index", loc: "rax", minusParam: "p" }],
    invariants: [],
  };
  const emitted = emitX64ProofVcs(hexBytes(readFixture("bindings-delta.hex")), pinned as typeof spec, hints, false, true);
  assert.equal(emitted.ok, false, "a pinned result must not be redefined as a difference");
  assert.equal((emitted as { code: string }).code, "prove-invalid-bindings");
});
