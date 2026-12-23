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
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { ROOT, runCli } from "../harness.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { emitArm64ProofVcs, emitWasm32ProofVcs, parseAndValidateSpec } from "../../src/experimental/prove/index.ts";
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
      name: "minus_reg on wasm32",
      mutate: (h) => {
        h["target"] = "wasm32";
        h["reg_bindings"] = { p: "local0", len: { reg: "local1", minus_reg: "local0" } };
        h["ret_bindings"] = { index: "ret0" };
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

test("delta bindings: a contract-pinned parameter refuses minus_reg in parseProofHints", () => {
  const spec = specOf("bindings-delta.spec.json");
  const pinned = {
    ...spec,
    params: spec.params.map((p) => (p.name === "len" ? { ...p, abiReg: "rsi" } : p)),
  };
  const hints = JSON.parse(readFixture("bindings-delta.x86_64.proof.json")) as Record<string, unknown>;
  hints["reg_bindings"] = { p: "rdi", len: { reg: "rsi", minus_reg: "rdi" } };
  const parsed = parseProofHints(JSON.stringify(hints), pinned as typeof spec);
  assert.equal(parsed.ok, false, "a pinned parameter must not be redefined as a difference");
  assert.equal((parsed as { code: string }).code, "hints-contract-mismatch");
});

test("delta bindings: sub-64-bit minus_reg is refused by both parseProofHints and emitX64ProofVcs", () => {
  const spec = specOf("bindings-delta.spec.json");
  for (const subReg of ["edi", "dil"]) {
    const hints = JSON.parse(readFixture("bindings-delta.x86_64.proof.json")) as Record<string, unknown>;
    hints["reg_bindings"] = { p: "rdi", len: { reg: "r12", minus_reg: subReg } };
    const parsed = parseProofHints(JSON.stringify(hints), spec);
    assert.equal(parsed.ok, false, `sub-64-bit minus_reg '${subReg}' must be refused by parseProofHints`);
    assert.equal((parsed as { code: string }).code, "hints-invalid-reg");
  }

  const emitted = emitX64ProofVcs(
    hexBytes(readFixture("bindings-delta.hex")),
    spec,
    {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      regBindings: [
        { param: "p", reg: "rdi" },
        { param: "len", reg: "r12", minusReg: "edi" },
      ],
      retBindings: [{ result: "index", loc: "rdi", minusParam: "p" }],
      invariants: [],
    },
    false,
    true,
  );
  assert.equal(emitted.ok, false, "sub-64-bit minusReg must be refused by emitX64ProofVcs");
  assert.equal((emitted as { code: string }).code, "prove-invalid-bindings");
});

test("delta bindings: emitArm64ProofVcs and emitWasm32ProofVcs refuse programmatic minusReg and minusParam", () => {
  const scalarSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u64" },
        { name: "b", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } }],
    }),
    null,
  );
  assert.equal(scalarSpecRes.ok, true, scalarSpecRes.ok ? "" : `${scalarSpecRes.code}: ${scalarSpecRes.message}`);
  const scalarSpec = (scalarSpecRes as { ok: true; spec: Parameters<typeof emitArm64ProofVcs>[1] }).spec;

  // ARM64: `ret` (0xd65f03c0 LE)
  const arm64Ret = [0xc0, 0x03, 0x5f, 0xd6];
  const armBase = emitArm64ProofVcs(arm64Ret, scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    regBindings: [
      { param: "a", reg: "x0" },
      { param: "b", reg: "x1" },
    ],
    retBindings: [{ result: "r", loc: "x0" }],
    invariants: [],
  });
  assert.equal(armBase.ok, true, armBase.ok ? "" : `${armBase.code}: ${armBase.message}`);

  const armMinusReg = emitArm64ProofVcs(arm64Ret, scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    regBindings: [
      { param: "a", reg: "x0" },
      { param: "b", reg: "x1", minusReg: "x0" },
    ],
    retBindings: [{ result: "r", loc: "x0" }],
    invariants: [],
  });
  assert.equal(armMinusReg.ok, true, armMinusReg.ok ? "" : `${armMinusReg.code}: ${armMinusReg.message}`);

  const armMinusParam = emitArm64ProofVcs(arm64Ret, scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    regBindings: [
      { param: "a", reg: "x0" },
      { param: "b", reg: "x1" },
    ],
    retBindings: [{ result: "r", loc: "x0", minusParam: "a" }],
    invariants: [],
  });
  assert.equal(armMinusParam.ok, true, armMinusParam.ok ? "" : `${armMinusParam.code}: ${armMinusParam.message}`);
  if (armMinusParam.ok) {
    assert.match(armMinusParam.vcs.map((v) => v.smt2).join("\n"), /\(bvsub s0_x0 s0_x0\)/);
  }

  const armCycle = emitArm64ProofVcs(arm64Ret, scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    regBindings: [
      { param: "a", reg: "x0", minusReg: "x1" },
      { param: "b", reg: "x1", minusReg: "x0" },
    ],
    retBindings: [{ result: "r", loc: "x0" }],
    invariants: [],
  });
  assert.equal(armCycle.ok, false, "ARM64 prover must fail closed on cyclic minusReg");
  assert.equal((armCycle as { code: string }).code, "prove-invalid-bindings");

  // Wasm32: (func (export "f") (param i64 i64) (result i64) (local.get 0))
  const wasmId = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7e, 0x01, 0x7e,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
  ];
  const wasmBase = emitWasm32ProofVcs(wasmId, "f", scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    regBindings: [
      { param: "a", reg: "local0" },
      { param: "b", reg: "local1" },
    ],
    retBindings: [{ result: "r", loc: "ret0" }],
    invariants: [],
  });
  assert.equal(wasmBase.ok, true, wasmBase.ok ? "" : `${wasmBase.code}: ${wasmBase.message}`);

  const wasmMinusReg = emitWasm32ProofVcs(wasmId, "f", scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    regBindings: [
      { param: "a", reg: "local0" },
      { param: "b", reg: "local1", minusReg: "local0" },
    ],
    retBindings: [{ result: "r", loc: "ret0" }],
    invariants: [],
  });
  assert.equal(wasmMinusReg.ok, false, "wasm32 prover must fail closed on programmatic minusReg");
  assert.equal((wasmMinusReg as { code: string }).code, "prove-invalid-bindings");

  const wasmMinusParam = emitWasm32ProofVcs(wasmId, "f", scalarSpec, {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    regBindings: [
      { param: "a", reg: "local0" },
      { param: "b", reg: "local1" },
    ],
    retBindings: [{ result: "r", loc: "ret0", minusParam: "a" }],
    invariants: [],
  });
  assert.equal(wasmMinusParam.ok, false, "wasm32 prover must fail closed on programmatic minusParam");
  assert.equal((wasmMinusParam as { code: string }).code, "prove-invalid-bindings");
});

test("delta bindings: fold counts apply minus_reg and refute a routine that fails at raw reg == UINT64_MAX", () => {
  const specText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    folds: [
      {
        name: "sum",
        ptr: "p",
        count: "len",
        elem: "u8",
        init: { op: "lit", sort: "u64", v: 0 },
        step: {
          op: "add",
          a: { op: "acc" },
          b: { op: "zext", target: "u64", x: { op: "elem" } },
        },
      },
    ],
    requires: [
      { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
    ],
    ensures: [
      { op: "eq", a: { op: "result", name: "out" }, b: { op: "fold_at", name: "sum", index: { op: "param", name: "len" } } },
    ],
  });
  const hintsText = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    reg_bindings: {
      p: "rdi",
      len: { reg: "r12", minus_reg: "rdi" },
    },
    ret_bindings: { out: "rax" },
    invariants: [],
  });

  const parsedSpec = parseAndValidateSpec(specText, null);
  assert.equal(parsedSpec.ok, true, parsedSpec.ok ? "" : `${parsedSpec.code}: ${parsedSpec.message}`);
  const spec = (parsedSpec as { ok: true; spec: Parameters<typeof parseProofHints>[1] }).spec;
  const parsedHints = parseProofHints(hintsText, spec);
  assert.equal(parsedHints.ok, true, parsedHints.ok ? "" : `${parsedHints.code}: ${parsedHints.message}`);
  const hints = (parsedHints as { ok: true; hints: NonNullable<Parameters<typeof emitX64ProofVcs>[2]> }).hints;

  // Wrong routine: returns 1 when r12 == UINT64_MAX (valid when rdi == r12 == UINT64_MAX, len == 0), 0 otherwise.
  //   31 c0          xor eax, eax
  //   49 83 fc ff    cmp r12, -1
  //   0f 94 c0       sete al
  //   c3             ret
  const wrongHex = "0000: 31 c0 49 83 fc ff 0f 94 c0 c3\n";
  // Correct routine: xor eax, eax; ret
  const rightHex = "0000: 31 c0 c3\n";

  const emitted = emitX64ProofVcs(hexBytes(wrongHex), spec, hints, false, true);
  assert.equal(emitted.ok, true, emitted.ok ? "" : `${emitted.code}: ${emitted.message}`);
  const vcs = (emitted as { ok: true; vcs: { name: string; smt2: string }[] }).vcs;
  const entry = vcs.find((v) => v.name === "vc_entry_0_ret");
  assert.ok(entry !== undefined);
  assert.match(
    entry.smt2,
    /\(assert \(bvult \(bvsub s0_r12 s0_rdi\) #xffffffffffffffff\)\)/,
    "fold count bound must use the logical delta (r12 - rdi), not raw r12",
  );
  assert.doesNotMatch(
    entry.smt2,
    /\(assert \(bvult s0_r12 #xffffffffffffffff\)\)/,
    "fold count bound must not constrain the raw register r12",
  );

  if (HAS_Z3) {
    const dir = mkdtempSync(join(tmpdir(), "zero-delta-fold-"));
    try {
      const specPath = join(dir, "spec.json");
      const hintsPath = join(dir, "hints.json");
      const wrongPath = join(dir, "wrong.hex");
      const rightPath = join(dir, "right.hex");
      writeFileSync(specPath, specText, "utf8");
      writeFileSync(hintsPath, hintsText, "utf8");
      writeFileSync(wrongPath, wrongHex, "utf8");
      writeFileSync(rightPath, rightHex, "utf8");

      const badRun = runCli([
        "--experimental=prove", "prove",
        "--smt-only", "--target", "linux-x86_64",
        "--hex", wrongPath,
        "--spec", specPath,
        "--hints", hintsPath,
        "--timeout-ms", "20000",
      ]);
      assert.notEqual(badRun.status, 0, "wrong routine must not prove");
      const badRec = JSON.parse(badRun.stdout) as { ok: boolean; verdict: string };
      assert.equal(badRec.ok, false);
      assert.equal(badRec.verdict, "REFUTED");

      const okRun = runCli([
        "--experimental=prove", "prove",
        "--smt-only", "--target", "linux-x86_64",
        "--hex", rightPath,
        "--spec", specPath,
        "--hints", hintsPath,
        "--timeout-ms", "20000",
      ]);
      assert.equal(okRun.status, 0, okRun.stdout + okRun.stderr);
      const okRec = JSON.parse(okRun.stdout) as { ok: boolean; verdict: string };
      assert.equal(okRec.ok, true);
      assert.equal(okRec.verdict, "PROVED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("delta bindings: cyclic minus_reg graphs are refused by both parseProofHints and emitX64ProofVcs", () => {
  const parsedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u64" },
        { name: "b", kind: "int", sort: "u64" },
        { name: "c", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }),
    null,
  );
  assert.equal(parsedSpec.ok, true, parsedSpec.ok ? "" : `${parsedSpec.code}: ${parsedSpec.message}`);
  const spec = (parsedSpec as { ok: true; spec: Parameters<typeof parseProofHints>[1] }).spec;
  const zeroRetBytes = [0x31, 0xc0, 0xc3];

  const cyclicCases: {
    name: string;
    jsonRegBindings: Record<string, unknown>;
    apiRegBindings: { param: string; reg: string; minusReg?: string }[];
  }[] = [
    {
      name: "2-cycle (a = rdi - rsi, b = rsi - rdi)",
      jsonRegBindings: {
        a: { reg: "rdi", minus_reg: "rsi" },
        b: { reg: "rsi", minus_reg: "rdi" },
        c: "rdx",
      },
      apiRegBindings: [
        { param: "a", reg: "rdi", minusReg: "rsi" },
        { param: "b", reg: "rsi", minusReg: "rdi" },
        { param: "c", reg: "rdx" },
      ],
    },
    {
      name: "3-cycle (a = rdi - rsi, b = rsi - rdx, c = rdx - rdi)",
      jsonRegBindings: {
        a: { reg: "rdi", minus_reg: "rsi" },
        b: { reg: "rsi", minus_reg: "rdx" },
        c: { reg: "rdx", minus_reg: "rdi" },
      },
      apiRegBindings: [
        { param: "a", reg: "rdi", minusReg: "rsi" },
        { param: "b", reg: "rsi", minusReg: "rdx" },
        { param: "c", reg: "rdx", minusReg: "rdi" },
      ],
    },
    {
      name: "node leading into a 2-cycle (a = rcx - rdi, b = rdi - rsi, c = rsi - rdi)",
      jsonRegBindings: {
        a: { reg: "rcx", minus_reg: "rdi" },
        b: { reg: "rdi", minus_reg: "rsi" },
        c: { reg: "rsi", minus_reg: "rdi" },
      },
      apiRegBindings: [
        { param: "a", reg: "rcx", minusReg: "rdi" },
        { param: "b", reg: "rdi", minusReg: "rsi" },
        { param: "c", reg: "rsi", minusReg: "rdi" },
      ],
    },
  ];

  for (const tc of cyclicCases) {
    const parsed = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: tc.jsonRegBindings,
        ret_bindings: { out: "rax" },
        invariants: [],
      }),
      spec,
    );
    assert.equal(parsed.ok, false, `${tc.name}: parseProofHints must refuse cyclic minus_reg`);
    assert.equal((parsed as { code: string }).code, "hints-invalid-reg");

    const emitted = emitX64ProofVcs(
      zeroRetBytes,
      spec,
      {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        regBindings: tc.apiRegBindings,
        retBindings: [{ result: "out", loc: "rax" }],
        invariants: [],
      },
      false,
      true,
    );
    assert.equal(emitted.ok, false, `${tc.name}: emitX64ProofVcs must refuse cyclic minusReg`);
    assert.equal((emitted as { code: string }).code, "prove-invalid-bindings");
  }

  // An acyclic chain (a = rdi, b = r12 - rdi, c = r13 - r12) keeps all parameters independent.
  const chainParsed = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: {
        a: "rdi",
        b: { reg: "r12", minus_reg: "rdi" },
        c: { reg: "r13", minus_reg: "r12" },
      },
      ret_bindings: { out: "rax" },
      invariants: [],
    }),
    spec,
  );
  assert.equal(chainParsed.ok, true, chainParsed.ok ? "" : `${chainParsed.code}: ${chainParsed.message}`);
  const chainHints = (chainParsed as { ok: true; hints: NonNullable<Parameters<typeof emitX64ProofVcs>[2]> }).hints;
  const chainEmitted = emitX64ProofVcs(zeroRetBytes, spec, chainHints, false, true);
  assert.equal(chainEmitted.ok, true, chainEmitted.ok ? "" : `${chainEmitted.code}: ${chainEmitted.message}`);
});
