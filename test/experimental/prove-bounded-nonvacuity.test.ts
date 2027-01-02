import assert from "node:assert/strict";
import { test } from "node:test";

import {
  DEFAULT_NONVACUITY_BOUND_CAP,
  evaluateGroundWitnessBool,
  evaluateGroundWitnessInt,
  verifyBoundedNonVacuity,
  type BoundedNonVacuityProblem,
  type WitnessIntExpr,
} from "../../src/experimental/prove/bounded-nonvacuity.ts";

const ASCII_NONZERO_PROBLEM: BoundedNonVacuityProblem = {
  scalarConstraints: [
    { kind: "range", varName: "len", min: 1n, max: 64n },
    { kind: "ne_zero", varName: "ptr" },
  ],
  boundedForalls: [
    {
      id: "ascii_printable_bytes",
      boundVar: "len",
      arrayName: "buf",
      elemMin: 0x20n,
      elemMax: 0x7en,
      elemNotEqual: 0x00n,
      requireNonEmpty: true,
    },
  ],
};

test("verifyBoundedNonVacuity accepts valid concrete witness and rejects vacuous, out-of-cap, short, or failing universal witnesses", () => {
  const ok = verifyBoundedNonVacuity(ASCII_NONZERO_PROBLEM, {
    scalars: { len: 4n, ptr: 0x1000n },
    arrays: { buf: [0x68n, 0x65n, 0x6cn, 0x6fn] },
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.checkedScalars, 2);
    assert.equal(ok.checkedIterations, 4);
    assert.match(ok.witnessSha256, /^sha256:[0-9a-f]{64}$/);
  }

  const vacuous: BoundedNonVacuityProblem = {
    scalarConstraints: [
      { kind: "range", varName: "x", min: 11n, max: 100n },
      { kind: "range", varName: "x", min: 0n, max: 4n },
    ],
    boundedForalls: [],
  };
  const rVac = verifyBoundedNonVacuity(vacuous, { scalars: { x: 12n }, arrays: {} });
  assert.equal(rVac.ok, false);
  if (!rVac.ok) assert.equal(rVac.code, "nonvacuity-scalar-unsat");

  const rLast = verifyBoundedNonVacuity(ASCII_NONZERO_PROBLEM, {
    scalars: { len: 4n, ptr: 0x1000n },
    arrays: { buf: [0x41n, 0x42n, 0x43n, 0x00n] },
  });
  assert.equal(rLast.ok, false);
  if (!rLast.ok) assert.equal(rLast.code, "nonvacuity-forall-unsat");

  const rCap = verifyBoundedNonVacuity(
    ASCII_NONZERO_PROBLEM,
    { scalars: { len: 10n, ptr: 0x1000n }, arrays: { buf: new Array<bigint>(10).fill(0x41n) } },
    8,
  );
  assert.equal(rCap.ok, false);
  if (!rCap.ok) assert.equal(rCap.code, "nonvacuity-bound-exceeds-cap");

  const rShort = verifyBoundedNonVacuity(ASCII_NONZERO_PROBLEM, {
    scalars: { len: 4n, ptr: 0x1000n },
    arrays: { buf: [0x41n, 0x42n] },
  });
  assert.equal(rShort.ok, false);
  if (!rShort.ok) assert.equal(rShort.code, "nonvacuity-array-short");

  const emptyProb: BoundedNonVacuityProblem = {
    scalarConstraints: [],
    boundedForalls: [{ id: "nonempty", boundVar: "len", arrayName: "buf", requireNonEmpty: true }],
  };
  const rEmpty = verifyBoundedNonVacuity(emptyProb, { scalars: { len: 0n }, arrays: { buf: [] } });
  assert.equal(rEmpty.ok, false);
  if (!rEmpty.ok) assert.equal(rEmpty.code, "nonvacuity-empty-domain");

  const rMiss = verifyBoundedNonVacuity(ASCII_NONZERO_PROBLEM, {
    scalars: { len: 2n },
    arrays: { buf: [0x41n, 0x42n] },
  });
  assert.equal(rMiss.ok, false);
  if (!rMiss.ok) assert.equal(rMiss.code, "nonvacuity-missing-var");

  // Prototype property names (`toString`, `constructor`) MUST NOT bypass missing-variable checks.
  const protoProb: BoundedNonVacuityProblem = {
    scalarConstraints: [{ kind: "ne_zero", varName: "toString" }],
    boundedForalls: [],
  };
  const rProto = verifyBoundedNonVacuity(protoProb, { scalars: {}, arrays: {} });
  assert.equal(rProto.ok, false);
  if (!rProto.ok) assert.equal(rProto.code, "nonvacuity-missing-var");
});

test("verifyBoundedNonVacuity supports witnesses > 4096, relational array preconditions (a[j] < a[j+1]), and arbitrary ground predicates, while failing closed on unsound cases", () => {
  assert.equal(DEFAULT_NONVACUITY_BOUND_CAP >= 65_536, true);

  // 1. Concrete witness with length 8192 (> 4096)
  const bigLen = 8192;
  const bigBuf = new Array<bigint>(bigLen);
  for (let i = 0; i < bigLen; i++) bigBuf[i] = BigInt(0x20 + (i % 90));
  const bigProblem: BoundedNonVacuityProblem = {
    scalarConstraints: [{ kind: "range", varName: "len", min: 4097n, max: 16384n }],
    boundedForalls: [
      { id: "big_ascii", boundVar: "len", arrayName: "buf", elemMin: 0x20n, elemMax: 0x7en, requireNonEmpty: true },
    ],
  };
  const bigOk = verifyBoundedNonVacuity(bigProblem, {
    scalars: { len: BigInt(bigLen) },
    arrays: { buf: bigBuf },
  });
  assert.equal(bigOk.ok, true);
  if (bigOk.ok) assert.equal(bigOk.checkedIterations, bigLen);

  // Negative: failure at element 8191 (> 4096) MUST still fail closed
  const badBigBuf = [...bigBuf];
  badBigBuf[bigLen - 1] = 0x00n;
  const bigBad = verifyBoundedNonVacuity(bigProblem, {
    scalars: { len: BigInt(bigLen) },
    arrays: { buf: badBigBuf },
  });
  assert.equal(bigBad.ok, false);
  if (!bigBad.ok) assert.equal(bigBad.code, "nonvacuity-forall-unsat");

  // 2. Relational array precondition: strictly sorted array `forall j in [0, len - 1): a[j] < a[j + 1]`
  const sortedProblem: BoundedNonVacuityProblem = {
    scalarConstraints: [{ kind: "range", varName: "len", min: 2n, max: 1024n }],
    groundPredicates: [
      {
        id: "len_matches_array",
        expr: {
          kind: "cmp",
          op: "eq",
          lhs: { kind: "scalar", name: "len" },
          rhs: { kind: "array_len", arrayName: "a" },
        },
      },
      {
        id: "first_positive",
        expr: {
          kind: "cmp",
          op: "gt",
          lhs: { kind: "array_at", arrayName: "a", index: { kind: "const", value: 0n } },
          rhs: { kind: "const", value: 0n },
        },
      },
    ],
    boundedForalls: [
      {
        id: "strictly_increasing",
        indexVar: "j",
        endExpr: { kind: "bin", op: "sub", lhs: { kind: "scalar", name: "len" }, rhs: { kind: "const", value: 1n } },
        requireNonEmpty: true,
        predicate: {
          kind: "cmp",
          op: "lt",
          lhs: { kind: "array_at", arrayName: "a", index: { kind: "index", name: "j" } },
          rhs: {
            kind: "array_at",
            arrayName: "a",
            index: { kind: "bin", op: "add", lhs: { kind: "index", name: "j" }, rhs: { kind: "const", value: 1n } },
          },
        },
      },
    ],
  };

  const sortedOk = verifyBoundedNonVacuity(sortedProblem, {
    scalars: { len: 5n },
    arrays: { a: [1n, 3n, 7n, 15n, 31n] },
  });
  assert.equal(sortedOk.ok, true);
  if (sortedOk.ok) {
    assert.equal(sortedOk.checkedPredicates, 2);
    assert.equal(sortedOk.checkedIterations, 4);
  }

  // Negative: equal adjacent elements violate `a[j] < a[j + 1]`
  const sortedBad = verifyBoundedNonVacuity(sortedProblem, {
    scalars: { len: 4n },
    arrays: { a: [1n, 3n, 3n, 15n] },
  });
  assert.equal(sortedBad.ok, false);
  if (!sortedBad.ok) assert.equal(sortedBad.code, "nonvacuity-forall-unsat");

  // Negative: false ground predicate (`a[0] == 0` fails `first_positive`)
  const groundBad = verifyBoundedNonVacuity(sortedProblem, {
    scalars: { len: 3n },
    arrays: { a: [0n, 1n, 2n] },
  });
  assert.equal(groundBad.ok, false);
  if (!groundBad.ok) assert.equal(groundBad.code, "nonvacuity-predicate-unsat");

  // 3. Multi-array relational predicate `forall j in [0, len): a[j] + b[j] == c[j]`
  const multiArrProblem: BoundedNonVacuityProblem = {
    scalarConstraints: [],
    boundedForalls: [
      {
        id: "pointwise_sum",
        boundVar: "len",
        indexVar: "k",
        requireNonEmpty: true,
        predicate: {
          kind: "cmp",
          op: "eq",
          lhs: {
            kind: "bin",
            op: "add",
            lhs: { kind: "array_at", arrayName: "a", index: { kind: "index", name: "k" } },
            rhs: { kind: "array_at", arrayName: "b", index: { kind: "index", name: "k" } },
          },
          rhs: { kind: "array_at", arrayName: "c", index: { kind: "index", name: "k" } },
        },
      },
    ],
  };
  assert.equal(
    verifyBoundedNonVacuity(multiArrProblem, {
      scalars: { len: 3n },
      arrays: { a: [1n, 2n, 3n], b: [10n, 20n, 30n], c: [11n, 22n, 33n] },
    }).ok,
    true,
  );
  const multiBad = verifyBoundedNonVacuity(multiArrProblem, {
    scalars: { len: 3n },
    arrays: { a: [1n, 2n, 3n], b: [10n, 20n, 30n], c: [11n, 22n, 34n] },
  });
  assert.equal(multiBad.ok, false);
  if (!multiBad.ok) assert.equal(multiBad.code, "nonvacuity-forall-unsat");

  // 4. Negative: OOB relational access (`a[j + 1]` up to `len` instead of `len - 1`) fails closed
  const oobRelProblem: BoundedNonVacuityProblem = {
    scalarConstraints: [],
    boundedForalls: [
      {
        id: "oob_neighbor",
        boundVar: "len",
        indexVar: "j",
        predicate: {
          kind: "cmp",
          op: "lt",
          lhs: { kind: "array_at", arrayName: "a", index: { kind: "index", name: "j" } },
          rhs: {
            kind: "array_at",
            arrayName: "a",
            index: { kind: "bin", op: "add", lhs: { kind: "index", name: "j" }, rhs: { kind: "const", value: 1n } },
          },
        },
      },
    ],
  };
  const rOob = verifyBoundedNonVacuity(oobRelProblem, {
    scalars: { len: 3n },
    arrays: { a: [1n, 2n, 3n] },
  });
  assert.equal(rOob.ok, false);
  if (!rOob.ok) assert.equal(rOob.code, "nonvacuity-array-short");

  // 5. Negative: negative index, div/mod by zero, shift overflow, depth overflow, and prototype lookup
  const wBasic = { scalars: { x: 10n }, arrays: { a: [1n, 2n] } };
  const negIdx = evaluateGroundWitnessInt(
    { kind: "array_at", arrayName: "a", index: { kind: "const", value: -1n } },
    wBasic,
  );
  assert.equal(negIdx.ok, false);
  if (!negIdx.ok) assert.equal(negIdx.code, "nonvacuity-bound-invalid");

  const divZero = evaluateGroundWitnessInt(
    { kind: "bin", op: "div", lhs: { kind: "scalar", name: "x" }, rhs: { kind: "const", value: 0n } },
    wBasic,
  );
  assert.equal(divZero.ok, false);
  if (!divZero.ok) assert.equal(divZero.code, "nonvacuity-eval-error");

  const modZero = evaluateGroundWitnessInt(
    { kind: "bin", op: "mod", lhs: { kind: "scalar", name: "x" }, rhs: { kind: "const", value: 0n } },
    wBasic,
  );
  assert.equal(modZero.ok, false);
  if (!modZero.ok) assert.equal(modZero.code, "nonvacuity-eval-error");

  const badShift = evaluateGroundWitnessInt(
    { kind: "bin", op: "shl", lhs: { kind: "const", value: 1n }, rhs: { kind: "const", value: 999n } },
    wBasic,
  );
  assert.equal(badShift.ok, false);
  if (!badShift.ok) assert.equal(badShift.code, "nonvacuity-eval-error");

  let deep: WitnessIntExpr = { kind: "const", value: 1n };
  for (let i = 0; i < 80; i++) deep = { kind: "neg", arg: deep };
  const deepRes = evaluateGroundWitnessInt(deep, wBasic);
  assert.equal(deepRes.ok, false);
  if (!deepRes.ok) assert.equal(deepRes.code, "nonvacuity-eval-error");

  const protoArr = evaluateGroundWitnessBool(
    {
      kind: "cmp",
      op: "eq",
      lhs: { kind: "array_len", arrayName: "constructor" },
      rhs: { kind: "const", value: 0n },
    },
    wBasic,
  );
  assert.equal(protoArr.ok, false);
  if (!protoArr.ok) assert.equal(protoArr.code, "nonvacuity-missing-array");

  // 6. Linear-time scaling check: 100,000-element relational sortedness witness (would be O(N^2) if
  //    each `array_at` rescanned the array) + negative check rejecting non-bigint elements.
  const largeLen = 100_000;
  const largeSorted = new Array<bigint>(largeLen);
  for (let i = 0; i < largeLen; i++) largeSorted[i] = BigInt(i + 1);
  const largeRelProblem: BoundedNonVacuityProblem = {
    scalarConstraints: [{ kind: "range", varName: "len", min: 2n, max: BigInt(DEFAULT_NONVACUITY_BOUND_CAP) }],
    boundedForalls: [
      {
        id: "large_strictly_increasing",
        indexVar: "j",
        endExpr: { kind: "bin", op: "sub", lhs: { kind: "scalar", name: "len" }, rhs: { kind: "const", value: 1n } },
        requireNonEmpty: true,
        predicate: {
          kind: "cmp",
          op: "lt",
          lhs: { kind: "array_at", arrayName: "a", index: { kind: "index", name: "j" } },
          rhs: {
            kind: "array_at",
            arrayName: "a",
            index: { kind: "bin", op: "add", lhs: { kind: "index", name: "j" }, rhs: { kind: "const", value: 1n } },
          },
        },
      },
    ],
  };
  const largeOk = verifyBoundedNonVacuity(largeRelProblem, {
    scalars: { len: BigInt(largeLen) },
    arrays: { a: largeSorted },
  });
  assert.equal(largeOk.ok, true);
  if (largeOk.ok) assert.equal(largeOk.checkedIterations, largeLen - 1);

  const nonBigintArr = [1n, 2 as unknown as bigint, 3n];
  const rNonBig = verifyBoundedNonVacuity(sortedProblem, {
    scalars: { len: 3n },
    arrays: { a: nonBigintArr },
  });
  assert.equal(rNonBig.ok, false);
  if (!rNonBig.ok) assert.equal(rNonBig.code, "nonvacuity-missing-array");
});
