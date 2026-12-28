import assert from "node:assert/strict";
import { test } from "node:test";

import {
  verifyBoundedNonVacuity,
  type BoundedNonVacuityProblem,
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
