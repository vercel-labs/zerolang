import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ALL_LINKING_AXES,
  evaluateCheckedImageLinking,
  type LinkedRangeSummary,
} from "../src/verify/checked-linking.ts";

function fullRange(range_id: string, overrides: Partial<LinkedRangeSummary> = {}): LinkedRangeSummary {
  return {
    range_id,
    verified: true,
    abi: "sysv-x86_64",
    accepts_secret: true,
    proved_axes: ALL_LINKING_AXES,
    waived_axes: [],
    ...overrides,
  };
}

test("evaluateCheckedImageLinking accepts closed acyclic and ranked-recursive whole images", () => {
  const acyclic = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("main"), fullRange("helper")],
    edges: [{ from_range: "main", to_range: "helper", kind: "call", passes_secret: true }],
  });
  assert.equal(acyclic.ok, true, JSON.stringify(acyclic.violations));
  assert.deepEqual(acyclic.effective_image_axes, ALL_LINKING_AXES);
  assert.deepEqual(acyclic.invalidated_axes, []);

  const ranked = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a"), fullRange("b")],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, rank_decrease: 1 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, rank_decrease: 1 },
    ],
  });
  assert.equal(ranked.ok, true, JSON.stringify(ranked.violations));
});

test("evaluateCheckedImageLinking negative controls reject unranked tail cycles, secret leaks, dangling targets, and transitively invalidate waived callee dependencies", () => {
  const badCycle = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a"), fullRange("b")],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false },
    ],
  });
  assert.equal(badCycle.ok, false);
  assert.ok(badCycle.violations.some((v) => v.code === "unranked-call-cycle"));
  assert.deepEqual(badCycle.effective_image_axes, []);

  const secretLeak = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("main"), fullRange("pub_callee", { accepts_secret: false })],
    edges: [{ from_range: "main", to_range: "pub_callee", kind: "call", passes_secret: true }],
  });
  assert.equal(secretLeak.ok, false);
  assert.ok(secretLeak.violations.some((v) => v.code === "cross-boundary-secret-leak"));

  const dangling = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("main")],
    edges: [{ from_range: "main", to_range: "ghost", kind: "call", passes_secret: false }],
  });
  assert.equal(dangling.ok, false);
  assert.ok(dangling.violations.some((v) => v.code === "dangling-call-target"));

  const waivedCallee = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("main"),
      fullRange("mid"),
      fullRange("leaf", { waived_axes: ["control_flow"] }),
    ],
    edges: [
      { from_range: "main", to_range: "mid", kind: "call", passes_secret: false },
      { from_range: "mid", to_range: "leaf", kind: "call", passes_secret: false },
    ],
  });
  assert.equal(waivedCallee.ok, true);
  assert.ok(!waivedCallee.effective_image_axes.includes("control_flow"));
  assert.ok(!waivedCallee.effective_image_axes.includes("ct_timing"));
  assert.ok(!waivedCallee.effective_image_axes.includes("functional_partial"));
  assert.ok(!waivedCallee.effective_image_axes.includes("functional_total"));
  assert.ok(waivedCallee.effective_image_axes.includes("memory_spatial"));
});
