import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const TIMER_STDLIB_ROUTINES = [
  "backoff_exp_cap",
  "cancel_flags_next",
  "deadline_add_sat",
  "earliest_deadline",
  "heap_left_child",
  "heap_parent_idx",
  "is_expired",
  "jitter_full_mix",
  "ms_to_ns_sat",
  "poll_revents_kind",
  "remaining_ns",
  "task_state_valid",
  "task_transition_valid",
  "token_bucket_step",
  "us_to_ns_sat",
  "wheel_level",
  "wheel_slot",
  "wheel_slot_at_level",
] as const;

test("all 18 catalog/timer routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of TIMER_STDLIB_ROUTINES) {
    for (const prefix of ["timer", "timer-arm64", "timer-wasm"] as const) {
      const ref = `${prefix}/${name}@0.0.0`;
      const dir = resolveCatalogRef(ref);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
      const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
      assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases`);
      if (prefix.endsWith("-wasm")) {
        assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
      }
    }
  }
});

test("all 18 catalog/timer native x86_64 and arm64 bundles pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of TIMER_STDLIB_ROUTINES) {
    assert.equal(qualIds.has(`timer/${name}`), true, `timer/${name} must be qualified`);
    assert.equal(qualIds.has(`timer-arm64/${name}`), true, `timer-arm64/${name} must be qualified`);
  }
});
