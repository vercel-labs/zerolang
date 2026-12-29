import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { resolveCatalogRef } from "./harness.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseCases, CASES_SCHEMA_V2, type CatalogCase } from "../src/catalog/cases.ts";
import { joinU64, planCase, splitU64 } from "../src/catalog/case-runner.ts";

function loadContract(id: string): RoutineContract {
  const raw = JSON.parse(readFileSync(join(resolveCatalogRef(id), "contract.json"), "utf8")) as unknown;
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) throw new Error("contract JSON did not parse");
  const contract = validateContract(parsed.value);
  assert.equal(contract.ok, true, contract.ok ? "" : JSON.stringify(contract.errors));
  if (!contract.ok) throw new Error("contract did not validate");
  return contract.value;
}

function oneCase(id: string, body: Record<string, unknown>): CatalogCase {
  const contract = loadContract(id);
  const root = parseJson(JSON.stringify({ schema: CASES_SCHEMA_V2, cases: [body] }));
  assert.equal(root.ok, true, root.ok ? "" : root.message);
  if (!root.ok) throw new Error("cases JSON did not parse");
  const parsed = parseCases(root.value, contract);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  if (!parsed.ok) throw new Error("cases did not parse");
  return parsed.value.cases[0] as CatalogCase;
}

test("case planner lays out buffers and binds every parameter to its contract register", () => {
  const one = oneCase("arena/alloc@0.0.0", {
    name: "alloc",
    buffers: { arena: "00 ".repeat(48).trim() },
    params: {
      arena: { buffer: "arena", offset: 0 },
      size: { u64: "0x10" },
      align: 8,
    },
    returns: { ptr: { buffer: "arena", offset: 8 } },
    post: { arena: "aa ".repeat(48).trim() },
  });
  const planned = planCase(one, loadContract("arena/alloc@0.0.0"));
  assert.equal(planned.ok, true, planned.ok ? "" : `${planned.code}: ${planned.message}`);
  if (!planned.ok) return;
  const plan = planned.plan;
  assert.equal(plan.image.length, 48);
  assert.equal(plan.buffers.length, 1);
  const arena = plan.buffers[0]!;
  assert.equal(arena.offset, 0);
  assert.equal(arena.writable, true);

  const byName = new Map(plan.params.map((p) => [p.name, p]));
  const span = byName.get("arena");
  if (span === undefined || span.kind !== "span") return assert.fail("arena must plan as a span");
  assert.equal(span.reg, "rdi");
  assert.equal(span.offset, 0);
  assert.equal(span.len, 24);
  const size = byName.get("size");
  if (size === undefined || size.kind !== "int") return assert.fail("size must plan as an int");
  assert.equal(size.reg, "rsi");
  assert.equal(size.lo, 16);
  assert.equal(size.hi, 0);
  const align = byName.get("align");
  if (align === undefined || align.kind !== "int") return assert.fail("align must plan as an int");
  assert.equal(align.reg, "rdx");
  assert.equal(align.lo, 8);

  assert.equal(plan.returns.length, 1);
  const ret = plan.returns[0]!;
  if (ret.kind !== "ptr") return assert.fail("the return must plan as a pointer");
  assert.equal(ret.buffer, "arena");
  assert.equal(ret.offset, 8);
  assert.equal(plan.post.length, 1);
});

test("case planner shares one buffer between two spans and keeps their offsets distinct", () => {
  const one = oneCase("core/memmove@0.0.0", {
    name: "overlap_forward",
    buffers: { shared: "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f".replace(/ /g, "") },
    params: {
      dst: { buffer: "shared", offset: 0, len: 8 },
      src: { buffer: "shared", offset: 4, len: 8 },
      len: 8,
    },
    returns: { dst_out: { param: "dst" } },
    post: { shared: "04 05 06 07 08 09 0a 0b 08 09 0a 0b 0c 0d 0e 0f".replace(/ /g, "") },
  });
  const planned = planCase(one, loadContract("core/memmove@0.0.0"));
  assert.equal(planned.ok, true, planned.ok ? "" : `${planned.code}: ${planned.message}`);
  if (!planned.ok) return;
  const byName = new Map(planned.plan.params.map((p) => [p.name, p]));
  const dst = byName.get("dst");
  const src = byName.get("src");
  if (dst === undefined || dst.kind !== "span") return assert.fail("dst must plan as a span");
  if (src === undefined || src.kind !== "span") return assert.fail("src must plan as a span");
  assert.equal(dst.offset, 0);
  assert.equal(dst.len, 8);
  assert.equal(src.offset, 4);
  assert.equal(src.len, 8);
  const ret = planned.plan.returns[0]!;
  if (ret.kind !== "param") return assert.fail("dst_out must plan as a parameter alias");
  assert.equal(ret.param, "dst");
});

test("a vector parameter is planned into its xmm register, not refused", () => {
  const one = oneCase("math/vec3_dot@0.0.0", {
    name: "dot",
    params: {
      a: { bytes: "0000803f000000000000000000000000" },
      b: { bytes: "0000803f000000000000000000000000" },
    },
    returns: { dot: { bytes: "0000803f" } },
  });
  const planned = planCase(one, loadContract("math/vec3_dot@0.0.0"));
  assert.equal(planned.ok, true);
  if (!planned.ok) return;
  assert.deepEqual(Object.keys(planned.plan.vecs).sort(), ["xmm0", "xmm1"]);
  assert.equal(planned.plan.vecs["xmm0"]?.[0], 0x00);
  assert.equal(planned.plan.vecs["xmm0"]?.[3], 0x3f);
  assert.equal(planned.plan.returnRegs["dot"], "xmm0");
});

test("u64 split and join are exact at the 64-bit boundaries", () => {
  assert.deepEqual(splitU64("0"), { lo: 0, hi: 0 });
  assert.deepEqual(splitU64("4294967295"), { lo: 4294967295, hi: 0 });
  assert.deepEqual(splitU64("4294967296"), { lo: 0, hi: 1 });
  assert.deepEqual(splitU64("18446744073709551615"), { lo: 4294967295, hi: 4294967295 });
  for (const dec of ["0", "1", "4294967295", "4294967296", "12345678901234567890", "18446744073709551615"]) {
    const split = splitU64(dec);
    assert.equal(joinU64(split.lo, split.hi).dec, dec);
  }
});
