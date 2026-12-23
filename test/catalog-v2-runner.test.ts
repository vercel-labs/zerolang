import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { ROOT } from "./harness.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { CASES_SCHEMA_V2, parseCases } from "../src/catalog/cases.ts";
import { planCase } from "../src/catalog/case-runner.ts";
import { runPublicCases } from "../src/catalog/execute.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

function realContract(id: string): RoutineContract {
  const parsed = parseJson(readFileSync(join(ROOT, "catalog", id, "contract.json"), "utf8"));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) throw new Error("contract JSON did not parse");
  const contract = validateContract(parsed.value);
  assert.equal(contract.ok, true, contract.ok ? "" : JSON.stringify(contract.errors));
  if (!contract.ok) throw new Error("contract did not validate");
  return contract.value;
}

/** A contract for a routine with no parameters, shaped like a parsed one. */
function noParamContract(returnReg: string): RoutineContract {
  const base = realContract("arena/alloc@0.0.0");
  return {
    ...base,
    id: "test/no_params",
    abi: {
      ...base.abi,
      params: [],
      returns: [{ reg: returnReg, name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    },
  };
}

function casesFile(cases: unknown[]): unknown {
  return { schema: CASES_SCHEMA_V2, cases };
}

// mov eax, 42 ; ret
const RETURN_42 = [0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];
// mov rdi, 42 ; ret
const RETURN_42_IN_RDI = [0x48, 0xc7, 0xc7, 0x2a, 0x00, 0x00, 0x00, 0xc3];

test("a case with no parameters sends no register list and still runs", () => {
  const raw = parseJson(JSON.stringify(casesFile([{ name: "constant", params: {}, returns: { out: 42 } }])));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases("test/no_params", RETURN_42, raw.value, "linux-x86_64", noParamContract("rax"));
  if (report.host !== "") return; // no guest on this host
  assert.equal(report.executed, 1, JSON.stringify(report.cases));
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
  assert.equal(report.skipped, 0);
});

test("a return in rdi is read from the trace, not ignored", () => {
  const raw = parseJson(JSON.stringify(casesFile([{ name: "in_rdi", params: {}, returns: { out: 42 } }])));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases("test/no_params", RETURN_42_IN_RDI, raw.value, "linux-x86_64", noParamContract("rdi"));
  if (report.host !== "") return;
  assert.equal(report.executed, 1, JSON.stringify(report.cases));
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
});

test("the case image is padded so an aligned pointer stays aligned", () => {
  const contract = realContract("core/strlen@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        { name: "odd", buffers: { buf: "414243" }, params: { buf: { buffer: "buf", offset: 0, len: 3 }, max_len: 3 }, returns: { len: 1 } },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const cases = parseCases(raw.value, contract);
  assert.equal(cases.ok, true, cases.ok ? "" : cases.message);
  if (!cases.ok) return;
  const planned = planCase(cases.value.cases[0] as Parameters<typeof planCase>[0], contract);
  assert.equal(planned.ok, true, planned.ok ? "" : planned.message);
  if (!planned.ok) return;
  assert.equal(planned.plan.image.length % 16, 0, "the right-aligned base would be misaligned");
});

test("a vector case runs and its lane bytes are compared", () => {
  const contract = realContract("math/vec3_dot@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "vector",
          params: { a: { bytes: "00000000000000000000000000000000" }, b: { bytes: "00000000000000000000000000000000" } },
          returns: { dot: { bytes: "00000000" } },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const bytes = [0x0f, 0x28, 0xc1, 0xc3]; // movaps xmm0, xmm1 ; ret
  const report = runPublicCases("math/vec3_dot", bytes, raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.executed, 1, JSON.stringify(report.cases));
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
  assert.equal(report.skipped, 0);
});

/** mov eax, <imm32> ; movd xmm0, eax ; ret */
function xmm0Constant(imm: number): number[] {
  return [0xb8, imm & 0xff, (imm >>> 8) & 0xff, (imm >>> 16) & 0xff, (imm >>> 24) & 0xff, 0x66, 0x0f, 0x6e, 0xc0, 0xc3];
}

const F32_ONE = 0x3f800000;
const F32_NAN = 0x7fc00000;
const F32_INF = 0x7f800000;

test("a NaN lane fails a tolerance comparison instead of passing it", () => {
  const contract = realContract("math/vec3_dot@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "nan",
          params: { a: { bytes: "00000000000000000000000000000000" }, b: { bytes: "00000000000000000000000000000000" } },
          returns: { dot: { bytes: "0000803f", tolerance: 1e-6 } },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases("math/vec3_dot", xmm0Constant(F32_NAN), raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.failed, 1, JSON.stringify(report.cases));
  assert.match(report.cases[0]?.detail ?? "", /NaN/i);
});

test("an infinite lane fails a tolerance comparison against a finite expectation", () => {
  const contract = realContract("math/vec3_dot@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "inf",
          params: { a: { bytes: "00000000000000000000000000000000" }, b: { bytes: "00000000000000000000000000000000" } },
          returns: { dot: { bytes: "0000803f", tolerance: 1e-6 } },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases("math/vec3_dot", xmm0Constant(F32_INF), raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.failed, 1, JSON.stringify(report.cases));
});

test("a NaN lane in a vector return also fails", () => {
  const contract = realContract("math/vec3_norm@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "nan_lane",
          params: { v: { bytes: "0000803f000000000000000000000000" } },
          returns: { unit: { bytes: "0000803f000000000000000000000000", tolerance: 1e-6 } },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases("math/vec3_norm", xmm0Constant(F32_NAN), raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.failed, 1, JSON.stringify(report.cases));
});

test("a value inside the tolerance still passes", () => {
  const contract = realContract("math/vec3_dot@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "one",
          params: { a: { bytes: "00000000000000000000000000000000" }, b: { bytes: "00000000000000000000000000000000" } },
          returns: { dot: { bytes: "0000803f", tolerance: 1e-6 } },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases("math/vec3_dot", xmm0Constant(F32_ONE), raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
  assert.equal(report.executed, 1);
});

// mov rax, rdi ; ret  (writes nothing, returns its destination)
const NO_WRITE_RETURNING_DST = [0x48, 0x89, 0xf8, 0xc3];

test("a tolerant post image of the largest legal size compares in linear time", () => {
  /* Reading float lanes through hex strings rebuilt the image once per lane, so a bundle's
   * own 64 KiB post image cost quadratic work in the verifier process, which no guest limit
   * bounds. The expected image here differs from the untouched destination in its last lane
   * only, so the pass has to walk every lane and still finish at once. */
  const size = 65_536;
  const fill = "00".repeat(size);
  const last = fill.slice(0, size * 2 - 8) + "0000803f";
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "large_tolerant_image",
          buffers: { dst: fill, src: "" },
          params: {
            dst: { buffer: "dst", offset: 0, len: size },
            src: { buffer: "src", offset: 0, len: 0 },
            len: 0,
          },
          returns: { dst_out: { param: "dst" } },
          post: { dst: last },
          post_tolerance: 1e-5,
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const contract = realContract("core/memcpy@0.0.0");
  const started = Date.now();
  const report = runPublicCases(contract.id, NO_WRITE_RETURNING_DST, raw.value, "linux-x86_64", contract);
  const elapsed = Date.now() - started;
  if (report.host !== "") return; // no guest on this host
  const failed = report.cases.filter((item) => item.detail !== "matched");
  assert.equal(failed.length, 1, JSON.stringify(report.cases));
  assert.match(failed[0]?.detail ?? "", /lane 16383 /, "the last lane is the one that differs");
  assert.ok(elapsed < 1000, `the comparison took ${String(elapsed)} ms`);
});

test("a tolerant post image that is not whole 32-bit lanes is refused", () => {
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "partial_lane",
          buffers: { dst: "00000000aabb", src: "" },
          params: {
            dst: { buffer: "dst", offset: 0, len: 6 },
            src: { buffer: "src", offset: 0, len: 0 },
            len: 0,
          },
          returns: { dst_out: { param: "dst" } },
          post: { dst: "0000803faabb" },
          post_tolerance: 1e-5,
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("core/memcpy@0.0.0"));
  assert.equal(parsed.ok, false);
  if (parsed.ok) return;
  assert.match(parsed.message, /not a whole number of 32-bit lanes/);
});

/** The catalog's own memset bytes, so the test runs the routine the fixture names. */
function catalogCode(id: string): readonly number[] {
  const parsed = parseHexInput(readFileSync(join(ROOT, "catalog", id, "x86_64/code.hex"), "utf8"));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.error.code);
  if (!parsed.ok) throw new Error("code did not parse");
  return parsed.bytes;
}

test("a case with steps carries the image from one call to the next", () => {
  const contract = realContract("core/memset@0.0.0");
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "two_writes",
          buffers: { dst: "00".repeat(16), src: "" },
          steps: [
            {
              params: { dst: { buffer: "dst", offset: 0, len: 16 }, byte: 0x41, len: 4 },
              returns: { dst_out: { param: "dst" } },
              post: { dst: "41".repeat(4) + "00".repeat(12) },
            },
            {
              params: { dst: { buffer: "dst", offset: 0, len: 16 }, byte: 0x42, len: 2 },
              returns: { dst_out: { param: "dst" } },
              post: { dst: "42".repeat(2) + "41".repeat(2) + "00".repeat(12) },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const report = runPublicCases(contract.id, catalogCode("core/memset@0.0.0"), raw.value, "linux-x86_64", contract);
  if (report.host !== "") return; // no guest on this host
  assert.equal(report.executed, 1, JSON.stringify(report.cases));
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
});

test("a word buffer holds a real address into the pinned image", () => {
  /* The header names the start of the region, so the routine reads the address the image
   * actually landed at. If the pin were ignored the pointer would not be this region. */
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "reads_its_own_pointer",
          buffers: { region: "00".repeat(8), header: { size: 8, words: ["region+0"] } },
          params: {
            dst: { buffer: "header", offset: 0, len: 8 },
            src: { buffer: "header", offset: 0, len: 8 },
            len: 8,
          },
          returns: { dst_out: { param: "dst" } },
          post: { header: { size: 8, words: ["region+0"] } },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const contract = realContract("core/memcpy@0.0.0");
  const report = runPublicCases(contract.id, NO_WRITE_RETURNING_DST, raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
});

function refused(message: string, cases: unknown[]): string {
  const parsed = parseJson(JSON.stringify(casesFile(cases)));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return "";
  const result = parseCases(parsed.value, realContract("core/memset@0.0.0"));
  if (result.ok) return "";
  assert.match(result.message, new RegExp(message));
  return result.message;
}

test("a case that names steps and also top-level params is refused", () => {
  const message = refused("names steps and also top-level", [
    {
      name: "both",
      buffers: { dst: "00" },
      params: { dst: { buffer: "dst", offset: 0, len: 1 }, byte: 1, len: 1 },
      steps: [{ params: { dst: { buffer: "dst", offset: 0, len: 1 }, byte: 1, len: 1 }, returns: {} }],
    },
  ]);
  assert.notEqual(message, "");
});

test("a word buffer that points at a buffer the case does not declare is refused", () => {
  const message = refused("points buffer header at undeclared buffer elsewhere", [
    {
      name: "dangling",
      buffers: { header: { size: 8, words: ["elsewhere+0"] } },
      params: { dst: { buffer: "header", offset: 0, len: 8 }, byte: 1, len: 1 },
      returns: { dst_out: { param: "dst" } },
    },
  ]);
  assert.notEqual(message, "");
});
