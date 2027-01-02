import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { readCatalogContract, resolveCatalogRef } from "./harness.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { CASES_SCHEMA_V2, parseCases } from "../src/catalog/cases.ts";
import { planCase, planCaseSteps, type CasePlan } from "../src/catalog/case-runner.ts";
import { runPublicCases } from "../src/catalog/execute.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

function realContract(id: string): RoutineContract {
  const parsed = parseJson(JSON.stringify(readCatalogContract(resolveCatalogRef(id))));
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
  const parsed = parseHexInput(readFileSync(join(resolveCatalogRef(id), "code.hex"), "utf8"));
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

test("every step of a case shares one pinned address and one set of offsets", () => {
  /* Only the first step posts a word image, and the second passes a different buffer to the
   * same parameter. One layout for the case keeps the pin and the offsets the same for both. */
  const parsed = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "two_steps",
          /* The word form appears in the first step's post only, so a step planned on its own
           * would forget the pin even though the shared image now holds a pointer. */
          buffers: { region: "00".repeat(64), header: "00".repeat(8), other: "00".repeat(16) },
          steps: [
            {
              params: { dst: { buffer: "header", offset: 0, len: 8 }, byte: 1, len: 1 },
              returns: { dst_out: { param: "dst" } },
              post: { header: { size: 8, words: ["region+0"] } },
            },
            {
              params: { dst: { buffer: "other", offset: 0, len: 16 }, byte: 2, len: 1 },
              returns: { dst_out: { param: "dst" } },
              post: { other: "02" + "00".repeat(15) },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const result = parseCases(parsed.value, realContract("core/memset@0.0.0"));
  assert.equal(result.ok, true, result.ok ? "" : result.message);
  if (!result.ok) return;
  const one = result.value.cases[0];
  assert.ok(one !== undefined);
  if (one === undefined) return;
  const plans = planCaseSteps(one, realContract("core/memset@0.0.0"));
  assert.equal(plans.ok, true, plans.ok ? "" : plans.message);
  if (!plans.ok) return;
  assert.equal(plans.count, 2);
  const builtFirst = plans.planAt(0);
  const builtSecond = plans.planAt(1);
  assert.equal(builtFirst.ok, true);
  assert.equal(builtSecond.ok, true);
  if (!builtFirst.ok || !builtSecond.ok) return;
  const first = builtFirst.plan;
  const second = builtSecond.plan;
  assert.notEqual(first.inputAddr, undefined, "the case is pinned");
  assert.equal(second.inputAddr, first.inputAddr, "the second step keeps the same pinned address");
  assert.deepEqual(
    second.buffers.map((b) => `${b.name}@${String(b.offset)}`),
    first.buffers.map((b) => `${b.name}@${String(b.offset)}`),
    "every step uses the same buffer offsets",
  );
});

test("a fractional word in a buffer is refused instead of thrown", () => {
  const parsed = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "fraction",
          buffers: { header: { size: 8, words: [1.5] } },
          params: { dst: { buffer: "header", offset: 0, len: 8 }, byte: 1, len: 1 },
          returns: { dst_out: { param: "dst" } },
        },
      ]),
    ),
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const result = parseCases(parsed.value, realContract("core/memset@0.0.0"));
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.match(result.message, /neither hex nor 8-byte words/);
});

test("a case with more steps than the cap is refused", () => {
  const steps = [];
  for (let i = 0; i < 65; i++) {
    steps.push({
      params: { dst: { buffer: "dst", offset: 0, len: 1 }, byte: 1, len: 1 },
      returns: { dst_out: { param: "dst" } },
      post: { dst: "01" },
    });
  }
  const parsed = parseJson(JSON.stringify(casesFile([{ name: "too_many", buffers: { dst: "00" }, steps }])));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const result = parseCases(parsed.value, realContract("core/memset@0.0.0"));
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.match(result.message, /steps, more than the 64 a case may have/);
});

test("a file that asks for more planned bytes than the cap is refused", () => {
  /* Sixty-four steps over a 64 KiB buffer is four megabytes per case, so a few cases pass the
   * eight-megabyte budget the file may hold. */
  const big = "00".repeat(65_536);
  const steps = [];
  for (let i = 0; i < 48; i++) {
    steps.push({
      params: { dst: { buffer: "dst", offset: 0, len: 1 }, byte: 1, len: 1 },
      returns: { dst_out: { param: "dst" } },
    });
  }
  const cases = [
    { name: "wide_one", buffers: { dst: big }, steps },
    { name: "wide_two", buffers: { dst: big }, steps },
    { name: "wide_three", buffers: { dst: big }, steps },
  ];
  const parsed = parseJson(JSON.stringify(casesFile(cases)));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const result = parseCases(parsed.value, realContract("core/memset@0.0.0"));
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.match(result.message, /planned bytes/);
});

test("a one-process case refuses a post image before its last step", () => {
  const parsed = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "two_calls_one_image",
          buffers: { dst: "00".repeat(8) },
          same_process: true,
          steps: [
            {
              params: { dst: { buffer: "dst", offset: 0, len: 8 }, byte: 1, len: 1 },
              returns: { dst_out: { param: "dst" } },
              post: { dst: "01" + "00".repeat(7) },
            },
            {
              params: { dst: { buffer: "dst", offset: 0, len: 8 }, byte: 2, len: 1 },
              returns: { dst_out: { param: "dst" } },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const result = parseCases(parsed.value, realContract("core/memset@0.0.0"));
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.match(result.message, /posts an image in a run with one image/);
});

test("a one-process case with a single step checks the call it made", () => {
  /* The helper reports a calls list only for more than one call, so a single-call run has to
   * fall back to the run's own result or the count check would fail every time. */
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "one_call",
          buffers: { dst: "00".repeat(8) },
          same_process: true,
          steps: [
            {
              params: { dst: { buffer: "dst", offset: 0, len: 8 }, byte: 0x41, len: 2 },
              returns: { dst_out: { param: "dst" } },
              post: { dst: "41".repeat(2) + "00".repeat(6) },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const contract = realContract("core/memset@0.0.0");
  const report = runPublicCases(contract.id, catalogCode("core/memset@0.0.0"), raw.value, "linux-x86_64", contract);
  if (report.host !== "") return;
  assert.equal(report.failed, 0, JSON.stringify(report.cases));
});

test("a one-process case refuses inputs and expectations it could not give one call", () => {
  /* A vector parameter cannot be set per call, because the stub loads the vector registers once
   * before the first call. fresnel_schlick takes one, so a same-process case for it is refused
   * rather than run with the input dropped. */
  const vectors = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "vector_input",
          same_process: true,
          buffers: {},
          steps: [
            {
              params: { f0: { bytes: "00000000000000000000000000000000" }, cos_theta: { bytes: "0000803f" } },
              returns: { f: { bytes: "00000000000000000000000000000000" } },
            },
            {
              params: { f0: { bytes: "00000000000000000000000000000000" }, cos_theta: { bytes: "0000803f" } },
              returns: { f: { bytes: "00000000000000000000000000000000" } },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(vectors.ok, true);
  if (!vectors.ok) return;
  const fresnel = realContract("shade/fresnel_schlick@0.0.0");
  const report = runPublicCases(fresnel.id, catalogCode("shade/fresnel_schlick@0.0.0"), vectors.value, "linux-x86_64", fresnel);
  if (report.host !== "") return;
  const failed = report.cases.filter((item) => item.detail !== "matched");
  assert.equal(failed.length, 1, JSON.stringify(report.cases));
  assert.match(failed[0]?.detail ?? "", /case-same-process-vectors/);
});

test("a one-process case checks secondary GPR return expectations on every call without tracing", () => {
  /* guest-exec captures a final GPR snapshot at each call's return trap (`callRegisters`), so
   * every call in a same-process sequence can assert secondary return registers directly. */
  const matching = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "multi_call_gprs_ok",
          same_process: true,
          buffers: { buf: "313233" },
          steps: [
            {
              params: { buf: { buffer: "buf", offset: 0, len: 3 }, len: 3 },
              returns: { val: 123, status: 0, consumed: 3 },
            },
            {
              params: { buf: { buffer: "buf", offset: 0, len: 2 }, len: 2 },
              returns: { val: 12, status: 0, consumed: 2 },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(matching.ok, true);
  if (!matching.ok) return;
  const contract = realContract("core/parse_u64_dec@0.0.0");
  const okReport = runPublicCases(contract.id, catalogCode("core/parse_u64_dec@0.0.0"), matching.value, "linux-x86_64", contract);
  if (okReport.host !== "") return;
  assert.equal(okReport.failed, 0, JSON.stringify(okReport.cases));

  /* Negative: a wrong secondary GPR on step 1 still fails closed even when step 2 matches. */
  const badEarly = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "early_register_mismatch",
          same_process: true,
          buffers: { buf: "313233" },
          steps: [
            {
              params: { buf: { buffer: "buf", offset: 0, len: 3 }, len: 3 },
              returns: { val: 123, status: 1, consumed: 3 },
            },
            {
              params: { buf: { buffer: "buf", offset: 0, len: 3 }, len: 3 },
              returns: { val: 123, status: 0, consumed: 3 },
            },
          ],
        },
      ]),
    ),
  );
  assert.equal(badEarly.ok, true);
  if (!badEarly.ok) return;
  const badReport = runPublicCases(contract.id, catalogCode("core/parse_u64_dec@0.0.0"), badEarly.value, "linux-x86_64", contract);
  if (badReport.host !== "") return;
  const failed = badReport.cases.filter((item) => item.detail !== "matched");
  assert.equal(failed.length, 1, JSON.stringify(badReport.cases));
  assert.match(failed[0]?.detail ?? "", /step 1: status is 0x0, the case expects 0x0000000000000001/);
});

// mov rsi, rdi ; mov eax, 1 ; mov edi, 4 ; mov edx, 4 ; syscall ; ret -- writes four bytes to fd 4
const WRITE_FOUR = [0x48, 0x89, 0xfe, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x04, 0x00, 0x00, 0x00, 0xba, 0x04, 0x00, 0x00,
  0x00, 0x0f, 0x05, 0xc3];

test("a pipe expectation is compared in one spelling, whatever case the case used", () => {
  /* Uppercase, and written with a separator, which the helper would otherwise read differently. */
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [{
      name: "written in capitals",
      syscalls: ["write"],
      pipe_in: "DE_AD BE_EF",
      pipe_out: "AABBCCDD",
      buffers: { buf: "00000000" },
      params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4 }, count: 4 },
      returns: { bytes_written: 4 },
    }],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/write@0.0.0"));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.code);
  if (!parsed.ok) return;
  const single = parsed.value.cases[0];
  assert.ok(single !== undefined, "the case parsed");
  if (single === undefined) return;
  assert.equal(single.pipeIn, "deadbeef", "the pipe input is one spelling");
  assert.equal(single.pipeOut, "aabbccdd", "the expectation is one spelling");
});

// mov eax, 4 ; ret -- returns at once, writing nothing to the pipe
const WRITE_NOTHING = [0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3];

test("a case cannot ask for a pipe that stays open", () => {
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [{
      name: "open_pipe",
      syscalls: ["read"],
      pipe_in: "deadbeef",
      pipe_in_eof: false,
      buffers: { buf: "0000" },
      params: { fd: 3, buf: { buffer: "buf", offset: 0, len: 2 }, count: 2 },
      returns: { bytes_read: 2 },
    }],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/read@0.0.0"));
  assert.equal(parsed.ok, false, "an open pipe is not a case form any more");
  if (parsed.ok) return;
  assert.equal(parsed.code, "case-unknown-key", "the removed flag is refused by name");
});

test("a case that expects pipe bytes fails when the routine writes none", () => {
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "pipe_out_from_a_routine_that_writes_nothing",
          syscalls: ["write"],
          pipe_in: "deadbeef",
          pipe_out: "cafebabe",
          buffers: { buf: "00000000" },
          params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4 }, count: 4 },
          returns: { bytes_written: 4 },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const contract = realContract("sys/write@0.0.0");
  const report = runPublicCases(contract.id, WRITE_NOTHING, raw.value, "linux-x86_64", contract);
  if (report.host !== "") return; // no guest on this host
  assert.equal(report.failed, 1, JSON.stringify(report.cases));
  assert.match(report.cases[0]?.detail ?? "", /the pipe holds nothing, the case expects 4 bytes \(cafebabe\)/);
});

// mov rbx, 40 ; loop: mov eax, 1 ; syscall ; dec rbx ; jnz loop ; ret -- writes the descriptor and
// buffer the case names forty times, far past what a case can capture
const WRITE_PAST_THE_CAPTURE = [
  0x48, 0xc7, 0xc3, 0x28, 0x00, 0x00, 0x00, // mov rbx, 40
  0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (write)
  0x0f, 0x05, // syscall
  0x48, 0xff, 0xcb, // dec rbx
  0x75, 0xf4, // jnz -12
  0xc3, // ret
];

test("a routine that writes past the capture cannot satisfy a shorter expectation", () => {
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "writes_more_than_the_capture",
          syscalls: ["write"],
          pipe_out: "abab",
          buffers: { buf: "ab".repeat(4096) },
          params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4096 }, count: 4096 },
          returns: { bytes_written: 4096 },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const contract = realContract("sys/write@0.0.0");
  const report = runPublicCases(contract.id, WRITE_PAST_THE_CAPTURE, raw.value, "linux-x86_64", contract);
  if (report.host !== "") return; // no guest on this host
  assert.equal(report.failed, 1, JSON.stringify(report.cases));
  assert.match(report.cases[0]?.detail ?? "", /wrote past the 2 bytes the case expects/);
});

// mov eax, 1 (write) ; syscall ; ret -- writes whatever the case's registers name
const WRITE_AS_THE_CASE_SAYS = [0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];

test("a pipe mismatch names sizes and prefixes, never the whole image", () => {
  const raw = parseJson(
    JSON.stringify(
      casesFile([
        {
          name: "short_write_against_a_long_expectation",
          syscalls: ["write"],
          pipe_out: "ab".repeat(4096),
          buffers: { buf: "00000000" },
          params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4 }, count: 4 },
          returns: { bytes_written: 4 },
        },
      ]),
    ),
  );
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const contract = realContract("sys/write@0.0.0");
  const report = runPublicCases(contract.id, WRITE_AS_THE_CASE_SAYS, raw.value, "linux-x86_64", contract);
  if (report.host !== "") return; // no guest on this host
  const detail = report.cases[0]?.detail ?? "";
  assert.equal(report.failed, 1, JSON.stringify(report.cases));
  assert.match(detail, /the pipe holds 4 bytes \(00000000\), the case expects 4096 bytes \(abab/);
  assert.ok(detail.length < 200, `the message is ${String(detail.length)} characters`);
});

test("a sink case gives the pipe and checks only the return", () => {
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [{
      name: "sink",
      syscalls: ["write"],
      pipe_out_sink: true,
      buffers: { buf: "00000000" },
      params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4 }, count: 4 },
      returns: { bytes_written: 4 },
    }],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/write@0.0.0"));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.code);
  if (!parsed.ok) return;
  const single = parsed.value.cases[0];
  assert.ok(single !== undefined);
  if (single === undefined) return;
  assert.equal(single.pipeOutSink, true);
  assert.equal(single.pipeOut, undefined, "a sink case states no pipe bytes");
});

test("a case cannot both expect pipe bytes and discard them", () => {
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [{
      name: "both",
      syscalls: ["write"],
      pipe_out: "00000000",
      pipe_out_sink: true,
      buffers: { buf: "00000000" },
      params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4 }, count: 4 },
      returns: { bytes_written: 4 },
    }],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/write@0.0.0"));
  assert.equal(parsed.ok, false);
  if (parsed.ok) return;
  assert.equal(parsed.code, "case-pipe-out-sink");
});

test("a case may ask for a writable mapping its contract calls read-only", () => {
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [
      {
        name: "read_only",
        buffers: { word: "0300000000000000" },
        params: { uaddr: { buffer: "word", offset: 0, len: 8 }, expected: 2 },
        returns: { status: -11 },
      },
      {
        name: "writable",
        rw_input: true,
        buffers: { word: "0300000000000000" },
        params: { uaddr: { buffer: "word", offset: 0, len: 8 }, expected: 2 },
        returns: { status: -11 },
      },
    ],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/futex_wait@0.0.0"));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.code);
  if (!parsed.ok) return;
  assert.equal(parsed.value.cases[0]?.rwInput, false, "read-only unless the case asks");
  assert.equal(parsed.value.cases[1]?.rwInput, true, "the case asked for a writable mapping");
});

test("rw_input only accepts true", () => {
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [{
      name: "no",
      rw_input: false,
      buffers: { word: "0300000000000000" },
      params: { uaddr: { buffer: "word", offset: 0, len: 8 }, expected: 2 },
      returns: { status: -11 },
    }],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/futex_wait@0.0.0"));
  assert.equal(parsed.ok, false);
  if (parsed.ok) return;
  assert.equal(parsed.code, "case-rw-input");
});

test("a case names files the guest finds in its fixture directory", () => {
  const raw = parseJson(JSON.stringify({
    schema: "zerolang-catalog-cases-v2",
    cases: [{
      name: "with_files",
      syscalls: ["open"],
      files: { "present.txt": "6869" },
      buffers: { path: "2f666978747572652f70726573656e742e74787400" },
      params: { pathname: { buffer: "path", offset: 0, len: 21 }, flags: 0, mode: 0 },
      returns: { fd: -2 },
    }],
  }));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const parsed = parseCases(raw.value, realContract("sys/open@0.0.0"));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.code);
  if (!parsed.ok) return;
  assert.deepEqual(parsed.value.cases[0]?.files, { "present.txt": "6869" }, "the file is kept as bytes");
});

test("a file name a guest could not open is refused", () => {
  for (const name of ["../escape.txt", "sub/dir.txt", "", "a".repeat(65)]) {
    const raw = parseJson(JSON.stringify({
      schema: "zerolang-catalog-cases-v2",
      cases: [{
        name: "bad_name",
        syscalls: ["open"],
        files: { [name]: "6869" },
        buffers: { path: "2f666978747572652f612e74787400" },
        params: { pathname: { buffer: "path", offset: 0, len: 15 }, flags: 0, mode: 0 },
        returns: { fd: -2 },
      }],
    }));
    assert.equal(raw.ok, true);
    if (!raw.ok) return;
    const parsed = parseCases(raw.value, realContract("sys/open@0.0.0"));
    assert.equal(parsed.ok, false, `the name ${JSON.stringify(name)} is refused`);
    if (parsed.ok) return;
    assert.equal(parsed.code, "case-file-name");
  }
});
