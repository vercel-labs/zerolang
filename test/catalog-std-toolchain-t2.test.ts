import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { CASES_SCHEMA_V2, parseCases } from "../src/catalog/cases.ts";
import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyContractBytes } from "../src/catalog/verify.ts";
import { findTemplate } from "../src/templates/templates.ts";
import {
  STANDALONE_CPU_GATE_AVX2_BYTES,
  STANDALONE_CPU_GATE_AVX512_BYTES,
  verifyElf,
} from "../src/verify/elf.ts";
import { AVX2_PROFILE, AVX512_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

function sha256Hex(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
}

function f64Hex(n: number): string {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setFloat64(0, n, true);
  return Buffer.from(buf).toString("hex");
}

function makeF64AddContract(overrides?: {
  schema?: string;
  isa_profile?: string;
  paramReg?: string;
}): Record<string, unknown> {
  // addsd xmm0, xmm1 ; ret
  const code = [0xf2, 0x0f, 0x58, 0xc1, 0xc3];
  return {
    schema: overrides?.schema ?? "zerolang-contract-v2",
    id: "math/f64_add",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: overrides?.isa_profile ?? "zerolang-simd-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Hex(code),
    code_bytes: code.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: overrides?.paramReg ?? "xmm0", name: "a", kind: "f64" },
        { reg: "xmm1", name: "b", kind: "f64" },
      ],
      returns: [{ reg: "xmm0", name: "sum", kind: "f64" }],
      clobbers: ["xmm0"],
      preserves: [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "flags",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
        "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
      ],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };
}

function mustValidate(obj: Record<string, unknown>): RoutineContract {
  const parsed = parseJson(JSON.stringify(obj));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("json parse failed");
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true, validated.ok ? "" : JSON.stringify(validated.errors));
  if (!validated.ok) throw new Error("contract invalid");
  return validated.value;
}

test("f64 contract schema validates, verifies addsd bytes, and fails closed on v1 / non-vector / GPR misuse", () => {
  const contract = mustValidate(makeF64AddContract());
  const code = [0xf2, 0x0f, 0x58, 0xc1, 0xc3];
  const ver = verifyContractBytes(contract, code);
  assert.equal(ver.ok, true, `${ver.code}: ${ver.message}`);

  // Negative 1: v1 contract schema refuses f64
  const v1Parsed = parseJson(JSON.stringify(makeF64AddContract({ schema: "zerolang-contract-v1" })));
  assert.equal(v1Parsed.ok, true);
  if (v1Parsed.ok) {
    const res = validateContract(v1Parsed.value);
    assert.equal(res.ok, false);
  }

  // Negative 2: scalar zerolang-leaf-v1 profile refuses f64
  const scalarParsed = parseJson(JSON.stringify(makeF64AddContract({ isa_profile: "zerolang-leaf-v1" })));
  assert.equal(scalarParsed.ok, true);
  if (scalarParsed.ok) {
    const res = validateContract(scalarParsed.value);
    assert.equal(res.ok, false);
  }

  // Negative 3: GPR register refused for f64 param
  const gprParsed = parseJson(JSON.stringify(makeF64AddContract({ paramReg: "rdi" })));
  assert.equal(gprParsed.ok, true);
  if (gprParsed.ok) {
    const res = validateContract(gprParsed.value);
    assert.equal(res.ok, false);
  }
});

test("f64 v2 executable cases verify exact bytes, tolerances, width refusal, and NaN fail-closed", () => {
  const contract = mustValidate(makeF64AddContract());
  const code = [0xf2, 0x0f, 0x58, 0xc1, 0xc3];

  // Positive: exact + tolerance cases
  const okRaw = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "exact_1_5_plus_2_25",
          params: { a: { bytes: f64Hex(1.5) }, b: { bytes: f64Hex(2.25) } },
          returns: { sum: { bytes: f64Hex(3.75) } },
        },
        {
          name: "tol_0_1_plus_0_2",
          params: { a: { bytes: f64Hex(0.1) }, b: { bytes: f64Hex(0.2) } },
          returns: { sum: { bytes: f64Hex(0.3), tolerance: 1e-12 } },
        },
      ],
    }),
  );
  assert.equal(okRaw.ok, true);
  if (okRaw.ok) {
    const report = runPublicCases("math/f64_add", code, okRaw.value, "linux-x86_64", contract);
    if (report.host === "") {
      assert.equal(report.executed, 2, JSON.stringify(report.cases));
      assert.equal(report.failed, 0, JSON.stringify(report.cases));
      assert.equal(report.skipped, 0);
    }
  }

  // Negative 1: 4-byte f32 payload passed for an 8-byte f64 parameter fails parseCases
  const badWidth = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "bad_width",
          params: { a: { bytes: "0000803f" }, b: { bytes: f64Hex(1.0) } },
          returns: { sum: { bytes: f64Hex(2.0) } },
        },
      ],
    }),
  );
  assert.equal(badWidth.ok, true);
  if (badWidth.ok) {
    const parsed = parseCases(badWidth.value, contract);
    assert.equal(parsed.ok, false);
  }

  // Negative 2: NaN return against finite expectation with large tolerance must FAIL
  const nanRaw = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "nan_fails_tolerance",
          params: { a: { bytes: f64Hex(Number.NaN) }, b: { bytes: f64Hex(1.0) } },
          returns: { sum: { bytes: f64Hex(0.0), tolerance: 1.0 } },
        },
      ],
    }),
  );
  assert.equal(nanRaw.ok, true);
  if (nanRaw.ok) {
    const report = runPublicCases("math/f64_add", code, nanRaw.value, "linux-x86_64", contract);
    if (report.host === "") {
      assert.equal(report.executed, 1);
      assert.equal(report.failed, 1, "NaN f64 must fail tolerance comparison against finite 0.0");
    }
  }
});

function buildStandaloneImage(
  templateName: string,
  gateBytes: readonly number[],
  bodyHex: string,
): { image: number[]; gateLen: number; bodyLen: number } {
  const tpl = findTemplate(templateName);
  assert.ok(tpl !== null, `missing template ${templateName}`);
  const img = new Array<number>(tpl.image_size).fill(0);
  const hdr = parseHexInput(tpl.header_hex);
  assert.equal(hdr.ok, true);
  if (hdr.ok) {
    for (let i = 0; i < hdr.bytes.length; i++) img[i] = hdr.bytes[i] as number;
  }
  for (let i = 0x1000; i < tpl.image_size; i++) img[i] = 0xcc;
  for (let i = 0; i < gateBytes.length; i++) img[0x1000 + i] = gateBytes[i] as number;
  const body = parseHexInput(bodyHex);
  assert.equal(body.ok, true);
  const bodyBytes = body.ok ? body.bytes : [];
  for (let i = 0; i < bodyBytes.length; i++) img[0x1000 + gateBytes.length + i] = bodyBytes[i] as number;
  return { image: img, gateLen: gateBytes.length, bodyLen: bodyBytes.length };
}

test("standalone ELF verifies pinned AVX2 and AVX-512 startup CPU gates and fails closed on missing, tampered, or under-leveled gates", () => {
  // vpxor ymm0, ymm0, ymm0 ; vzeroupper ; nop
  const avx2Body = "c5 fd ef c0 c5 f8 77 90";
  // vpxord zmm0, zmm0, zmm0 ; vzeroupper ; nop
  const avx512Body = "62 f1 7d 48 ef c0 c5 f8 77 90";

  // Positive 1 (Style A): standalone AVX2 ELF with pinned gate at e_entry, authored range right after gate
  const avx2Ok = buildStandaloneImage("elf64-pie-avx2", STANDALONE_CPU_GATE_AVX2_BYTES, avx2Body);
  const repA = verifyElf(avx2Ok.image, {
    layout: "standalone",
    profile: AVX2_PROFILE,
    ranges: [
      {
        range_id: "main",
        file_offset: 0x1000 + avx2Ok.gateLen,
        capacity: avx2Ok.bodyLen,
        used_length: avx2Ok.bodyLen,
        allowed_edges: [],
      },
    ],
  });
  assert.equal(repA.ok, true, `${repA.code}: ${repA.message}`);

  // Positive 2 (Style B): standalone AVX2 ELF with unified entry range covering gate + body
  const repB = verifyElf(avx2Ok.image, {
    layout: "standalone",
    profile: AVX2_PROFILE,
    ranges: [
      {
        range_id: "entry",
        file_offset: 0x1000,
        capacity: avx2Ok.gateLen + avx2Ok.bodyLen,
        used_length: avx2Ok.gateLen + avx2Ok.bodyLen,
        allowed_edges: [],
      },
    ],
  });
  assert.equal(repB.ok, true, `${repB.code}: ${repB.message}`);

  // Positive 3: standalone AVX-512 ELF with pinned v4 gate at e_entry
  const avx512Ok = buildStandaloneImage("elf64-pie-avx512", STANDALONE_CPU_GATE_AVX512_BYTES, avx512Body);
  const repV4 = verifyElf(avx512Ok.image, {
    layout: "standalone",
    profile: AVX512_PROFILE,
    ranges: [
      {
        range_id: "main",
        file_offset: 0x1000 + avx512Ok.gateLen,
        capacity: avx512Ok.bodyLen,
        used_length: avx512Ok.bodyLen,
        allowed_edges: [],
      },
    ],
  });
  assert.equal(repV4.ok, true, `${repV4.code}: ${repV4.message}`);

  // Negative 1: standalone AVX2 ELF with NO CPU gate at e_entry fails closed with elf-missing-cpu-gate
  const noGate = buildStandaloneImage("elf64-pie-avx2", [], avx2Body);
  const repNoGate = verifyElf(noGate.image, {
    layout: "standalone",
    profile: AVX2_PROFILE,
    ranges: [
      {
        range_id: "main",
        file_offset: 0x1000,
        capacity: noGate.bodyLen,
        used_length: noGate.bodyLen,
        allowed_edges: [],
      },
    ],
  });
  assert.equal(repNoGate.ok, false);
  assert.equal(repNoGate.code, "elf-missing-cpu-gate");

  // Negative 2: 1-byte tampered CPU gate fails closed
  const tampered = avx2Ok.image.slice();
  tampered[0x1000 + 20] = (tampered[0x1000 + 20] as number) ^ 0x01;
  const repTampered = verifyElf(tampered, {
    layout: "standalone",
    profile: AVX2_PROFILE,
    ranges: [
      {
        range_id: "entry",
        file_offset: 0x1000,
        capacity: avx2Ok.gateLen + avx2Ok.bodyLen,
        used_length: avx2Ok.gateLen + avx2Ok.bodyLen,
        allowed_edges: [],
      },
    ],
  });
  assert.equal(repTampered.ok, false);

  // Negative 3: standalone AVX-512 ELF with only an AVX2 (v3) CPU gate fails closed with elf-missing-cpu-gate
  const underLeveled = buildStandaloneImage("elf64-pie-avx512", STANDALONE_CPU_GATE_AVX2_BYTES, avx512Body);
  const repUnder = verifyElf(underLeveled.image, {
    layout: "standalone",
    profile: AVX512_PROFILE,
    ranges: [
      {
        range_id: "main",
        file_offset: 0x1000 + underLeveled.gateLen,
        capacity: underLeveled.bodyLen,
        used_length: underLeveled.bodyLen,
        allowed_edges: [],
      },
    ],
  });
  assert.equal(repUnder.ok, false);
  assert.equal(repUnder.code, "elf-missing-cpu-gate");
});
