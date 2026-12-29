import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, sha256Buffer, computeTestsDigest } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { REG64, REG_XMM } from "../src/verify/isa-profile.ts";
import { ROOT, runCli } from "./harness.ts";

type VerifyBundleReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  offset: number | null;
  bytesHex: string | null;
  facts: {
    bytes: number;
    instructions: number;
    loops: number;
    stackBytes: number;
    isaProfile: string;
    verificationMode: string;
    oracleName: string;
  } | null;
};

function allXmmExcept(excluded: readonly string[]): string[] {
  return REG_XMM.filter((x) => excluded.indexOf(x) < 0);
}

function allGprExcept(excluded: readonly string[]): string[] {
  return REG64.filter((r) => excluded.indexOf(r) < 0);
}

function hexToBuf(hex: string): Buffer {
  const parts = hex.trim().split(/\s+/).filter((s) => s.length > 0);
  return Buffer.from(parts.map((p) => Number.parseInt(p, 16)));
}

function makeSimdContract(
  codeBytes: Buffer,
  opts: {
    id?: string;
    schema?: string;
    isaProfile?: string;
    params?: Record<string, unknown>[];
    returns?: Record<string, unknown>[];
    clobbers?: string[];
    preserves?: string[];
    stackBytes?: number;
    stackAlign?: 8 | 16;
    sideEffect?: string;
    terminationKind?: string;
    maxIterations?: Record<string, unknown> | null;
    rodata?: Buffer | null;
  } = {},
): Record<string, unknown> {
  const rodataSpec =
    opts.rodata !== undefined && opts.rodata !== null
      ? { sha256: sha256Buffer(opts.rodata), bytes: opts.rodata.length, align: 16 }
      : null;
  const clobbers = opts.clobbers ?? ["xmm0", "xmm1", "xmm2", "flags"];
  const schema = opts.schema ?? "zerolang-contract-v2";
  const isaProfile = opts.isaProfile ?? "zerolang-simd-v1";
  const trackXmm = schema === "zerolang-contract-v2" && isaProfile === "zerolang-simd-v1";
  const preserves =
    opts.preserves ??
    [
      ...allGprExcept(clobbers),
      ...(clobbers.indexOf("flags") >= 0 ? [] : ["flags"]),
      ...(trackXmm ? allXmmExcept(clobbers) : []),
    ];

  return {
    schema,
    id: opts.id ?? "math/vec3_dot",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(codeBytes),
    code_bytes: codeBytes.length,
    rodata: rodataSpec,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params ?? [
        { reg: "xmm0", name: "a", kind: "vec4f", finite_only: true },
        { reg: "xmm1", name: "b", kind: "vec4f", finite_only: true },
      ],
      returns: opts.returns ?? [{ reg: "xmm0", name: "dot", kind: "f32", finite_only: true }],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: opts.terminationKind ?? "straight_line",
      max_iterations: opts.maxIterations ?? null,
    },
  };
}

function writeTempBundle(
  codeHex: string,
  contractObj: Record<string, unknown>,
  opts: { rodata?: Buffer | null; tamperBin?: boolean } = {},
): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pr2-bundle-"));
  mkdirSync(join(dir, "tests"), { recursive: true });
  mkdirSync(join(dir, "x86_64"), { recursive: true });
  const binBuf = hexToBuf(codeHex);
  const files: { path: string; data: Buffer }[] = [
    { path: "intent.md", data: Buffer.from("# test routine\n", "utf8") },
    { path: "tests/public.json", data: Buffer.from('{"cases":[]}\n', "utf8") },
    { path: "contract.json", data: Buffer.from(JSON.stringify(contractObj, null, 2) + "\n", "utf8") },
    { path: "x86_64/convention.md", data: Buffer.from("# test convention\n", "utf8") },
    { path: "x86_64/proof-card.md", data: Buffer.from("# test proof card\n", "utf8") },
    { path: "x86_64/code.hex", data: Buffer.from(codeHex + "\n", "utf8") },
  ];
  if (opts.rodata !== undefined && opts.rodata !== null) {
    const rdHex = "0000: " + Array.from(opts.rodata, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
    files.push({ path: "x86_64/rodata.hex", data: Buffer.from(rdHex, "utf8") });
  }
  const manifestFiles: Record<string, string> = {};
  const entries: { path: string; sha256: string }[] = [];
  for (const f of files) {
    writeFileSync(join(dir, f.path), f.data);
    const d = sha256Buffer(f.data);
    manifestFiles[f.path] = d;
    entries.push({ path: f.path, sha256: d });
  }
  const manifest = {
    schema: "zerolang-manifest-v1",
    id: contractObj["id"],
    version: contractObj["version"],
    files: manifestFiles,
    bundle_digest: computeBundleDigest(entries),
    tests_digest: computeTestsDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
  if (opts.tamperBin) {
    const tampered = Buffer.from(binBuf);
    tampered[0] = (tampered[0] as number) ^ 0xff;
    const tamperedHex = Array.from(tampered, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
    writeFileSync(join(dir, "x86_64", "code.hex"), tamperedHex, "utf8");
  }
  return dir;
}

function parseContractObj(obj: Record<string, unknown>) {
  const parsed = parseJson(JSON.stringify(obj));
  if (parsed.ok === false) throw new Error(parsed.message);
  return validateContract(parsed.value);
}

test("zerolang-contract-v2 accepts valid f32/vec4f XMM contracts and refuses invalid ones", () => {
  const code = hexToBuf("0f 59 c1 c3");
  const valid = makeSimdContract(code);
  assert.equal(parseContractObj(valid).ok, true);

  // Refuses float param in zerolang-contract-v1
  const v1Float = makeSimdContract(code, { schema: "zerolang-contract-v1" });
  assert.equal(parseContractObj(v1Float).ok, false);

  // Refuses float param in non-SIMD profile
  const leafFloat = makeSimdContract(code, { isaProfile: "zerolang-leaf-v1" });
  assert.equal(parseContractObj(leafFloat).ok, false);

  // Refuses GPR register on f32 param
  const gprOnFloat = makeSimdContract(code, {
    params: [{ reg: "rdi", name: "x", kind: "f32" }],
  });
  assert.equal(parseContractObj(gprOnFloat).ok, false);

  // Refuses XMM register on int param
  const xmmOnInt = makeSimdContract(code, {
    params: [{ reg: "xmm0", name: "n", kind: "int", width: 32, signed: false, min: 0, max: 10 }],
  });
  assert.equal(parseContractObj(xmmOnInt).ok, false);

  // Refuses missing XMM register in clobbers/preserves partition
  const missingXmm = makeSimdContract(code);
  const abi = missingXmm["abi"] as Record<string, unknown>;
  abi["preserves"] = (abi["preserves"] as string[]).filter((r) => r !== "xmm15");
  assert.equal(parseContractObj(missingXmm).ok, false);

  // Refuses float return listed in preserves
  const retInPreserves = makeSimdContract(code, {
    clobbers: ["xmm1", "flags"],
    preserves: [...REG64, ...allXmmExcept(["xmm1"])],
  });
  assert.equal(parseContractObj(retInPreserves).ok, false);
});

/**
 * Bundles waiting on prover (proofs L2) with audited entries in `catalog/exceptions.json`.
 * Without an exception, the catalog verifier fails closed on each of them.
 */
const CATALOG_VERIFY_REFUSALS: ReadonlyMap<string, string> = new Map([]);

test("zero catalog verify --dir verifies every catalog bundle and fails closed on the audited exceptions", () => {
  const root = join(ROOT, "catalog");
  let verified = 0;
  let refused = 0;
  let total = 0;
  for (const dom of readdirSync(root).sort()) {
    const dp = join(root, dom);
    if (!statSync(dp).isDirectory()) continue;
    for (const dir of readdirSync(dp).sort()) {
      const key = `${dom}/${dir}`;
      const full = join(dp, dir);
      total += 1;
      const contractJson = JSON.parse(readFileSync(join(full, "contract.json"), "utf8")) as {
        wasm_features?: string[];
      };
      const expectedRefusal = CATALOG_VERIFY_REFUSALS.get(key);
      if (expectedRefusal !== undefined) {
        const report = verifyCatalogBundle(full);
        assert.equal(report.ok, false, `${key}: expected fail-closed refusal ${expectedRefusal}`);
        assert.equal(report.code, expectedRefusal, `${key}: ${report.code}: ${report.message}`);
        refused += 1;
      } else if (Array.isArray(contractJson.wasm_features) && contractJson.wasm_features.length > 0) {
        const unauth = verifyCatalogBundle(full);
        assert.equal(unauth.ok, false, `${key}: expected fail-closed wasm-feature-unauthorized without features`);
        assert.equal(unauth.code, "wasm-feature-unauthorized", `${key}: ${unauth.code}: ${unauth.message}`);
        const report = verifyCatalogBundle(full, true, {
          tailCall: contractJson.wasm_features.includes("tail-call"),
          relaxedSimd: contractJson.wasm_features.includes("relaxed-simd"),
          wideArithmetic: contractJson.wasm_features.includes("wide-arithmetic"),
        });
        assert.equal(report.ok, true, `${key}: ${report.code}: ${report.message}`);
        verified += 1;
      } else {
        const report = verifyCatalogBundle(full);
        assert.equal(report.ok, true, `${key}: ${report.code}: ${report.message}`);
        verified += 1;
      }
    }
  }
  // Every bundle in the corpus is accounted for: verified plus the audited refusals.
  assert.equal(verified + refused, total, `catalog bundles: ${String(verified)} verified + ${String(refused)} refused != ${String(total)}`);
  assert.equal(refused, CATALOG_VERIFY_REFUSALS.size);
  assert.ok(total > CATALOG_VERIFY_REFUSALS.size, `catalog corpus is only ${String(total)} bundles`);

  // Also test CLI invocation on one self_verified and one audited_syscall_primitive bundle
  const cliSelf = runCli(["catalog", "verify", "--dir", join(ROOT, "catalog/core/x86_64/memcpy@0.0.0"), "--json"]);
  assert.equal(cliSelf.status, 0, cliSelf.stdout + cliSelf.stderr);
  const selfReport = JSON.parse(cliSelf.stdout) as VerifyBundleReport;
  assert.equal(selfReport.ok, true);
  assert.equal(selfReport.code, "verified");

  const cliSys = runCli(["catalog", "verify", "--dir", join(ROOT, "catalog/sys/x86_64/write_all@0.0.0"), "--json"]);
  assert.equal(cliSys.status, 0, cliSys.stdout + cliSys.stderr);
  const sysReport = JSON.parse(cliSys.stdout) as VerifyBundleReport;
  assert.equal(sysReport.ok, true);
  assert.equal(sysReport.code, "audited-syscall-verified");

  // Usage error without --dir
  assert.equal(runCli(["catalog", "verify"]).status, 2);
});

test("zero catalog verify accepts pure SSE2 vec3_dot and multi-region framebuf+rodata+stack SIMD bundle", () => {
  // 1. Pure SSE2 vec3_dot: mulps xmm0,xmm1; movaps xmm2,xmm0; shufps xmm2,xmm2,0x55; addss xmm0,xmm2; movhlps xmm2,xmm0; addss xmm0,xmm2; ret
  const dotHex = "0f 59 c1 0f 28 d0 0f c6 d2 55 f3 0f 58 c2 0f 12 d0 f3 0f 58 c2 c3";
  const dotDir = writeTempBundle(dotHex, makeSimdContract(hexToBuf(dotHex)));
  try {
    const res = runCli(["catalog", "verify", "--dir", dotDir, "--json"]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rep = JSON.parse(res.stdout) as VerifyBundleReport;
    assert.equal(rep.ok, true);
    assert.equal(rep.code, "verified");
    assert.equal(rep.facts?.isaProfile, "zerolang-simd-v1");
    assert.equal(rep.facts?.stackBytes, 0);
  } finally {
    rmSync(dotDir, { recursive: true, force: true });
  }

  // 2. Multi-region writable framebuf + rodata with exact_rodata_digest + push rbx + aligned 32-byte local stack frame
  // push rbx; sub rsp, 0x20; movaps xmm0,[rsi]; mulps xmm0,[rdx]; movaps [rsp],xmm0; movaps xmm1,[rsp]; movaps [rdi],xmm1; add rsp,0x20; pop rbx; ret
  const rodata = Buffer.alloc(16, 0);
  const roDigest = "sha256:" + createHash("sha256").update(rodata).digest("hex");
  const fbHex = "53 48 83 ec 20 0f 28 06 0f 59 02 0f 29 04 24 0f 28 0c 24 0f 29 0f 48 83 c4 20 5b c3";
  const fbContract = makeSimdContract(hexToBuf(fbHex), {
    id: "img/scale_pixel",
    rodata,
    stackBytes: 40,
    stackAlign: 16,
    sideEffect: "mem_write",
    params: [
      { reg: "rdi", name: "dst", kind: "ptr", access: "write", regions: ["framebuf"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false },
      { reg: "rsi", name: "src", kind: "ptr", access: "read", regions: ["framebuf", "scratch"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false },
      { reg: "rdx", name: "gain", kind: "ptr", access: "read", regions: ["rodata"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false, exact_rodata_digest: roDigest },
    ],
    returns: [],
    clobbers: ["xmm0", "xmm1", "flags"],
  });
  const fbDir = writeTempBundle(fbHex, fbContract, { rodata });
  try {
    const rep = verifyCatalogBundle(fbDir);
    assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
    assert.equal(rep.facts?.stackBytes, 40);
  } finally {
    rmSync(fbDir, { recursive: true, force: true });
  }
});

test("catalog verify enforces AVX-512 mask preservation the way it enforces vector and GPR preservation", () => {
  // kmovw k1, edx; ret -- a routine that writes the mask register it promises to preserve.
  const writesPreservedHex = "c5 f8 92 ca c3";
  const failing = writeTempBundle(
    writesPreservedHex,
    makeSimdContract(hexToBuf(writesPreservedHex), {
      id: "simd/kmask_preserve_fail",
      isaProfile: "zerolang-avx512-v1",
      params: [],
      returns: [],
      clobbers: [],
      preserves: [...allGprExcept([]), "flags", "k1"],
    }),
  );
  try {
    const rep = verifyCatalogBundle(failing);
    assert.equal(rep.ok, false, `clobbering a preserved mask register must fail closed (${rep.code}: ${rep.message})`);
    assert.equal(rep.code, "clobber-violation", rep.message);
  } finally {
    rmSync(failing, { recursive: true, force: true });
  }

  // kmovw edx, k1; ret -- moves a mask into a GPR, which only reads k1, so k1 stays preserved.
  const readsMaskHex = "c5 f8 93 ca c3";
  const readsMask = writeTempBundle(
    readsMaskHex,
    makeSimdContract(hexToBuf(readsMaskHex), {
      id: "simd/kmask_read_pass",
      isaProfile: "zerolang-avx512-v1",
      params: [],
      returns: [],
      clobbers: ["rcx", "flags"],
      preserves: [...allGprExcept(["rcx"]), "k1"],
    }),
  );
  try {
    const rep = verifyCatalogBundle(readsMask);
    assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
  } finally {
    rmSync(readsMask, { recursive: true, force: true });
  }

  // kortestw k1, k2; ret -- tests two masks and writes flags only, so both stay preserved.
  const testsMasksHex = "c5 f8 98 ca c3";
  const testsMasks = writeTempBundle(
    testsMasksHex,
    makeSimdContract(hexToBuf(testsMasksHex), {
      id: "simd/kmask_test_pass",
      isaProfile: "zerolang-avx512-v1",
      params: [],
      returns: [],
      clobbers: ["flags"],
      preserves: [...allGprExcept([]), "k1", "k2"],
    }),
  );
  try {
    const rep = verifyCatalogBundle(testsMasks);
    assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
  } finally {
    rmSync(testsMasks, { recursive: true, force: true });
  }

  // kxorw k1, k1, k1; ret -- writes only k1, which it declares as a clobber, while k2 stays intact.
  const clobbersOtherHex = "c5 f4 47 c9 c3";
  const passing = writeTempBundle(
    clobbersOtherHex,
    makeSimdContract(hexToBuf(clobbersOtherHex), {
      id: "simd/kmask_preserve_pass",
      isaProfile: "zerolang-avx512-v1",
      params: [],
      returns: [],
      clobbers: ["k1"],
      preserves: [...allGprExcept(["k1"]), "flags", "k2"],
    }),
  );
  try {
    const rep = verifyCatalogBundle(passing);
    assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
    assert.equal(rep.code, "verified");
  } finally {
    rmSync(passing, { recursive: true, force: true });
  }
});

test("zero catalog verify fails closed on every negative violation", () => {
  const cases: {
    name: string;
    hex: string;
    opts?: Parameters<typeof makeSimdContract>[1];
    tamperBin?: boolean;
    expectedCode: string;
  }[] = [
    {
      name: "tampered x86_64/code.bin",
      hex: "0f 59 c1 c3",
      tamperBin: true,
      expectedCode: "catalog-digest-mismatch",
    },
    {
      name: "SSE2 in zerolang-leaf-v1 bundle",
      hex: "0f 59 c1 c3",
      opts: { schema: "zerolang-contract-v1", isaProfile: "zerolang-leaf-v1", params: [], returns: [], clobbers: ["rax", "flags"] },
      expectedCode: "opcode-not-allowed",
    },
    {
      name: "syscall in self_verified zerolang-simd-v1",
      hex: "0f 05 c3",
      opts: { params: [], returns: [], clobbers: ["rax", "rcx", "r11", "flags"] },
      expectedCode: "opcode-not-allowed",
    },
    {
      name: "external call in bundle",
      hex: "e8 00 00 00 00 c3",
      opts: { params: [], returns: [], clobbers: ["rax", "flags"] },
      expectedCode: "external-call-not-allowed",
    },
    {
      name: "RIP-relative SSE load",
      hex: "0f 28 05 00 00 00 00 c3",
      expectedCode: "illegal-memory-access",
    },
    {
      name: "write to read-only pointer param",
      hex: "0f 29 07 c3",
      opts: {
        params: [
          { reg: "rdi", name: "src", kind: "ptr", access: "read", regions: ["rodata"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false },
          { reg: "xmm0", name: "v", kind: "vec4f" },
        ],
        returns: [],
        clobbers: ["flags"],
      },
      expectedCode: "illegal-memory-access",
    },
    {
      name: "constant-offset OOB past fixed struct_ptr span",
      hex: "0f 28 47 20 c3",
      opts: {
        params: [
          { reg: "rdi", name: "ray", kind: "struct_ptr", struct_type: "ray_v1", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 32 }, align: 16, nullable: false },
        ],
      },
      expectedCode: "illegal-memory-access",
    },
    {
      name: "dereference unproven register r8",
      hex: "41 0f 28 00 c3",
      expectedCode: "illegal-memory-access",
    },
    {
      name: "local stack frame exceeds abi.stack_bytes",
      hex: "48 83 ec 40 48 83 c4 40 c3",
      opts: { stackBytes: 32, params: [], returns: [], clobbers: ["flags"] },
      expectedCode: "stack-imbalance",
    },
    {
      name: "unbalanced local stack frame at ret",
      hex: "48 83 ec 20 c3",
      opts: { stackBytes: 32, params: [], returns: [], clobbers: ["flags"] },
      expectedCode: "stack-imbalance",
    },
    {
      name: "stack access past local frame into saved slot",
      hex: "48 83 ec 10 0f 29 44 24 10 48 83 c4 10 c3",
      opts: { stackBytes: 16, params: [{ reg: "xmm0", name: "v", kind: "vec4f" }], returns: [], clobbers: ["flags"] },
      expectedCode: "illegal-memory-access",
    },
    {
      name: "undeclared XMM clobber on preserved xmm8",
      hex: "45 0f 57 c0 c3",
      opts: { clobbers: ["xmm0", "flags"] },
      expectedCode: "clobber-violation",
    },
    {
      name: "undeclared GPR clobber on preserved r11",
      hex: "45 31 db c3",
      opts: { clobbers: ["xmm0", "flags"] },
      expectedCode: "clobber-violation",
    },
    {
      name: "loop inside straight_line contract",
      hex: "b9 04 00 00 00 ff c9 75 fc c3",
      opts: { params: [], returns: [], clobbers: ["rcx", "flags"], terminationKind: "straight_line" },
      expectedCode: "termination-mismatch",
    },
    {
      name: "non-monotone loop with only dominating xor write",
      hex: "31 c0 48 85 ff 75 f9 c3",
      opts: {
        params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
        returns: [],
        clobbers: ["rax", "flags"],
        terminationKind: "bounded_loop",
        maxIterations: { op: "const", value: 10 },
      },
      expectedCode: "non-monotone-back-edge",
    },
    {
      name: "pop through active local frame invents saved pointer provenance",
      hex: "57 48 83 ec 08 48 89 04 24 5f 8b 07 48 83 c4 08 c3",
      opts: {
        stackBytes: 16,
        params: [
          { reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 8, nullable: false },
        ],
        returns: [],
        clobbers: ["rax", "flags"],
      },
      expectedCode: "stack-imbalance",
    },
    {
      name: "unbounded indexed access into fixed-span catalog param",
      hex: "8b 04 0f c3",
      opts: {
        params: [
          { reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 4, nullable: false },
          { reg: "rcx", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: 100 },
        ],
        returns: [],
        clobbers: ["rax", "flags"],
      },
      expectedCode: "illegal-memory-access",
    },
    {
      name: "unknown-offset access into fixed-span catalog param",
      hex: "48 01 cf 8b 07 c3",
      opts: {
        params: [
          { reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 4, nullable: false },
          { reg: "rcx", name: "delta", kind: "int", width: 64, signed: false, min: 0, max: 100 },
        ],
        returns: [],
        clobbers: ["rax", "rdi", "flags"],
      },
      expectedCode: "illegal-memory-access",
    },
    {
      name: "flag modification when contract preserves flags",
      hex: "31 c0 c3",
      opts: {
        params: [],
        returns: [],
        clobbers: ["rax"], // flags is in preserves!
      },
      expectedCode: "clobber-violation",
    },
    {
      name: "integer return outside declared postcondition range",
      hex: "b8 63 00 00 00 c3",
      opts: {
        params: [],
        returns: [{ reg: "rax", name: "flag", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
        clobbers: ["rax", "flags"],
      },
      expectedCode: "return-range-violation",
    },
    {
      name: "unguarded loop index overflows fixed-span catalog buffer",
      // xor eax, eax; mov ecx, 100; loop: mov byte [rdi+rax], 0; inc eax; dec ecx; jnz loop; ret
      hex: "31 c0 b9 64 00 00 00 c6 04 07 00 ff c0 ff c9 75 f6 c3",
      opts: {
        sideEffect: "mem_write",
        params: [
          { reg: "rdi", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "flags"],
        terminationKind: "bounded_loop",
        maxIterations: { op: "const", value: 100 },
      },
      expectedCode: "illegal-memory-access",
    },
    {
      name: "ptr_alias return violated by returning zero",
      hex: "31 c0 c3",
      opts: {
        sideEffect: "mem_write",
        params: [
          { reg: "rdi", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
        ],
        returns: [{ reg: "rax", name: "out", kind: "ptr_alias", same_as_param: "rdi" }],
        clobbers: ["rax", "flags"],
      },
      expectedCode: "return-value",
    },
  ];

  for (const c of cases) {
    const contract = makeSimdContract(hexToBuf(c.hex), c.opts);
    const dir = writeTempBundle(c.hex, contract, { tamperBin: c.tamperBin });
    try {
      const rep = verifyCatalogBundle(dir);
      assert.equal(rep.ok, false, `${c.name}: expected refusal`);
      assert.equal(rep.code, c.expectedCode, `${c.name}: got ${rep.code}: ${rep.message}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("verify-leaf --calls refuses calling a zerolang-simd-v1 target from a v1 leaf", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pr2-calls-"));
  try {
    const contract = makeSimdContract(hexToBuf("0f 59 c1 c3"));
    const tablePath = join(dir, "calls.json");
    writeFileSync(
      tablePath,
      JSON.stringify({
        caller_range_id: "leaf_caller",
        caller_va: 0x1000,
        targets: [{ range_id: "vec3_dot", entry_va: 0x1100, contract }],
      }),
      "utf8",
    );
    // call 0x1100; ret
    const res = runCli(["verify-leaf", "--hex", "e8 fb 00 00 00 c3", "--calls", tablePath]);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout) as { ok: boolean; code: string };
    assert.equal(report.ok, false);
    assert.equal(report.code, "capability-denied");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog verification refuses every stack-pointer write it cannot track", () => {
  // The constant frame form through the 64-bit register is the one shape it tracks.
  const frameHex = "48 83 ec 08 48 83 c4 08 c3";
  const frameDir = writeTempBundle(frameHex, makeSimdContract(hexToBuf(frameHex), { stackBytes: 8 }));
  try {
    const report = verifyCatalogBundle(frameDir);
    assert.equal(report.ok, true, report.message);
  } finally {
    rmSync(frameDir, { recursive: true, force: true });
  }

  // A narrow write pivots rsp without moving it a multiple of eight, and an exchange can
  // name rsp in either operand.
  const pivots: { hex: string; name: string; clobbers?: string[] }[] = [
    { hex: "89 c4 c3", name: "a 32-bit move into esp" },
    { hex: "66 89 c4 c3", name: "a 16-bit move into sp" },
    { hex: "40 88 c4 c3", name: "an 8-bit move into spl" },
    { hex: "48 87 e0 c3", name: "an exchange whose second operand is rsp", clobbers: ["rax", "xmm0", "xmm1", "flags"] },
    { hex: "48 87 c4 c3", name: "an exchange whose first operand is rsp", clobbers: ["rax", "xmm0", "xmm1", "flags"] },
    { hex: "66 83 c4 08 c3", name: "a 16-bit add to sp" },
  ];
  for (const pivot of pivots) {
    const contract = makeSimdContract(hexToBuf(pivot.hex), { stackBytes: 8, clobbers: pivot.clobbers });
    const dir = writeTempBundle(pivot.hex, contract);
    try {
      const report = verifyCatalogBundle(dir);
      assert.equal(report.ok, false, `${pivot.name} was accepted`);
      assert.equal(report.code, "stack-imbalance", `${pivot.name}: ${report.message}`);
      assert.match(report.message, /rsp/, `${pivot.name}: ${report.message}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("catalog verification proves 16-byte strided SIMD loops inside a 64-byte span and refuses real overreads", () => {
  const mat64Params = [
    { reg: "rdi", name: "dst", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 16, nullable: false },
    { reg: "rsi", name: "src", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 64 }, align: 16, nullable: false },
  ];
  const makeLoop = (stepHex: string, limitHex: string): string => [
    "31 c9",                // 0000: xor ecx, ecx
    "0f 28 04 0e",          // 0002: movaps xmm0, [rsi+rcx]
    "0f 29 04 0f",          // 0006: movaps [rdi+rcx], xmm0
    `48 83 c1 ${stepHex}`,  // 000a: add rcx, step
    `48 83 f9 ${limitHex}`, // 000e: cmp rcx, limit
    "72 ee",                // 0012: jb 0x02
    "c3",                   // 0014: ret
  ].join(" ");

  const loopOpts = {
    id: "math/copy64",
    params: mat64Params,
    returns: [],
    clobbers: ["rcx", "xmm0", "flags"],
    sideEffect: "mem_write",
    terminationKind: "bounded_loop",
    maxIterations: { op: "const", value: 8 },
  };

  // Positive: step 16, limit 64 -> rcx in {0, 16, 32, 48}, every 16-byte access stays in [0, 64).
  const okHex = makeLoop("10", "40");
  const okDir = writeTempBundle(okHex, makeSimdContract(hexToBuf(okHex), loopOpts));
  try {
    const rep = verifyCatalogBundle(okDir);
    assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
    assert.equal(rep.code, "verified");
  } finally {
    rmSync(okDir, { recursive: true, force: true });
  }

  // Negative A: step 8, limit 64 -> rcx reaches 56 and reads [56, 72) past the 64-byte span.
  const badStepHex = makeLoop("08", "40");
  const badStepDir = writeTempBundle(badStepHex, makeSimdContract(hexToBuf(badStepHex), loopOpts));
  try {
    const rep = verifyCatalogBundle(badStepDir);
    assert.equal(rep.ok, false, "step-8 movaps loop past 64 bytes must be refused");
    assert.equal(rep.code, "illegal-memory-access");
  } finally {
    rmSync(badStepDir, { recursive: true, force: true });
  }

  // Negative B: step 16, limit 65 -> rcx reaches 64 and reads [64, 80) past the 64-byte span.
  const badLimitHex = makeLoop("10", "41");
  const badLimitDir = writeTempBundle(badLimitHex, makeSimdContract(hexToBuf(badLimitHex), loopOpts));
  try {
    const rep = verifyCatalogBundle(badLimitDir);
    assert.equal(rep.ok, false, "step-16 movaps loop with limit 65 must be refused");
    assert.equal(rep.code, "illegal-memory-access");
  } finally {
    rmSync(badLimitDir, { recursive: true, force: true });
  }
});
