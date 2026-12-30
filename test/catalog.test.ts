import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, truncateSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { isAllowedV2AnatomyRelPath, validateContract, validateManifest } from "../src/catalog/schema.ts";
import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { ROOT, readCatalogContract, readHexFile, runCli, copyCatalogBundle } from "./harness.ts";

type CatalogReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  bundleDigest: string | null;
  codeSha256: string | null;
  codeBytes: number | null;
  checkedFiles: number;
  errors: { path: string; message: string }[];
};

const VALID_SHA = "sha256:" + "a".repeat(64);
const VALID_RODATA_SHA = "sha256:" + "b".repeat(64);

function makeFnv1aContract(codeSha: string = VALID_SHA, codeBytes: number = 36): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id: "core/fnv1a_64",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: codeSha,
    code_bytes: codeBytes,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf", "rodata", "scratch"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "len",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_input_bytes",
        },
        {
          reg: "rdx",
          name: "seed",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_tracked",
        },
      ],
      returns: [
        {
          reg: "rax",
          name: "hash",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_tracked",
        },
      ],
      clobbers: ["rax", "rcx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "bounded_loop",
      max_iterations: { op: "param", reg: "rsi" },
    },
  };
}

function parseContractObj(obj: Record<string, unknown>) {
  const parsed = parseJson(JSON.stringify(obj));
  if (parsed.ok === false) {
    assert.fail(parsed.message);
  }
  return validateContract(parsed.value);
}

function createTempBundle(options?: { withRodata?: boolean; tamperCode?: boolean; tamperBundleDigest?: boolean }): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-bundle-"));
  mkdirSync(join(dir, "tests"), { recursive: true });
  mkdirSync(join(dir, "x86_64"), { recursive: true });

  // Hand-authored 15-byte render/q16_mul (movsxd rax,edi; movsxd rcx,esi; imul rax,rcx; sar rax,16; ret)
  const codeBytes = Buffer.from([
    0x48, 0x63, 0xc7, 0x48, 0x63, 0xce, 0x48, 0x0f, 0xaf, 0xc1, 0x48, 0xc1, 0xf8, 0x10, 0xc3,
  ]);
  const codeSha = sha256Buffer(codeBytes);

  const rodataBytes = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const rodataSha = sha256Buffer(rodataBytes);

  const contractObj: Record<string, unknown> = {
    schema: "zerolang-contract-v1",
    id: "render/q16_mul",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: codeSha,
    code_bytes: codeBytes.length,
    rodata: options?.withRodata ? { sha256: rodataSha, bytes: rodataBytes.length, align: 8 } : null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "a", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 },
        { reg: "rsi", name: "b", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 },
      ],
      returns: [
        { reg: "rax", name: "prod", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 },
      ],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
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

  const codeHexText = "0000: " + Array.from(codeBytes, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
  const rodataHexText = "0000: " + Array.from(rodataBytes, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
  const fileContents = new Map<string, Buffer>([
    ["intent.md", Buffer.from("# render/q16_mul\nQ16.16 signed fixed-point multiply.\n", "utf8")],
    ["contract.json", Buffer.from(JSON.stringify(contractObj, null, 2) + "\n", "utf8")],
    ["tests/public.json", Buffer.from('{"cases":[]}\n', "utf8")],
    ["x86_64/convention.md", Buffer.from("rdi=a, rsi=b -> rax=prod\n", "utf8")],
    ["x86_64/code.hex", Buffer.from(codeHexText, "utf8")],
    ["x86_64/proof-card.md", Buffer.from("# Proof card\n", "utf8")],
  ]);
  if (options?.withRodata) {
    fileContents.set("x86_64/rodata.hex", Buffer.from(rodataHexText, "utf8"));
  }

  const filesMap: Record<string, string> = {};
  const entries: { path: string; sha256: string }[] = [];
  for (const [rel, buf] of fileContents.entries()) {
    writeFileSync(join(dir, rel), buf);
    const digest = sha256Buffer(buf);
    filesMap[rel] = digest;
    entries.push({ path: rel, sha256: digest });
  }

  const bundleDigest = options?.tamperBundleDigest
    ? "sha256:" + "0".repeat(64)
    : computeBundleDigest(entries);

  const manifestObj = {
    schema: "zerolang-manifest-v1",
    id: "render/q16_mul",
    version: "0.0.0",
    files: filesMap,
    bundle_digest: bundleDigest,
    tests_digest: computeTestsDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifestObj, null, 2) + "\n", "utf8");

  if (options?.tamperCode) {
    const tampered = Buffer.from(codeBytes);
    tampered[0] = (tampered[0] as number) ^ 0xff;
    const tamperedHex = "0000: " + Array.from(tampered, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
    writeFileSync(join(dir, "x86_64", "code.hex"), tamperedHex, "utf8");
  }

  return dir;
}

test("validates a well-formed self_verified contract", () => {
  const res = parseContractObj(makeFnv1aContract());
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.value.id, "core/fnv1a_64");
    assert.equal(res.value.abi.params.length, 3);
    assert.equal(res.value.memory.side_effect_class, "pure");
  }
});

test("validates a contract with disjoint_pairs, ptr_alias return, and rodata", () => {
  const obj = {
    schema: "zerolang-contract-v1",
    id: "core/memcpy",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-catalog-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: 48,
    rodata: { sha256: VALID_RODATA_SHA, bytes: 1024, align: 16 },
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr",
          access: "write",
          regions: ["scratch", "arena"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr",
          access: "read",
          regions: ["buf", "rodata", "scratch"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rdx",
          name: "len",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_copy_bytes",
        },
      ],
      returns: [{ reg: "rax", name: "dst_out", kind: "ptr_alias", same_as_param: "rdi" }],
      clobbers: ["rax", "rcx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "mem_write",
      disjoint_pairs: [["rdi", "rsi"]],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "bounded_loop",
      max_iterations: { op: "param", reg: "rdx" },
    },
  };
  const res = parseContractObj(obj);
  assert.equal(res.ok, true);
});

test("validates an audited_syscall_primitive contract with rcx and r11 clobbers", () => {
  const obj = makeFnv1aContract();
  obj["id"] = "core/sys_write";
  obj["verification_mode"] = "audited_syscall_primitive";
  obj["abi"] = {
    params: [
      { reg: "rdi", name: "fd", kind: "int", width: 32, signed: false, min: 1, max: 2 },
      {
        reg: "rsi",
        name: "src",
        kind: "ptr",
        access: "read",
        regions: ["buf", "scratch"],
        span_bytes: { op: "param", reg: "rdx" },
        align: 1,
        nullable: false,
      },
      { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "written", kind: "int", width: 64, signed: true, min: -4095, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rcx", "r11", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r8", "r9", "r10"],
    stack_bytes: 0,
    stack_align: 8,
  };
  obj["memory"] = {
    side_effect_class: "syscall:write",
    disjoint_pairs: [],
    writes_only_declared_params: true,
  };
  obj["termination"] = { kind: "os_blocking", max_iterations: null };
  const res = parseContractObj(obj);
  assert.equal(res.ok, true);
});

test("rejects unknown fields in contract.json", () => {
  const obj = makeFnv1aContract();
  obj["extra_field"] = 123;
  const res = parseContractObj(obj);
  assert.equal(res.ok, false);
  if (res.ok === false) {
    assert.ok(res.errors.some((e) => e.path === "extra_field"));
  }
});

test("rejects incomplete or overlapping clobbers/preserves partition", () => {
  const missing = makeFnv1aContract();
  const abi1 = missing["abi"] as Record<string, unknown>;
  abi1["preserves"] = ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10"]; // r11 missing
  const r1 = parseContractObj(missing);
  assert.equal(r1.ok, false);

  const overlap = makeFnv1aContract();
  const abi2 = overlap["abi"] as Record<string, unknown>;
  abi2["clobbers"] = ["rax", "rcx", "r8", "r9", "r10", "flags"]; // r10 also in preserves
  const r2 = parseContractObj(overlap);
  assert.equal(r2.ok, false);
});

test("rejects callee-saved register or rsp in clobbers", () => {
  const obj = makeFnv1aContract();
  const abi = obj["abi"] as Record<string, unknown>;
  abi["clobbers"] = ["rax", "rcx", "r8", "r9", "rbx", "flags"];
  abi["preserves"] = ["rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10", "r11"];
  const res = parseContractObj(obj);
  assert.equal(res.ok, false);
});

test("rejects self_verified routine with syscall side_effect_class", () => {
  const obj = makeFnv1aContract();
  (obj["memory"] as Record<string, unknown>)["side_effect_class"] = "syscall:write";
  const res = parseContractObj(obj);
  assert.equal(res.ok, false);
});

test("rejects audited_syscall_primitive missing rcx/r11 from clobbers", () => {
  const obj = makeFnv1aContract();
  obj["verification_mode"] = "audited_syscall_primitive";
  (obj["memory"] as Record<string, unknown>)["side_effect_class"] = "syscall:read";
  // r11 is still in preserves instead of clobbers
  const res = parseContractObj(obj);
  assert.equal(res.ok, false);
});

test("rejects span_bytes referencing an undeclared register", () => {
  const obj = makeFnv1aContract();
  const params = (obj["abi"] as Record<string, unknown>)["params"] as Record<string, unknown>[];
  (params[0] as Record<string, unknown>)["span_bytes"] = { op: "param", reg: "r10" };
  const res = parseContractObj(obj);
  assert.equal(res.ok, false);
});

test("rejects bounded_loop without max_iterations", () => {
  const obj = makeFnv1aContract();
  obj["termination"] = { kind: "bounded_loop", max_iterations: null };
  const res = parseContractObj(obj);
  assert.equal(res.ok, false);
});

test('accepts "profile.max_u64" only on 64-bit unsigned declarations', () => {
  const ok = makeFnv1aContract();
  const okReturns = (ok["abi"] as Record<string, unknown>)["returns"] as Record<string, unknown>[];
  (okReturns[0] as Record<string, unknown>)["max"] = "profile.max_u64";
  const okParams = (ok["abi"] as Record<string, unknown>)["params"] as Record<string, unknown>[];
  (okParams[2] as Record<string, unknown>)["max"] = "profile.max_u64";
  const accepted = parseContractObj(ok);
  assert.equal(accepted.ok, true);

  const signedRet = makeFnv1aContract();
  const signedReturns = (signedRet["abi"] as Record<string, unknown>)["returns"] as Record<string, unknown>[];
  (signedReturns[0] as Record<string, unknown>)["max"] = "profile.max_u64";
  (signedReturns[0] as Record<string, unknown>)["signed"] = true;
  const rejectedSigned = parseContractObj(signedRet);
  assert.equal(rejectedSigned.ok, false);

  const narrowParam = makeFnv1aContract();
  const narrowParams = (narrowParam["abi"] as Record<string, unknown>)["params"] as Record<string, unknown>[];
  (narrowParams[2] as Record<string, unknown>)["width"] = 32;
  (narrowParams[2] as Record<string, unknown>)["max"] = "profile.max_u64";
  const rejectedNarrow = parseContractObj(narrowParam);
  assert.equal(rejectedNarrow.ok, false);
});

test("parseJson fails closed on duplicate object keys", () => {
  const parsed = parseJson('{"a": 1, "a": 2}');
  assert.equal(parsed.ok, false);
});

test("parseJson refuses a manifest with a huge number of unique keys in bounded time", () => {
  // A quadratic duplicate check stalls on this manifest before any schema runs. The key
  // count and input size are both capped, so the refusal is bounded work.
  const parts: string[] = [];
  for (let i = 0; i < 200_000; i++) {
    parts.push('"k' + String(i) + '":1');
  }
  const text = "{" + parts.join(",") + "}";
  const started = Date.now();
  const parsed = parseJson(text);
  const elapsedMs = Date.now() - started;
  assert.equal(parsed.ok, false);
  assert.match(parsed.message, /keys|exceeds/, "refused by the key count or the input size");
  assert.ok(elapsedMs < 2000, "the refusal is bounded, took " + String(elapsedMs) + "ms");
});

test("parseJson keeps many unique keys linear and still finds a duplicate among them", () => {
  const parts: string[] = [];
  for (let i = 0; i < 4096; i++) {
    parts.push('"k' + String(i) + '":1');
  }
  const started = Date.now();
  const parsed = parseJson("{" + parts.join(",") + "}");
  const elapsedMs = Date.now() - started;
  assert.equal(parsed.ok, true, "4096 unique keys are under the cap");
  assert.ok(elapsedMs < 2000, "parsing 4096 keys is bounded, took " + String(elapsedMs) + "ms");

  // The same shape with the last key repeated is still refused.
  const duplicated = '{"k0":1,' + parts.slice(1).join(",") + ',"k0":2}';
  assert.equal(parseJson(duplicated).ok, false);
});

test("parseJson refuses input past the size cap before reading it", () => {
  const parsed = parseJson("[" + "1,".repeat(1_048_576) + "1]");
  assert.equal(parsed.ok, false);
  assert.match(parsed.message, /exceeds/);
});

test("validateManifest rejects path traversal and missing required files", () => {
  const raw = parseJson(
    JSON.stringify({
      schema: "zerolang-manifest-v1",
      id: "core/fnv1a_64",
      version: "0.0.0",
      files: {
        "../escape.bin": VALID_SHA,
        "intent.md": VALID_SHA,
      },
      bundle_digest: VALID_SHA,
    }),
  );
  assert.equal(raw.ok, true);
  if (raw.ok) {
    const res = validateManifest(raw.value);
    assert.equal(res.ok, false);
  }
});

test("CLI `catalog validate --dir` accepts a valid bundle with and without rodata", () => {
  for (const withRodata of [false, true]) {
    const dir = createTempBundle({ withRodata });
    const result = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const report = JSON.parse(result.stdout) as CatalogReport;
    assert.equal(report.ok, true);
    assert.equal(report.code, "valid");
    assert.equal(report.id, "render/q16_mul");
    assert.equal(report.codeBytes, 15);
    assert.equal(report.checkedFiles, withRodata ? 7 : 6);
  }
});

test("validateManifest rejects a manifest that keeps the flat legacy architecture paths", () => {
  const raw = parseJson(
    JSON.stringify({
      schema: "zerolang-manifest-v1",
      id: "core/fnv1a_64",
      version: "0.0.0",
      files: {
        "intent.md": VALID_SHA,
        "contract.json": VALID_SHA,
        "convention.md": VALID_SHA,
        "x86_64.bin": VALID_SHA,
        "tests/public.json": VALID_SHA,
        "proof-card.md": VALID_SHA,
      },
      bundle_digest: VALID_SHA,
    }),
  );
  assert.equal(raw.ok, true);
  if (raw.ok) {
    const res = validateManifest(raw.value);
    assert.equal(res.ok, false);
  }
});

test("CLI `catalog validate --dir` rejects tampered x86_64/code.bin with catalog-digest-mismatch", () => {
  const dir = createTempBundle({ tamperCode: true });
  const result = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as CatalogReport;
  assert.equal(report.ok, false);
  assert.equal(report.code, "catalog-digest-mismatch");
});

test("CLI `catalog validate --dir` rejects tampered bundle_digest", () => {
  const dir = createTempBundle({ tamperBundleDigest: true });
  const result = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as CatalogReport;
  assert.equal(report.ok, false);
  assert.equal(report.code, "catalog-digest-mismatch");
});

test("CLI `catalog validate --contract` validates a standalone contract file", () => {
  const dir = createTempBundle();
  const result = runCli(["catalog", "validate", "--contract", dir, "--json"]);
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as CatalogReport;
  assert.equal(report.ok, true);
  assert.equal(report.id, "render/q16_mul");
});

test("CLI `catalog` usage errors return exit 2", () => {
  assert.equal(runCli(["catalog"]).status, 2);
  assert.equal(runCli(["catalog", "bogus"]).status, 2);
  assert.equal(runCli(["catalog", "validate"]).status, 2);
  assert.equal(runCli(["catalog", "validate", "--dir", "/tmp", "--contract", "/tmp/c.json"]).status, 2);
});

test("CLI `catalog validate --dir` rejects symlinks inside a bundle directory", () => {
  const dir = createTempBundle();
  const target = join(dir, "x86_64", "code.hex");
  unlinkSync(target);
  symlinkSync(join(dir, "intent.md"), target);
  const result = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as CatalogReport;
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.message.includes("symlink")));
});

test("CLI `catalog validate --dir` rejects an oversized bundle file", () => {
  const dir = createTempBundle();
  const target = join(dir, "x86_64", "proof-card.md");
  unlinkSync(target);
  writeFileSync(target, "");
  truncateSync(target, 16 * 1024 * 1024 + 1);
  const result = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as CatalogReport;
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.message.includes("maximum size")));
});

test("CLI `catalog validate --dir` rejects a bundle entry that is not a regular file", () => {
  const dir = createTempBundle();
  const target = join(dir, "x86_64", "convention.md");
  unlinkSync(target);
  mkdirSync(target);
  const result = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as CatalogReport;
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.message.includes("regular file")));
});

test("CLI `catalog verify --contract --hex` verifies bytes against a contract and refuses bad bytes", () => {
  const dir = join(ROOT, "catalog/core/memcpy@0.0.0/x86_64");
  const contractFile = dir;
  const bin = readHexFile(join(dir, "code.hex"));
  const hex = Array.from(bin, (b) => b.toString(16).padStart(2, "0")).join(" ");
  const ok = runCli(["catalog", "verify", "--contract", contractFile, "--hex", hex, "--json"]);
  assert.equal(ok.status, 0, ok.stdout);
  const report = JSON.parse(ok.stdout) as CatalogReport;
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bad-hex-contract-"));
  const badContract = readCatalogContract<Record<string, unknown>>(dir);
  badContract["code_bytes"] = 1;
  badContract["code_sha256"] = sha256Buffer(Buffer.from([0x0f]));
  const badContractPath = join(tmp, "contract.json");
  writeFileSync(badContractPath, JSON.stringify(badContract, null, 2));

  const bad = runCli(["catalog", "verify", "--contract", badContractPath, "--hex", "0f", "--json"]);
  assert.equal(bad.status, 1);
  assert.equal((JSON.parse(bad.stdout) as CatalogReport).code, "undecodable");
});

test("CLI `catalog verify --contract --hex` refuses bytes whose length or digest disagrees with the contract", () => {
  const dir = join(ROOT, "catalog/sys/close@0.0.0/x86_64");
  const contractFile = dir;
  const bin = readHexFile(join(dir, "code.hex"));
  const exactHex = Array.from(bin, (b) => b.toString(16).padStart(2, "0")).join(" ");

  const exact = runCli(["catalog", "verify", "--contract", contractFile, "--hex", exactHex, "--json"]);
  assert.equal(exact.status, 0, exact.stdout);
  assert.equal((JSON.parse(exact.stdout) as CatalogReport).code, "audited-syscall-verified");

  // Same length (8 bytes), different syscall number (`mov eax, 59; syscall; ret`).
  const wrongDigest = runCli([
    "catalog",
    "verify",
    "--contract",
    contractFile,
    "--hex",
    "b8 3b 00 00 00 0f 05 c3",
    "--json",
  ]);
  assert.equal(wrongDigest.status, 1, wrongDigest.stdout);
  const digestReport = JSON.parse(wrongDigest.stdout) as CatalogReport;
  assert.equal(digestReport.ok, false);
  assert.equal(digestReport.code, "catalog-digest-mismatch");

  // Different length (3 bytes: `syscall; ret`).
  const wrongLength = runCli([
    "catalog",
    "verify",
    "--contract",
    contractFile,
    "--hex",
    "0f 05 c3",
    "--json",
  ]);
  assert.equal(wrongLength.status, 1, wrongLength.stdout);
  const lengthReport = JSON.parse(wrongLength.stdout) as CatalogReport;
  assert.equal(lengthReport.ok, false);
  assert.equal(lengthReport.code, "catalog-digest-mismatch");
});

test("CLI `catalog verify` asks for --hex when it is given --contract", () => {
  const contractFile = join(ROOT, "catalog/core/memcpy@0.0.0/x86_64");
  const missing = runCli(["catalog", "verify", "--contract", contractFile]);
  assert.equal(missing.status, 2);
  const both = runCli(["catalog", "verify", "--dir", join(ROOT, "catalog/core/memcpy@0.0.0/x86_64"), "--hex", "c3"]);
  assert.equal(both.status, 2);
});

test("catalog verifier does not prune reachable unsafe branches via 64-bit integer truncation", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-cat-trunc-"));
  try {
    // shr rsi, 32; test rsi, rsi; je +4; mov byte [rdi+16], 0; ret
    const hex = "48 c1 ee 20 48 85 f6 74 04 c6 47 10 00 c3";
    const bin = Buffer.from(hex.split(" ").map((x) => Number.parseInt(x, 16)));
    const contractPath = join(dir, "contract.json");
    writeFileSync(
      contractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/trunc_prune",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Buffer(bin),
        code_bytes: bin.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
            { reg: "rsi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
          ],
          returns: [],
          clobbers: ["rsi", "flags"],
          preserves: ["rax", "rbx", "rcx", "rdx", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );

    const res = runCli(["catalog", "verify", "--contract", contractPath, "--hex", hex, "--json"]);
    assert.equal(res.status, 1, "reachable branch on high 32 bits of u64 param must not be pruned");
    const rep = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "illegal-memory-access");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog verifier inequality refinement does not prune reachable branches when rhs is only <= param", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-cat-ne-"));
  try {
    // mov rax, rsi; and rax, -16; cmp rsi, rax; je +4; mov byte [rdi+32], 0; ret
    const hex = "48 89 f0 48 83 e0 f0 48 39 c6 74 04 c6 47 20 00 c3";
    const bin = Buffer.from(hex.split(" ").map((x) => Number.parseInt(x, 16)));
    const contractPath = join(dir, "contract.json");
    writeFileSync(
      contractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/ne_prune",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Buffer(bin),
        code_bytes: bin.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
            { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 16, max: 31 },
          ],
          returns: [],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );

    const res = runCli(["catalog", "verify", "--contract", contractPath, "--hex", hex, "--json"]);
    assert.equal(res.status, 1, "reachable jne branch when rsi=17 and rax=16 must not be pruned");
    const rep = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "illegal-memory-access");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog verifier does not refine nullable 64-bit pointers on narrow sub-64-bit tests", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-cat-narrow-ptr-"));
  try {
    // test edi, edi (32-bit); jne +9(ret); test rdi, rdi (64-bit); je +4(ret); mov byte [rdi+16], 0; ret
    const hex = "85 ff 75 09 48 85 ff 74 04 c6 47 10 00 c3";
    const bin = Buffer.from(hex.split(" ").map((x) => Number.parseInt(x, 16)));
    const contractPath = join(dir, "contract.json");
    writeFileSync(
      contractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/narrow_ptr",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Buffer(bin),
        code_bytes: bin.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: true },
          ],
          returns: [],
          clobbers: ["flags"],
          preserves: ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );

    const res = runCli(["catalog", "verify", "--contract", contractPath, "--hex", hex, "--json"]);
    assert.equal(res.status, 1, "32-bit test edi,edi must not mark 64-bit rdi as null and prune subsequent branch");
    const rep = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "illegal-memory-access");

    // A full 64-bit null check (test rdi, rdi; je +2; mov al, [rdi]; ret) still verifies.
    const okHex = "48 85 ff 74 02 8a 07 c3";
    const okBin = Buffer.from(okHex.split(" ").map((x) => Number.parseInt(x, 16)));
    const okContractPath = join(dir, "ok-contract.json");
    writeFileSync(
      okContractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/wide_ptr",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Buffer(okBin),
        code_bytes: okBin.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: true },
          ],
          returns: [],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );
    const okRes = runCli(["catalog", "verify", "--contract", okContractPath, "--hex", okHex, "--json"]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    assert.equal((JSON.parse(okRes.stdout) as CatalogReport).ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog verifier does not prune fallthrough on zero-displacement conditional branches", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-cat-zdisp-"));
  try {
    // xor eax, eax; cmp eax, 1; je +0 (74 00); mov byte [rdi+16], 0; ret
    const hex = "31 c0 83 f8 01 74 00 c6 47 10 00 c3";
    const bin = Buffer.from(hex.split(" ").map((x) => Number.parseInt(x, 16)));
    const contractPath = join(dir, "contract.json");
    writeFileSync(
      contractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/zero_disp",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: sha256Buffer(bin),
        code_bytes: bin.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
          ],
          returns: [],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );

    const res = runCli(["catalog", "verify", "--contract", contractPath, "--hex", hex, "--json"]);
    assert.equal(res.status, 1, "zero-displacement je +0 must still deliver fallthrough state to the next instruction");
    const rep = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "illegal-memory-access");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("legacy catalog bundles carrying x86_64/code.bin pass if byte-identical to code.hex and fail closed on mismatch", () => {
  const dir = createTempBundle();
  const decoded = readHexFile(join(dir, "x86_64", "code.hex"));

  // 1. Legacy bundle with matching x86_64/code.bin on disk AND in manifest validates cleanly.
  writeFileSync(join(dir, "x86_64", "code.bin"), decoded);
  const manifestPath = join(dir, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
    schema: string;
    id: string;
    version: string;
    files: Record<string, string>;
    bundle_digest: string;
  };
  manifest.files["x86_64/code.bin"] = sha256Buffer(decoded);
  const entries = Object.keys(manifest.files)
    .sort()
    .map((path) => ({ path, sha256: manifest.files[path] as string }));
  manifest.bundle_digest = computeBundleDigest(entries);
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");

  const okRes = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
  assert.equal((JSON.parse(okRes.stdout) as CatalogReport).ok, true);

  // 2. Legacy bundle whose x86_64/code.bin disagrees with x86_64/code.hex fails closed with catalog-digest-mismatch.
  const badBin = Buffer.from(decoded);
  badBin[0] = (badBin[0] as number) ^ 0xff;
  writeFileSync(join(dir, "x86_64", "code.bin"), badBin);
  manifest.files["x86_64/code.bin"] = sha256Buffer(badBin);
  const badEntries = Object.keys(manifest.files)
    .sort()
    .map((path) => ({ path, sha256: manifest.files[path] as string }));
  manifest.bundle_digest = computeBundleDigest(badEntries);
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");

  const badRes = runCli(["catalog", "validate", "--dir", dir, "--json"]);
  assert.equal(badRes.status, 1, badRes.stdout + badRes.stderr);
  assert.equal((JSON.parse(badRes.stdout) as CatalogReport).code, "catalog-digest-mismatch");
});

test("unmanifested on-disk x86_64/rodata.bin must match x86_64/rodata.hex or fail closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-rodata-bin-"));
  try {
    copyCatalogBundle(join(ROOT, "catalog/img/linear_to_srgb@0.0.0/x86_64"), dir);
    const decoded = readHexFile(join(dir, "x86_64", "rodata.hex"));

    // Matching unmanifested rodata.bin passes.
    writeFileSync(join(dir, "x86_64", "rodata.bin"), decoded);
    const okRes = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    assert.equal((JSON.parse(okRes.stdout) as CatalogReport).ok, true);

    // Mismatched unmanifested rodata.bin fails closed with catalog-digest-mismatch.
    const bad = Buffer.from(decoded);
    bad[0] = (bad[0] as number) ^ 0xff;
    writeFileSync(join(dir, "x86_64", "rodata.bin"), bad);
    const badRes = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(badRes.status, 1, badRes.stdout + badRes.stderr);
    assert.equal((JSON.parse(badRes.stdout) as CatalogReport).code, "catalog-digest-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("manifest v2 allows specs/<arch>/<name>.spec.json and refuses invalid specs subpaths", () => {
  for (const good of [
    "specs/find_lf.spec.json",
    "specs/x86_64/find_lf.spec.json",
    "specs/aarch64/neon_find_lf.spec.json",
    "specs/arm64/neon_find_lf.spec.json",
    "specs/wasm32/find_lf.spec.json",
    "specs/wasm64/find_lf.spec.json",
  ]) {
    assert.equal(isAllowedV2AnatomyRelPath(good, DEFAULT_ARCH), true, `expected ${good} to be allowed`);
  }
  for (const bad of [
    "specs/bogus/find_lf.spec.json",
    "specs/arm64/.spec.json",
    "specs/arm64/find_lf.json",
    "specs/arm64/find_lf.txt",
    "specs/arm64/../find_lf.spec.json",
    "specs/arm64/nested/find_lf.spec.json",
  ]) {
    assert.equal(isAllowedV2AnatomyRelPath(bad, DEFAULT_ARCH), false, `expected ${bad} to be refused`);
  }
});
