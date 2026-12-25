import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { checkOffsets } from "../src/lint/offsets.ts";
import { SIDE_EFFECT_CLASSES, validateContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { ROOT, runCli } from "./harness.ts";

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

type VerifyBundleReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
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

type BundleSpec = {
  id: string;
  dir: string;
  codeBytes: number;
  instructions: number;
  publicCases: number;
  stackBytes: number;
  sideEffect: string;
};

const THREAD_ROUTINES: readonly BundleSpec[] = [
  {
    id: "sys/futex_wait",
    dir: "catalog/sys/futex_wait@0.0.0",
    codeBytes: 18,
    instructions: 7,
    /* One case a single-threaded guest can check, the value mismatch that returns EAGAIN. The
     * waits that are woken, and the ones two waiters share, need a second thread in the guest. */
    publicCases: 1,
    stackBytes: 0,
    sideEffect: "syscall:futex",
  },
  {
    id: "sys/futex_wake",
    dir: "catalog/sys/futex_wake@0.0.0",
    codeBytes: 28,
    instructions: 11,
    /* Two cases: a wake with no waiter, and a zero count the routine answers without asking the
     * kernel. The woken paths need a waiter that exists. */
    publicCases: 2,
    stackBytes: 0,
    sideEffect: "syscall:futex",
  },
  {
    id: "sys/spawn_worker",
    dir: "catalog/sys/spawn_worker@0.0.0",
    codeBytes: 247,
    instructions: 60,
    /* One case: the routine is given a worker the case supplies as code, and returns the id of the
     * thread it started. The other v1 cases watched the worker run, which the routine gives no way
     * to observe: it returns before its worker executes and offers no join, so a case that checked
     * the worker's write or exit code would race the caller's return. */
    publicCases: 1,
    stackBytes: 32,
    sideEffect: "syscall:clone",
  },
];

function contractOf(spec: BundleSpec): Record<string, unknown> {
  return JSON.parse(readFileSync(join(ROOT, spec.dir, "contract.json"), "utf8")) as Record<string, unknown>;
}

function decodeBundle(spec: BundleSpec): DecodedInsn[] {
  const dir = join(ROOT, spec.dir);
  const parsed = parseHexInput(readFileSync(join(dir, "x86_64", "code.hex"), "utf8"));
  if (parsed.ok === false) assert.fail(`${spec.id} x86_64/code.hex parse failed: ${parsed.error.message}`);
  const decoded = decodeLeaf(parsed.bytes);
  if (decoded.ok === false) assert.fail(`${spec.id} decodeLeaf failed: ${decoded.message}`);
  return decoded.insns;
}

/** A copy of a bundle's contract with one top-level section replaced. */
function contractWith(spec: BundleSpec, patch: (obj: Record<string, unknown>) => void): Record<string, unknown> {
  const obj = contractOf(spec);
  patch(obj);
  return obj;
}

function checkContract(obj: Record<string, unknown>): { ok: boolean; errors: { path: string; message: string }[] } {
  const parsed = parseJson(JSON.stringify(obj));
  if (parsed.ok === false) assert.fail(`contract JSON did not parse: ${parsed.message}`);
  const checked = validateContract(parsed.value);
  return { ok: checked.ok, errors: checked.ok ? [] : checked.errors };
}

test("thread and futex bundles pass `catalog validate --dir` and `catalog verify --dir`", () => {
  for (const spec of THREAD_ROUTINES) {
    const dir = join(ROOT, spec.dir);
    const res = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(res.status, 0, `${spec.id}: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(report.ok, true, `${spec.id}: ${report.message}`);
    assert.equal(report.code, "valid");
    assert.equal(report.id, spec.id);
    assert.equal(report.version, "0.0.0");
    assert.equal(report.codeBytes, spec.codeBytes);
    assert.equal(report.checkedFiles, 6);
    assert.deepEqual(report.errors, []);

    const contract = contractOf(spec);
    assert.equal((contract["memory"] as Record<string, unknown>)["side_effect_class"], spec.sideEffect);

    const verifyRes = runCli(["catalog", "verify", "--dir", dir, "--json"]);
    assert.equal(verifyRes.status, 0, `${spec.id} verify: ${verifyRes.stdout}${verifyRes.stderr}`);
    const verified = JSON.parse(verifyRes.stdout) as VerifyBundleReport;
    assert.equal(verified.ok, true, `${spec.id}: ${verified.message}`);
    assert.equal(verified.code, "audited-syscall-verified");
    assert.equal(verified.facts?.bytes, spec.codeBytes);
    assert.equal(verified.facts?.instructions, spec.instructions);
    assert.equal(verified.facts?.stackBytes, spec.stackBytes);
    assert.equal(verified.facts?.isaProfile, "zerolang-catalog-v1");
    assert.equal(verified.facts?.verificationMode, "audited_syscall_primitive");
    assert.equal(typeof verified.facts?.oracleName, "string");

    const pub = JSON.parse(readFileSync(join(dir, "tests", "public.json"), "utf8")) as { cases: unknown[] };
    assert.equal(pub.cases.length, spec.publicCases, `${spec.id} public test case count`);
  }
});

test("every hex ruler matches the bytes, and every branch lands on an instruction", () => {
  for (const spec of THREAD_ROUTINES) {
    const path = join(ROOT, spec.dir, "x86_64", "code.hex");
    const mapped = parseHexWithMap(readFileSync(path, "utf8"), path);
    if (mapped.ok === false) assert.fail(`${spec.id} x86_64/code.hex did not parse for the ruler check`);
    const check = checkOffsets(mapped.map, null);
    assert.deepEqual(check.problems, [], `${spec.id} hex ruler or branch comment disagrees with the bytes`);

    const parsed = parseHexInput(readFileSync(path, "utf8"));
    if (parsed.ok === false) assert.fail(`${spec.id} x86_64/code.hex parse failed: ${parsed.error.message}`);
    const decoded = decodeLeaf(parsed.bytes);
    if (decoded.ok === false) assert.fail(`${spec.id} decodeLeaf failed: ${decoded.message}`);
    const boundaries = new Set(decoded.insns.map((insn) => insn.offset));
    const syscallCount = decoded.insns.filter((insn) => insn.opClass === "syscall").length;
    assert.ok(syscallCount > 0, `${spec.id} must contain a syscall`);
    for (const insn of decoded.insns) {
      if (insn.branchTarget === null) continue;
      assert.ok(
        boundaries.has(insn.branchTarget),
        `${spec.id} offset ${insn.offset} branches to ${insn.branchTarget}, which is not an instruction boundary`,
      );
    }
  }
});

test("thread and futex bundles keep x86_64/code.hex parity and pass both decoders", () => {
  for (const spec of THREAD_ROUTINES) {
    const dir = join(ROOT, spec.dir);
    const parsed = parseHexInput(readFileSync(join(dir, "x86_64", "code.hex"), "utf8"));
    if (parsed.ok === false) assert.fail(`${spec.id} x86_64/code.hex parse failed: ${parsed.error.message}`);
    assert.equal(parsed.bytes.length, spec.codeBytes, `${spec.id} code_bytes`);

    const decoded = decodeLeaf(parsed.bytes);
    if (decoded.ok === false) assert.fail(`${spec.id} decodeLeaf failed: ${decoded.message}`);
    assert.equal(decoded.insns.length, spec.instructions, `${spec.id} instruction count`);

    const cross = crossCheck(parsed.bytes, decoded.insns);
    assert.equal(cross.ok, true, `${spec.id} dual-decoder crossCheck failed: ${cross.ok ? "" : cross.message}`);

    for (const insn of decoded.insns) {
      for (const access of insn.memAccess) {
        assert.equal(access.ripRelative, false, `${spec.id} must not address RIP-relative at offset ${insn.offset}`);
        assert.notEqual(access.base, null, `${spec.id} must not use absolute addressing at offset ${insn.offset}`);
      }
    }
  }
});

test("every register a bundle writes is declared a clobber, and the frame is released", () => {
  for (const spec of THREAD_ROUTINES) {
    const contract = contractOf(spec);
    const abi = contract["abi"] as { clobbers: string[]; preserves: string[]; stack_bytes: number };
    for (const insn of decodeBundle(spec)) {
      for (const reg of insn.writesRegs) {
        if (reg === "rsp") continue;
        assert.ok(abi.clobbers.includes(reg), `${spec.id} offset ${insn.offset} writes ${reg}, missing from clobbers`);
        assert.equal(abi.preserves.includes(reg), false, `${spec.id} offset ${insn.offset} writes ${reg}, listed in preserves`);
      }
    }
  }

  const spawn = decodeBundle(THREAD_ROUTINES[2] as BundleSpec);
  const rspWrites = spawn.filter((insn) => insn.writesRegs.includes("rsp"));
  assert.ok(rspWrites.length >= 2, "spawn_worker must open and release its frame");
  for (const insn of rspWrites) {
    assert.equal(insn.opClass, "alu", `spawn_worker offset ${insn.offset} writes rsp outside an alu instruction`);
    assert.equal(insn.immediate, 32, `spawn_worker offset ${insn.offset} must move rsp by exactly its 32-byte frame`);
  }
  assert.ok(rspWrites.some((insn) => insn.opName === "sub"), "spawn_worker must reserve its frame");
  assert.ok(rspWrites.some((insn) => insn.opName === "add"), "spawn_worker must release its frame");

  const spawnAbi = contractOf(THREAD_ROUTINES[2] as BundleSpec)["abi"] as { stack_bytes: number };
  assert.equal(spawnAbi.stack_bytes, 32, "spawn_worker contract must declare its 32-byte frame");
});

test("every audited syscall bundle admits the kernel's negative error range", () => {
  const sysDir = join(ROOT, "catalog", "sys");
  const dirs = readdirSync(sysDir).filter((entry) => entry.endsWith("@0.0.0"));
  assert.ok(dirs.length >= 16, "audited syscall bundles found: " + String(dirs.length));
  for (const entry of dirs) {
    const contract = JSON.parse(readFileSync(join(sysDir, entry, "contract.json"), "utf8")) as {
      abi: { returns: { reg: string; kind: string; min?: number }[] };
    };
    for (const ret of contract.abi.returns) {
      if (ret.kind !== "int") continue;
      assert.equal(
        ret.min,
        -4095,
        `${entry} returns ${ret.reg} and must admit the kernel's -4095..-1 error range`,
      );
    }
  }
});

test("a zero-count futex wake returns 0 without entering the kernel", () => {
  const spec = THREAD_ROUTINES[1] as BundleSpec;
  const insns = decodeBundle(spec);
  const syscallAt = insns.findIndex((insn) => insn.opClass === "syscall");
  assert.ok(syscallAt >= 0, `${spec.id} must issue futex`);

  // The count is tested before the syscall, and the zero case branches past it.
  const guard = insns[0];
  assert.equal(guard?.opName, "test", `${spec.id} must test the count first`);
  assert.ok(guard?.readsRegs.includes("rsi"), `${spec.id} must test the count register rsi`);
  const branch = insns[1];
  assert.equal(branch?.opClass, "jcc", `${spec.id} must branch on the tested count`);
  assert.equal(branch?.condition, "e", `${spec.id} must branch when the count is zero`);

  const target = branch?.branchTarget ?? -1;
  const byOffset = new Map(insns.map((insn) => [insn.offset, insn]));
  const zeroPath = byOffset.get(target);
  assert.ok(zeroPath !== undefined, `${spec.id} must branch to a decoded instruction`);
  assert.equal(zeroPath?.opName, "xor", `${spec.id} zero path must clear the result`);
  assert.deepEqual(zeroPath?.writesRegs, ["rax"], `${spec.id} zero path must clear rax only`);
  const after = byOffset.get((zeroPath?.offset ?? 0) + (zeroPath?.length ?? 0));
  assert.equal(after?.opName, "ret", `${spec.id} zero path must return at once`);

  // Nothing on the zero path issues the syscall, so a count of zero never reaches the kernel.
  for (const insn of insns) {
    if (insn.offset < target) continue;
    assert.notEqual(insn.opClass, "syscall", `${spec.id} zero path must not issue a syscall`);
  }

  // The kernel's value passes through untouched on the syscall path.
  const syscall = insns[syscallAt];
  const next = insns[syscallAt + 1];
  assert.equal(next?.opName, "ret", `${spec.id} must return the kernel result unchanged`);
  for (let i = syscallAt + 1; i < insns.length; i++) {
    const insn = insns[i];
    if (insn?.opName === "ret") break;
    assert.equal(insn?.writesRegs.includes("rax"), false, `${spec.id} must not overwrite the kernel result`);
  }
  assert.ok(syscall?.writesRegs.includes("rax"), `${spec.id} syscall must write the result in rax`);
});

test("SIDE_EFFECT_CLASSES names the futex and clone capabilities", () => {
  assert.ok(SIDE_EFFECT_CLASSES.includes("syscall:futex"));
  assert.ok(SIDE_EFFECT_CLASSES.includes("syscall:clone"));
  assert.equal(new Set(SIDE_EFFECT_CLASSES).size, SIDE_EFFECT_CLASSES.length, "side-effect classes must be unique");
});

test("contracts that asked for execve, ptrace, or an executable mapping are refused", () => {
  const futex = THREAD_ROUTINES[0] as BundleSpec;
  for (const refused of ["syscall:execve", "syscall:ptrace", "syscall:mmap_rwx", "syscall:mprotect_exec"]) {
    const obj = contractWith(futex, (c) => {
      (c["memory"] as Record<string, unknown>)["side_effect_class"] = refused;
    });
    const result = checkContract(obj);
    assert.equal(result.ok, false, `${refused} must be refused`);
    assert.ok(
      result.errors.some((e) => e.path === "memory.side_effect_class" && e.message === "unknown side_effect_class"),
      `${refused} must be refused as an unknown side_effect_class, got ${JSON.stringify(result.errors)}`,
    );
  }

  const selfVerified = contractWith(futex, (c) => {
    c["verification_mode"] = "self_verified";
  });
  const result = checkContract(selfVerified);
  assert.equal(result.ok, false, "a self_verified routine must not declare syscall:futex");
  assert.ok(result.errors.some((e) => e.path === "memory.side_effect_class"));
});

test("a bundle that asks for execve fails `catalog validate --dir` and `catalog verify --dir`", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-thread-refused-"));
  try {
    const spec = THREAD_ROUTINES[1] as BundleSpec;
    const source = join(ROOT, spec.dir);
    const bundle = join(dir, "bundle");
    cpSync(source, bundle, { recursive: true });
    const contract = contractOf(spec);
    (contract["memory"] as Record<string, unknown>)["side_effect_class"] = "syscall:execve";
    const contractBuf = Buffer.from(JSON.stringify(contract, null, 2) + "\n", "utf8");
    writeFileSync(join(bundle, "contract.json"), contractBuf);

    const manifest = JSON.parse(readFileSync(join(bundle, "manifest.json"), "utf8")) as {
      files: Record<string, string>;
      bundle_digest: string;
    };
    manifest.files["contract.json"] = sha256Buffer(contractBuf);
    const entries = Object.entries(manifest.files).map(([path, sha256]) => ({ path, sha256 }));
    manifest.bundle_digest = computeBundleDigest(entries);
    writeFileSync(join(bundle, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");

    const res = runCli(["catalog", "validate", "--dir", bundle, "--json"]);
    assert.equal(res.status, 1, res.stdout + res.stderr);
    const report = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(report.ok, false);
    assert.ok(
      report.errors.some((e) => e.path === "memory.side_effect_class"),
      `expected a side_effect_class refusal, got ${JSON.stringify(report.errors)}`,
    );

    const verifyRes = runCli(["catalog", "verify", "--dir", bundle, "--json"]);
    assert.equal(verifyRes.status, 1, verifyRes.stdout + verifyRes.stderr);
    assert.equal((JSON.parse(verifyRes.stdout) as VerifyBundleReport).code, "contract-violation");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tampered manifests and code bytes are refused", () => {
  const spec = THREAD_ROUTINES[2] as BundleSpec;
  const root = mkdtempSync(join(tmpdir(), "zerolang-thread-tamper-"));
  try {
    // A flipped code byte breaks the manifest seal.
    const binDir = join(root, "bin");
    cpSync(join(ROOT, spec.dir), binDir, { recursive: true });
    const hexPath = join(binDir, "x86_64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");
    const binRes = runCli(["catalog", "validate", "--dir", binDir, "--json"]);
    assert.equal(binRes.status, 1, binRes.stdout + binRes.stderr);
    assert.equal((JSON.parse(binRes.stdout) as CatalogReport).code, "catalog-digest-mismatch");

    // A rewritten bundle digest breaks the seal as well.
    const digestDir = join(root, "digest");
    cpSync(join(ROOT, spec.dir), digestDir, { recursive: true });
    const manifestPath = join(digestDir, "manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { bundle_digest: string };
    manifest.bundle_digest = "sha256:" + "0".repeat(64);
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
    const digestRes = runCli(["catalog", "validate", "--dir", digestDir, "--json"]);
    assert.equal(digestRes.status, 1, digestRes.stdout + digestRes.stderr);
    assert.equal((JSON.parse(digestRes.stdout) as CatalogReport).code, "catalog-digest-mismatch");

    // A manifest that drops a required file is refused.
    const missingDir = join(root, "missing");
    cpSync(join(ROOT, spec.dir), missingDir, { recursive: true });
    const missingManifestPath = join(missingDir, "manifest.json");
    const missing = JSON.parse(readFileSync(missingManifestPath, "utf8")) as { files: Record<string, string> };
    delete missing.files["x86_64/proof-card.md"];
    writeFileSync(missingManifestPath, JSON.stringify(missing, null, 2) + "\n", "utf8");
    const missingRes = runCli(["catalog", "validate", "--dir", missingDir, "--json"]);
    assert.equal(missingRes.status, 1, missingRes.stdout + missingRes.stderr);
    assert.equal((JSON.parse(missingRes.stdout) as CatalogReport).ok, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
