/**
 * Tests for Plan v2 Step S7:
 *   - `rol`/`ror` admitted in `zerolang-func-v2` (and higher) while frozen `zerolang-leaf-v1` still refuses them
 *   - Constant-time `rol`/`ror` by immediate vs `cl` (public `cl` passes, secret `cl` refused)
 *   - RFC 8439 ChaCha20 quarter-round (`chacha20_qr`) proved end-to-end:
 *     functional equivalence + constant-time + stack-spill / register / flag erasure
 *   - Negative mutations: missing stack-spill wipe (`ct-secret-stack-not-erased`),
 *     missing scratch register wipe (`ct-secret-reg-not-erased`), wrong rotation count (`REFUTED`)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  evaluateCasesJson,
  parseAndValidateSpec,
  resolveSolver,
} from "../../src/experimental/prove/index.ts";
import { verifyLeaf } from "../../src/verify/index.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../../src/verify/isa-profile.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { ROOT, cli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const HAS_SOLVER = resolveSolver("auto").ok;

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function sha256OfBytes(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function mutateContractForBytes(baseContractText: string, bytes: readonly number[]): string {
  const obj = JSON.parse(baseContractText) as { code_sha256: string; code_bytes: number };
  obj.code_sha256 = sha256OfBytes(bytes);
  obj.code_bytes = bytes.length;
  return JSON.stringify(obj, null, 2);
}

test("rotate admission: rol/ror stay refused in frozen zerolang-leaf-v1 and verify in zerolang-func-v2", () => {
  const cases = [
    { name: "rol eax, 16", hex: "31 c0 c1 c0 10 c3" },
    { name: "ror rax, 7", hex: "31 c0 48 c1 c8 07 c3" },
    { name: "rol eax, 1", hex: "31 c0 d1 c0 c3" },
    { name: "ror eax, cl", hex: "31 c0 31 c9 d3 c8 c3" },
  ];
  for (const c of cases) {
    const ph = parseHexInput(c.hex);
    assert.equal(ph.ok, true, c.name);
    if (!ph.ok) continue;

    const rLeaf = verifyLeaf(ph.bytes, LEAF_PROFILE);
    assert.equal(rLeaf.ok, false, `${c.name}: must stay refused in zerolang-leaf-v1`);
    assert.equal(rLeaf.code, "opcode-not-allowed");
    assert.equal(rLeaf.requiredProfile, "zerolang-func-v2");

    const rFunc = verifyLeaf(ph.bytes, FUNC_V2_PROFILE);
    assert.equal(rFunc.ok, true, `${c.name}: must verify in zerolang-func-v2 (${rFunc.code}: ${rFunc.message})`);
  }
});

test("constant-time rotate by cl: public cl passes and secret cl fails with ct-secret-var-latency", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-rol-cl-"));
  try {
    // mov eax, edi (89 f8); mov ecx, esi (89 f1); rol eax, cl (d3 c0); xor ecx, ecx (31 c9); xor edi, edi (31 ff); sub esi, esi (29 f6, clears all 6 flags incl AF); ret (c3)
    const hex = "89 f8 89 f1 d3 c0 31 c9 31 ff 29 f6 c3";
    const ph = parseHexInput(hex);
    assert.equal(ph.ok, true);
    if (!ph.ok) return;
    const contractObj = {
      schema: "zerolang-contract-v1",
      id: "test/rol_cl",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256OfBytes(ph.bytes),
      code_bytes: ph.bytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
          { reg: "rsi", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        ],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 }],
        clobbers: ["rax", "rcx", "rdi", "rsi", "flags"],
        preserves: ["rbx", "rdx", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line" },
    };
    const hexPath = join(dir, "rol.hex");
    const cPath = join(dir, "rol.contract.json");
    const pubCntSpec = join(dir, "pub.spec.json");
    const secCntSpec = join(dir, "sec.spec.json");
    writeFileSync(hexPath, hex + "\n");
    writeFileSync(cPath, JSON.stringify(contractObj, null, 2));
    writeFileSync(pubCntSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "x", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }));
    writeFileSync(secCntSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "k", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }));

    const rPub = runZero(["--experimental=prove", "prove", "--hex", hexPath, "--contract", cPath, "--spec", pubCntSpec, "--profile", "zerolang-func-v2", "--mode", "side-channel"]);
    assert.equal(rPub.status, 0, rPub.stdout + rPub.stderr);
    assert.equal(JSON.parse(rPub.stdout).verdict, "SIDE_CHANNEL_PROVED");

    const rSec = runZero(["--experimental=prove", "prove", "--hex", hexPath, "--contract", cPath, "--spec", secCntSpec, "--profile", "zerolang-func-v2", "--mode", "side-channel"]);
    assert.equal(rSec.status, 1, rSec.stdout + rSec.stderr);
    const oSec = JSON.parse(rSec.stdout);
    assert.equal(oSec.verdict, "SIDE_CHANNEL_FAILED");
    assert.equal(oSec.code, "ct-secret-var-latency");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("implicit-one rol/ror (D0/D1) ignores secret cl and does not taint dst from cl", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-rol1-"));
  try {
    // mov eax, edi (89 f8); rol eax, 1 (d1 c0); ror eax, 1 (d1 c8); sub ecx, ecx (29 c9, clears all 6 flags incl AF); ret (c3)
    // rcx (cl) is secret, rdi and rax are public: implicit-one rol/ror must not read cl
    // or taint eax from cl, and erasing ecx wipes the secret before ret.
    const hex = "89 f8 d1 c0 d1 c8 29 c9 c3";
    const ph = parseHexInput(hex);
    assert.equal(ph.ok, true);
    if (!ph.ok) return;
    const hexPath = join(dir, "rol1.hex");
    const cPath = join(dir, "rol1.contract.json");
    const specPath = join(dir, "rol1.spec.json");
    writeFileSync(hexPath, hex);
    writeFileSync(cPath, JSON.stringify({
      schema: "zerolang-contract-v1",
      id: "test/rol1_demo",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256OfBytes(ph.bytes),
      code_bytes: ph.bytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
          { reg: "rcx", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        ],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 }],
        clobbers: ["rax", "rcx", "flags"],
        preserves: ["rbx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line" },
    }));
    writeFileSync(specPath, JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "s", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }));

    const r = runZero([
      "--experimental=prove", "prove",
      "--hex", hexPath,
      "--contract", cPath,
      "--spec", specPath,
      "--profile", "zerolang-func-v2",
      "--mode", "side-channel",
    ]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(JSON.parse(r.stdout).verdict, "SIDE_CHANNEL_PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("chacha20_qr spec evaluates RFC 8439 Section 2.1.1 vector and passes --mode side-channel", () => {
  const contractText = readFileSync(join(FIXTURES, "chacha20_qr.contract.json"), "utf8");
  const specText = readFileSync(join(FIXTURES, "chacha20_qr.spec.json"), "utf8");
  const casesText = readFileSync(join(FIXTURES, "chacha20_qr.cases.json"), "utf8");
  const sv = parseAndValidateSpec(specText, contractText);
  assert.equal(sv.ok, true, sv.ok ? "" : sv.message);
  if (sv.ok) {
    const rep = evaluateCasesJson(sv.spec, casesText);
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.equal(rep.passed, 2);
  }

  const r = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "chacha20_qr.hex"),
    "--contract", join(FIXTURES, "chacha20_qr.contract.json"),
    "--spec", join(FIXTURES, "chacha20_qr.spec.json"),
    "--profile", "zerolang-func-v2",
    "--mode", "side-channel",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "SIDE_CHANNEL_PROVED");
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");
  assert.equal(obj.side_channel.erased_stack_bytes, 16);
});

test("CLI: chacha20_qr discharges full RFC 8439 functional + constant-time + stack-erasure proof", { skip: !HAS_SOLVER }, () => {
  const r = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "chacha20_qr.hex"),
    "--contract", join(FIXTURES, "chacha20_qr.contract.json"),
    "--spec", join(FIXTURES, "chacha20_qr.spec.json"),
    "--profile", "zerolang-func-v2",
    "--solver", "auto",
    "--timeout-ms", "45000",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "PROVED");
  assert.equal(obj.side_channel.checked, true);
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");
  assert.equal(obj.side_channel.erased_stack_bytes, 16);
});

test("chacha20_qr negative mutations: missing stack wipe, missing reg wipe, and wrong rotate count fail closed", { skip: !HAS_SOLVER }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-chacha20-mut-"));
  try {
    const baseHex = readFileSync(join(FIXTURES, "chacha20_qr.hex"), "utf8");
    const baseContract = readFileSync(join(FIXTURES, "chacha20_qr.contract.json"), "utf8");
    const specPath = join(FIXTURES, "chacha20_qr.spec.json");
    const ph = parseHexInput(baseHex);
    assert.equal(ph.ok, true);
    if (!ph.ok) return;
    const orig = ph.bytes;

    const toHex = (bs: number[]) => bs.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";

    // Mutation 1: replace 7-byte stack-spill wipe at 0x26 (`c7 04 24 00 00 00 00`) with 7 NOPs -> ct-secret-stack-not-erased
    const noStackWipe = orig.slice();
    assert.equal(noStackWipe[0x26], 0xc7);
    for (let i = 0; i < 7; i++) noStackWipe[0x26 + i] = 0x90;
    const m1Hex = join(dir, "m1.hex");
    const m1C = join(dir, "m1.contract.json");
    writeFileSync(m1Hex, toHex(noStackWipe));
    writeFileSync(m1C, mutateContractForBytes(baseContract, noStackWipe));
    const r1 = runZero(["--experimental=prove", "prove", "--hex", m1Hex, "--contract", m1C, "--spec", specPath, "--profile", "zerolang-func-v2", "--mode", "side-channel"]);
    assert.equal(r1.status, 1);
    const o1 = JSON.parse(r1.stdout);
    assert.equal(o1.verdict, "SIDE_CHANNEL_FAILED");
    assert.equal(o1.code, "ct-secret-stack-not-erased");

    // Mutation 2: replace 3-byte `xor r8d, r8d` at 0x4d (`45 31 c0`) with 3 NOPs -> ct-secret-reg-not-erased (r8)
    const noR8Wipe = orig.slice();
    assert.equal(noR8Wipe[0x4d], 0x45);
    noR8Wipe[0x4d] = 0x90; noR8Wipe[0x4e] = 0x90; noR8Wipe[0x4f] = 0x90;
    const m2Hex = join(dir, "m2.hex");
    const m2C = join(dir, "m2.contract.json");
    writeFileSync(m2Hex, toHex(noR8Wipe));
    writeFileSync(m2C, mutateContractForBytes(baseContract, noR8Wipe));
    const r2 = runZero(["--experimental=prove", "prove", "--hex", m2Hex, "--contract", m2C, "--spec", specPath, "--profile", "zerolang-func-v2", "--mode", "side-channel"]);
    assert.equal(r2.status, 1);
    const o2 = JSON.parse(r2.stdout);
    assert.equal(o2.verdict, "SIDE_CHANNEL_FAILED");
    assert.equal(o2.code, "ct-secret-reg-not-erased");
    assert.ok(String(o2.detail).startsWith("r8:"), `unexpected detail: ${String(o2.detail)}`);

    // Mutation 3: corrupt `rol edx, 16` at 0x16 (`10`) -> `rol edx, 15` (`0f`) -> side-channel passes, functional SMT REFUTED
    const badRot = orig.slice();
    assert.equal(badRot[0x16], 0x10);
    badRot[0x16] = 0x0f;
    const m3Hex = join(dir, "m3.hex");
    const m3C = join(dir, "m3.contract.json");
    writeFileSync(m3Hex, toHex(badRot));
    writeFileSync(m3C, mutateContractForBytes(baseContract, badRot));
    const r3 = runZero(["--experimental=prove", "prove", "--hex", m3Hex, "--contract", m3C, "--spec", specPath, "--profile", "zerolang-func-v2", "--solver", "auto"]);
    assert.equal(r3.status, 1);
    const o3 = JSON.parse(r3.stdout);
    assert.equal(o3.verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
