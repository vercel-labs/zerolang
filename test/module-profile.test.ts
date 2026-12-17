/**
 * The 64 KiB `zerolang-module-v1` profile, `--abi` on `zero create`, and
 * `profileForAbi` wiring across project commands.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { loadProject, profileForAbi } from "../src/project/project.ts";
import { buildCfg } from "../src/verify/cfg.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_PROFILE, MODULE_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-module-profile-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

/** A hand-authored straight-line leaf of exact length `bytes` ending in `ret`. */
function makeBytes(bytes: number): number[] {
  const out: number[] = [];
  while (out.length < bytes - 1) out.push(0x90);
  out.push(0xc3);
  return out;
}

function toSpacedHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

test("MODULE_PROFILE reserves 64 KiB slots and verifies a 5,855-byte module with SSE2 and explicit stack frame", () => {
  assert.equal(MODULE_PROFILE.id, "zerolang-module-v1");
  assert.equal(MODULE_PROFILE.maxLeafBytes, 65536);
  assert.equal(profileForAbi("zerolang-module-v1"), MODULE_PROFILE);
  assert.equal(profileForAbi("zerolang-simd-v1"), SIMD_PROFILE);
  assert.equal(profileForAbi("zerolang-leaf-v1"), LEAF_PROFILE);

  // sub rsp, 64 ; movaps xmm0, xmm0 ; ... nops ... ; add rsp, 64 ; ret  (5,855 B)
  const prefix = [0x48, 0x83, 0xec, 0x40, 0x0f, 0x28, 0xc0];
  const suffix = [0x48, 0x83, 0xc4, 0x40, 0xc3];
  const bytes: number[] = [...prefix];
  while (bytes.length + suffix.length < 5855) bytes.push(0x90);
  bytes.push(...suffix);
  assert.equal(bytes.length, 5855);

  const ok = verifyLeaf(bytes, MODULE_PROFILE);
  assert.equal(ok.ok, true, ok.message);
  assert.equal(ok.leaf.profile, "zerolang-module-v1");
  assert.equal(ok.facts?.stackBytes, 64);
});

test("MODULE_PROFILE fails closed on >64 KiB, raw syscalls, push rsp, lock prefix, and oversized stack frames", () => {
  const over = makeBytes(65537);
  assert.equal(verifyLeaf(over, MODULE_PROFILE).code, "capacity-overflow");

  assert.equal(verifyLeaf([0x0f, 0x05, 0xc3], MODULE_PROFILE).code, "opcode-not-allowed");
  assert.equal(verifyLeaf([0x54, 0x5c, 0xc3], MODULE_PROFILE).code, "opcode-not-allowed");
  // lock add [rdi], rax ; ret
  assert.equal(verifyLeaf([0xf0, 0x48, 0x01, 0x07, 0xc3], MODULE_PROFILE).code, "opcode-not-allowed");
  // sub rsp, 4104 ; add rsp, 4104 ; ret (exceeds 4,096 B local frame limit)
  const bigFrame = [0x48, 0x81, 0xec, 0x08, 0x10, 0x00, 0x00, 0x48, 0x81, 0xc4, 0x08, 0x10, 0x00, 0x00, 0xc3];
  assert.equal(verifyLeaf(bigFrame, MODULE_PROFILE).code, "stack-imbalance");
});

test("zero create --abi zerolang-module-v1 supports 8,192 B ranges and 5,855 B writes, edits, receipts, and tests", () => {
  const dir = fresh();
  const created = runCli([
    "create", dir,
    "--abi", "zerolang-module-v1",
    "--range", "ocean:4096:8192",
    "--leaf", "31 c0 c3",
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const loaded = loadProject(dir);
  if (loaded.ok === false) assert.fail(loaded.message);
  assert.equal(loaded.project.file.abi, "zerolang-module-v1");
  assert.equal(loaded.project.file.ranges[0]?.capacity, 8192);

  // Write a 5,855-byte module into the 8,192 B range.
  const modBytes = makeBytes(5855);
  const hexFile = join(fresh(), "ocean.hex");
  writeFileSync(hexFile, toSpacedHex(modBytes) + "\n");
  const wrote = runCli(["write", "--project", dir, "--range", "ocean", "--leaf-file", hexFile]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  assert.equal(json(wrote).used_length, 5855);

  // Edit a byte inside the 5,855-byte module.
  const edited = runCli([
    "edit", "--project", dir, "--range", "ocean", "--offset", "0", "--expected", "90 90", "--new", "31 c0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);

  // Receipt and test both pass and record zerolang-module-v1.
  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout + receipt.stderr);
  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);

  const cur = (JSON.parse(readFileSync(join(dir, "current.json"), "utf8")) as { digest: string }).digest;
  const sealed = JSON.parse(
    readFileSync(join(dir, "revisions", cur.slice("sha256:".length), "receipt.json"), "utf8"),
  ) as { receipt: { abi: string; verifier: { profile: string } } };
  assert.equal(sealed.receipt.abi, "zerolang-module-v1");
  assert.equal(sealed.receipt.verifier.profile, "zerolang-module-v1");
});

test("zero create --abi zerolang-simd-v1 verifies SSE2 leaves and refuses unknown --abi or 65,537 B ranges", () => {
  const simdDir = fresh();
  const simd = runCli([
    "create", simdDir,
    "--abi", "zerolang-simd-v1",
    "--range", "vec:4096:4096",
    "--leaf", "0f 28 c0 c3",
  ]);
  assert.equal(simd.status, 0, simd.stdout + simd.stderr);
  assert.equal(runCli(["test", "--project", simdDir]).status, 0);

  // Default zerolang-leaf-v1 still refuses ranges > 128 B.
  const leafOver = runCli(["create", fresh(), "--range", "big:4096:256", "--leaf", "31 c0 c3"]);
  assert.equal(leafOver.status, 1);
  assert.equal(json(leafOver).code, "capacity-overflow");

  // Module profile refuses ranges > 65,536 B.
  const modOver = runCli([
    "create", fresh(), "--abi", "zerolang-module-v1", "--range", "huge:4096:65537", "--leaf", "31 c0 c3",
  ]);
  assert.equal(modOver.status, 1);
  assert.equal(json(modOver).code, "capacity-overflow");

  // Unknown --abi is a usage error (exit 2).
  const badAbi = runCli(["create", fresh(), "--abi", "no-such-abi", "--range", "r:0:64", "--leaf", "31 c0 c3"]);
  assert.equal(badAbi.status, 2);

  // --abi with --template is a usage error (exit 2).
  const tplAbi = runCli(["create", fresh(), "--template", "elf64-pie", "--abi", "zerolang-module-v1"]);
  assert.equal(tplAbi.status, 2);
});

test("buildCfg shares one backs list and body per header when thousands of back edges target one header", () => {
  // Reachable chain of 8,000 conditional back edges (0f 85 rel32, 6 bytes each; 48 KiB) targeting offset 0.
  const bytes: number[] = [0x31, 0xc0]; // 0000: xor eax, eax
  const backEdges = 8000;
  for (let i = 0; i < backEdges; i++) {
    const nextOff = bytes.length + 6;
    const rel = (0 - nextOff) | 0;
    bytes.push(
      0x0f,
      0x85,
      rel & 0xff,
      (rel >>> 8) & 0xff,
      (rel >>> 16) & 0xff,
      (rel >>> 24) & 0xff,
    );
  }
  bytes.push(0xc3);
  const decoded = decodeLeaf(bytes);
  assert.equal(decoded.ok, true);
  const indexOf = new Map<number, number>();
  for (let i = 0; i < decoded.insns.length; i++) indexOf.set(decoded.insns[i]!.offset, i);
  const built = buildCfg(decoded.insns, indexOf, bytes.length);
  assert.equal(built.ok, true);
  if (built.ok) {
    assert.equal(built.cfg.loops.length, backEdges);
    const first = built.cfg.loops[0]!;
    for (let i = 1; i < built.cfg.loops.length; i++) {
      assert.equal(built.cfg.loops[i]!.backs, first.backs, "loops for one header share one backs array");
      assert.equal(built.cfg.loops[i]!.body, first.body, "loops for one header share one body array");
    }
    assert.equal(first.backs.length, backEdges);
  }
});

test("buildCfg and verifyLeaf refuse nested loop bodies that exceed the loop-body storage budget", () => {
  // 600 nested loops (600 distinct headers) wrapping 600 inner nops -> > 500k total body entries.
  const depth = 600;
  const filler = 600;
  const bytes: number[] = [];
  for (let i = 0; i < depth; i++) bytes.push(0x90);
  for (let i = 0; i < filler; i++) bytes.push(0x90);
  for (let i = depth - 1; i >= 0; i--) {
    const nextOff = bytes.length + 6;
    const rel = (i - nextOff) | 0;
    bytes.push(
      0x0f,
      0x85,
      rel & 0xff,
      (rel >>> 8) & 0xff,
      (rel >>> 16) & 0xff,
      (rel >>> 24) & 0xff,
    );
  }
  bytes.push(0xc3);
  assert.ok(bytes.length <= MODULE_PROFILE.maxLeafBytes);

  const decoded = decodeLeaf(bytes);
  assert.equal(decoded.ok, true);
  const indexOf = new Map<number, number>();
  for (let i = 0; i < decoded.insns.length; i++) indexOf.set(decoded.insns[i]!.offset, i);
  const built = buildCfg(decoded.insns, indexOf, bytes.length);
  assert.equal(built.ok, false, "must refuse when total loop-body entries exceed budget");
  if (built.ok === false) {
    assert.equal(built.violation.code, "non-monotone-back-edge");
    assert.match(built.violation.message, /loop body storage|budget/i);
  }

  const verified = verifyLeaf(bytes, MODULE_PROFILE);
  assert.equal(verified.ok, false);
  assert.equal(verified.code, "non-monotone-back-edge");
});
