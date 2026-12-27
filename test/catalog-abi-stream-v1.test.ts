import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import test from "node:test";
import {
  ERR_AUTH_FAILED,
  ERR_INVALID_ARG,
  ERR_IO,
  ERR_NOT_FOUND,
  ERR_OVERFLOW,
  ERR_SYNTAX,
  ERR_TRUNCATED,
  ERR_WOULD_BLOCK,
  LIBRARY_STATUS_CODES,
  LIBRARY_STATUS_MAX,
  LIBRARY_STATUS_MIN,
  LINUX_ERRNO_MAX,
  LINUX_ERRNO_MIN,
  STATUS_CANCELLED,
  STATUS_EOF,
  STATUS_HAVE_OUTPUT,
  STATUS_NEED_INPUT,
  STATUS_OK,
  isLibraryStatusCode,
  isLinuxErrnoCode,
  libraryStatusName,
} from "../src/catalog/abi-status.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { STREAM_ARM64_PROFILE, arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { profileAdmits } from "../src/verify/isa-policy.ts";
import { STREAM_PROFILE, profileById } from "../src/verify/isa-profile.ts";
import { verifyLeaf } from "../src/verify/index.ts";

const ROOT = resolve(import.meta.dirname, "..");
const ZERO_BIN = process.env["ZERO_BIN"] ?? "";

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res =
    ZERO_BIN.length > 0
      ? spawnSync(ZERO_BIN, args, { cwd: ROOT, encoding: "utf8" })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

function makeBaseV2Contract(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v2",
    id: "codec/stream_step",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-stream-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "a".repeat(64),
    code_bytes: 22,
    rodata: null,
    allowed_entry_offsets: [0],
    status_abi: "library_status_v1",
    step_contract: {
      api_shape: "sans_io_step",
      state_reg: "rdi",
      state_bytes: 64,
      state_align: 8,
      state_version: 1,
    },
    abi: {
      params: [
        {
          reg: "rdi",
          name: "state",
          kind: "ptr",
          access: "readwrite",
          regions: ["scratch", "arena"],
          span_bytes: { op: "const", value: 64 },
          align: 8,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "in_ptr",
          kind: "ptr",
          access: "read",
          regions: ["buf", "scratch", "arena"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rdx",
          name: "in_len",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_input_bytes",
        },
      ],
      returns: [
        {
          reg: "rax",
          name: "status",
          kind: "int",
          width: 64,
          signed: true,
          min: LIBRARY_STATUS_MIN,
          max: "profile.max_input_bytes",
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rsp", "rbp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 16,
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
    ...overrides,
  };
}

function validateRawContract(obj: Record<string, unknown>) {
  const parsed = parseJson(JSON.stringify(obj));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("failed to parse test JSON");
  return validateContract(parsed.value);
}

test("library_status_v1 codes are unique, frozen, and strictly disjoint from Linux -errno (-4095..-1)", () => {
  assert.ok(LIBRARY_STATUS_MAX < LINUX_ERRNO_MIN, "library status band must lie strictly below Linux -errno");
  assert.equal(STATUS_OK, 0);
  assert.equal(ERR_OVERFLOW, -0x10001);
  assert.equal(ERR_SYNTAX, -0x10002);
  assert.equal(ERR_TRUNCATED, -0x10003);
  assert.equal(ERR_INVALID_ARG, -0x10004);
  assert.equal(ERR_NOT_FOUND, -0x10005);
  assert.equal(ERR_WOULD_BLOCK, -0x10006);
  assert.equal(ERR_AUTH_FAILED, -0x10007);
  assert.equal(ERR_IO, -0x10008);
  assert.equal(STATUS_NEED_INPUT, -0x10009);
  assert.equal(STATUS_HAVE_OUTPUT, -0x1000a);
  assert.equal(STATUS_EOF, -0x1000b);
  assert.equal(STATUS_CANCELLED, -0x1000c);

  const seenCodes = new Set<number>();
  const seenNames = new Set<string>();
  for (const entry of LIBRARY_STATUS_CODES) {
    assert.equal(seenCodes.has(entry.code), false, `duplicate status code ${entry.code}`);
    assert.equal(seenNames.has(entry.name), false, `duplicate status name ${entry.name}`);
    seenCodes.add(entry.code);
    seenNames.add(entry.name);
    assert.equal(isLinuxErrnoCode(entry.code), false, `${entry.name} collided with Linux -errno`);
    if (entry.code !== 0) {
      assert.equal(isLibraryStatusCode(entry.code), true, `${entry.name} outside library status band`);
    }
    assert.equal(libraryStatusName(entry.code), entry.name);
  }
  assert.equal(isLinuxErrnoCode(LINUX_ERRNO_MIN), true);
  assert.equal(isLinuxErrnoCode(LINUX_ERRNO_MAX), true);
  assert.equal(isLibraryStatusCode(LINUX_ERRNO_MIN), false);
  assert.equal(isLibraryStatusCode(-1), false);
  assert.equal(libraryStatusName(-1), null);
});

test("zerolang-stream-v1 and zerolang-stream-arm64-v1 expand spans to 64 KiB without altering frozen profiles", () => {
  assert.equal(profileById("zerolang-stream-v1"), STREAM_PROFILE);
  assert.equal(STREAM_PROFILE.maxInputBytes, 65536);
  assert.equal(STREAM_PROFILE.maxStackBytes, 1024);
  assert.equal(STREAM_PROFILE.maxLeafBytes, 4096);
  assert.equal(STREAM_PROFILE.widenCap, 131072);

  assert.equal(arm64ProfileById("zerolang-stream-arm64-v1"), STREAM_ARM64_PROFILE);
  assert.equal(STREAM_ARM64_PROFILE.maxInputBytes, 65536);
  assert.equal(STREAM_ARM64_PROFILE.maxStackBytes, 1024);
  assert.equal(STREAM_ARM64_PROFILE.maxLeafBytes, 4096);
  assert.equal(STREAM_ARM64_PROFILE.widenCap, 131072);

  // Lattice: stream profiles branch above func-v3 / func-arm64-v2 without opening vector opcodes or weakening v1/v2/v3.
  assert.equal(profileAdmits("zerolang-stream-v1", "zerolang-func-v3"), true);
  assert.equal(profileAdmits("zerolang-stream-v1", "zerolang-func-v2"), true);
  assert.equal(profileAdmits("zerolang-stream-v1", "zerolang-leaf-v1"), true);
  assert.equal(profileAdmits("zerolang-func-v3", "zerolang-stream-v1"), false);
  assert.equal(profileAdmits("zerolang-simd-v1", "zerolang-stream-v1"), false);
  assert.equal(profileAdmits("zerolang-stream-v1", "zerolang-simd-v1"), false);

  assert.equal(profileAdmits("zerolang-stream-arm64-v1", "zerolang-func-arm64-v2"), true);
  assert.equal(profileAdmits("zerolang-stream-arm64-v1", "zerolang-leaf-arm64-v1"), true);
  assert.equal(profileAdmits("zerolang-func-arm64-v2", "zerolang-stream-arm64-v1"), false);
  assert.equal(profileAdmits("zerolang-neon-arm64-v1", "zerolang-stream-arm64-v1"), false);
  assert.equal(profileAdmits("zerolang-stream-arm64-v1", "zerolang-neon-arm64-v1"), false);

  // Positive x86-64 64 KiB streaming sum leaf + bswap.
  const x64SumBytes = [
    0x31, 0xc0,             // xor eax, eax
    0x48, 0x85, 0xf6,       // test rsi, rsi
    0x74, 0x0e,             // jz +14 (done)
    0x0f, 0xb6, 0x17,       // loop: movzx edx, byte ptr [rdi]
    0x48, 0x01, 0xd0,       // add rax, rdx
    0x48, 0xff, 0xc7,       // inc rdi
    0x48, 0xff, 0xce,       // dec rsi
    0x75, 0xf2,             // jnz -14 (loop)
    0xc3,                   // done: ret
  ];
  const x64Ok = verifyLeaf(x64SumBytes, STREAM_PROFILE);
  assert.equal(x64Ok.ok, true, x64Ok.ok ? "" : x64Ok.message);

  // Positive x86-64 bswap admitted in zerolang-stream-v1.
  const x64BswapOk = verifyLeaf([0x48, 0x89, 0xf0, 0x48, 0x0f, 0xc8, 0xc3], STREAM_PROFILE);
  assert.equal(x64BswapOk.ok, true, x64BswapOk.ok ? "" : x64BswapOk.message);

  // Positive x86-64: exact 64 KiB boundary read `[rdi + 65535]` guarded by `cmp rsi, 65536; jb done`.
  const x64Boundary64kOk = verifyLeaf(
    [
      0x48, 0x81, 0xfe, 0x00, 0x00, 0x01, 0x00, // 0x00: cmp rsi, 65536
      0x72, 0x08,                               // 0x07: jb +8 (0x11)
      0x0f, 0xb6, 0x87, 0xff, 0xff, 0x00, 0x00, // 0x09: movzx eax, byte ptr [rdi + 65535]
      0xc3,                                     // 0x10: ret
      0x31, 0xc0,                               // 0x11: xor eax, eax
      0xc3,                                     // 0x13: ret
    ],
    STREAM_PROFILE,
  );
  assert.equal(x64Boundary64kOk.ok, true, x64Boundary64kOk.ok ? "" : x64Boundary64kOk.message);

  // Negative x86-64: 1 byte past 64 KiB (`[rdi + 65536]` when `rsi >= 65536`) MUST refuse.
  const x64Past64kBad = verifyLeaf(
    [
      0x48, 0x81, 0xfe, 0x00, 0x00, 0x01, 0x00, // 0x00: cmp rsi, 65536
      0x72, 0x08,                               // 0x07: jb +8 (0x11)
      0x0f, 0xb6, 0x87, 0x00, 0x00, 0x01, 0x00, // 0x09: movzx eax, byte ptr [rdi + 65536]
      0xc3,                                     // 0x10: ret
      0x31, 0xc0,                               // 0x11: xor eax, eax
      0xc3,                                     // 0x13: ret
    ],
    STREAM_PROFILE,
  );
  assert.equal(x64Past64kBad.ok, false);

  // Negative x86-64: missing loop guard (`movzx eax, byte ptr [rdi]; ret`) refused.
  const x64Unchecked = verifyLeaf([0x0f, 0xb6, 0x07, 0xc3], STREAM_PROFILE);
  assert.equal(x64Unchecked.ok, false);

  // Negative x86-64: SSE `addps xmm0, xmm0; ret` refused in zerolang-stream-v1.
  const x64SimdRefused = verifyLeaf([0x0f, 0x58, 0xc0, 0xc3], STREAM_PROFILE);
  assert.equal(x64SimdRefused.ok, false);
  if (!x64SimdRefused.ok) assert.equal(x64SimdRefused.code, "opcode-not-allowed");

  // Positive AArch64 64 KiB streaming sum leaf.
  const armSumHex =
    "02 00 80 d2 a1 00 00 b4 03 14 40 38 42 00 03 8b 21 04 00 f1 a1 ff ff 54 e0 03 02 aa c0 03 5f d6";
  const armCliOk = runCli([
    "verify-leaf",
    "--target",
    "linux-aarch64",
    "--profile",
    "zerolang-stream-arm64-v1",
    "--hex",
    armSumHex,
    "--compact",
  ]);
  assert.equal(armCliOk.status, 0, armCliOk.stderr || armCliOk.stdout);
  const armCliJson = JSON.parse(armCliOk.stdout) as { ok: boolean };
  assert.equal(armCliJson.ok, true);

  // Negative AArch64: NEON `fadd v0.4s, v0.4s, v0.4s; ret` refused in zerolang-stream-arm64-v1.
  const armCliBad = runCli([
    "verify-leaf",
    "--target",
    "linux-aarch64",
    "--profile",
    "zerolang-stream-arm64-v1",
    "--hex",
    "00 d4 20 4e c0 03 5f d6",
    "--compact",
  ]);
  assert.equal(armCliBad.status, 1);
  const armCliBadJson = JSON.parse(armCliBad.stdout) as { ok: boolean; code: string };
  assert.equal(armCliBadJson.ok, false);
  assert.equal(armCliBadJson.code, "opcode-not-allowed");

  // Positive x86-64 CLI check under Node and dist/zero.
  const x64CliOk = runCli([
    "verify-leaf",
    "--target",
    "linux-x86_64",
    "--profile",
    "zerolang-stream-v1",
    "--hex",
    "31 c0 48 85 f6 74 0e 0f b6 17 48 01 d0 48 ff c7 48 ff ce 75 f2 c3",
    "--compact",
  ]);
  assert.equal(x64CliOk.status, 0, x64CliOk.stderr || x64CliOk.stdout);
  const x64CliJson = JSON.parse(x64CliOk.stdout) as { ok: boolean };
  assert.equal(x64CliJson.ok, true);
});

test("zerolang-contract-v2 validates status_abi and step_contract and fails closed on v1 or invalid shapes", () => {
  // Positive: valid sans_io_step with library_status_v1.
  const okRes = validateRawContract(makeBaseV2Contract());
  assert.equal(okRes.ok, true, okRes.ok ? "" : JSON.stringify(okRes.errors));
  if (okRes.ok) {
    assert.equal(okRes.value.status_abi, "library_status_v1");
    assert.equal(okRes.value.step_contract?.api_shape, "sans_io_step");
    assert.equal(okRes.value.step_contract?.state_bytes, 64);
  }

  // Positive: valid errno status_abi without step_contract.
  const errnoObj = makeBaseV2Contract({ status_abi: "errno" });
  delete errnoObj["step_contract"];
  (errnoObj["abi"] as Record<string, unknown>)["returns"] = [
    { reg: "rax", name: "rc", kind: "int", width: 64, signed: true, min: -4095, max: 0 },
  ];
  const errnoOk = validateRawContract(errnoObj);
  assert.equal(errnoOk.ok, true, errnoOk.ok ? "" : JSON.stringify(errnoOk.errors));

  // Negative 1: zerolang-contract-v1 MUST reject status_abi and step_contract.
  const v1Bad = validateRawContract(makeBaseV2Contract({ schema: "zerolang-contract-v1" }));
  assert.equal(v1Bad.ok, false);

  // Negative 2: library_status_v1 with return min colliding into -errno (-4095) MUST fail.
  const collideObj = makeBaseV2Contract();
  (collideObj["abi"] as Record<string, unknown>)["returns"] = [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: true, min: -4095, max: 0 },
  ];
  const collideBad = validateRawContract(collideObj);
  assert.equal(collideBad.ok, false);

  // Negative 3: errno with return min in library status range (-0x100ff) MUST fail.
  const errnoCollideObj = makeBaseV2Contract({ status_abi: "errno" });
  delete errnoCollideObj["step_contract"];
  const errnoCollideBad = validateRawContract(errnoCollideObj);
  assert.equal(errnoCollideBad.ok, false);

  // Negative 4: library_status_v1 with unsigned return MUST fail.
  const unsignedObj = makeBaseV2Contract();
  (unsignedObj["abi"] as Record<string, unknown>)["returns"] = [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: false, min: 0, max: 65536 },
  ];
  assert.equal(validateRawContract(unsignedObj).ok, false);

  // Negative 5: step_contract pointing at readonly param (rsi) MUST fail.
  const roStepBad = validateRawContract(
    makeBaseV2Contract({
      step_contract: {
        api_shape: "sans_io_step",
        state_reg: "rsi",
        state_bytes: 64,
        state_align: 8,
        state_version: 1,
      },
    }),
  );
  assert.equal(roStepBad.ok, false);

  // Negative 6: step_contract with state_bytes larger than param span (128 > 64) MUST fail.
  const spanStepBad = validateRawContract(
    makeBaseV2Contract({
      step_contract: {
        api_shape: "sans_io_step",
        state_reg: "rdi",
        state_bytes: 128,
        state_align: 8,
        state_version: 1,
      },
    }),
  );
  assert.equal(spanStepBad.ok, false);

  // Negative 7: step_contract with state_align > param align (16 > 8) MUST fail.
  const alignStepBad = validateRawContract(
    makeBaseV2Contract({
      step_contract: {
        api_shape: "sans_io_step",
        state_reg: "rdi",
        state_bytes: 64,
        state_align: 16,
        state_version: 1,
      },
    }),
  );
  assert.equal(alignStepBad.ok, false);

  // Negative 8: step_contract with side_effect_class "pure" MUST fail.
  const pureStepBad = validateRawContract(
    makeBaseV2Contract({
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [["rdi", "rsi"]],
        writes_only_declared_params: true,
      },
    }),
  );
  assert.equal(pureStepBad.ok, false);

  // Negative 9: step_contract with nullable state_reg MUST fail.
  const nullableObj = makeBaseV2Contract();
  ((nullableObj["abi"] as Record<string, unknown>)["params"] as Record<string, unknown>[])[0]!["nullable"] = true;
  assert.equal(validateRawContract(nullableObj).ok, false);

  // Negative 10: step_contract with state_version 0 MUST fail.
  const verZeroBad = validateRawContract(
    makeBaseV2Contract({
      step_contract: {
        api_shape: "stateful_init",
        state_reg: "rdi",
        state_bytes: 64,
        state_align: 8,
        state_version: 0,
      },
    }),
  );
  assert.equal(verZeroBad.ok, false);
});
