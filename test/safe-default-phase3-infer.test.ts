import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { inferContract, parseContractOverrides } from "../src/verify/infer-contract.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { MAX_JSON_CHARS, parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { runCli } from "./harness.ts";

function toHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

test("positive: infers and verifies pure integer routine without any manual contract", () => {
  // 00: 8d 04 37  lea eax, [rdi + rsi]
  // 03: c3        ret
  const code = [0x8d, 0x04, 0x37, 0xc3];
  const res = inferContract(code, { id: "math/add32", profile: LEAF_PROFILE });
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (!res.ok) return;
  assert.equal(res.contract.id, "math/add32");
  assert.equal(res.contract.abi.params.length, 2);
  assert.equal(res.contract.abi.params[0]?.kind, "int");
  assert.equal(res.contract.abi.params[1]?.kind, "int");
  assert.equal(res.contract.abi.returns.length, 1);
  assert.equal(res.contract.abi.returns[0]?.reg, "rax");
  assert.equal(res.contract.abi.stack_bytes, 0);
  assert.equal(res.contract.memory.side_effect_class, "pure");
  assert.equal(res.contract.termination.kind, "straight_line");
  assert.equal(res.oracle.used, true);
});

test("positive: infers standard (buf, len) scan loop and verifies via API and CLI", () => {
  // Sum bytes in buf[0..len):
  //   00: 31 c0          xor eax, eax
  //   02: 31 c9          xor ecx, ecx
  //   04: 48 39 f1       cmp rcx, rsi
  //   07: 73 0a          jae 0x13
  //   09: 0f b6 14 0f    movzx edx, byte ptr [rdi + rcx]
  //   0d: 01 d0          add eax, edx
  //   0f: 48 ff c1       inc rcx
  //   12: eb f0          jmp 0x04
  //   14: c3             ret  (jae 0x14 -> rel8 = 0x14 - 0x09 = 0x0b!)
  const code = [
    0x31, 0xc0,
    0x31, 0xc9,
    0x48, 0x39, 0xf1,
    0x73, 0x0b,
    0x0f, 0xb6, 0x14, 0x0f,
    0x01, 0xd0,
    0x48, 0xff, 0xc1,
    0xeb, 0xf0,
    0xc3,
  ];
  const res = inferContract(code, { id: "buf/sum_bytes", profile: LEAF_PROFILE });
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (!res.ok) return;
  assert.equal(res.contract.abi.params.length, 2);
  const p0 = res.contract.abi.params[0]!;
  assert.equal(p0.kind, "ptr");
  if (p0.kind === "ptr") {
    assert.equal(p0.reg, "rdi");
    assert.equal(p0.access, "read");
    assert.deepEqual(p0.span_bytes, { op: "param", reg: "rsi" });
  }
  assert.equal(res.contract.termination.kind, "bounded_loop");
  assert.equal(res.contract.memory.side_effect_class, "pure");

  // CLI parity check
  const cli = runCli(["infer-contract", "--id", "buf/sum_bytes", "--hex", toHex(code)]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const out = JSON.parse(cli.stdout) as { ok: boolean; code: string; contract: { id: string; termination: { kind: string } } };
  assert.equal(out.ok, true);
  assert.equal(out.code, "verified");
  assert.equal(out.contract.id, "buf/sum_bytes");
  assert.equal(out.contract.termination.kind, "bounded_loop");
});

test("positive: infers (dst, src, len) copy loop with disjoint_pairs and mem_write", () => {
  // Byte copy dst[0..len) <- src[0..len):
  //   00: 31 c9          xor ecx, ecx
  //   02: 48 39 d1       cmp rcx, rdx
  //   05: 73 0b          jae 0x12
  //   07: 8a 04 0e       mov al, byte ptr [rsi + rcx]
  //   0a: 88 04 0f       mov byte ptr [rdi + rcx], al
  //   0d: 48 ff c1       inc rcx
  //   10: eb f0          jmp 0x02
  //   12: 48 89 d0       mov rax, rdx
  //   15: c3             ret
  const code = [
    0x31, 0xc9,
    0x48, 0x39, 0xd1,
    0x73, 0x0b,
    0x8a, 0x04, 0x0e,
    0x88, 0x04, 0x0f,
    0x48, 0xff, 0xc1,
    0xeb, 0xf0,
    0x48, 0x89, 0xd0,
    0xc3,
  ];
  const res = inferContract(code, { id: "buf/copy", profile: FUNC_V2_PROFILE });
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (!res.ok) return;
  assert.equal(res.contract.memory.side_effect_class, "mem_write");
  assert.deepEqual(res.contract.memory.disjoint_pairs, [["rdi", "rsi"]]);
  assert.equal(res.contract.abi.params.length, 3);
  const dst = res.contract.abi.params[0]!;
  const src = res.contract.abi.params[1]!;
  assert.equal(dst.kind, "ptr");
  assert.equal(src.kind, "ptr");
  if (dst.kind === "ptr" && src.kind === "ptr") {
    assert.equal(dst.access, "write");
    assert.equal(src.access, "read");
    assert.deepEqual(dst.span_bytes, { op: "param", reg: "rdx" });
    assert.deepEqual(src.span_bytes, { op: "param", reg: "rdx" });
  }
});

test("positive: infers fixed constant span and merges non-default author overrides via CLI", () => {
  // Read two dwords `[rdi + 0]` and `[rdi + 4]` -> inferred constant span = 8 bytes!
  //   00: 8b 07          mov eax, dword ptr [rdi]
  //   02: 03 47 04       add eax, dword ptr [rdi + 4]
  //   05: c3             ret
  const code = [0x8b, 0x07, 0x03, 0x47, 0x04, 0xc3];
  const autoRes = inferContract(code, { id: "struct/sum2", profile: LEAF_PROFILE });
  assert.equal(autoRes.ok, true, autoRes.ok ? "" : `${autoRes.code}: ${autoRes.message}`);
  if (!autoRes.ok) return;
  const p0 = autoRes.contract.abi.params[0]!;
  assert.equal(p0.kind, "ptr");
  if (p0.kind === "ptr") {
    assert.deepEqual(p0.span_bytes, { op: "const", value: 8 });
  }

  // Non-default author override: declare wider 16-byte span via --overrides while leaving everything else inferred!
  const dir = mkdtempSync(join(tmpdir(), "zero-p3-infer-"));
  try {
    const ovPath = join(dir, "overrides.json");
    writeFileSync(
      ovPath,
      JSON.stringify({
        id: "struct/sum2_wide",
        params: [{ reg: "rdi", span_bytes: { op: "const", value: 16 } }],
      }),
    );
    const cli = runCli(["infer-contract", "--hex", toHex(code), "--overrides", ovPath]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const parsed = JSON.parse(cli.stdout) as {
      ok: boolean;
      contract: { id: string; abi: { params: Array<{ span_bytes?: { op: string; value?: number } }> } };
    };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.contract.id, "struct/sum2_wide");
    assert.deepEqual(parsed.contract.abi.params[0]?.span_bytes, { op: "const", value: 16 });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative: unprovable memory access, unbounded loop, disallowed opcode, and violated override all fail closed (exit 1)", () => {
  // 1. Unbounded indexed read (`movzx eax, byte ptr [rdi + rdx]; ret` with no guard on rdx!) -> illegal-memory-access
  const oobCode = [0x0f, 0xb6, 0x04, 0x17, 0xc3];
  const oobCli = runCli(["infer-contract", "--hex", toHex(oobCode)]);
  assert.equal(oobCli.status, 1, "unbounded memory access must exit 1");
  const oobOut = JSON.parse(oobCli.stdout) as { ok: boolean; code: string };
  assert.equal(oobOut.ok, false);
  assert.equal(oobOut.code, "illegal-memory-access");

  // 2. Unbounded loop (`eb fe`) -> non-monotone-back-edge
  const loopCli = runCli(["infer-contract", "--hex", "eb fe"]);
  assert.equal(loopCli.status, 1, "unbounded loop must exit 1");
  const loopOut = JSON.parse(loopCli.stdout) as { ok: boolean; code: string };
  assert.equal(loopOut.ok, false);
  assert.equal(loopOut.code, "non-monotone-back-edge");

  // 3. Disallowed syscall opcode (`0f 05 c3`) -> opcode-not-allowed
  const sysCli = runCli(["infer-contract", "--hex", "0f 05 c3"]);
  assert.equal(sysCli.status, 1, "disallowed opcode must exit 1");
  const sysOut = JSON.parse(sysCli.stdout) as { ok: boolean; code: string };
  assert.equal(sysOut.ok, false);
  assert.equal(sysOut.code, "opcode-not-allowed");

  // 4. Author override shrinking span below actual read (`[rdi+4]` with span_bytes=4) -> illegal-memory-access
  const read8 = [0x8b, 0x07, 0x03, 0x47, 0x04, 0xc3];
  const ovRaw = parseJson(JSON.stringify({ params: [{ reg: "rdi", span_bytes: { op: "const", value: 4 } }] }));
  assert.equal(ovRaw.ok, true);
  if (ovRaw.ok) {
    const parsedOv = parseContractOverrides(ovRaw.value);
    assert.equal(parsedOv.ok, true);
    if (parsedOv.ok) {
      const badOv = inferContract(read8, { profile: LEAF_PROFILE, overrides: parsedOv.overrides });
      assert.equal(badOv.ok, false, "override violating actual memory read must fail closed");
      assert.equal(badOv.code, "illegal-memory-access");
    }
  }
});

test("security & review fixes: callee stack/clobbers, immediate stores, pure override refusal, exact loop max_iterations, and reverse-layout liveness", () => {
  // 1. Security (a) + Thread 1: wrapper calling a callee returning in rax with callee stack_bytes = 64:
  //    must infer rax in returns & clobbers (NOT preserves) AND full transitive stack_bytes >= 8 + 64 = 72!
  {
    const calleeCode = [0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 42; ret
    const calleeRaw = parseJson(
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/callee",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        code_bytes: calleeCode.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 42, max: 42 }],
          clobbers: ["rax"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
          stack_bytes: 64,
          stack_align: 16,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line" },
      }),
    );
    assert.equal(calleeRaw.ok, true);
    const calleeVal = calleeRaw.ok ? validateContract(calleeRaw.value) : null;
    assert.ok(calleeVal !== null && calleeVal.ok);
    if (calleeVal !== null && calleeVal.ok) {
      // Wrapper: sub rsp, 8; call 0x1100; add rsp, 8; ret
      // 00: 48 83 ec 08       sub rsp, 8
      // 04: e8 f7 00 00 00    call 0x1100 (0x1009 + 0xf7 = 0x1100)
      // 09: 48 83 c4 08       add rsp, 8
      // 0d: c3                ret
      const wrapperCode = [
        0x48, 0x83, 0xec, 0x08,
        0xe8, 0xf7, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xc4, 0x08,
        0xc3,
      ];
      const callCtx: CallContext = {
        callerRangeId: "wrapper",
        callerVa: 0x1000,
        targets: [
          { rangeId: "callee", entryVa: 0x1100, allowedOffsets: [0], contract: calleeVal.value, callees: [] },
        ],
      };
      const res = inferContract(wrapperCode, { id: "test/wrapper", profile: FUNC_V2_PROFILE, callCtx });
      assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
      if (res.ok) {
        assert.equal(res.contract.abi.clobbers.includes("rax"), true, "wrapper must declare rax clobbered");
        assert.equal(res.contract.abi.preserves.includes("rax"), false, "wrapper must not declare rax preserved");
        assert.equal(res.contract.abi.returns.some((r) => r.reg === "rax"), true, "wrapper must infer rax return");
        // Full stack = 8 (local sub rsp,8) + 8 (call return push) + 64 (callee stack_bytes) = 80!
        assert.ok(res.contract.abi.stack_bytes >= 80, `expected stack_bytes >= 80, got ${res.contract.abi.stack_bytes}`);
      }
    }
  }

  // 2. Thread 3: immediate store `mov byte [rdi], 1; ret` whose pointer is otherwise unused infers `rdi` ptr param!
  {
    const immStore = [0xc6, 0x07, 0x01, 0xc3];
    const res = inferContract(immStore, { id: "mem/set_one", profile: LEAF_PROFILE });
    assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
    if (res.ok) {
      assert.equal(res.contract.abi.params.length, 1);
      const p0 = res.contract.abi.params[0]!;
      assert.equal(p0.kind, "ptr");
      if (p0.kind === "ptr") {
        assert.equal(p0.reg, "rdi");
        assert.equal(p0.access, "write");
        assert.deepEqual(p0.span_bytes, { op: "const", value: 1 });
      }
      assert.equal(res.contract.memory.side_effect_class, "mem_write");
    }

    // 3. Thread 4: overriding `side_effect_class: "pure"` on a memory-writing routine MUST fail closed!
    const badPureRaw = parseJson(JSON.stringify({ side_effect_class: "pure" }));
    assert.equal(badPureRaw.ok, true);
    if (badPureRaw.ok) {
      const parsedOv = parseContractOverrides(badPureRaw.value);
      assert.equal(parsedOv.ok, true);
      if (parsedOv.ok) {
        const resPure = inferContract(immStore, {
          id: "mem/bad_pure",
          profile: LEAF_PROFILE,
          overrides: parsedOv.overrides,
        });
        assert.equal(resPure.ok, false, "pure override on memory-writing routine must fail closed");
        assert.equal(resPure.code, "contract-inference-failed");
      }
    }
  }

  // 4. Thread 2: certified loop running more than `profile.maxInputBytes` iterations MUST NOT emit
  //    a false `max_iterations = profile.maxInputBytes` bound:
  //    (a) 10,000-iteration loop under LEAF_PROFILE (where maxInputBytes = 4096) proves real >= 10000 bound (or fails closed).
  //    (b) 100,000-iteration loop past WIDEN_CAP fails closed!
  {
    // 00: 31 c9                   xor ecx, ecx
    // 02: 81 f9 10 27 00 00       cmp ecx, 10000
    // 08: 73 04                   jae 0x0e
    // 0a: ff c1                   inc ecx
    // 0c: eb f4                   jmp 0x02
    // 0e: 89 c8                   mov eax, ecx
    // 10: c3                      ret
    const tenKLoop = [
      0x31, 0xc9,
      0x81, 0xf9, 0x10, 0x27, 0x00, 0x00,
      0x73, 0x04,
      0xff, 0xc1,
      0xeb, 0xf4,
      0x89, 0xc8,
      0xc3,
    ];
    const res10k = inferContract(tenKLoop, { id: "loop/ten_k", profile: LEAF_PROFILE });
    if (res10k.ok) {
      const mi = res10k.contract.termination.max_iterations;
      assert.ok(mi !== null && mi.op === "const" && mi.value >= 10000, `expected max_iterations >= 10000, got ${JSON.stringify(mi)}`);
    } else {
      assert.equal(res10k.ok, false);
    }

    const hundredKLoop = [
      0x31, 0xc9,
      0x81, 0xf9, 0xa0, 0x86, 0x01, 0x00,
      0x73, 0x04,
      0xff, 0xc1,
      0xeb, 0xf4,
      0x89, 0xc8,
      0xc3,
    ];
    const res100k = inferContract(hundredKLoop, { id: "loop/hundred_k", profile: FUNC_V2_PROFILE });
    assert.equal(res100k.ok, false, "100k-iteration loop past WIDEN_CAP must fail closed");
  }

  // 5. Security (b): reverse-layout chain of 120 backward-linked blocks converges cleanly via RPO worklist!
  {
    // Entry jumps to last block (block N-1); each block k (k > 0) jumps backwards to block k-1; block 0 returns eax.
    // Block size = 7 bytes: `01 f8` (add eax, edi, 2B) + `e9 rel32` (5B). Entry = `31 c0` (2B) + `e9 rel32` (5B) = 7B.
    const numBlocks = 120;
    const blockBytes = 7;
    const entryLen = 7;
    const le32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    const code: number[] = [];
    // Entry at 0: xor eax, eax; jmp block (numBlocks - 1) at offset entryLen + (numBlocks - 1) * blockBytes
    const lastBlockOff = entryLen + (numBlocks - 1) * blockBytes;
    code.push(0x31, 0xc0, 0xe9, ...le32(lastBlockOff - entryLen));
    for (let k = 0; k < numBlocks; k++) {
      if (k === 0) {
        // Block 0: add eax, edi; nop x4; ret (7B)
        code.push(0x01, 0xf8, 0x90, 0x90, 0x90, 0x90, 0xc3);
      } else {
        // Block k: add eax, edi; jmp block (k - 1) (rel32 = -2 * blockBytes = -14!)
        code.push(0x01, 0xf8, 0xe9, ...le32(-2 * blockBytes));
      }
    }
    const t0 = Date.now();
    const res = inferContract(code, { id: "cfg/reverse_chain", profile: FUNC_V2_PROFILE });
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
    assert.ok(elapsed < 2000, `reverse-layout chain took ${elapsed}ms, expected linear RPO worklist`);
  }

  // 6. Callee clobber inside loop (`zero_rax` at 0x1200 clobbers rax, flags while ecx runs 5000 iterations):
  //    loop-bound check MUST NOT pick clobbered `rax` (max_iterations=2); must prove >= 5000 from `ecx`!
  {
    const zeroRaxRaw = parseJson(
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/zero_rax",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        code_bytes: 3,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line" },
      }),
    );
    assert.equal(zeroRaxRaw.ok, true);
    const zeroRaxVal = zeroRaxRaw.ok ? validateContract(zeroRaxRaw.value) : null;
    assert.ok(zeroRaxVal !== null && zeroRaxVal.ok);
    if (zeroRaxVal !== null && zeroRaxVal.ok) {
      // Exact 22-byte repro:
      // 00: 31 c9                xor ecx, ecx
      // 02: 31 c0                xor eax, eax
      // 04: e8 f7 01 00 00       call 0x1200 (zero_rax clobbers rax, flags!)
      // 09: ff c0                inc eax
      // 0b: ff c1                inc ecx
      // 0d: 81 f9 88 13 00 00    cmp ecx, 5000
      // 13: 72 ef                jb 0x04
      // 15: c3                   ret
      const loopCode = [
        0x31, 0xc9, 0x31, 0xc0,
        0xe8, 0xf7, 0x01, 0x00, 0x00,
        0xff, 0xc0, 0xff, 0xc1,
        0x81, 0xf9, 0x88, 0x13, 0x00, 0x00,
        0x72, 0xef, 0xc3,
      ];
      const callCtx: CallContext = {
        callerRangeId: "caller_loop",
        callerVa: 0x1000,
        targets: [
          { rangeId: "zero_rax", entryVa: 0x1200, allowedOffsets: [0], contract: zeroRaxVal.value, callees: [] },
        ],
      };
      const res = inferContract(loopCode, { id: "loop/callee_clobber", profile: FUNC_V2_PROFILE, callCtx });
      assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
      if (res.ok) {
        const mi = res.contract.termination.max_iterations;
        assert.ok(mi !== null && mi.op === "const" && mi.value >= 5000, `expected max_iterations >= 5000, got ${JSON.stringify(mi)}`);
      }
    }
  }

  // 7. Side-effect lattice join: calling a `stateful_arena` callee (`e8 fb 01 00 00 c3` at 0x1000 -> 0x1200)
  //    MUST infer `side_effect_class: "stateful_arena"` (never downgrade to `mem_write`), AND overriding
  //    to a weaker class (`mem_write` or `pure`) MUST fail closed!
  {
    const arenaRaw = parseJson(
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/arena_op",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        code_bytes: 3,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "stateful_arena", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line" },
      }),
    );
    assert.equal(arenaRaw.ok, true);
    const arenaVal = arenaRaw.ok ? validateContract(arenaRaw.value) : null;
    assert.ok(arenaVal !== null && arenaVal.ok);
    if (arenaVal !== null && arenaVal.ok) {
      const wrapCode = [0xe8, 0xfb, 0x01, 0x00, 0x00, 0xc3];
      const callCtx: CallContext = {
        callerRangeId: "arena_wrap",
        callerVa: 0x1000,
        targets: [
          { rangeId: "arena_op", entryVa: 0x1200, allowedOffsets: [0], contract: arenaVal.value, callees: [] },
        ],
      };

      // Default inference MUST propagate `stateful_arena`!
      const res = inferContract(wrapCode, { id: "test/arena_wrap", profile: FUNC_V2_PROFILE, callCtx });
      assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
      if (res.ok) {
        assert.equal(res.contract.memory.side_effect_class, "stateful_arena");
      }

      // Weaker override (`mem_write`) MUST fail closed!
      const weakOvRaw = parseJson(JSON.stringify({ side_effect_class: "mem_write" }));
      assert.equal(weakOvRaw.ok, true);
      if (weakOvRaw.ok) {
        const parsedOv = parseContractOverrides(weakOvRaw.value);
        assert.equal(parsedOv.ok, true);
        if (parsedOv.ok) {
          const weakRes = inferContract(wrapCode, {
            id: "test/arena_wrap_weak",
            profile: FUNC_V2_PROFILE,
            callCtx,
            overrides: parsedOv.overrides,
          });
          assert.equal(weakRes.ok, false, "mem_write override weaker than stateful_arena callee must fail closed");
          assert.equal(weakRes.code, "contract-inference-failed");
        }
      }
    }
  }
});

test("security DoS fixes: bounded --overrides reader, linear validated override merge, and pre-decode size gate + indexed calls", () => {
  // 1. `--overrides` MUST refuse symlinks and oversize files without following symlinks or reading unbounded files.
  const dir = mkdtempSync(join(tmpdir(), "zero-p3-infer-dos-"));
  try {
    const realOv = join(dir, "real-overrides.json");
    writeFileSync(realOv, JSON.stringify({ id: "math/sym_ok" }));
    const linkOv = join(dir, "link-overrides.json");
    symlinkSync(realOv, linkOv);
    const symCli = runCli(["infer-contract", "--hex", "8d 04 37 c3", "--overrides", linkOv]);
    assert.equal(symCli.status, 2, "infer-contract --overrides must refuse symbolic link with exit 2");

    const bigOv = join(dir, "big-overrides.json");
    writeFileSync(bigOv, " ".repeat(MAX_JSON_CHARS + 64) + "{}");
    const bigCli = runCli(["infer-contract", "--hex", "8d 04 37 c3", "--overrides", bigOv]);
    assert.equal(bigCli.status, 2, "infer-contract --overrides must refuse oversize file with exit 2");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // 2. Override schema validation + linear merge: huge or duplicate/malformed params arrays are rejected up front in O(n)!
  {
    const items: Record<string, unknown>[] = [];
    for (let i = 0; i < 500; i++) {
      items.push({ reg: "r" + String(i) });
    }
    const raw = parseJson(JSON.stringify({ params: items }));
    assert.equal(raw.ok, true);
    if (raw.ok) {
      const t0 = Date.now();
      const parsed = parseContractOverrides(raw.value);
      const elapsed = Date.now() - t0;
      assert.equal(parsed.ok, false, "oversized overrides.params array must be rejected up front");
      assert.ok(elapsed < 200, `parseContractOverrides took ${elapsed}ms`);
    }

    const dupRaw = parseJson(JSON.stringify({ params: [{ reg: "rdi" }, { reg: "rdi" }] }));
    assert.equal(dupRaw.ok, true);
    if (dupRaw.ok) {
      const parsedDup = parseContractOverrides(dupRaw.value);
      assert.equal(parsedDup.ok, false, "duplicate register entries in overrides.params must be rejected");
    }

    const badRegRaw = parseJson(JSON.stringify({ params: [{ reg: "NOT_A_VALID_REG_NAME" }] }));
    assert.equal(badRegRaw.ok, true);
    if (badRegRaw.ok) {
      const parsedBad = parseContractOverrides(badRegRaw.value);
      assert.equal(parsedBad.ok, false, "invalid register name in overrides.params must be rejected");
    }
  }

  // 3. Size gate enforced BEFORE decoding and call-target resolution, and call-target lookup is indexed O(1)/O(log T)!
  {
    const noopRaw = parseJson(
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/noop",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-func-v2",
        verification_mode: "self_verified",
        code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        code_bytes: 1,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [],
          clobbers: [],
          preserves: ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line" },
      }),
    );
    assert.equal(noopRaw.ok, true);
    const noopVal = noopRaw.ok ? validateContract(noopRaw.value) : null;
    assert.ok(noopVal !== null && noopVal.ok);
    if (noopVal !== null && noopVal.ok) {
      const targets: CallContext["targets"][number][] = [];
      for (let t = 0; t < 2000; t++) {
        targets.push({
          rangeId: "t_" + String(t),
          entryVa: 0x10000 + t * 16,
          allowedOffsets: [0],
          contract: noopVal.value,
          callees: [],
        });
      }
      const callCtx: CallContext = { callerRangeId: "big_caller", callerVa: 0x1000, targets };

      // Build an oversized (> 4096 bytes) routine full of 1000 `call` instructions -> must fail immediately with capacity-overflow!
      const bigCalls: number[] = [];
      const le32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
      for (let k = 0; k < 1000; k++) {
        const nextVa = 0x1000 + bigCalls.length + 5;
        const targetVa = 0x10000 + (k % 2000) * 16;
        bigCalls.push(0xe8, ...le32(targetVa - nextVa));
      }
      bigCalls.push(0xc3);
      assert.ok(bigCalls.length > FUNC_V2_PROFILE.maxLeafBytes);
      const t0 = Date.now();
      const bigRes = inferContract(bigCalls, { id: "test/oversize_calls", profile: FUNC_V2_PROFILE, callCtx });
      const elapsed = Date.now() - t0;
      assert.equal(bigRes.ok, false, "oversized routine must fail before decoding/call prepass");
      assert.equal(bigRes.code, "capacity-overflow");
      assert.ok(elapsed < 100, `oversized leaf rejection took ${elapsed}ms`);

      // 4. Lazy call-target index + Set intersection + per-callee entry-offset cap (256):
      //    (a) Caller with NO calls + callee carrying 4000 entry offsets must NOT build the index and must verify fast (< 100ms).
      //    (b) Caller WITH a call + callee carrying 4000 entry offsets must fail closed with analysis-limit (< 100ms).
      const manyOffsets: number[] = [];
      for (let off = 0; off < 4000; off++) manyOffsets.push(off);
      const bloatedContract = structuredClone(noopVal.value);
      bloatedContract.code_bytes = 4096;
      bloatedContract.allowed_entry_offsets = manyOffsets;
      const bloatedCtx: CallContext = {
        callerRangeId: "caller_bloated",
        callerVa: 0x1000,
        targets: [
          {
            rangeId: "bloated_callee",
            entryVa: 0x10000,
            allowedOffsets: manyOffsets,
            contract: bloatedContract,
            callees: [],
          },
        ],
      };

      const noCallCode = [0x8d, 0x04, 0x37, 0xc3]; // lea eax, [rdi+rsi]; ret (zero calls!)
      const tNoCall = Date.now();
      const noCallRes = inferContract(noCallCode, { id: "test/no_calls_bloated", profile: FUNC_V2_PROFILE, callCtx: bloatedCtx });
      const elapsedNoCall = Date.now() - tNoCall;
      assert.equal(noCallRes.ok, true, noCallRes.ok ? "" : `${noCallRes.code}: ${noCallRes.message}`);
      assert.ok(elapsedNoCall < 200, `no-call routine with bloated call table took ${elapsedNoCall}ms`);

      const withCallCode = [0xe8, ...le32(0x10000 - 0x1005), 0xc3]; // call bloated_callee; ret
      const tWithCall = Date.now();
      const withCallRes = inferContract(withCallCode, { id: "test/with_call_bloated", profile: FUNC_V2_PROFILE, callCtx: bloatedCtx });
      const elapsedWithCall = Date.now() - tWithCall;
      assert.equal(withCallRes.ok, false, "callee exceeding entry-offset cap must fail closed");
      assert.equal(withCallRes.code, "analysis-limit");
      assert.ok(elapsedWithCall < 200, `bloated call-table rejection took ${elapsedWithCall}ms`);
    }
  }

  // 5. Hostile routine under 4 KiB with 300 back-edges to header 0 (would trigger quadratic loop-pair
  //    scanning before loop certification): must fail closed with `analysis-limit` in well under 1s!
  {
    const manyBackEdges: number[] = [0x31, 0xc0]; // 00: xor eax, eax (loop header)
    const le32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    // 300 conditional back-edges `0f 85 rel32` (6 bytes each = 1800 bytes) jumping back to offset 0!
    for (let k = 0; k < 300; k++) {
      const nextOff = manyBackEdges.length + 6;
      manyBackEdges.push(0x0f, 0x85, ...le32(-nextOff));
    }
    manyBackEdges.push(0xc3); // ret
    assert.ok(manyBackEdges.length <= FUNC_V2_PROFILE.maxLeafBytes);
    const t0 = Date.now();
    const res = inferContract(manyBackEdges, { id: "test/many_back_edges", profile: FUNC_V2_PROFILE });
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, false, "routine with >256 back-edges must fail closed");
    assert.equal(res.code, "analysis-limit");
    assert.ok(elapsed < 1000, `many-loop DoS rejection took ${elapsed}ms, budget < 1000ms`);
  }
});
