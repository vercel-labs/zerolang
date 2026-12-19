import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { inferContract, parseContractOverrides } from "../src/verify/infer-contract.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { parseJson } from "../src/catalog/json.ts";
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
