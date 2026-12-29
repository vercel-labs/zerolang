import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";

import { readBundle } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const MEM_LINE_IO_BUNDLES = [
  "mem/line_len@0.0.0",
  "mem/trim_crlf_len@0.0.0",
  "mem/count_byte@0.0.0",
  "mem/fill_u64@0.0.0",
  "mem/xor_copy@0.0.0",
  "mem-arm64/line_len@0.0.0",
  "mem-arm64/trim_crlf_len@0.0.0",
  "mem-arm64/count_byte@0.0.0",
  "mem-arm64/fill_u64@0.0.0",
  "mem-arm64/xor_copy@0.0.0",
] as const;

test("all 10 mem line-io bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of MEM_LINE_IO_BUNDLES) {
    const dir = resolveCatalogRef(rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel} verify failed: ${ver.ok ? "" : ver.message}`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const rel of MEM_LINE_IO_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling mem/fill_u64 via FUNC_V2_PROFILE enforces writable 8-byte-aligned count*8 span (positive passes; short span, unaligned, or read-only dst fails closed)", () => {
  const loaded = readBundle(join("catalog", "mem/fill_u64@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 2; mov edx, 0x55aa55aa; call fill_u64@0x401100; ret`
  //   0x00: be 02 00 00 00     mov esi, 2
  //   0x05: ba aa 55 aa 55     mov edx, 0x55aa55aa
  //   0x0a: e8 f1 00 00 00     call +0x100 (next=0x0f, rel32=0x0f1)
  //   0x0f: c3                 ret
  const callerBytes = [
    0xbe, 0x02, 0x00, 0x00, 0x00,
    0xba, 0xaa, 0x55, 0xaa, 0x55,
    0xe8, 0xf1, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const makeCallerContract = (
    span: number,
    align: 1 | 8,
    access: "write" | "read",
    region: "scratch" | "rodata",
  ) => ({
    ...loaded.contract,
    id: `test/fill_u64_caller_${String(span)}_${String(align)}_${access}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: span },
          align,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "fill_u64",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable, 8-byte aligned, 16-byte span for count=2 passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 8, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 8-byte span for count=2 fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, 8, "write", "scratch"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: unaligned (align 1) writable dst fails closed.
  const unalignedRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 1, "write", "scratch"));
  assert.equal(unalignedRes.ok, false);
  if (!unalignedRes.ok) assert.equal(unalignedRes.code, "contract-precondition-failed");

  // Negative 3: read-only rodata dst fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 8, "read", "rodata"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
