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

const JSON_STR_NUM_BUNDLES = [
  "json/escape_byte@0.0.0",
  "json/escaped_len@0.0.0",
  "json/unescape_char@0.0.0",
  "json/unescape_str@0.0.0",
  "json/int_end@0.0.0",
  "json-arm64/escape_byte@0.0.0",
  "json-arm64/escaped_len@0.0.0",
  "json-arm64/unescape_char@0.0.0",
  "json-arm64/unescape_str@0.0.0",
  "json-arm64/int_end@0.0.0",
] as const;

test("all 10 json string/number bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of JSON_STR_NUM_BUNDLES) {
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
  for (const rel of JSON_STR_NUM_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling json/escape_byte enforces writable 6-byte dst (positive 6B scratch passes; 4B or rodata fails closed)", () => {
  const loaded = readBundle(join("catalog", "json/escape_byte@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 0x0a; call escape_byte@0x401100; ret`
  //   0x00: be 0a 00 00 00     mov esi, 0x0a
  //   0x05: e8 f6 00 00 00     call +0xf6 (next=0x0a -> 0x401100)
  //   0x0a: c3                 ret
  const callerBytes = [0xbe, 0x0a, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "write" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/json_escape_caller_${String(span)}_${access}`,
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
          align: 1 as const,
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
        rangeId: "escape_byte",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(6, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4, "write", "scratch"));
  assert.equal(shortRes.ok, false, "passing a 4-byte span to json/escape_byte must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(6, "read", "rodata"));
  assert.equal(roRes.ok, false, "passing a read-only rodata pointer to json/escape_byte must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
