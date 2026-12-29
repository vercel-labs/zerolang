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

const NET_IP_TEXT_BUNDLES = [
  "net/ipv4_fmt@0.0.0",
  "net/ipv6_parse_hextet@0.0.0",
  "net/ipv6_fmt_hextet@0.0.0",
  "net/ipv6_fmt_full@0.0.0",
  "net/ipv6_parse_full@0.0.0",
  "net-arm64/ipv4_fmt@0.0.0",
  "net-arm64/ipv6_parse_hextet@0.0.0",
  "net-arm64/ipv6_fmt_hextet@0.0.0",
  "net-arm64/ipv6_fmt_full@0.0.0",
  "net-arm64/ipv6_parse_full@0.0.0",
] as const;

test("all 10 ipv4/ipv6 text parse and format bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of NET_IP_TEXT_BUNDLES) {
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
  for (const rel of NET_IP_TEXT_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling net/ipv4_fmt enforces writable 15-byte dst (positive 15B scratch passes; 12B or rodata fails closed)", () => {
  const loaded = readBundle(join("catalog", "net/ipv4_fmt@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 0x7f000001; call ipv4_fmt@0x401100; ret`
  //   0x00: be 01 00 00 7f     mov esi, 0x7f000001
  //   0x05: e8 f6 00 00 00     call +0xf6 (next=0x0a -> 0x401100)
  //   0x0a: c3                 ret
  const callerBytes = [0xbe, 0x01, 0x00, 0x00, 0x7f, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "write" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/net_ipv4_fmt_caller_${String(span)}_${access}`,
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
        rangeId: "ipv4_fmt",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(15, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(12, "write", "scratch"));
  assert.equal(shortRes.ok, false, "passing a 12-byte span to net/ipv4_fmt must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(15, "read", "rodata"));
  assert.equal(roRes.ok, false, "passing a read-only rodata pointer to net/ipv4_fmt must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
