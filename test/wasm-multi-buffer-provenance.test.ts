/**
 * Positive and negative verification tests for WebAssembly multi-buffer `(ptr_k, len_k)`
 * provenance, `zerolang-wasm-contract-v1` array `entry_preconditions`, 16-byte `ptr_align`,
 * `disjoint_pairs`, `ptr_region` sub-region binding, closed immutable active data segments
 * in `pure` modules, `exports[]`, and `wasm-mod-v1` cache key binding.
 *
 * Every `.wasm` fixture below is hand-authored literal WebAssembly bytecode.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import {
  checkWasmModuleMatchesContract,
  deriveWasmEntryPrecondition,
  deriveWasmEntryPreconditionsByExport,
  validateWasmContract,
} from "../src/catalog/wasm-contract.ts";
import { decodeWasmModule } from "../src/wasm/decode.ts";
import { verifyPureActiveDataImmutability } from "../src/wasm/rodata-memory.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_BROWSER_PROFILE,
} from "../src/wasm/targets.ts";
import { joinAbs, makePtr } from "../src/wasm/transfer.ts";
import { EMPTY_WASM_FEATURES } from "../src/wasm/types.ts";
import {
  buildWasmModuleVerifyOptions,
  verifyWasmModuleLeaf,
  type WasmEntryAbiPrecondition,
} from "../src/wasm/verify-leaf.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { buildWasmModuleCacheKey } from "../src/wasm/wasm-cache.ts";
import { runCli } from "./harness.ts";

function formatHexFile(bytes: readonly number[]): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const addr = i.toString(16).padStart(4, "0");
    const hex = chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    lines.push(`${addr}: ${hex}`);
  }
  return lines.join("\n") + "\n";
}

function makeTempWasmBundle(opts: {
  id: string;
  archDir: "wasm32" | "wasm64";
  fileBase: string;
  bytes: readonly number[];
  contract: Record<string, unknown>;
  cases?: Record<string, unknown>;
}): string {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-mbuf-"));
  const srcRel = `src/${opts.archDir}/${opts.fileBase}.hex`;
  mkdirSync(join(dir, "src", opts.archDir), { recursive: true });
  mkdirSync(join(dir, opts.archDir), { recursive: true });
  mkdirSync(join(dir, "tests"), { recursive: true });

  const rawBuf = Buffer.from(opts.bytes);
  const fullContract = {
    ...opts.contract,
    code_sha256: sha256Buffer(rawBuf),
    code_bytes: opts.bytes.length,
  };
  const publicCases = opts.cases ?? {
    schema: "zerolang-wasm-cases-v1",
    cases: [],
  };

  writeFileSync(join(dir, srcRel), formatHexFile(opts.bytes), "utf8");
  writeFileSync(join(dir, "contract.json"), JSON.stringify(fullContract, null, 2) + "\n", "utf8");
  writeFileSync(join(dir, "intent.md"), `# ${opts.id}\n\nMulti-buffer verification fixture.\n`, "utf8");
  writeFileSync(join(dir, opts.archDir, "convention.md"), "Convention.\n", "utf8");
  writeFileSync(join(dir, opts.archDir, "proof-card.md"), "Proof card.\n", "utf8");
  writeFileSync(join(dir, "tests/public.json"), JSON.stringify(publicCases, null, 2) + "\n", "utf8");

  const relPaths = [
    "contract.json",
    "intent.md",
    srcRel,
    "tests/public.json",
    `${opts.archDir}/convention.md`,
    `${opts.archDir}/proof-card.md`,
  ].sort();

  const files: Record<string, string> = {};
  const entries: { path: string; sha256: string }[] = [];
  for (const rel of relPaths) {
    const h = sha256Buffer(readFileSync(join(dir, rel)));
    files[rel] = h;
    entries.push({ path: rel, sha256: h });
  }
  const manifest = {
    schema: "zerolang-manifest-v2",
    kind: "routine",
    id: opts.id,
    version: "0.0.0",
    files,
    bundle_digest: computeBundleDigest(entries, "routine"),
    tests_digest: computeTestsDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
  return dir;
}

// ---------------------------------------------------------------------------
// Hand-authored Wasm binary fixtures
// ---------------------------------------------------------------------------

// Fixture 1: 2-buffer byte XOR with shared `len` (NO per-access `< 65536` guard or `& 0xffff` mask).
//   type 0: (dst: i32, src: i32, len: i32) -> (i32)
//   mem 0: min 1, max 1, exported as "memory"
//   export "xor_bufs": func 0
//   locals: 3: i32 (i)
//   body:
//     block $done
//       local.get 2; i32.eqz; br_if $done
//       loop $L
//         local.get 0; local.get 3; i32.add
//         local.get 0; local.get 3; i32.add; i32.load8_u 0 0
//         local.get 1; local.get 3; i32.add; i32.load8_u 0 0
//         i32.xor
//         i32.store8 0 0
//         local.get 3; i32.const 1; i32.add; local.tee 3
//         local.get 2; i32.lt_u; br_if $L
//       end
//     end
//     local.get 2
//     end
const WASM32_XOR_SHARED_LEN: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: 1 type (i32, i32, i32) -> (i32)
  0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: min 1, max 1
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "memory" (mem 0), "xor_bufs" (func 0)
  0x07, 0x15, 0x02,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x08, 0x78, 0x6f, 0x72, 0x5f, 0x62, 0x75, 0x66, 0x73, 0x00, 0x00,
  // Code: 1 body, 54 bytes (0x36)
  0x0a, 0x38, 0x01, 0x36,
  0x01, 0x01, 0x7f, // 1 local: i32 (local 3 = i)
  0x02, 0x40, // block
  0x20, 0x02, 0x45, 0x0d, 0x00, // local.get 2; i32.eqz; br_if 0
  0x03, 0x40, // loop
  0x20, 0x00, 0x20, 0x03, 0x6a, // dst + i
  0x20, 0x00, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00, // i32.load8_u [dst + i]
  0x20, 0x01, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00, // i32.load8_u [src + i]
  0x73, // i32.xor
  0x3a, 0x00, 0x00, // i32.store8 [dst + i]
  0x20, 0x03, 0x41, 0x01, 0x6a, 0x22, 0x03, // i = i + 1
  0x20, 0x02, 0x49, 0x0d, 0x00, // i <u len; br_if 0
  0x0b, // end loop
  0x0b, // end block
  0x20, 0x02, // return len
  0x0b, // end func
];

// Fixture 2: Dual-cursor 2-buffer copy with DISTINCT `(src, src_len, dst, dst_len)`.
//   type 0: (src: i32, src_len: i32, dst: i32, dst_len: i32) -> (i32)
//   mem 0: min 1, max 1, exported as "memory"
//   export "copy_dual": func 0
//   locals: 4: i32 (sp), 5: i32 (dp)
//   body:
//     block $done
//       loop $L
//         local.get 4; local.get 1; i32.ge_u; br_if $done
//         local.get 5; local.get 3; i32.ge_u; br_if $done
//         local.get 2; local.get 5; i32.add
//         local.get 0; local.get 4; i32.add; i32.load8_u 0 0
//         i32.store8 0 0
//         local.get 4; i32.const 1; i32.add; local.set 4
//         local.get 5; i32.const 1; i32.add; local.set 5
//         br $L
//       end
//     end
//     local.get 5
//     end
const WASM32_COPY_DUAL_CURSORS: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32, i32) -> (i32)
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function
  0x03, 0x02, 0x01, 0x00,
  // Memory: min 1, max 1
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "memory", "copy_dual"
  0x07, 0x16, 0x02,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x09, 0x63, 0x6f, 0x70, 0x79, 0x5f, 0x64, 0x75, 0x61, 0x6c, 0x00, 0x00,
  // Code: 1 body, 58 bytes (0x3a)
  0x0a, 0x3c, 0x01, 0x3a,
  0x01, 0x02, 0x7f, // 2 locals: local 4 = sp, local 5 = dp
  0x02, 0x40, // block $done
  0x03, 0x40, // loop $L
  0x20, 0x04, 0x20, 0x01, 0x4f, 0x0d, 0x01, // sp >=u src_len -> br $done
  0x20, 0x05, 0x20, 0x03, 0x4f, 0x0d, 0x01, // dp >=u dst_len -> br $done
  0x20, 0x02, 0x20, 0x05, 0x6a, // dst + dp
  0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00, // load8_u [src + sp]
  0x3a, 0x00, 0x00, // store8 [dst + dp]
  0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, // sp += 1
  0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05, // dp += 1
  0x0c, 0x00, // br $L
  0x0b, // end loop
  0x0b, // end block
  0x20, 0x05, // return dp
  0x0b, // end func
];

// Fixture 3 (NEGATIVE): Cross-buffer confusion — checks `sp <u src_len`, then dereferences `[dst + sp]`!
//   type 0: (src: i32, src_len: i32, dst: i32, dst_len: i32) -> (i32)
//   export "bad_cross": func 0
//   body:
//     local.get 1; i32.eqz; if; i32.const 0; return; end
//     local.get 2; i32.load8_u 0 0  ;; WRONG: src_len >= 1 does NOT prove dst_len >= 1!
//     end
const WASM32_BAD_CROSS_BUF_LENLO: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0d, 0x01, 0x09, 0x62, 0x61, 0x64, 0x5f, 0x63, 0x72, 0x6f, 0x73, 0x73, 0x00, 0x00,
  // Code: 16 bytes (0x10)
  0x0a, 0x12, 0x01, 0x10,
  0x00, // 0 locals
  0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (src_len == 0) return 0
  0x20, 0x02, 0x2d, 0x00, 0x00, // i32.load8_u [dst]
  0x0b,
];

// Fixture 4 (NEGATIVE): Cross-buffer index confusion — checks `i <u src_len`, writes `[dst + i]`!
//   type 0: (src: i32, src_len: i32, dst: i32, dst_len: i32, i: i32) -> (i32)
//   export "bad_idx": func 0
//   body:
//     local.get 4; local.get 1; i32.ge_u; if; i32.const 0; return; end
//     local.get 2; local.get 4; i32.add; i32.load8_u 0 0
//     end
const WASM32_BAD_CROSS_BUF_IDX: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x0a, 0x01, 0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0b, 0x01, 0x07, 0x62, 0x61, 0x64, 0x5f, 0x69, 0x64, 0x78, 0x00, 0x00,
  // Code: 21 bytes (0x15)
  0x0a, 0x17, 0x01, 0x15,
  0x00, // 0 locals
  0x20, 0x04, 0x20, 0x01, 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (i >=u src_len) return 0
  0x20, 0x02, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00, // load8_u [dst + i]
  0x0b,
];

// Fixture 5 (NEGATIVE): Pointer join across distinct buffer IDs (`if (c) p = src else p = dst; load8_u [p]`).
//   type 0: (src: i32, src_len: i32, dst: i32, dst_len: i32, c: i32) -> (i32)
//   export "bad_join": func 0
//   body:
//     local.get 1; i32.eqz; if; i32.const 0; return; end
//     local.get 3; i32.eqz; if; i32.const 0; return; end
//     local.get 4; if (result i32); local.get 0; else; local.get 2; end
//     i32.load8_u 0 0
//     end
const WASM32_BAD_JOIN_DISTINCT_BUFS: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x0a, 0x01, 0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0c, 0x01, 0x08, 0x62, 0x61, 0x64, 0x5f, 0x6a, 0x6f, 0x69, 0x6e, 0x00, 0x00,
  // Code: 33 bytes (0x21)
  0x0a, 0x23, 0x01, 0x21,
  0x00, // 0 locals
  0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (src_len == 0) return 0
  0x20, 0x03, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (dst_len == 0) return 0
  0x20, 0x04, 0x04, 0x7f, 0x20, 0x00, 0x05, 0x20, 0x02, 0x0b, // if (c) src else dst
  0x2d, 0x00, 0x00, // load8_u
  0x0b,
];

// Fixture 6: Bulk `memory.copy(dst, src, src_len)` guarded by `if (src_len <=u dst_len)`.
//   type 0: (src: i32, src_len: i32, dst: i32, dst_len: i32) -> (i32)
//   export "bulk_guarded": func 0
//   body:
//     local.get 1; local.get 3; i32.gt_u; if; i32.const 0; return; end
//     local.get 2; local.get 0; local.get 1; memory.copy 0 0
//     local.get 1
//     end
const WASM32_BULK_COPY_GUARDED: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x10, 0x01, 0x0c, 0x62, 0x75, 0x6c, 0x6b, 0x5f, 0x67, 0x75, 0x61, 0x72, 0x64, 0x65, 0x64, 0x00, 0x00,
  // Code: 25 bytes (0x19)
  0x0a, 0x1b, 0x01, 0x19,
  0x00,
  0x20, 0x01, 0x20, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (src_len >u dst_len) return 0
  0x20, 0x02, 0x20, 0x00, 0x20, 0x01, 0xfc, 0x0a, 0x00, 0x00, // memory.copy(dst, src, src_len)
  0x20, 0x01, // return src_len
  0x0b,
];

// Fixture 7 (NEGATIVE): Bulk `memory.copy(dst, src, src_len)` WITHOUT checking `src_len <=u dst_len`.
const WASM32_BULK_COPY_UNGUARDED: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0c, 0x01, 0x08, 0x62, 0x61, 0x64, 0x5f, 0x62, 0x75, 0x6c, 0x6b, 0x00, 0x00,
  // Code: 14 bytes (0x0e)
  0x0a, 0x10, 0x01, 0x0e,
  0x00,
  0x20, 0x02, 0x20, 0x00, 0x20, 0x01, 0xfc, 0x0a, 0x00, 0x00,
  0x20, 0x01,
  0x0b,
];

// Fixture 8: 16-byte SIMD `v128` 2-buffer copy using `ptr_align: 16` on shared `len`.
//   type 0: (dst: i32, src: i32, len: i32) -> (i32)
//   export "simd_copy16": func 0
//   body:
//     local.get 2; i32.const 16; i32.lt_u; if; i32.const 0; return; end
//     local.get 0; local.get 1; v128.load align=4 offset=0; v128.store align=4 offset=0
//     i32.const 16
//     end
const WASM32_SIMD16_COPY: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0f, 0x01, 0x0b, 0x73, 0x69, 0x6d, 0x64, 0x5f, 0x63, 0x6f, 0x70, 0x79, 0x31, 0x36, 0x00, 0x00,
  // Code: 27 bytes (0x1b)
  0x0a, 0x1d, 0x01, 0x1b,
  0x00,
  0x20, 0x02, 0x41, 0x10, 0x49, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (len <u 16) return 0
  0x20, 0x00, // dst
  0x20, 0x01, 0xfd, 0x00, 0x04, 0x00, // v128.load align=4 offset=0 [src]
  0xfd, 0x0b, 0x04, 0x00, // v128.store align=4 offset=0 [dst]
  0x41, 0x10, // return 16
  0x0b,
];

// Fixture 9: Shared-memory threads module loading 8-byte atomic at `[ptr]` (verifies `--ptr-align 16`!).
//   type 0: (ptr: i32, len: i32) -> (i64)
//   import "env" "memory": mem 0 shared min=1 max=1
//   export "atomic_read64": func 0
//   body:
//     local.get 1; i32.const 8; i32.lt_u; if; i64.const 0; return; end
//     local.get 0; i64.atomic.load align=3 offset=0
//     end
const WASM32_THREADS_ATOMIC_LOAD64: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e,
  // Import: env.memory shared min=1 max=1 (flags=0x03)
  0x02, 0x10, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x03, 0x01, 0x01,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x11, 0x01, 0x0d, 0x61, 0x74, 0x6f, 0x6d, 0x69, 0x63, 0x5f, 0x72, 0x65, 0x61, 0x64, 0x36, 0x34, 0x00, 0x00,
  // Code: 19 bytes (0x13)
  0x0a, 0x15, 0x01, 0x13,
  0x00,
  0x20, 0x01, 0x41, 0x08, 0x49, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b, // if (len <u 8) return 0
  0x20, 0x00, 0xfe, 0x11, 0x03, 0x00, // i64.atomic.load align=3 offset=0
  0x0b,
];

// Fixture 10: Memory64 (`wasm64-core`) 2-buffer byte copy with shared `i64` len.
//   type 0: (dst: i64, src: i64, len: i64) -> (i64)
//   mem 0: memory64 min 1, max 1 (flags=0x05)
//   export "copy64": func 0
//   body:
//     local.get 2; i64.eqz; if; i64.const 0; return; end
//     local.get 0; local.get 1; i32.load8_u 0 0; i32.store8 0 0
//     local.get 2
//     end
const WASM64_TWO_BUF_COPY: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x08, 0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x01, 0x7e,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x05, 0x01, 0x01,
  0x07, 0x0a, 0x01, 0x06, 0x63, 0x6f, 0x70, 0x79, 0x36, 0x34, 0x00, 0x00,
  // Code: 23 bytes (0x17)
  0x0a, 0x19, 0x01, 0x17,
  0x00,
  0x20, 0x02, 0x50, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b, // if (len == 0) return 0
  0x20, 0x00, 0x20, 0x01, 0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00, // dst[0] = src[0]
  0x20, 0x02, // return len
  0x0b,
];

// Fixture 11: `pure` module with module-private (non-shared, non-imported, non-exported) memory 0
// holding an active data segment LUT [0x11, 0x22, 0x33, 0x44] at offset 0.
//   type 0: (idx: i32) -> (i32)
//   mem 0: min 1, max 1 (NOT exported, NOT imported, NOT shared)
//   export "lut_get": func 0
//   data 0: active mem 0, i32.const 0, [0x11, 0x22, 0x33, 0x44]
//   body: local.get 0; i32.const 3; i32.and; i32.load8_u 0 0; end
const WASM32_PURE_ACTIVE_DATA_PRIVATE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0b, 0x01, 0x07, 0x6c, 0x75, 0x74, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00,
  0x0a, 0x0c, 0x01, 0x0a, 0x00,
  0x20, 0x00, 0x41, 0x03, 0x71, 0x2d, 0x00, 0x00,
  0x0b,
  // Data: 1 active segment, flags=0, i32.const 0; end, 4 bytes: 0x11, 0x22, 0x33, 0x44
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x04, 0x11, 0x22, 0x33, 0x44,
];

// Fixture 12: Same as Fixture 11, EXCEPT memory 0 IS exported as "memory" (mutable by host unless RO-attested).
const WASM32_PURE_ACTIVE_DATA_EXPORTED_MEM: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x14, 0x02,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x07, 0x6c, 0x75, 0x74, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00,
  0x0a, 0x0c, 0x01, 0x0a, 0x00,
  0x20, 0x00, 0x41, 0x03, 0x71, 0x2d, 0x00, 0x00,
  0x0b,
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x04, 0x11, 0x22, 0x33, 0x44,
];

// Fixture 13: `pure` module with imported memory 0 + active data segment (must fail unless immutable-attested).
const WASM32_PURE_ACTIVE_DATA_IMPORTED_MEM: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x02, 0x10, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x01, 0x01, 0x01,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x0b, 0x01, 0x07, 0x6c, 0x75, 0x74, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00,
  0x0a, 0x0c, 0x01, 0x0a, 0x00,
  0x20, 0x00, 0x41, 0x03, 0x71, 0x2d, 0x00, 0x00,
  0x0b,
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x04, 0x11, 0x22, 0x33, 0x44,
];

// Fixture 14: `pure` module with shared memory 0 + active data segment (must ALWAYS fail closed).
const WASM32_PURE_ACTIVE_DATA_SHARED_MEM: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x03, 0x01, 0x01, // shared min=1 max=1
  0x07, 0x0b, 0x01, 0x07, 0x6c, 0x75, 0x74, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00,
  0x0a, 0x0c, 0x01, 0x0a, 0x00,
  0x20, 0x00, 0x41, 0x03, 0x71, 0x2d, 0x00, 0x00,
  0x0b,
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x04, 0x11, 0x22, 0x33, 0x44,
];

// Fixture 15: Module with private memory 0 + active data segment + a store instruction (must fail closed).
const WASM32_ACTIVE_DATA_WITH_STORE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0b, 0x01, 0x07, 0x6c, 0x75, 0x74, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00,
  // Code: i32.const 0; local.get 0; i32.store8 0 0; i32.const 0; end (11 bytes = 0x0b)
  0x0a, 0x0d, 0x01, 0x0b, 0x00,
  0x41, 0x00, 0x20, 0x00, 0x3a, 0x00, 0x00,
  0x41, 0x00,
  0x0b,
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x04, 0x11, 0x22, 0x33, 0x44,
];

// Fixture 16: Multi-export module with TWO independent exported functions:
//   type 0: (ptr: i32, len: i32) -> (i32)       -- export "first_byte"
//   type 1: (dst: i32, src: i32, len: i32) -> (i32) -- export "copy_one"
//   mem 0: min 1, max 1, exported as "memory"
//   func 0 ("first_byte"): if (len == 0) return 0; return load8_u [ptr]
//   func 1 ("copy_one"):   if (len == 0) return 0; store8 [dst] = load8_u [src]; return 1
const WASM32_MULTI_EXPORT_TWO_FUNCS: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: 2 types
  0x01, 0x0e, 0x02,
  0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, // type 0
  0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, // type 1
  // Function: func 0 -> type 0, func 1 -> type 1
  0x03, 0x03, 0x02, 0x00, 0x01,
  // Memory: min 1, max 1
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "memory" (mem 0), "first_byte" (func 0), "copy_one" (func 1)
  0x07, 0x22, 0x03,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x0a, 0x66, 0x69, 0x72, 0x73, 0x74, 0x5f, 0x62, 0x79, 0x74, 0x65, 0x00, 0x00,
  0x08, 0x63, 0x6f, 0x70, 0x79, 0x5f, 0x6f, 0x6e, 0x65, 0x00, 0x01,
  // Code: 2 bodies
  //   body 0: 16 bytes (0x10)
  //   body 1: 23 bytes (0x17)
  0x0a, 0x2a, 0x02,
  // body 0 (16 bytes):
  0x10, 0x00,
  0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (len == 0) return 0
  0x20, 0x00, 0x2d, 0x00, 0x00, // load8_u [ptr]
  0x0b,
  // body 1 (23 bytes):
  0x17, 0x00,
  0x20, 0x02, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (len == 0) return 0
  0x20, 0x00, 0x20, 0x01, 0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00, // store8 [dst] = load8_u [src]
  0x41, 0x01, // return 1
  0x0b,
];

// Fixture 17 (NEGATIVE): Multi-export where export "outer" internally calls export "inner" (must refuse entry_preconditions on "inner").
const WASM32_MULTI_EXPORT_INTERNAL_CALL: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x03, 0x02, 0x00, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x11, 0x02,
  0x05, 0x69, 0x6e, 0x6e, 0x65, 0x72, 0x00, 0x00,
  0x05, 0x6f, 0x75, 0x74, 0x65, 0x72, 0x00, 0x01,
  // Code: body 0 (16 bytes), body 1 (8 bytes: local.get 0; local.get 1; call 0; end)
  0x0a, 0x1b, 0x02,
  0x10, 0x00,
  0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
  0x20, 0x00, 0x2d, 0x00, 0x00,
  0x0b,
  0x08, 0x00,
  0x20, 0x00, 0x20, 0x01, 0x10, 0x00,
  0x0b,
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("multi-buffer provenance: shared-len XOR loop, dual-cursor copy, guarded bulk copy, and wasm64 verify without per-access guards", () => {
  // 1. 2-buffer XOR loop with shared len_param=2 (no `< 65536` guard or `& 0xffff` mask).
  const xorPre: WasmEntryAbiPrecondition = {
    kind: "multi_ptr_len",
    buffers: [
      { ptrParam: 0, lenParam: 2, maxLen: 4096, ptrAlign: 1 },
      { ptrParam: 1, lenParam: 2, maxLen: 4096, ptrAlign: 1 },
    ],
    disjointPairs: [[0, 1]],
  };
  const xorOk = verifyWasmModuleLeaf(WASM32_XOR_SHARED_LEN, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: xorPre,
    entryExportName: "xor_bufs",
  });
  assert.equal(xorOk.ok, true, xorOk.message);

  // Without multi-buffer preconditions, the same unguarded 2-buffer XOR loop must fail closed.
  const xorFail = verifyWasmModuleLeaf(WASM32_XOR_SHARED_LEN, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: { kind: "none" },
  });
  assert.equal(xorFail.ok, false);
  assert.equal(xorFail.code, "memory-out-of-bounds");

  // 2. Dual-cursor copy with distinct (src, src_len, dst, dst_len) buffers.
  const dualPre: WasmEntryAbiPrecondition = {
    kind: "multi_ptr_len",
    buffers: [
      { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1 },
      { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1 },
    ],
    disjointPairs: [[0, 2]],
  };
  const dualOk = verifyWasmModuleLeaf(WASM32_COPY_DUAL_CURSORS, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: dualPre,
    entryExportName: "copy_dual",
  });
  assert.equal(dualOk.ok, true, dualOk.message);

  // 3. Bulk `memory.copy(dst, src, src_len)` guarded by `src_len <=u dst_len`.
  const bulkOk = verifyWasmModuleLeaf(WASM32_BULK_COPY_GUARDED, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: dualPre,
    entryExportName: "bulk_guarded",
  });
  assert.equal(bulkOk.ok, true, bulkOk.message);

  // 4. Memory64 (`wasm64-browser`) 2-buffer copy with shared i64 len.
  const copy64Ok = verifyWasmModuleLeaf(WASM64_TWO_BUF_COPY, {
    profile: WASM64_BROWSER_PROFILE,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
        { ptrParam: 1, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
      ],
    },
    entryExportName: "copy64",
  });
  assert.equal(copy64Ok.ok, true, copy64Ok.message);
});

test("multi-buffer provenance (NEGATIVE): cross-buffer confusion, unguarded bulk copy, and distinct-buffer pointer join fail closed", () => {
  const dualPre: WasmEntryAbiPrecondition = {
    kind: "multi_ptr_len",
    buffers: [
      { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1 },
      { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1 },
    ],
  };

  // (a) `src_len >= 1` does NOT prove `dst_len >= 1` for loading `[dst]`.
  const crossLenLo = verifyWasmModuleLeaf(WASM32_BAD_CROSS_BUF_LENLO, {
    profile: WASM32_LEAF_PROFILE,
    entryAbiPrecondition: dualPre,
    entryExportName: "bad_cross",
  });
  assert.equal(crossLenLo.ok, false);
  assert.equal(crossLenLo.code, "memory-out-of-bounds");

  // (b) `i <u src_len` does NOT prove `[dst + i]` is in bounds of `dst`.
  const crossIdx = verifyWasmModuleLeaf(WASM32_BAD_CROSS_BUF_IDX, {
    profile: WASM32_LEAF_PROFILE,
    entryAbiPrecondition: dualPre,
    entryExportName: "bad_idx",
  });
  assert.equal(crossIdx.ok, false);
  assert.equal(crossIdx.code, "memory-out-of-bounds");

  // (c) `joinAbs(ptr(buf0), ptr(buf1))` drops to `top` and dereferencing the joined pointer fails closed.
  const joinedDirect = joinAbs(
    makePtr(0, 0, -1, 0, 0, 32, 16, undefined, undefined, 0),
    makePtr(0, 0, -1, 2, 0, 32, 16, undefined, undefined, 1),
  );
  assert.equal(joinedDirect.kind, "top");
  assert.equal(joinedDirect.alignMod, 16);

  const badJoin = verifyWasmModuleLeaf(WASM32_BAD_JOIN_DISTINCT_BUFS, {
    profile: WASM32_LEAF_PROFILE,
    entryAbiPrecondition: dualPre,
    entryExportName: "bad_join",
  });
  assert.equal(badJoin.ok, false);
  assert.equal(badJoin.code, "memory-out-of-bounds");

  // (d) Bulk `memory.copy(dst, src, src_len)` without `src_len <=u dst_len` fails closed.
  const badBulk = verifyWasmModuleLeaf(WASM32_BULK_COPY_UNGUARDED, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: dualPre,
    entryExportName: "bad_bulk",
  });
  assert.equal(badBulk.ok, false);
  assert.equal(badBulk.code, "memory-out-of-bounds");
});

test("16-byte ptr_align: accepted in SIMD multi-buffer preconditions, threads CLI --ptr-align 16, and rejects invalid align", () => {
  // SIMD v128 copy with ptr_align: 16
  const simdOk = verifyWasmModuleLeaf(WASM32_SIMD16_COPY, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
        { ptrParam: 1, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
      ],
    },
    entryExportName: "simd_copy16",
  });
  assert.equal(simdOk.ok, true, simdOk.message);

  // Threads module with ptrAlign: 16 and CLI option builder `--ptr-align 16`
  const cli16 = buildWasmModuleVerifyOptions({
    profile: WASM32_THREADS_PROFILE,
    funcSelector: null,
    memorySubRegions: undefined,
    assumeLeafAbi: true,
    ptrAlignArg: "16",
    workerOnly: false,
  });
  assert.equal(cli16.ok, true);
  if (cli16.ok) {
    assert.equal(cli16.options.ptrAlign, 16);
    const thOk = verifyWasmModuleLeaf(WASM32_THREADS_ATOMIC_LOAD64, cli16.options);
    assert.equal(thOk.ok, true, thOk.message);
    assert.equal(thOk.assumptions?.ptrAlign, 16);
  }

  // Negative: `--ptr-align 32` is refused fail-closed.
  const cli32 = buildWasmModuleVerifyOptions({
    profile: WASM32_THREADS_PROFILE,
    funcSelector: null,
    memorySubRegions: undefined,
    assumeLeafAbi: true,
    ptrAlignArg: "32",
    workerOnly: false,
  });
  assert.equal(cli32.ok, false);
});

test("ptr_region sub-region binding: enforces read vs read_write per buffer and fails closed on writes to read-only region", () => {
  const regions = [
    { name: "src", base: 0, size: 32768, access: "read" as const },
    { name: "dst", base: 32768, size: 32768, access: "read_write" as const },
  ];

  // Positive: src bound to "src" (read), dst bound to "dst" (read_write).
  const ok = verifyWasmModuleLeaf(WASM32_COPY_DUAL_CURSORS, {
    profile: WASM32_BROWSER_PROFILE,
    memorySubRegions: regions,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 16, ptrRegion: "src" },
        { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 16, ptrRegion: "dst" },
      ],
      disjointPairs: [[0, 2]],
    },
    entryExportName: "copy_dual",
  });
  assert.equal(ok.ok, true, ok.message);

  // Negative: binding dst (written by store8) to read-only "src" must fail closed with memory-region-violation.
  const writeToRo = verifyWasmModuleLeaf(WASM32_COPY_DUAL_CURSORS, {
    profile: WASM32_BROWSER_PROFILE,
    memorySubRegions: regions,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "src" },
        { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1, ptrRegion: "src" },
      ],
    },
    entryExportName: "copy_dual",
  });
  assert.equal(writeToRo.ok, false);
  assert.equal(writeToRo.code, "memory-region-violation");

  // Negative: unknown ptr_region name fails closed.
  const badRegion = verifyWasmModuleLeaf(WASM32_COPY_DUAL_CURSORS, {
    profile: WASM32_BROWSER_PROFILE,
    memorySubRegions: regions,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "unknown" },
        { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1, ptrRegion: "dst" },
      ],
    },
    entryExportName: "copy_dual",
  });
  assert.equal(badRegion.ok, false);
  assert.equal(badRegion.code, "invalid-memory-region");
});

test("closed immutable active data segments in pure modules: admit private/attested immutable segments and refuse mutable/shared/unattested", () => {
  const decPrivate = decodeWasmModule(WASM32_PURE_ACTIVE_DATA_PRIVATE, { simd: true, memory64: false, threads: false });
  assert.equal(decPrivate.ok, true);
  if (decPrivate.ok) {
    const res = verifyPureActiveDataImmutability(decPrivate.module);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.activeSegments, 1);
      assert.deepEqual(res.memoriesChecked, [0]);
    }
  }

  // Exported memory without attestation -> FAIL CLOSED
  const decExported = decodeWasmModule(WASM32_PURE_ACTIVE_DATA_EXPORTED_MEM, { simd: true, memory64: false, threads: false });
  assert.equal(decExported.ok, true);
  if (decExported.ok) {
    const unattested = verifyPureActiveDataImmutability(decExported.module);
    assert.equal(unattested.ok, false);
    if (!unattested.ok) assert.equal(unattested.code, "wasm-pure-active-data-exported");

    // With explicit RO export attestation -> PASS
    const attested = verifyPureActiveDataImmutability(decExported.module, { attestedReadOnlyExport: true });
    assert.equal(attested.ok, true);
  }

  // Imported memory without attestation -> FAIL CLOSED
  const decImported = decodeWasmModule(WASM32_PURE_ACTIVE_DATA_IMPORTED_MEM, { simd: true, memory64: false, threads: false });
  assert.equal(decImported.ok, true);
  if (decImported.ok) {
    const unattested = verifyPureActiveDataImmutability(decImported.module);
    assert.equal(unattested.ok, false);
    if (!unattested.ok) assert.equal(unattested.code, "wasm-pure-active-data-imported");

    // With explicit immutable import attestation -> PASS
    const attested = verifyPureActiveDataImmutability(decImported.module, { attestedImmutableImport: true });
    assert.equal(attested.ok, true);
  }

  // Shared memory -> ALWAYS FAIL CLOSED even if attestations are set
  const decShared = decodeWasmModule(WASM32_PURE_ACTIVE_DATA_SHARED_MEM, { simd: true, memory64: false, threads: true });
  assert.equal(decShared.ok, true);
  if (decShared.ok) {
    const res = verifyPureActiveDataImmutability(decShared.module, {
      attestedReadOnlyExport: true,
      attestedImmutableImport: true,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "wasm-pure-active-data-shared");
  }

  // Store to active data memory -> FAIL CLOSED
  const decStore = decodeWasmModule(WASM32_ACTIVE_DATA_WITH_STORE, { simd: true, memory64: false, threads: false });
  assert.equal(decStore.ok, true);
  if (decStore.ok) {
    const res = verifyPureActiveDataImmutability(decStore.module);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "wasm-pure-active-data-store");
  }
});

test("catalog wasm-contract-v1 end-to-end: array preconditions, ptr_align 16, ptr_region, pure active data, and exports[]", () => {
  const dirs: string[] = [];
  try {
    // 1. Multi-buffer catalog bundle (`xor_bufs`) with array entry_preconditions, ptr_align 16, disjoint_pairs, and ptr_region.
    const dirXor = makeTempWasmBundle({
      id: "wasm/mbuf_xor",
      archDir: "wasm32",
      fileBase: "xor_bufs",
      bytes: WASM32_XOR_SHARED_LEN,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/mbuf_xor",
        version: "0.0.0",
        target: "wasm32-browser",
        isa_profile: "zerolang-wasm32-browser-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "xor_bufs",
        abi: {
          params: [
            { index: 0, name: "dst", type: "i32" },
            { index: 1, name: "src", type: "i32" },
            { index: 2, name: "len", type: "i32" },
          ],
          results: [{ index: 0, name: "written", type: "i32" }],
          entry_preconditions: [
            { ptr_param: 0, len_param: 2, max_len: 4096, ptr_align: 16, ptr_region: "dst" },
            { ptr_param: 1, len_param: 2, max_len: 4096, ptr_align: 16, ptr_region: "src" },
          ],
          disjoint_pairs: [[0, 1]],
        },
        memory: {
          shared: false,
          min_pages: 1,
          max_pages: 1,
          side_effect_class: "mem_write",
          sub_regions: [
            { name: "dst", base: 0, size: 32768, access: "read_write" },
            { name: "src", base: 32768, size: 32768, access: "read" },
          ],
        },
        termination: { kind: "bounded_loop", max_iterations: "len" },
      },
      cases: {
        schema: "zerolang-wasm-cases-v1",
        cases: [
          {
            name: "xor_4_bytes",
            mem_writes: [
              { offset: 0, hex: "aa55f00f" },
              { offset: 32768, hex: "0f0f0f0f" },
            ],
            args: ["i32:0", "i32:32768", "i32:4"],
            expected: "i32:4",
            mem_checks: [{ offset: 0, hex: "a55aff00" }],
          },
        ],
      },
    });
    dirs.push(dirXor);
    const verXor = runCli(["catalog", "verify", "--dir", dirXor, "--json"]);
    assert.equal(verXor.status, 0, verXor.stdout + verXor.stderr);
    const repXor = JSON.parse(verXor.stdout) as { ok: boolean; code: string };
    assert.equal(repXor.ok, true);
    assert.equal(repXor.code, "verified");

    // 2. Pure catalog bundle with private immutable active data segment LUT.
    const dirPureLut = makeTempWasmBundle({
      id: "wasm/pure_lut",
      archDir: "wasm32",
      fileBase: "pure_lut",
      bytes: WASM32_PURE_ACTIVE_DATA_PRIVATE,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/pure_lut",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "lut_get",
        abi: {
          params: [{ index: 0, name: "idx", type: "i32" }],
          results: [{ index: 0, name: "val", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
      cases: {
        schema: "zerolang-wasm-cases-v1",
        cases: [
          { name: "lut_0", args: ["i32:0"], expected: "i32:17" },
          { name: "lut_2", args: ["i32:2"], expected: "i32:51" },
        ],
      },
    });
    dirs.push(dirPureLut);
    const verPure = runCli(["catalog", "verify", "--dir", dirPureLut, "--json"]);
    assert.equal(verPure.status, 0, verPure.stdout + verPure.stderr);
    assert.equal((JSON.parse(verPure.stdout) as { ok: boolean }).ok, true);

    // 3. Negative: Pure catalog bundle with exported memory + active data segment and NO attestation fails closed.
    const dirPureExpBad = makeTempWasmBundle({
      id: "wasm/pure_lut_exported_bad",
      archDir: "wasm32",
      fileBase: "pure_lut_exp",
      bytes: WASM32_PURE_ACTIVE_DATA_EXPORTED_MEM,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/pure_lut_exported_bad",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "lut_get",
        abi: {
          params: [{ index: 0, name: "idx", type: "i32" }],
          results: [{ index: 0, name: "val", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirPureExpBad);
    const verPureExpBad = runCli(["catalog", "verify", "--dir", dirPureExpBad, "--json"]);
    assert.notEqual(verPureExpBad.status, 0, "exported memory with active data in pure contract must fail without RO attestation");
    assert.equal((JSON.parse(verPureExpBad.stdout) as { code: string }).code, "contract-violation");

    // 4. Multi-export catalog bundle (`exports[]`) testing BOTH exports in tests/public.json.
    const dirMultiExp = makeTempWasmBundle({
      id: "wasm/multi_exp_bundle",
      archDir: "wasm32",
      fileBase: "multi_exp",
      bytes: WASM32_MULTI_EXPORT_TWO_FUNCS,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/multi_exp_bundle",
        version: "0.0.0",
        target: "wasm32-browser",
        isa_profile: "zerolang-wasm32-browser-v1",
        verification_mode: "self_verified",
        worker_only: false,
        exports: [
          {
            name: "first_byte",
            abi: {
              params: [
                { index: 0, name: "ptr", type: "i32" },
                { index: 1, name: "len", type: "i32" },
              ],
              results: [{ index: 0, name: "val", type: "i32" }],
              entry_preconditions: { ptr_param: 0, len_param: 1, max_len: 4096, ptr_align: 16 },
            },
          },
          {
            name: "copy_one",
            abi: {
              params: [
                { index: 0, name: "dst", type: "i32" },
                { index: 1, name: "src", type: "i32" },
                { index: 2, name: "len", type: "i32" },
              ],
              results: [{ index: 0, name: "ok", type: "i32" }],
              entry_preconditions: [
                { ptr_param: 0, len_param: 2, max_len: 4096, ptr_align: 1 },
                { ptr_param: 1, len_param: 2, max_len: 4096, ptr_align: 1 },
              ],
              disjoint_pairs: [[0, 1]],
            },
          },
        ],
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
        termination: { kind: "straight_line", max_iterations: null },
      },
      cases: {
        schema: "zerolang-wasm-cases-v1",
        cases: [
          {
            name: "test_first_byte",
            export: "first_byte",
            mem_writes: [{ offset: 16, hex: "7a" }],
            args: ["i32:16", "i32:1"],
            expected: "i32:122",
          },
          {
            name: "test_copy_one",
            export: "copy_one",
            mem_writes: [{ offset: 32, hex: "5c" }],
            args: ["i32:64", "i32:32", "i32:1"],
            expected: "i32:1",
            mem_checks: [{ offset: 64, hex: "5c" }],
          },
        ],
      },
    });
    dirs.push(dirMultiExp);
    const verMultiExp = runCli(["catalog", "verify", "--dir", dirMultiExp, "--json"]);
    assert.equal(verMultiExp.status, 0, verMultiExp.stdout + verMultiExp.stderr);
    assert.equal((JSON.parse(verMultiExp.stdout) as { ok: boolean }).ok, true);

    // 5. Negative: multi-export granting entry_preconditions to an internally called export must fail closed.
    const dirIntCall = makeTempWasmBundle({
      id: "wasm/multi_exp_intcall",
      archDir: "wasm32",
      fileBase: "multi_exp_intcall",
      bytes: WASM32_MULTI_EXPORT_INTERNAL_CALL,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/multi_exp_intcall",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        exports: [
          {
            name: "inner",
            abi: {
              params: [
                { index: 0, name: "ptr", type: "i32" },
                { index: 1, name: "len", type: "i32" },
              ],
              results: [{ index: 0, name: "val", type: "i32" }],
              entry_preconditions: { ptr_param: 0, len_param: 1, max_len: 4096, ptr_align: 1 },
            },
          },
          {
            name: "outer",
            abi: {
              params: [
                { index: 0, name: "ptr", type: "i32" },
                { index: 1, name: "len", type: "i32" },
              ],
              results: [{ index: 0, name: "val", type: "i32" }],
            },
          },
        ],
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirIntCall);
    const verIntCall = runCli(["catalog", "verify", "--dir", dirIntCall, "--json"]);
    assert.notEqual(verIntCall.status, 0, "internally called export must not receive entry_preconditions");
    assert.equal((JSON.parse(verIntCall.stdout) as { code: string }).code, "contract-violation");
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
});

test("wasm-contract schema validation rejects invalid array preconditions, disjoint_pairs, ptr_region, and exports[]", () => {
  const mkBase = (overrides: Record<string, unknown>) => {
    const obj = {
      schema: "zerolang-wasm-contract-v1",
      id: "wasm/schema_neg",
      version: "0.0.0",
      target: "wasm32-browser",
      isa_profile: "zerolang-wasm32-browser-v1",
      verification_mode: "self_verified",
      worker_only: false,
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: 32,
      export: "f",
      abi: {
        params: [
          { index: 0, name: "a", type: "i32" },
          { index: 1, name: "b", type: "i32" },
          { index: 2, name: "n", type: "i32" },
        ],
        results: [{ index: 0, name: "r", type: "i32" }],
      },
      memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
      termination: { kind: "straight_line", max_iterations: null },
      ...overrides,
    };
    const parsed = parseJson(JSON.stringify(obj));
    assert.equal(parsed.ok, true);
    return parsed.ok ? validateWasmContract(parsed.value) : null;
  };

  // Empty array entry_preconditions
  assert.equal(
    mkBase({
      abi: {
        params: [{ index: 0, name: "a", type: "i32" }, { index: 1, name: "n", type: "i32" }],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: [],
      },
    })?.ok,
    false,
  );

  // Duplicate ptr_param
  assert.equal(
    mkBase({
      abi: {
        params: [
          { index: 0, name: "a", type: "i32" },
          { index: 1, name: "b", type: "i32" },
          { index: 2, name: "n", type: "i32" },
        ],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: [
          { ptr_param: 0, len_param: 2, max_len: 128, ptr_align: 16 },
          { ptr_param: 0, len_param: 1, max_len: 128, ptr_align: 16 },
        ],
      },
    })?.ok,
    false,
  );

  // len_param colliding with another buffer's ptr_param
  assert.equal(
    mkBase({
      abi: {
        params: [
          { index: 0, name: "a", type: "i32" },
          { index: 1, name: "b", type: "i32" },
          { index: 2, name: "n", type: "i32" },
        ],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: [
          { ptr_param: 0, len_param: 1, max_len: 128, ptr_align: 1 },
          { ptr_param: 1, len_param: 2, max_len: 128, ptr_align: 1 },
        ],
      },
    })?.ok,
    false,
  );

  // Invalid ptr_align: 32
  assert.equal(
    mkBase({
      abi: {
        params: [{ index: 0, name: "a", type: "i32" }, { index: 1, name: "n", type: "i32" }],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: { ptr_param: 0, len_param: 1, max_len: 128, ptr_align: 32 },
      },
    })?.ok,
    false,
  );

  // disjoint_pairs referencing non-ptr param or self-pair
  assert.equal(
    mkBase({
      abi: {
        params: [
          { index: 0, name: "a", type: "i32" },
          { index: 1, name: "b", type: "i32" },
          { index: 2, name: "n", type: "i32" },
        ],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: [
          { ptr_param: 0, len_param: 2, max_len: 128, ptr_align: 1 },
          { ptr_param: 1, len_param: 2, max_len: 128, ptr_align: 1 },
        ],
        disjoint_pairs: [[0, 2]],
      },
    })?.ok,
    false,
  );
  assert.equal(
    mkBase({
      abi: {
        params: [
          { index: 0, name: "a", type: "i32" },
          { index: 1, name: "b", type: "i32" },
          { index: 2, name: "n", type: "i32" },
        ],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: [
          { ptr_param: 0, len_param: 2, max_len: 128, ptr_align: 1 },
          { ptr_param: 1, len_param: 2, max_len: 128, ptr_align: 1 },
        ],
        disjoint_pairs: [[0, 0]],
      },
    })?.ok,
    false,
  );

  // ptr_region without memory.sub_regions
  assert.equal(
    mkBase({
      abi: {
        params: [{ index: 0, name: "a", type: "i32" }, { index: 1, name: "n", type: "i32" }],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: { ptr_param: 0, len_param: 1, max_len: 128, ptr_align: 1, ptr_region: "src" },
      },
    })?.ok,
    false,
  );

  // exports[] with duplicate names
  assert.equal(
    mkBase({
      export: "f",
      exports: [
        { name: "f", abi: { params: [], results: [{ index: 0, name: "r", type: "i32" }] } },
        { name: "f", abi: { params: [], results: [{ index: 0, name: "r", type: "i32" }] } },
      ],
    })?.ok,
    false,
  );

  // Positive: valid multi-buffer + exports[] derivation helpers
  const validMulti = mkBase({
    export: "first_byte",
    abi: undefined,
    exports: [
      {
        name: "first_byte",
        abi: {
          params: [
            { index: 0, name: "ptr", type: "i32" },
            { index: 1, name: "len", type: "i32" },
          ],
          results: [{ index: 0, name: "r", type: "i32" }],
          entry_preconditions: { ptr_param: 0, len_param: 1, max_len: 256, ptr_align: 16 },
        },
      },
      {
        name: "copy_one",
        abi: {
          params: [
            { index: 0, name: "dst", type: "i32" },
            { index: 1, name: "src", type: "i32" },
            { index: 2, name: "len", type: "i32" },
          ],
          results: [{ index: 0, name: "r", type: "i32" }],
          entry_preconditions: [
            { ptr_param: 0, len_param: 2, max_len: 256, ptr_align: 16 },
            { ptr_param: 1, len_param: 2, max_len: 256, ptr_align: 16 },
          ],
          disjoint_pairs: [[0, 1]],
        },
      },
    ],
  });
  assert.equal(validMulti?.ok, true);
  if (validMulti?.ok) {
    assert.deepEqual(deriveWasmEntryPrecondition(validMulti.value), {
      kind: "ptr_len",
      ptrParam: 0,
      lenParam: 1,
      maxLen: 256,
      ptrAlign: 16,
    });
    const byExp = deriveWasmEntryPreconditionsByExport(validMulti.value);
    assert.notEqual(byExp, null);
    assert.equal(byExp!.length, 2);
    assert.equal(byExp![1]!.precondition.kind, "multi_ptr_len");
    const dec = decodeWasmModule(WASM32_MULTI_EXPORT_TWO_FUNCS, { simd: true, memory64: false, threads: false });
    assert.equal(dec.ok, true);
    if (dec.ok) {
      assert.equal(checkWasmModuleMatchesContract(dec.module, validMulti.value, null).ok, true);
    }
  }
});

test("wasm-mod-v1 cache key binds multi-buffer preconditions, ptrAlign 16, ptrRegion, disjointPairs, and exports[]", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-mbuf-cache-"));
  try {
    const cap = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir: join(dir, "cache"),
      keyPathOverride: join(dir, "cache-key"),
      fingerprintOverride: "sha256:test-mbuf-fp",
      platform: "linux",
      env: { ZERO_NO_CACHE: "0" },
    });
    assert.notEqual(cap, null);
    const sha = "a".repeat(64);
    const kAlign8 = buildWasmModuleCacheKey(
      cap!,
      WASM32_BROWSER_PROFILE,
      sha,
      { entryAbiPrecondition: { kind: "ptr_len", ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 8 } },
      EMPTY_WASM_FEATURES,
    );
    const kAlign16 = buildWasmModuleCacheKey(
      cap!,
      WASM32_BROWSER_PROFILE,
      sha,
      { entryAbiPrecondition: { kind: "ptr_len", ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 16 } },
      EMPTY_WASM_FEATURES,
    );
    const kRegion = buildWasmModuleCacheKey(
      cap!,
      WASM32_BROWSER_PROFILE,
      sha,
      { entryAbiPrecondition: { kind: "ptr_len", ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 16, ptrRegion: "src" } },
      EMPTY_WASM_FEATURES,
    );
    const kMultiNoDp = buildWasmModuleCacheKey(
      cap!,
      WASM32_BROWSER_PROFILE,
      sha,
      {
        entryAbiPrecondition: {
          kind: "multi_ptr_len",
          buffers: [
            { ptrParam: 0, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
            { ptrParam: 1, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
          ],
        },
      },
      EMPTY_WASM_FEATURES,
    );
    const kMultiDp = buildWasmModuleCacheKey(
      cap!,
      WASM32_BROWSER_PROFILE,
      sha,
      {
        entryAbiPrecondition: {
          kind: "multi_ptr_len",
          buffers: [
            { ptrParam: 0, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
            { ptrParam: 1, lenParam: 2, maxLen: 4096, ptrAlign: 16 },
          ],
          disjointPairs: [[0, 1]],
        },
      },
      EMPTY_WASM_FEATURES,
    );
    const kByExp = buildWasmModuleCacheKey(
      cap!,
      WASM32_BROWSER_PROFILE,
      sha,
      {
        entryPreconditionsByExport: [
          { exportName: "first_byte", precondition: { kind: "ptr_len", ptrParam: 0, lenParam: 1, maxLen: 256, ptrAlign: 16 } },
        ],
      },
      EMPTY_WASM_FEATURES,
    );
    assert.notEqual(kAlign8, kAlign16);
    assert.notEqual(kAlign16, kRegion);
    assert.notEqual(kRegion, kMultiNoDp);
    assert.notEqual(kMultiNoDp, kMultiDp);
    assert.notEqual(kMultiDp, kByExp);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Hand-authored wasm32 module: ascending pointer lockstep advancing buffer 1 (`p1`) alongside
 * counter `i` guarded only by `l0`:
 *   `(p0: i32, l0: i32, p1: i32, l1: i32) -> i32`
 *   `i = 0; while (i <u l0) { store8(p1, 0x42); p1 += 1; i += 1; } return i;`
 */
const WASM32_ASC_LOCKSTEP_BUF1_WRITE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32, i32) -> i32
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 42 bytes (0x2a)
  0x0a, 0x2c, 0x01, 0x2a,
  0x01, 0x01, 0x7f, // local 4 = i (i32)
  0x02, 0x40, // block $exit
  0x03, 0x40, // loop $L
  0x20, 0x04, 0x20, 0x01, 0x4f, 0x0d, 0x01, // if (i >=u l0) br $exit
  0x20, 0x02, 0x41, 0x42, 0x3a, 0x00, 0x00, // i32.store8(p1, 0x42)
  0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // p1 += 1
  0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, // i += 1
  0x0c, 0x00, // br $L
  0x0b, // end loop
  0x0b, // end block
  0x20, 0x04, // return i
  0x0b,
];

/**
 * Hand-authored wasm32 module: descending countdown lockstep advancing buffer 1 (`p1`) alongside
 * countdown `rem` initialized from `l0`:
 *   `(p0: i32, l0: i32, p1: i32, l1: i32) -> i32`
 *   `rem = l0; while (rem != 0) { store8(p1, 0x42); p1 += 1; rem -= 1; } return rem;`
 */
const WASM32_DESC_LOCKSTEP_BUF1_WRITE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32, i32) -> i32
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 44 bytes (0x2c)
  0x0a, 0x2e, 0x01, 0x2c,
  0x01, 0x01, 0x7f, // local 4 = rem (i32)
  0x20, 0x01, 0x21, 0x04, // rem = l0
  0x02, 0x40, // block $exit
  0x03, 0x40, // loop $L
  0x20, 0x04, 0x45, 0x0d, 0x01, // if (rem == 0) br $exit
  0x20, 0x02, 0x41, 0x42, 0x3a, 0x00, 0x00, // i32.store8(p1, 0x42)
  0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // p1 += 1
  0x20, 0x04, 0x41, 0x01, 0x6b, 0x21, 0x04, // rem -= 1
  0x0c, 0x00, // br $L
  0x0b, // end loop
  0x0b, // end block
  0x20, 0x04, // return rem
  0x0b,
];

test("pointer lockstep preserves buffer ID, length provenance, and sub-region permissions on nonzero buffers", () => {
  const subRegions = [
    { name: "rw_buf", base: 0, size: 16384, access: "read_write" as const },
    { name: "ro_buf", base: 16384, size: 16384, access: "read" as const },
  ];

  // (a) Ascending lockstep: buffer 1 cursor guarded only by buffer 0's length `l0` (distinct `l1`) fails closed.
  const ascCrossLen = verifyWasmModuleLeaf(WASM32_ASC_LOCKSTEP_BUF1_WRITE, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1 },
        { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1 },
      ],
    },
  });
  assert.equal(ascCrossLen.ok, false);
  assert.equal(ascCrossLen.code, "memory-out-of-bounds");

  // (b) Ascending lockstep: buffer 1 cursor in read-only region `ro_buf` cannot inherit buffer 0's `rw_buf` write permission.
  const ascRoWrite = verifyWasmModuleLeaf(WASM32_ASC_LOCKSTEP_BUF1_WRITE, {
    profile: WASM32_BROWSER_PROFILE,
    memorySubRegions: subRegions,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "rw_buf" },
        { ptrParam: 2, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "ro_buf" },
      ],
    },
  });
  assert.equal(ascRoWrite.ok, false);
  assert.equal(ascRoWrite.code, "memory-region-violation");

  // (c) Descending countdown lockstep: `rem = l0` cannot bound buffer 1 (`p1`) whose own length is `l1`.
  const descCrossLen = verifyWasmModuleLeaf(WASM32_DESC_LOCKSTEP_BUF1_WRITE, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1 },
        { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1 },
      ],
    },
  });
  assert.equal(descCrossLen.ok, false);
  assert.equal(descCrossLen.code, "memory-out-of-bounds");

  // (d) Descending countdown lockstep: buffer 1 cursor in `ro_buf` (`read`) fails closed on store even with shared length `l0`.
  const descRoWrite = verifyWasmModuleLeaf(WASM32_DESC_LOCKSTEP_BUF1_WRITE, {
    profile: WASM32_BROWSER_PROFILE,
    memorySubRegions: subRegions,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "rw_buf" },
        { ptrParam: 2, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "ro_buf" },
      ],
    },
  });
  assert.equal(descRoWrite.ok, false);
  assert.equal(descRoWrite.code, "memory-region-violation");

  // (e) Positive control: descending countdown lockstep on buffer 1 with its own shared length `l0` and `rw_buf` verifies.
  const descOk = verifyWasmModuleLeaf(WASM32_DESC_LOCKSTEP_BUF1_WRITE, {
    profile: WASM32_BROWSER_PROFILE,
    memorySubRegions: subRegions,
    entryAbiPrecondition: {
      kind: "multi_ptr_len",
      buffers: [
        { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "ro_buf" },
        { ptrParam: 2, lenParam: 1, maxLen: 4096, ptrAlign: 1, ptrRegion: "rw_buf" },
      ],
    },
  });
  assert.equal(descOk.ok, true, descOk.message);
});

/**
 * Hand-authored wasm32 module: unguarded bottom-tested loop with two buffers sharing `len`:
 *   `(p0: i32, p1: i32, len: i32) -> i32`
 *   `i = 0; do { _ = load8(p0 + i); i += 1; } while (i <u len); return i;`
 * Unsound on first iteration when `len == 0`.
 */
const WASM32_BOTTOM_TESTED_MULTI_NO_PREGUARD: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32) -> i32
  0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 30 bytes (0x1e)
  0x0a, 0x20, 0x01, 0x1e,
  0x01, 0x01, 0x7f, // local 3 = i (i32)
  0x03, 0x40, // loop $L
  0x20, 0x00, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00, 0x1a, // drop(i32.load8_u(p0 + i))
  0x20, 0x03, 0x41, 0x01, 0x6a, 0x22, 0x03, 0x20, 0x02, 0x49, 0x0d, 0x00, // br_if $L ((i = i + 1) <u len)
  0x0b, // end loop
  0x20, 0x03, // return i
  0x0b,
];

/**
 * Hand-authored wasm32 module: same bottom-tested loop with a dominating `if (len == 0) return 0;` guard.
 */
const WASM32_BOTTOM_TESTED_MULTI_WITH_PREGUARD: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32) -> i32
  0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 39 bytes (0x27)
  0x0a, 0x29, 0x01, 0x27,
  0x01, 0x01, 0x7f, // local 3 = i (i32)
  0x20, 0x02, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (len == 0) return 0
  0x03, 0x40, // loop $L
  0x20, 0x00, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00, 0x1a, // drop(i32.load8_u(p0 + i))
  0x20, 0x03, 0x41, 0x01, 0x6a, 0x22, 0x03, 0x20, 0x02, 0x49, 0x0d, 0x00, // br_if $L ((i = i + 1) <u len)
  0x0b, // end loop
  0x20, 0x03, // return i
  0x0b,
];

test("loop entry filtering never restores rejected multi-buffer relative bounds on bottom-tested loops", () => {
  const precond = {
    kind: "multi_ptr_len" as const,
    buffers: [
      { ptrParam: 0, lenParam: 2, maxLen: 4096, ptrAlign: 1 as const },
      { ptrParam: 1, lenParam: 2, maxLen: 4096, ptrAlign: 1 as const },
    ],
  };

  // Negative: without `len > 0` pre-guard, first iteration can execute with `len == 0` -> must fail closed.
  const unguarded = verifyWasmModuleLeaf(WASM32_BOTTOM_TESTED_MULTI_NO_PREGUARD, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: precond,
  });
  assert.equal(unguarded.ok, false);
  assert.equal(unguarded.code, "memory-out-of-bounds");

  // Positive control: with `if (len == 0) return 0;` pre-guard, relative bound holds on first entry and verifies.
  const guarded = verifyWasmModuleLeaf(WASM32_BOTTOM_TESTED_MULTI_WITH_PREGUARD, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: precond,
  });
  assert.equal(guarded.ok, true, guarded.message);
});

/**
 * Hand-authored wasm32 module: saves `l0` into local 5, constrains `l1 <= 16`, overwrites parameter
 * `l0` (local 1) with `l1`, then compares `idx <u saved_l0` and attempts `i32.load8_u(65520 + idx)`.
 * Sound only if `idx <= 15`, which is FALSE because `saved_l0` is `L0 <= 4096` (not `L1 <= 16`).
 */
const WASM32_LEN_PARAM_OVERWRITE_SAVED_L0: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32, i32, i32) -> i32
  0x01, 0x0a, 0x01, 0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max (65536 bytes)
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 41 bytes (0x29)
  0x0a, 0x2b, 0x01, 0x29,
  0x01, 0x01, 0x7f, // local 5 = saved_l0 (i32)
  0x20, 0x01, 0x21, 0x05, // saved_l0 = l0
  0x20, 0x03, 0x41, 0x10, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (l1 >u 16) return 0
  0x20, 0x03, 0x21, 0x01, // l0 = l1 (reassign param 1 to l1!)
  0x20, 0x04, 0x20, 0x05, 0x49, 0x04, 0x40, // if (idx <u saved_l0)
  0x20, 0x04, 0x2d, 0x00, 0xf0, 0xff, 0x03, 0x0f, // return i32.load8_u offset=65520 (idx)
  0x0b,
  0x41, 0x00,
  0x0b,
];

/**
 * Hand-authored wasm32 module: saves `l0`, proves `l1 != 0`, overwrites param `l0` with `l1`,
 * then enters a bottom-tested loop indexing buffer 0 up to `saved_l0` without proving `L0 >= 1`.
 */
const WASM32_LEN_PARAM_OVERWRITE_LOOP_LO: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32, i32) -> i32
  0x01, 0x09, 0x01, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 47 bytes (0x2f)
  0x0a, 0x31, 0x01, 0x2f,
  0x01, 0x02, 0x7f, // local 4 = saved_l0, local 5 = i
  0x20, 0x01, 0x21, 0x04, // saved_l0 = l0
  0x20, 0x03, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (l1 == 0) return 0
  0x20, 0x03, 0x21, 0x01, // l0 = l1 (reassign param 1!)
  0x03, 0x40, // loop $L
  0x20, 0x00, 0x20, 0x05, 0x6a, 0x2d, 0x00, 0x00, 0x1a, // drop(load8(p0 + i))
  0x20, 0x05, 0x41, 0x01, 0x6a, 0x22, 0x05, 0x20, 0x04, 0x49, 0x0d, 0x00, // br_if $L ((i += 1) <u saved_l0)
  0x0b,
  0x20, 0x05,
  0x0b,
];

/**
 * Hand-authored wasm32 module: positive control where `l0` itself is NOT reassigned and `l0 <= 16`
 * is proven before comparing `idx <u saved_l0`, so `i32.load8_u offset=65520 (idx)` is provably in bounds.
 */
const WASM32_SAVED_L0_UNMUTATED_GUARDED: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32, i32, i32, i32) -> i32
  0x01, 0x0a, 0x01, 0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory: 1 page min/max (65536 bytes)
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export: "f" -> func 0
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  // Code: 1 body, 37 bytes (0x25)
  0x0a, 0x27, 0x01, 0x25,
  0x01, 0x01, 0x7f, // local 5 = saved_l0
  0x20, 0x01, 0x21, 0x05, // saved_l0 = l0
  0x20, 0x01, 0x41, 0x10, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (l0 >u 16) return 0
  0x20, 0x04, 0x20, 0x05, 0x49, 0x04, 0x40, // if (idx <u saved_l0)
  0x20, 0x04, 0x2d, 0x00, 0xf0, 0xff, 0x03, 0x0f, // return i32.load8_u offset=65520 (idx)
  0x0b,
  0x41, 0x00,
  0x0b,
];

test("reassigned length parameters drop entry identity and cannot forge bounds for saved length copies", () => {
  const precond = {
    kind: "multi_ptr_len" as const,
    buffers: [
      { ptrParam: 0, lenParam: 1, maxLen: 4096, ptrAlign: 1 as const },
      { ptrParam: 2, lenParam: 3, maxLen: 4096, ptrAlign: 1 as const },
    ],
  };

  // Negative 1: saving L0, bounding L1 <= 16, overwriting param L0 with L1, and comparing against saved_l0
  // must NOT read L1's upper bound as L0's upper bound -> fails closed on offset=65520 load.
  const badUpper = verifyWasmModuleLeaf(WASM32_LEN_PARAM_OVERWRITE_SAVED_L0, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: precond,
  });
  assert.equal(badUpper.ok, false);
  assert.equal(badUpper.code, "memory-out-of-bounds");

  // Negative 2: bounding L1 >= 1 and overwriting param L0 with L1 must NOT satisfy first-entry `L0 >= 1`
  // on a bottom-tested loop over buffer 0 -> fails closed.
  const badLower = verifyWasmModuleLeaf(WASM32_LEN_PARAM_OVERWRITE_LOOP_LO, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: precond,
  });
  assert.equal(badLower.ok, false);
  assert.equal(badLower.code, "memory-out-of-bounds");

  // Positive control: when L0 is NOT reassigned and `l0 <= 16` is checked directly, saved_l0 still bounds idx <= 15.
  const okControl = verifyWasmModuleLeaf(WASM32_SAVED_L0_UNMUTATED_GUARDED, {
    profile: WASM32_BROWSER_PROFILE,
    entryAbiPrecondition: precond,
  });
  assert.equal(okControl.ok, true, okControl.message);
});
