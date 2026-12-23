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
  intersectWasmProfileWithContract,
  validateWasmContract,
  type WasmRoutineContract,
} from "../src/catalog/wasm-contract.ts";
import { decodeWasmModule } from "../src/wasm/decode.ts";
import { WASM32_LEAF_PROFILE, WASM32_WASI_PROFILE } from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";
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
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-sec-"));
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
  writeFileSync(join(dir, "intent.md"), `# ${opts.id}\n\nSecurity regression fixture.\n`, "utf8");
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

// Hand-authored wasm32 module:
//   type 0: (i32, i32) -> (i32)
//   mem 0: min 1, max 1
//   export "load_second": func 0
//   body: local.get 1; i32.load align=2 offset=0; end
// Under the old bug, non-threads leaf ABI treated param 1 as len <= 4096 and accepted
// an unguarded load from unrestricted address param 1!
const WASM32_LOAD_SECOND_UNCHECKED: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0f, 0x01, 0x0b,
  0x6c, 0x6f, 0x61, 0x64, 0x5f, 0x73, 0x65, 0x63, 0x6f, 0x6e, 0x64, // "load_second"
  0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00,
  0x20, 0x01, // local.get 1
  0x28, 0x02, 0x00, // i32.load align=2 offset=0
  0x0b,
];

// Hand-authored wasm32 module:
//   type 0: (i32, i32) -> (i32)
//   mem 0: min 1, max 1
//   export "read_first": func 0
//   body: if (local.get 1 <u 4) return 0; return i32.load [local.get 0]
// Relies on (ptr=param0, len=param1) precondition; unsafe if param0/param1 are unrestricted.
const WASM32_READ_FIRST_PTR_LEN: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x0e, 0x01, 0x0a,
  0x72, 0x65, 0x61, 0x64, 0x5f, 0x66, 0x69, 0x72, 0x73, 0x74, // "read_first"
  0x00, 0x00,
  0x0a, 0x14, 0x01, 0x12, 0x00,
  0x20, 0x01, 0x41, 0x04, 0x49, // local.get 1 <u 4
  0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if return 0
  0x20, 0x00, 0x28, 0x02, 0x00, // i32.load [local.get 0]
  0x0b,
];

// Hand-authored wasm32 module with swapped (len=param0, ptr=param1):
//   export "read_swapped": func 0
//   body: if (local.get 0 <u 4) return 0; return i32.load [local.get 1]
const WASM32_READ_SWAPPED_LEN_PTR: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x10, 0x01, 0x0c,
  0x72, 0x65, 0x61, 0x64, 0x5f, 0x73, 0x77, 0x61, 0x70, 0x70, 0x65, 0x64, // "read_swapped"
  0x00, 0x00,
  0x0a, 0x14, 0x01, 0x12, 0x00,
  0x20, 0x00, 0x41, 0x04, 0x49, // local.get 0 <u 4
  0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if return 0
  0x20, 0x01, 0x28, 0x02, 0x00, // i32.load [local.get 1]
  0x0b,
];

// Hand-authored wasm64 module:
//   type 0: (i64, i64) -> (i32)
//   mem 0: memory64 flags=0x05 (i64 + has max), min 1, max 1
//   export "load_second": func 0
//   body: local.get 1; i32.load align=2 offset=0; end
const WASM64_LOAD_SECOND_UNCHECKED: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7e, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x05, 0x01, 0x01,
  0x07, 0x0f, 0x01, 0x0b,
  0x6c, 0x6f, 0x61, 0x64, 0x5f, 0x73, 0x65, 0x63, 0x6f, 0x6e, 0x64,
  0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00,
  0x20, 0x01,
  0x28, 0x02, 0x00,
  0x0b,
];

// Hand-authored wasm32-wasi module importing and calling `wasi_snapshot_preview1.proc_exit`:
//   type 0: (i32) -> ()
//   type 1: (i32) -> (i32)
//   import 0: "wasi_snapshot_preview1"."proc_exit" (func type 0)
//   func 1 (local 0): type 1, exported as "run_exit"
//   mem 0: min 1, max 1, exported as "memory"
//   body: local.get 0; call 0; i32.const 0; end
const WASM32_WASI_CALL_PROC_EXIT: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // type section: 2 types
  0x01, 0x0a, 0x02,
  0x60, 0x01, 0x7f, 0x00,
  0x60, 0x01, 0x7f, 0x01, 0x7f,
  // import section: wasi_snapshot_preview1.proc_exit -> type 0
  0x02, 0x24, 0x01,
  0x16,
  0x77, 0x61, 0x73, 0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68,
  0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31,
  0x09,
  0x70, 0x72, 0x6f, 0x63, 0x5f, 0x65, 0x78, 0x69, 0x74,
  0x00, 0x00,
  // function section: 1 local func -> type 1
  0x03, 0x02, 0x01, 0x01,
  // memory section: min 1, max 1
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // export section: "memory" -> mem 0, "run_exit" -> func 1
  0x07, 0x15, 0x02,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x08, 0x72, 0x75, 0x6e, 0x5f, 0x65, 0x78, 0x69, 0x74, 0x00, 0x01,
  // code section: local.get 0; call 0; i32.const 0; end
  0x0a, 0x0a, 0x01, 0x08, 0x00,
  0x20, 0x00, 0x10, 0x00, 0x41, 0x00, 0x0b,
];

// Hand-authored wasm32-wasi module importing and calling `wasi_snapshot_preview1.fd_write`:
//   type 0: (i32, i32, i32, i32) -> (i32)
//   type 1: () -> (i32)
//   import 0: "wasi_snapshot_preview1"."fd_write" (func type 0)
//   func 1 (local 0): type 1, exported as "emit_stdout"
//   mem 0: min 1, max 1, exported as "memory"
//   body: i32.const 1; i32.const 0; i32.const 0; i32.const 16; call 0; end
const WASM32_WASI_CALL_FD_WRITE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // type section: 2 types
  0x01, 0x0d, 0x02,
  0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  0x60, 0x00, 0x01, 0x7f,
  // import section: wasi_snapshot_preview1.fd_write -> type 0
  0x02, 0x23, 0x01,
  0x16,
  0x77, 0x61, 0x73, 0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68,
  0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31,
  0x08,
  0x66, 0x64, 0x5f, 0x77, 0x72, 0x69, 0x74, 0x65,
  0x00, 0x00,
  // function section: 1 local func -> type 1
  0x03, 0x02, 0x01, 0x01,
  // memory section: min 1, max 1
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // export section: "memory" -> mem 0, "emit_stdout" -> func 1
  0x07, 0x18, 0x02,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x0b, 0x65, 0x6d, 0x69, 0x74, 0x5f, 0x73, 0x74, 0x64, 0x6f, 0x75, 0x74, 0x00, 0x01,
  // code section: i32.const 1; i32.const 0; i32.const 0; i32.const 16; call 0; end
  0x0a, 0x0e, 0x01, 0x0c, 0x00,
  0x41, 0x01, 0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0x10, 0x00, 0x0b,
];

// Hand-authored memory-only wasm32-wasi module (NO WASI imports):
//   type 0: (i32, i32) -> (i32)
//   mem 0: min 1, max 1, exported as "memory"
//   export "store_safe": func 0
//   body: if (local.get 0 >u 65532) return 0; i32.store [local.get 0] = local.get 1; return 1
const WASM32_MEM_ONLY_STORE_SAFE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x17, 0x02,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x0a, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x5f, 0x73, 0x61, 0x66, 0x65, 0x00, 0x00,
  0x0a, 0x1a, 0x01, 0x18, 0x00,
  0x20, 0x00, 0x41, 0xfc, 0xff, 0x03, 0x4b, // local.get 0 >u 65532
  0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if return 0
  0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00, // i32.store [local.get 0] = local.get 1
  0x41, 0x01, 0x0b,
];

test("Finding 1: wasm catalog verifier refuses unguarded loads when contract declares unrestricted i32/i64 address params", () => {
  const dirs: string[] = [];
  try {
    // (a) wasm32-browser with (dst_addr: i32, src_addr: i32) and NO entry_preconditions:
    // loading from param 1 without bounds check must fail closed (param 1 is NOT assumed <= 4096).
    const dirA = makeTempWasmBundle({
      id: "wasm/sec_load_second",
      archDir: "wasm32",
      fileBase: "load_second",
      bytes: WASM32_LOAD_SECOND_UNCHECKED,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_load_second",
        version: "0.0.0",
        target: "wasm32-browser",
        isa_profile: "zerolang-wasm32-browser-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "load_second",
        abi: {
          params: [
            { index: 0, name: "dst_addr", type: "i32" },
            { index: 1, name: "src_addr", type: "i32" },
          ],
          results: [{ index: 0, name: "val", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirA);
    const verA = runCli(["catalog", "verify", "--dir", dirA, "--json"]);
    assert.notEqual(verA.status, 0, "unguarded load from second i32 param must be refused");
    const repA = JSON.parse(verA.stdout) as { ok: boolean; code: string };
    assert.equal(repA.ok, false);
    assert.equal(repA.code, "memory-out-of-bounds");

    // (b) wasm32-core relying on implied (ptr=param0, len=param1) without declaring entry_preconditions:
    const dirB = makeTempWasmBundle({
      id: "wasm/sec_read_first_no_precond",
      archDir: "wasm32",
      fileBase: "read_first",
      bytes: WASM32_READ_FIRST_PTR_LEN,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_read_first_no_precond",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "read_first",
        abi: {
          params: [
            { index: 0, name: "addr0", type: "i32" },
            { index: 1, name: "addr1", type: "i32" },
          ],
          results: [{ index: 0, name: "val", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirB);
    const verB = runCli(["catalog", "verify", "--dir", dirB, "--json"]);
    assert.notEqual(verB.status, 0, "implied (ptr, len) ABI must not be granted without explicit entry_preconditions");
    const repB = JSON.parse(verB.stdout) as { ok: boolean; code: string };
    assert.equal(repB.ok, false);
    assert.equal(repB.code, "memory-out-of-bounds");

    // (c) wasm64-core with (dst_addr: i64, src_addr: i64) and NO entry_preconditions:
    const dirC = makeTempWasmBundle({
      id: "wasm/sec_load_second64",
      archDir: "wasm64",
      fileBase: "load_second64",
      bytes: WASM64_LOAD_SECOND_UNCHECKED,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_load_second64",
        version: "0.0.0",
        target: "wasm64-core",
        isa_profile: "zerolang-wasm64-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "load_second",
        abi: {
          params: [
            { index: 0, name: "dst_addr", type: "i64" },
            { index: 1, name: "src_addr", type: "i64" },
          ],
          results: [{ index: 0, name: "val", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirC);
    const verC = runCli(["catalog", "verify", "--dir", dirC, "--json"]);
    assert.notEqual(verC.status, 0, "wasm64 catalog bundle must not receive implied (ptr, len) bounds");
    const repC = JSON.parse(verC.stdout) as { ok: boolean; code: string };
    assert.equal(repC.ok, false);
    assert.equal(repC.code, "memory-out-of-bounds");

    // (d) Direct unit check: assumeLeafAbi: false disables implied leaf ABI on non-threads wasm32-core.
    const directRes = verifyWasmModuleLeaf(WASM32_LOAD_SECOND_UNCHECKED, {
      profile: WASM32_LEAF_PROFILE,
      assumeLeafAbi: false,
    });
    assert.equal(directRes.ok, false);
    assert.equal(directRes.code, "memory-out-of-bounds");
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
});

test("Finding 1: explicit abi.entry_preconditions grants only contract-declared ptr/len bounds and rejects invalid specs", () => {
  const dirs: string[] = [];
  try {
    // (a) Positive: read_first with explicit ptr_param=0, len_param=1, max_len=256 passes.
    const dirPos = makeTempWasmBundle({
      id: "wasm/sec_read_first_explicit",
      archDir: "wasm32",
      fileBase: "read_first",
      bytes: WASM32_READ_FIRST_PTR_LEN,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_read_first_explicit",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "read_first",
        abi: {
          params: [
            { index: 0, name: "buf", type: "i32" },
            { index: 1, name: "len", type: "i32" },
          ],
          results: [{ index: 0, name: "val", type: "i32" }],
          entry_preconditions: {
            ptr_param: 0,
            len_param: 1,
            max_len: 256,
            ptr_align: 1,
          },
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
      cases: {
        schema: "zerolang-wasm-cases-v1",
        cases: [
          {
            name: "reads_zero_when_short_or_zero_mem",
            steps: [
              { args: ["i32:0", "i32:2"], expected: "i32:0" },
              { args: ["i32:0", "i32:4"], expected: "i32:0" },
            ],
          },
        ],
      },
    });
    dirs.push(dirPos);
    const verPos = runCli(["catalog", "verify", "--dir", dirPos, "--json"]);
    assert.equal(verPos.status, 0, verPos.stdout + verPos.stderr);
    const repPos = JSON.parse(verPos.stdout) as { ok: boolean; code: string };
    assert.equal(repPos.ok, true);
    assert.equal(repPos.code, "verified");

    // (b) Positive: swapped (len=param0, ptr=param1) passes ONLY when contract declares ptr_param=1, len_param=0.
    const dirSwapOk = makeTempWasmBundle({
      id: "wasm/sec_read_swapped_ok",
      archDir: "wasm32",
      fileBase: "read_swapped",
      bytes: WASM32_READ_SWAPPED_LEN_PTR,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_read_swapped_ok",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "read_swapped",
        abi: {
          params: [
            { index: 0, name: "len", type: "i32" },
            { index: 1, name: "buf", type: "i32" },
          ],
          results: [{ index: 0, name: "val", type: "i32" }],
          entry_preconditions: {
            ptr_param: 1,
            len_param: 0,
            max_len: 256,
          },
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
      cases: {
        schema: "zerolang-wasm-cases-v1",
        cases: [
          {
            name: "swapped_order_executes",
            steps: [
              { args: ["i32:2", "i32:0"], expected: "i32:0" },
              { args: ["i32:4", "i32:0"], expected: "i32:0" },
            ],
          },
        ],
      },
    });
    dirs.push(dirSwapOk);
    const verSwapOk = runCli(["catalog", "verify", "--dir", dirSwapOk, "--json"]);
    assert.equal(verSwapOk.status, 0, verSwapOk.stdout + verSwapOk.stderr);
    assert.equal((JSON.parse(verSwapOk.stdout) as { ok: boolean }).ok, true);

    // (c) Negative: swapped bytecode with mismatched ptr_param=0, len_param=1 fails closed
    // (param 1 is len, not a proven pointer, and load [param 1] without ptr provenance is refused unless bounded).
    // Even sharper: read_first (loads param 0) given ptr_param=1, len_param=0 fails closed!
    const dirSwapBad = makeTempWasmBundle({
      id: "wasm/sec_read_first_wrong_order",
      archDir: "wasm32",
      fileBase: "read_first",
      bytes: WASM32_READ_FIRST_PTR_LEN,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_read_first_wrong_order",
        version: "0.0.0",
        target: "wasm32-core",
        isa_profile: "zerolang-wasm32-leaf-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "read_first",
        abi: {
          params: [
            { index: 0, name: "len", type: "i32" },
            { index: 1, name: "buf", type: "i32" },
          ],
          results: [{ index: 0, name: "val", type: "i32" }],
          entry_preconditions: {
            ptr_param: 1,
            len_param: 0,
            max_len: 256,
          },
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirSwapBad);
    const verSwapBad = runCli(["catalog", "verify", "--dir", dirSwapBad, "--json"]);
    assert.notEqual(verSwapBad.status, 0, "mismatched ptr_param/len_param must fail closed");
    assert.equal((JSON.parse(verSwapBad.stdout) as { ok: boolean }).ok, false);

    // (d) Negative schema validation: invalid entry_preconditions are rejected fail-closed.
    const baseContract = {
      schema: "zerolang-wasm-contract-v1",
      id: "wasm/sec_invalid_precond",
      version: "0.0.0",
      target: "wasm32-core",
      isa_profile: "zerolang-wasm32-leaf-v1",
      verification_mode: "self_verified",
      worker_only: false,
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: 32,
      export: "f",
      abi: {
        params: [
          { index: 0, name: "a", type: "i32" },
          { index: 1, name: "b", type: "i64" },
        ],
        results: [{ index: 0, name: "r", type: "i32" }],
        entry_preconditions: { ptr_param: 0, len_param: 1, max_len: 5000, ptr_align: 3 },
      },
      memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
      termination: { kind: "straight_line", max_iterations: null },
    };
    const parsed = parseJson(JSON.stringify(baseContract));
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      const val = validateWasmContract(parsed.value);
      assert.equal(val.ok, false);
    }
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
});

test("Finding 2: memory-only wasm catalog contracts reject WASI imports and calls (mem_write, stateful_arena, pure)", () => {
  const dirs: string[] = [];
  try {
    // (a) Negative: wasm32-wasi + side_effect_class "mem_write" calling proc_exit must fail closed.
    const dirExit = makeTempWasmBundle({
      id: "wasm/sec_wasi_mem_write_exit",
      archDir: "wasm32",
      fileBase: "wasi_exit",
      bytes: WASM32_WASI_CALL_PROC_EXIT,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_wasi_mem_write_exit",
        version: "0.0.0",
        target: "wasm32-wasi",
        isa_profile: "zerolang-wasm32-wasi-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "run_exit",
        abi: {
          params: [{ index: 0, name: "code", type: "i32" }],
          results: [{ index: 0, name: "r", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirExit);
    const verExit = runCli(["catalog", "verify", "--dir", dirExit, "--json"]);
    assert.notEqual(verExit.status, 0, "mem_write contract must reject WASI proc_exit import/call");
    const repExit = JSON.parse(verExit.stdout) as { ok: boolean; code: string };
    assert.equal(repExit.ok, false);
    assert.equal(repExit.code, "wasi-import-disallowed");

    // (b) Negative: wasm32-wasi + side_effect_class "stateful_arena" calling fd_write must fail closed.
    const dirWrite = makeTempWasmBundle({
      id: "wasm/sec_wasi_arena_fd_write",
      archDir: "wasm32",
      fileBase: "wasi_fd_write",
      bytes: WASM32_WASI_CALL_FD_WRITE,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_wasi_arena_fd_write",
        version: "0.0.0",
        target: "wasm32-wasi",
        isa_profile: "zerolang-wasm32-wasi-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "emit_stdout",
        abi: {
          params: [],
          results: [{ index: 0, name: "rc", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "stateful_arena" },
        termination: { kind: "straight_line", max_iterations: null },
      },
    });
    dirs.push(dirWrite);
    const verWrite = runCli(["catalog", "verify", "--dir", dirWrite, "--json"]);
    assert.notEqual(verWrite.status, 0, "stateful_arena contract must reject WASI fd_write import/call");
    const repWrite = JSON.parse(verWrite.stdout) as { ok: boolean; code: string };
    assert.equal(repWrite.ok, false);
    assert.equal(repWrite.code, "wasi-import-disallowed");

    // (c) Defense in depth: verify each layer independently refuses WASI under memory-only contracts.
    const memWriteContract: WasmRoutineContract = {
      schema: "zerolang-wasm-contract-v1",
      id: "wasm/sec_wasi_mem_write_exit",
      version: "0.0.0",
      target: "wasm32-wasi",
      isa_profile: "zerolang-wasm32-wasi-v1",
      verification_mode: "self_verified",
      worker_only: false,
      code_sha256: sha256Buffer(Buffer.from(WASM32_WASI_CALL_PROC_EXIT)),
      code_bytes: WASM32_WASI_CALL_PROC_EXIT.length,
      export: "run_exit",
      abi: {
        params: [{ index: 0, name: "code", type: "i32" }],
        results: [{ index: 0, name: "r", type: "i32" }],
      },
      memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
      termination: { kind: "straight_line", max_iterations: null },
    };
    assert.deepEqual(deriveWasmEntryPrecondition(memWriteContract), { kind: "none" });

    const intersected = intersectWasmProfileWithContract(WASM32_WASI_PROFILE, memWriteContract);
    assert.equal(intersected.ok, true);
    if (intersected.ok) {
      assert.equal(intersected.profile.imports.allowWasi, false);
      assert.deepEqual(intersected.profile.imports.allowedModules, []);
      assert.equal(intersected.profile.allowedSideEffects.indexOf("wasi:preview1"), -1);
    }

    const decoded = decodeWasmModule(WASM32_WASI_CALL_PROC_EXIT, { simd: true, memory64: false, threads: false });
    assert.equal(decoded.ok, true);
    if (decoded.ok) {
      const match = checkWasmModuleMatchesContract(decoded.module, memWriteContract, null);
      assert.equal(match.ok, false);
      if (match.ok === false) {
        assert.match(match.message, /forbids imported functions/);
      }
    }

    const directLeaf = verifyWasmModuleLeaf(WASM32_WASI_CALL_PROC_EXIT, {
      profile: {
        ...WASM32_WASI_PROFILE,
        allowedSideEffects: ["pure", "mem_write"],
      },
    });
    assert.equal(directLeaf.ok, false);
    assert.equal(directLeaf.code, "side-effect-disallowed");

    // (d) Positive: wasm32-wasi bundle declaring mem_write with NO WASI imports and explicit bounds checks verifies.
    const dirSafe = makeTempWasmBundle({
      id: "wasm/sec_wasi_mem_only_safe",
      archDir: "wasm32",
      fileBase: "store_safe",
      bytes: WASM32_MEM_ONLY_STORE_SAFE,
      contract: {
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/sec_wasi_mem_only_safe",
        version: "0.0.0",
        target: "wasm32-wasi",
        isa_profile: "zerolang-wasm32-wasi-v1",
        verification_mode: "self_verified",
        worker_only: false,
        export: "store_safe",
        abi: {
          params: [
            { index: 0, name: "addr", type: "i32" },
            { index: 1, name: "val", type: "i32" },
          ],
          results: [{ index: 0, name: "ok", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "mem_write" },
        termination: { kind: "straight_line", max_iterations: null },
      },
      cases: {
        schema: "zerolang-wasm-cases-v1",
        cases: [
          {
            name: "stores_in_bounds_and_rejects_oob",
            steps: [
              { args: ["i32:16", "i32:42"], expected: "i32:1" },
              { args: ["i32:65536", "i32:42"], expected: "i32:0" },
            ],
            mem_checks: [{ offset: 16, hex: "2a000000" }],
          },
        ],
      },
    });
    dirs.push(dirSafe);
    const verSafe = runCli(["catalog", "verify", "--dir", dirSafe, "--json"]);
    assert.equal(verSafe.status, 0, verSafe.stdout + verSafe.stderr);
    const repSafe = JSON.parse(verSafe.stdout) as { ok: boolean; code: string };
    assert.equal(repSafe.ok, true);
    assert.equal(repSafe.code, "verified");
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
});
