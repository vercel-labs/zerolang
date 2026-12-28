/**
 * Tests for `zero verify-wasm-leaf` per-function patch mode (`--patch-mode`),
 * foreign-import allowlist (`--allow-import`), and struct/pointer-bounds assumptions
 * (`--struct-bounds` / `--struct-bounds-file`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM32_WASI_PROFILE,
  parseWasmStructBoundsJson,
  validateWasmAllowedImports,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type BrowserHostImportSpec,
  type WasmStructBoundsSpec,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-patch-mode-"));
}

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function strBytes(s: string): number[] {
  const out: number[] = [s.length];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function bodyOf(raw: readonly number[]): number[] {
  return [...uleb(raw.length), ...raw];
}

/**
 * Builds a minimal third-party-style host wasm32 module:
 *   - import func[0]: `env.log : (i32, i32) -> ()`
 *   - memory[0]: initial=2, max=null (unbounded host memory, unless `explicitMax` is set)
 *   - defined func[1] ("patched"): `(i32, i32) -> i32` with caller-supplied body
 *   - defined func[2] ("host_fallback"): `(i32, i32) -> i32` (uses an unverified loop / memory.grow
 *     or plain body so whole-module verification would reject it if traversed)
 */
function buildHostModule(opts: {
  patchedBody: readonly number[];
  fallbackBody?: readonly number[];
  explicitMax?: number | null;
  extraImport?: { mod: string; name: string } | null;
}): number[] {
  const typesPayload = [
    2,
    ...funcType([0x7f, 0x7f], []), // type 0: (i32, i32) -> ()
    ...funcType([0x7f, 0x7f], [0x7f]), // type 1: (i32, i32) -> i32
  ];
  const imports: number[][] = [
    [...strBytes("env"), ...strBytes("log"), 0x00, 0x00],
  ];
  if (opts.extraImport !== undefined && opts.extraImport !== null) {
    imports.push([...strBytes(opts.extraImport.mod), ...strBytes(opts.extraImport.name), 0x00, 0x00]);
  }
  const importPayload = [imports.length, ...imports.flat()];
  const funcOffset = imports.length;
  const funcSecPayload = [2, 1, 1];
  const memSecPayload =
    opts.explicitMax !== undefined && opts.explicitMax !== null
      ? [1, 0x01, 2, opts.explicitMax]
      : [1, 0x00, 2];
  const exportPayload = [
    3,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes("patched"), 0x00, ...uleb(funcOffset),
    ...strBytes("host_fallback"), 0x00, ...uleb(funcOffset + 1),
  ];
  // Default untouched host fallback body contains an unbounded loop that whole-module verify refuses.
  const fallbackBody = opts.fallbackBody ?? [
    0x00, // 0 locals
    0x03, 0x40, // loop
    0x0c, 0x00, //   br 0 (unbounded)
    0x0b, // end loop
    0x41, 0x00, // i32.const 0
    0x0b, // end
  ];
  const codePayload = [2, ...bodyOf(opts.patchedBody), ...bodyOf(fallbackBody)];

  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, typesPayload),
    ...sec(2, importPayload),
    ...sec(3, funcSecPayload),
    ...sec(5, memSecPayload),
    ...sec(7, exportPayload),
    ...sec(10, codePayload),
  ];
}

// Hand-authored body for `(param $root i32, $val i32) (result i32)`:
//   - if ($val >u 255) return call 2 (fallback)
//   - $child = *(u32*)($root + 24)
//   - $buf   = *(u32*)($child + 16)
//   - $off   = *(u32*)($child + 64)
//   - $idx   = *(u16*)($root + 20)
//   - *($buf + $off + $idx * 4 + 8) = $val (store8)
//   - return 0
const PATCHED_STRUCT_BODY: readonly number[] = [
  0x01, 0x02, 0x7f, // 2 extra i32 locals: local 2 = $child, local 3 = $addr
  0x02, 0x40, // block $slow
  0x20, 0x01, //   local.get $val
  0x41, 0xff, 0x01, // i32.const 255
  0x4b, //   i32.gt_u
  0x0d, 0x00, //   br_if 0
  0x20, 0x00, //   local.get $root
  0x28, 0x02, 0x18, // i32.load align=2 offset=24 ($child)
  0x22, 0x02, //   local.tee $child
  0x28, 0x02, 0x10, // i32.load align=2 offset=16 ($buf)
  0x20, 0x02, //   local.get $child
  0x28, 0x02, 0x40, // i32.load align=2 offset=64 ($off)
  0x6a, //   i32.add ($buf + $off)
  0x20, 0x00, //   local.get $root
  0x2f, 0x01, 0x14, // i32.load16_u align=1 offset=20 ($idx in [0, 65535])
  0x41, 0x04, //   i32.const 4
  0x6c, //   i32.mul ($idx * 4 in [0, 262140])
  0x6a, //   i32.add
  0x20, 0x01, //   local.get $val
  0x3a, 0x00, 0x08, // i32.store8 align=0 offset=8
  0x41, 0x00, //   i32.const 0
  0x0f, //   return
  0x0b, // end block
  0x20, 0x00, // local.get $root
  0x20, 0x01, // local.get $val
  0x10, 0x02, // call 2 (host_fallback)
  0x0b, // end func
];

const VALID_STRUCT_BOUNDS: WasmStructBoundsSpec = {
  params: [{ param: 0, struct: "Root" }],
  structs: [
    {
      name: "Root",
      size: 64,
      access: "read_write",
      pointerFields: [{ offset: 24, target: "Child" }],
      intFields: [],
    },
    {
      name: "Child",
      size: 80,
      access: "read",
      pointerFields: [{ offset: 16, target: "Buf" }],
      intFields: [{ offset: 64, width: 4, lo: 0, hi: 4096 }],
    },
    {
      name: "Buf",
      size: 524288,
      access: "read_write",
      pointerFields: [],
      intFields: [],
    },
  ],
};

test("validateWasmAllowedImports and parseWasmStructBoundsJson fail closed on invalid specs", () => {
  const okImp = validateWasmAllowedImports(["env.log", "host.trace"]);
  assert.equal(okImp.ok, true);
  if (okImp.ok) assert.deepEqual(okImp.imports, ["env.log", "host.trace"]);

  assert.equal(validateWasmAllowedImports(["env.*"]).ok, false);
  assert.equal(validateWasmAllowedImports(["env"]).ok, false);
  assert.equal(validateWasmAllowedImports([".log"]).ok, false);
  assert.equal(validateWasmAllowedImports(["env."]).ok, false);
  assert.equal(validateWasmAllowedImports(["env.log", "env.log"]).ok, false);
  assert.equal(validateWasmAllowedImports(["env.log bad"]).ok, false);

  // Valid JSON round-trip
  const okSb = parseWasmStructBoundsJson(JSON.stringify(VALID_STRUCT_BOUNDS));
  assert.equal(okSb.ok, true);

  // Rejects unknown keys, explicit null, dangling target, OOB pointerField, inverted intField
  assert.equal(parseWasmStructBoundsJson('{"params":[],"structs":[],"extra":1}').ok, false);
  assert.equal(
    parseWasmStructBoundsJson('{"params":[{"param":0,"struct":"A"}],"structs":[{"name":"A","size":16,"pointerFields":null}]}').ok,
    false,
  );
  assert.equal(
    parseWasmStructBoundsJson('{"params":[{"param":0,"struct":"A"}],"structs":[{"name":"A","size":16,"access":null}]}').ok,
    false,
  );
  assert.equal(
    parseWasmStructBoundsJson('{"params":[{"param":0,"struct":"A"}],"structs":[{"name":"A","size":16,"pointerFields":[{"offset":0,"target":"Missing"}]}]}').ok,
    false,
  );
  assert.equal(
    parseWasmStructBoundsJson('{"params":[{"param":0,"struct":"A"}],"structs":[{"name":"A","size":16,"pointerFields":[{"offset":14,"target":"A"}]}]}').ok,
    false,
  );
  assert.equal(
    parseWasmStructBoundsJson('{"params":[{"param":0,"struct":"A"}],"structs":[{"name":"A","size":16,"intFields":[{"offset":0,"width":2,"lo":100,"hi":50}]}]}').ok,
    false,
  );
});

test("verifyWasmModuleLeaf patch mode: positive verification and fail-closed checks", () => {
  const modBytes = buildHostModule({ patchedBody: PATCHED_STRUCT_BODY });

  // 1. Positive: patch mode with allowlisted foreign import, matching --calls, and struct bounds
  const okRes = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    patchMode: true,
    allowedImports: ["env.log"],
    callContext: {
      selfIndex: 1,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(okRes.ok, true, okRes.message);
  assert.equal(okRes.code, "verified");
  assert.equal(okRes.leaf.funcIndex, 1);
  assert.equal(okRes.assumptions?.patchMode, true);
  assert.deepEqual(okRes.assumptions?.allowedImports, ["env.log"]);
  assert.deepEqual(okRes.assumptions?.assumedCallees, [2]);
  assert.equal(okRes.assumptions?.hostMemoryUnboundedMax, true);
  assert.equal(okRes.assumptions?.structBounds?.structs.length, 3);

  // 2. Negative: without --patch-mode, foreign import is refused
  const noPatch = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(noPatch.ok, false);
  assert.equal(noPatch.code, "import-not-allowed");

  // 3. Negative: allowedImports without patchMode fails closed
  const impWithoutPatch = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    allowedImports: ["env.log"],
  });
  assert.equal(impWithoutPatch.ok, false);
  assert.equal(impWithoutPatch.code, "invalid-patch-mode");

  // 4. Negative: unlisted extra foreign import fails closed even in patch mode
  const extraImpMod = buildHostModule({
    patchedBody: PATCHED_STRUCT_BODY,
    extraImport: { mod: "env", name: "extra" },
  });
  const missingImp = verifyWasmModuleLeaf(extraImpMod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    patchMode: true,
    allowedImports: ["env.log"],
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(missingImp.ok, false);
  assert.equal(missingImp.code, "import-not-allowed");

  // 5. Negative: omitting --calls fails closed on direct call to host_fallback
  const noCalls = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    patchMode: true,
    allowedImports: ["env.log"],
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(noCalls.ok, false);
  assert.equal(noCalls.code, "call-target-unknown");

  // 6. Negative: --calls signature mismatch fails closed
  const badSig = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    patchMode: true,
    allowedImports: ["env.log"],
    callContext: {
      selfIndex: 1,
      callees: [{ index: 2, params: ["i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(badSig.ok, false);
  assert.equal(badSig.code, "wasm-type-mismatch");

  // 7. Negative: self-recursion in --calls fails closed
  const selfCycle = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    patchMode: true,
    allowedImports: ["env.log"],
    callContext: {
      selfIndex: 1,
      callees: [{ index: 1, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(selfCycle.ok, false);
  assert.equal(selfCycle.code, "call-cycle");

  // 8. Negative: memory.grow inside patched function still fails closed even with host unbounded memory
  const growBody = [
    0x00,
    0x41, 0x01, // i32.const 1
    0x40, 0x00, // memory.grow 0
    0x0b,
  ];
  const growMod = buildHostModule({ patchedBody: growBody });
  const growRes = verifyWasmModuleLeaf(growMod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "patched",
    patchMode: true,
    allowedImports: ["env.log"],
  });
  assert.equal(growRes.ok, false);
  assert.equal(growRes.code, "memory-grow-disallowed");
});

test("struct-bounds verification enforces exact bounds, read-only access, and declared pointerFields", () => {
  // 1. Positive in body mode
  const bodyOk = verifyWasmLeaf(PATCHED_STRUCT_BODY, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    callContext: {
      selfIndex: 1,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: VALID_STRUCT_BOUNDS,
  });
  assert.equal(bodyOk.ok, true, bodyOk.message);
  assert.equal(bodyOk.assumptions?.structBounds?.params.length, 1);

  // 2. Negative: Buf size 1 byte too small (4096 + 65535*4 + 8 + 1 = 266245; set size to 266244)
  const smallBuf: WasmStructBoundsSpec = {
    params: VALID_STRUCT_BOUNDS.params,
    structs: [
      VALID_STRUCT_BOUNDS.structs[0]!,
      VALID_STRUCT_BOUNDS.structs[1]!,
      { name: "Buf", size: 266244, access: "read_write", pointerFields: [], intFields: [] },
    ],
  };
  const oobRes = verifyWasmLeaf(PATCHED_STRUCT_BODY, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    callContext: {
      selfIndex: 1,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: smallBuf,
  });
  assert.equal(oobRes.ok, false);
  assert.equal(oobRes.code, "memory-out-of-bounds");

  // 3. Negative: writing through a read-only struct fails closed
  const roBuf: WasmStructBoundsSpec = {
    params: VALID_STRUCT_BOUNDS.params,
    structs: [
      VALID_STRUCT_BOUNDS.structs[0]!,
      VALID_STRUCT_BOUNDS.structs[1]!,
      { name: "Buf", size: 524288, access: "read", pointerFields: [], intFields: [] },
    ],
  };
  const roRes = verifyWasmLeaf(PATCHED_STRUCT_BODY, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    callContext: {
      selfIndex: 1,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: roBuf,
  });
  assert.equal(roRes.ok, false);
  assert.equal(roRes.code, "memory-region-violation");

  // 4. Negative: undeclared pointerField loses provenance and fails closed
  const noPtrField: WasmStructBoundsSpec = {
    params: VALID_STRUCT_BOUNDS.params,
    structs: [
      { name: "Root", size: 64, access: "read_write", pointerFields: [], intFields: [] },
      VALID_STRUCT_BOUNDS.structs[1]!,
      VALID_STRUCT_BOUNDS.structs[2]!,
    ],
  };
  const noPtrRes = verifyWasmLeaf(PATCHED_STRUCT_BODY, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    callContext: {
      selfIndex: 1,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
    },
    structBounds: noPtrField,
  });
  assert.equal(noPtrRes.ok, false);
  assert.equal(noPtrRes.code, "memory-out-of-bounds");
});

test("CLI verify-wasm-leaf (unscoped and --scope) handles --patch-mode, --allow-import, and --struct-bounds-file", () => {
  const dir = fresh();
  try {
    const wasmPath = join(dir, "host.wasm");
    const callsPath = join(dir, "calls.json");
    const boundsPath = join(dir, "bounds.json");
    const symPath = join(dir, "bounds-link.json");
    writeFileSync(wasmPath, Buffer.from(buildHostModule({ patchedBody: PATCHED_STRUCT_BODY })));
    writeFileSync(
      callsPath,
      JSON.stringify({
        self: 1,
        callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
      }),
    );
    writeFileSync(boundsPath, JSON.stringify(VALID_STRUCT_BOUNDS));
    symlinkSync(boundsPath, symPath);

    // 1. Positive unscoped CLI
    const okCli = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--func", "patched",
      "--target", "wasm32-browser",
      "--patch-mode",
      "--allow-import", "env.log",
      "--calls", callsPath,
      "--struct-bounds-file", boundsPath,
    ]);
    assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
    const okJson = JSON.parse(okCli.stdout) as { ok: boolean; code: string; assumptions?: { patchMode?: boolean } };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.code, "verified");
    assert.equal(okJson.assumptions?.patchMode, true);

    // 2. Positive scoped CLI
    const okScoped = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--func", "patched",
      "--target", "wasm32-browser",
      "--patch-mode",
      "--allow-import", "env.log",
      "--calls", callsPath,
      "--struct-bounds-file", boundsPath,
      "--scope", "patched",
    ]);
    assert.equal(okScoped.status, 0, okScoped.stdout + okScoped.stderr);

    // 3. Negative: symlink passed to --struct-bounds-file is refused (exit 2)
    const symCli = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--func", "patched",
      "--target", "wasm32-browser",
      "--patch-mode",
      "--allow-import", "env.log",
      "--calls", callsPath,
      "--struct-bounds-file", symPath,
    ]);
    assert.equal(symCli.status, 2);

    // 4. Negative: --patch-mode without --func is a usage error (exit 2)
    const noFunc = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--target", "wasm32-browser",
      "--patch-mode",
      "--allow-import", "env.log",
    ]);
    assert.equal(noFunc.status, 2);

    // 5. Negative: passing both --struct-bounds and --struct-bounds-file is a usage error (exit 2)
    const bothBounds = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--func", "patched",
      "--target", "wasm32-browser",
      "--patch-mode",
      "--allow-import", "env.log",
      "--calls", callsPath,
      "--struct-bounds", JSON.stringify(VALID_STRUCT_BOUNDS),
      "--struct-bounds-file", boundsPath,
    ]);
    assert.equal(bothBounds.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("patch-mode unbounded memory: memory.size cannot be assumed <= profile.maxPages", () => {
  // Module with min=1, max=null (unbounded). Function computes `addr = memory.size * 16`
  // and loads `i32.load(addr)`. Under wasm32-browser (maxPages=256), assuming
  // `memory.size <= 256` falsely proves `addr <= 4096 < 65536`, even though the host can
  // grow a no-max memory to 65536 pages (where 65536 * 16 = 1,048,576 > 65536).
  const body = [
    0x00, // 0 locals
    0x3f, 0x00, // memory.size 0
    0x41, 0x10, // i32.const 16
    0x6c, // i32.mul
    0x28, 0x02, 0x00, // i32.load align=2 offset=0
    0x0f, // return
    0x0b, // end
  ];
  const types = [1, 0x60, 0x00, 0x01, 0x7f];
  const funcs = [1, 0x00];
  const mem = [1, 0x00, 0x01]; // flags=0x00 => min=1, NO max
  const exps = [2, ...strBytes("memory"), 0x02, 0x00, ...strBytes("read_sz"), 0x00, 0x00];
  const code = [1, ...uleb(body.length), ...body];
  const mod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(3, funcs),
    ...sec(5, mem),
    ...sec(7, exps),
    ...sec(10, code),
  ];

  const res = verifyWasmModuleLeaf(mod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "read_sz",
    patchMode: true,
  });
  assert.equal(res.ok, false, "unbounded memory.size * 16 load must fail closed");
  assert.equal(res.code, "memory-out-of-bounds");
});

test("struct-bounds store invalidation: writing to a writable pointerField or intField invalidates reloads", () => {
  const bounds: WasmStructBoundsSpec = {
    params: [{ param: 0, struct: "Root" }],
    structs: [
      {
        name: "Root",
        size: 32,
        access: "read_write",
        pointerFields: [{ offset: 0, target: "Child" }],
        intFields: [{ offset: 4, width: 1, lo: 0, hi: 3 }],
      },
      {
        name: "Child",
        size: 16,
        access: "read_write",
        pointerFields: [],
        intFields: [],
      },
    ],
  };

  // 1. Overwrite Root.pointerField(0) with untrusted local 1, then reload and dereference it.
  const ptrClobberBody = [
    0x00,
    0x20, 0x00, // local.get 0 (Root*)
    0x20, 0x01, // local.get 1 (untrusted i32)
    0x36, 0x02, 0x00, // i32.store offset=0 (overwrites pointerField!)
    0x20, 0x00, // local.get 0
    0x28, 0x02, 0x00, // i32.load offset=0 (reloads clobbered pointerField)
    0x28, 0x02, 0x00, // i32.load offset=0 (dereferences untrusted pointer!)
    0x0f,
    0x0b,
  ];
  const rPtr = verifyWasmLeaf(ptrClobberBody, {
    profile: WASM32_BROWSER_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    memoryPages: 1,
    structBounds: bounds,
  });
  assert.equal(rPtr.ok, false, "reload of overwritten pointerField must not keep struct_ptr bounds");
  assert.equal(rPtr.code, "memory-out-of-bounds");

  // 2. Overwrite Root.intField(4, [0..3]) with untrusted local 1, reload, scale by 4, index Child (16 B).
  const intClobberBody = [
    0x00,
    0x20, 0x00, // Root*
    0x20, 0x01, // untrusted i32
    0x3a, 0x00, 0x04, // i32.store8 offset=4 (overwrites intField!)
    0x20, 0x00, // Root*
    0x28, 0x02, 0x00, // Child* (still valid at offset 0!)
    0x20, 0x00, // Root*
    0x2d, 0x00, 0x04, // i32.load8_u offset=4 (reloads clobbered intField -> [0..255])
    0x41, 0x04, // i32.const 4
    0x6c, // i32.mul -> [0..1020]
    0x6a, // i32.add -> Child* + [0..1020] (OOB!)
    0x28, 0x02, 0x00, // i32.load offset=0
    0x0f,
    0x0b,
  ];
  const rInt = verifyWasmLeaf(intClobberBody, {
    profile: WASM32_BROWSER_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    memoryPages: 1,
    structBounds: bounds,
  });
  assert.equal(rInt.ok, false, "reload of overwritten intField must not keep [0, 3] bounds");
  assert.equal(rInt.code, "memory-out-of-bounds");

  // 3. Partial overlapping byte write (store8 at offset 3 overlaps 4-byte pointerField at offset 0..3).
  const partialOverlapBody = [
    0x00,
    0x20, 0x00,
    0x20, 0x01,
    0x3a, 0x00, 0x03, // i32.store8 offset=3 (overlaps bytes 0..3!)
    0x20, 0x00,
    0x28, 0x02, 0x00, // reload pointerField(0)
    0x28, 0x02, 0x00, // dereference
    0x0f,
    0x0b,
  ];
  const rPartial = verifyWasmLeaf(partialOverlapBody, {
    profile: WASM32_BROWSER_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    memoryPages: 1,
    structBounds: bounds,
  });
  assert.equal(rPartial.ok, false, "partial overlapping store8 must invalidate pointerField");
  assert.equal(rPartial.code, "memory-out-of-bounds");

  // 4. Positive control: writing to a non-overlapping offset (offset 16) preserves pointerField(0) & intField(4).
  const unrelatedStoreBody = [
    0x00,
    0x20, 0x00,
    0x20, 0x01,
    0x36, 0x02, 0x10, // i32.store offset=16 (does not overlap offset 0..3 or offset 4)
    0x20, 0x00,
    0x28, 0x02, 0x00, // Child*
    0x20, 0x00,
    0x2d, 0x00, 0x04, // intField(4) in [0..3]
    0x41, 0x04,
    0x6c, // [0..12]
    0x6a, // Child* + [0..12] (within 16 B!)
    0x28, 0x02, 0x00, // i32.load
    0x0f,
    0x0b,
  ];
  const rOk = verifyWasmLeaf(unrelatedStoreBody, {
    profile: WASM32_BROWSER_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    memoryPages: 1,
    structBounds: bounds,
  });
  assert.equal(rOk.ok, true, `non-overlapping store should preserve unrelated fields: ${rOk.message}`);
});

test("security review follow-ups: explicit-max local mem, internal callers, patch call-graph, cross-view stores", () => {
  // 1. Unexported local memory with explicit max (min=1, max=4) in patch mode must NOT be pinned to min=1
  {
    const body = [
      0x00,
      0x3f, 0x00, // memory.size 0 -> [1..4]
      0x41, 0x40, // i32.const 64
      0x6c, // i32.mul -> [64..256]
      0x41, 0x00, // i32.const 0
      0x36, 0x02, 0x00, // i32.store offset=0 (exceeds subregion size 128 when memory grows > 1 page!)
      0x41, 0x00,
      0x0f,
      0x0b,
    ];
    const mod = [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [1, 0x60, 0x00, 0x01, 0x7f]),
      ...sec(3, [1, 0x00]),
      ...sec(5, [1, 0x01, 0x01, 0x04]), // UNEXPORTED local memory min=1, max=4
      ...sec(7, [1, ...strBytes("patch_fn"), 0x00, 0x00]),
      ...sec(10, [1, ...uleb(body.length), ...body]),
    ];
    const r = verifyWasmModuleLeaf(mod, {
      profile: WASM32_BROWSER_PROFILE,
      funcSelector: "patch_fn",
      patchMode: true,
      memorySubRegions: [{ name: "buf", base: 0, size: 128, access: "read_write" }],
    });
    assert.equal(r.ok, false, "unexported local memory with explicit max=4 must not be pinned to min=1");
  }

  // 2. Non-patch-mode struct-bounds on an export called internally by `start` must be refused
  {
    const bounds: WasmStructBoundsSpec = {
      params: [{ param: 0, struct: "Node" }],
      structs: [{ name: "Node", size: 16, access: "read", pointerFields: [], intFields: [] }],
    };
    const startBody = [0x00, 0x41, 0xff, 0xff, 0x3f, 0x10, 0x01, 0x1a, 0x0b]; // call 1 (bad ptr); drop
    const expBody = [0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0f, 0x0b]; // i32.load(param0)
    const mod = [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [2, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
      ...sec(3, [2, 0x00, 0x01]),
      ...sec(5, [1, 0x01, 0x01, 0x01]),
      ...sec(7, [2, ...strBytes("memory"), 0x02, 0x00, ...strBytes("entry"), 0x00, 0x01]),
      ...sec(8, [0x00]), // start = func 0
      ...sec(10, [2, ...uleb(startBody.length), ...startBody, ...uleb(expBody.length), ...expBody]),
    ];
    const r = verifyWasmModuleLeaf(mod, {
      profile: WASM32_BROWSER_PROFILE,
      funcSelector: "entry",
      structBounds: bounds,
    });
    assert.equal(r.ok, false, "struct-bounds must not be granted to a function with internal callers (start)");
    assert.equal(r.code, "invalid-struct-bounds");
  }

  // 3. Patch-mode call-graph cycle (mutual recursion via --calls) and depth overflow must fail closed
  {
    const targetBody = [0x00, 0x20, 0x00, 0x10, 0x01, 0x0f, 0x0b]; // call 1
    const helperBody = [0x00, 0x20, 0x00, 0x0f, 0x0b];
    const mod = [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [1, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
      ...sec(3, [2, 0x00, 0x00]),
      ...sec(5, [1, 0x01, 0x01, 0x01]),
      ...sec(7, [2, ...strBytes("memory"), 0x02, 0x00, ...strBytes("patched"), 0x00, 0x00]),
      ...sec(10, [2, ...uleb(targetBody.length), ...targetBody, ...uleb(helperBody.length), ...helperBody]),
    ];
    // 3a: mutual recursion 0 -> 1 -> 0
    const rCycle = verifyWasmModuleLeaf(mod, {
      profile: WASM32_BROWSER_PROFILE,
      funcSelector: "patched",
      patchMode: true,
      callContext: {
        selfIndex: 0,
        callees: [{ index: 1, params: ["i32"], results: ["i32"], calls: [0], pure: false }],
      },
    });
    assert.equal(rCycle.ok, false, "patch-mode mutual recursion via --calls must fail closed");
    assert.equal(rCycle.code, "call-cycle");

    // 3b: depth overflow exceeding profile.maxCallDepth
    const chainFuncs = WASM32_BROWSER_PROFILE.maxCallDepth + 2;
    const chainTypes = [1, 0x60, 0x01, 0x7f, 0x01, 0x7f];
    const chainFuncSec = [...uleb(chainFuncs), ...new Array<number>(chainFuncs).fill(0)];
    const chainBodies: number[] = [...uleb(chainFuncs), ...uleb(targetBody.length), ...targetBody];
    for (let i = 1; i < chainFuncs; i++) {
      chainBodies.push(...uleb(helperBody.length), ...helperBody);
    }
    const chainMod = [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, chainTypes),
      ...sec(3, chainFuncSec),
      ...sec(5, [1, 0x01, 0x01, 0x01]),
      ...sec(7, [2, ...strBytes("memory"), 0x02, 0x00, ...strBytes("patched"), 0x00, 0x00]),
      ...sec(10, chainBodies),
    ];
    const callees = [];
    for (let i = 1; i < chainFuncs; i++) {
      callees.push({
        index: i,
        params: ["i32"] as const,
        results: ["i32"] as const,
        calls: i + 1 < chainFuncs ? [i + 1] : [],
        pure: false,
      });
    }
    const rDepth = verifyWasmModuleLeaf(chainMod, {
      profile: WASM32_BROWSER_PROFILE,
      funcSelector: "patched",
      patchMode: true,
      callContext: { selfIndex: 0, callees },
    });
    assert.equal(rDepth.ok, false, "patch-mode call chain exceeding maxCallDepth must fail closed");
    assert.equal(rDepth.code, "call-depth-exceeded");
  }

  // 4. Cross-view overlapping store: writing via AliasView (param 1) must invalidate Parent (param 0) pointerField
  {
    const bounds: WasmStructBoundsSpec = {
      params: [
        { param: 0, struct: "Parent" },
        { param: 1, struct: "AliasView" },
      ],
      structs: [
        {
          name: "Parent",
          size: 32,
          access: "read_write",
          pointerFields: [{ offset: 0, target: "Child" }],
          intFields: [],
        },
        {
          name: "AliasView",
          size: 32,
          access: "read_write",
          pointerFields: [],
          intFields: [],
        },
        {
          name: "Child",
          size: 16,
          access: "read_write",
          pointerFields: [],
          intFields: [],
        },
      ],
    };
    const body = [
      0x00,
      0x20, 0x01, // AliasView* (could alias Parent*!)
      0x20, 0x02, // untrusted i32
      0x36, 0x02, 0x00, // i32.store offset=0 through AliasView*
      0x20, 0x00, // Parent*
      0x28, 0x02, 0x00, // reload Parent.pointerField(0)
      0x28, 0x02, 0x00, // dereference reloaded pointer
      0x0f,
      0x0b,
    ];
    const rAlias = verifyWasmLeaf(body, {
      profile: WASM32_BROWSER_PROFILE,
      signature: { params: ["i32", "i32", "i32"], results: ["i32"] },
      memoryPages: 1,
      structBounds: bounds,
    });
    assert.equal(rAlias.ok, false, "store through overlapping AliasView must invalidate Parent pointerField");
    assert.equal(rAlias.code, "memory-out-of-bounds");
  }
});

test("security review: struct store history cap + work budget and unknown localVersion (-1) aliasing", () => {
  // 1. History cap (DoS): > 64 non-overlapping stores drop conservatively to unknown (invalidated)
  {
    const bounds: WasmStructBoundsSpec = {
      params: [{ param: 0, struct: "Big" }],
      structs: [
        {
          name: "Big",
          size: 512,
          access: "read_write",
          pointerFields: [{ offset: 0, target: "Child" }],
          intFields: [],
        },
        {
          name: "Child",
          size: 16,
          access: "read_write",
          pointerFields: [],
          intFields: [],
        },
      ],
    };
    const body: number[] = [0x00];
    // 70 stores at non-overlapping offsets 16, 20, ..., 292 (all disjoint from offset 0)
    for (let i = 0; i < 70; i++) {
      const off = 16 + i * 4;
      body.push(0x20, 0x00, 0x41, 0x00, 0x36, 0x02, ...uleb(off));
    }
    // Reload pointerField(0) and dereference it -> must fail closed once history cap is exceeded
    body.push(0x20, 0x00, 0x28, 0x02, 0x00, 0x28, 0x02, 0x00, 0x0f, 0x0b);
    const rCap = verifyWasmLeaf(body, {
      profile: WASM32_BROWSER_PROFILE,
      signature: { params: ["i32"], results: ["i32"] },
      memoryPages: 1,
      structBounds: bounds,
    });
    assert.equal(rCap.ok, false, "exceeding struct store history cap must drop to unknown and invalidate reloads");
    assert.equal(rCap.code, "memory-out-of-bounds");
  }
});

test("security review: unknown localVersion (-1) from select across reassigned versions cannot match itself", () => {
  // 2. Unknown localVersion (-1) bypass via select across reassigned versions of local 0
  {
    const bounds: WasmStructBoundsSpec = {
      params: [{ param: 0, struct: "Node" }],
      structs: [
        {
          name: "Node",
          size: 32,
          access: "read_write",
          pointerFields: [{ offset: 0, target: "Node" }],
          intFields: [],
        },
      ],
    };
    // Stack sequence:
    //   local.get 0 (Node, localIdx=0, ver=0)
    //   local.get 0; i32.load offset=0; local.set 0  (local 0 now Node, localIdx=0, ver=1)
    //   local.get 0 (ver=1); local.get 1 (cond); select -> Node(localIdx=0, ver=-1)!
    //   Store untrusted local 2 at offset 16 through that joined base (ver=-1)
    //   Now form another joined base (ver=-1) and load pointerField(0) + dereference!
    const body = [
      0x00,
      0x20, 0x00, // push v0 (localIdx=0, ver=0)
      0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x00, // local 0 = load(local0, 0) -> ver=1
      0x20, 0x00, // push v1 (localIdx=0, ver=1)
      0x20, 0x01, // cond
      0x1b, // select -> joined Node(localIdx=0, ver=-1)
      0x20, 0x02, // untrusted i32
      0x36, 0x02, 0x10, // i32.store offset=16 through Node(localIdx=0, ver=-1)!
      // Build a second joined Node(localIdx=0, ver=-1) from select(local0_v1, local0_v1, cond)
      0x20, 0x00, // push v1 (localIdx=0, ver=1)
      0x20, 0x00, // push v1 (localIdx=0, ver=1)
      0x20, 0x01, // cond
      0x1b, // select -> joined Node(localIdx=0, ver=-1)!
      0x28, 0x02, 0x00, // reload pointerField(0) through ver=-1 base!
      0x28, 0x02, 0x00, // dereference reloaded pointer!
      0x0f,
      0x0b,
    ];
    const rVer = verifyWasmLeaf(body, {
      profile: WASM32_BROWSER_PROFILE,
      signature: { params: ["i32", "i32", "i32"], results: ["i32"] },
      memoryPages: 1,
      structBounds: bounds,
    });
    assert.equal(rVer.ok, false, "unknown localVersion (-1) must never match itself as same-base disjoint");
    assert.equal(rVer.code, "memory-out-of-bounds");
  }
});

test("security review: non-constant call_indirect to impure target invalidates struct-field bounds", () => {
  const bounds: WasmStructBoundsSpec = {
    params: [{ param: 0, struct: "Root" }],
    structs: [
      {
        name: "Root",
        size: 32,
        access: "read_write",
        pointerFields: [{ offset: 0, target: "Child" }],
        intFields: [{ offset: 4, width: 1, lo: 0, hi: 3 }],
      },
      { name: "Child", size: 16, access: "read_write", pointerFields: [], intFields: [] },
    ],
  };

  // Module:
  //  func 0 (pure): () -> () { nop; end }
  //  func 1 (writer): () -> () { i32.const 0; i32.const 99; i32.store offset=0; end }
  //  table 0: funcref [0, 1] (immutable local)
  //  func 2 ("entry"): (root: i32, idx: i32) -> i32 {
  //    local.get 1; call_indirect type=0 table=0;
  //    local.get 0; i32.load offset=0; i32.load offset=0; return; end
  //  }
  const makeIndirectMod = (tableFuncs: readonly number[]): number[] => [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, ...funcType([], []), ...funcType([0x7f, 0x7f], [0x7f])]),
    ...sec(3, [3, 0, 0, 1]),
    ...sec(4, [1, 0x70, 0x01, tableFuncs.length, tableFuncs.length]),
    ...sec(5, [1, 0x01, 1, 1]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 2]),
    ...sec(9, [1, 0x00, 0x41, 0x00, 0x0b, tableFuncs.length, ...tableFuncs]),
    ...sec(10, [
      3,
      ...bodyOf([0x00, 0x01, 0x0b]),
      ...bodyOf([0x00, 0x41, 0x00, 0x41, 0x63, 0x36, 0x02, 0x00, 0x0b]),
      ...bodyOf([
        0x00,
        0x20, 0x01, // non-constant table index
        0x11, 0x00, 0x00, // call_indirect type=0 table=0
        0x20, 0x00, // Root*
        0x28, 0x02, 0x00, // reload Root.pointerField(0)
        0x28, 0x02, 0x00, // dereference reloaded pointer
        0x0f,
        0x0b,
      ]),
    ]),
  ];

  // Negative: table contains writer func 1 -> must invalidate struct-field bounds
  const badRes = verifyWasmModuleLeaf(makeIndirectMod([0, 1]), {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    structBounds: bounds,
  });
  assert.equal(badRes.ok, false, "non-constant call_indirect to impure target must invalidate struct-field bounds");
  assert.equal(badRes.code, "memory-out-of-bounds");

  // Positive control: table contains only pure func 0 -> struct-field bounds remain valid
  const okRes = verifyWasmModuleLeaf(makeIndirectMod([0, 0]), {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    structBounds: bounds,
  });
  assert.equal(okRes.ok, true, `call_indirect to pure-only table targets should preserve struct bounds: ${okRes.message}`);
});

test("security review: transitive callee purity invalidates struct bounds through pure-looking wrappers", () => {
  const bounds: WasmStructBoundsSpec = {
    params: [{ param: 0, struct: "Root" }],
    structs: [
      {
        name: "Root",
        size: 32,
        access: "read_write",
        pointerFields: [{ offset: 0, target: "Child" }],
        intFields: [],
      },
      { name: "Child", size: 16, access: "read_write", pointerFields: [], intFields: [] },
    ],
  };

  // func 0 (writer): () -> () { i32.const 0; i32.const 7; i32.store; end }
  // func 1 (wrapper): () -> () { call 0; end }  <-- no direct stores, only calls writer!
  // func 2 (entry): (root: i32) -> i32 { call 1; local.get 0; i32.load 0; i32.load 0; return; end }
  const mod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, ...funcType([], []), ...funcType([0x7f], [0x7f])]),
    ...sec(3, [3, 0, 0, 1]),
    ...sec(5, [1, 0x01, 1, 1]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 2]),
    ...sec(10, [
      3,
      ...bodyOf([0x00, 0x41, 0x00, 0x41, 0x07, 0x36, 0x02, 0x00, 0x0b]),
      ...bodyOf([0x00, 0x10, 0x00, 0x0b]),
      ...bodyOf([
        0x00,
        0x10, 0x01, // call wrapper (transitively writes memory!)
        0x20, 0x00, // Root*
        0x28, 0x02, 0x00, // reload Root.pointerField(0)
        0x28, 0x02, 0x00, // dereference reloaded pointer
        0x0f,
        0x0b,
      ]),
    ]),
  ];

  const rWrap = verifyWasmModuleLeaf(mod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    structBounds: bounds,
  });
  assert.equal(rWrap.ok, false, "calling a wrapper that transitively writes memory must invalidate struct bounds");
  assert.equal(rWrap.code, "memory-out-of-bounds");

  // Also test pure-only profile refuses calling a wrapper around a memory writer
  const pureOnlyMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([], [])]),
    ...sec(3, [3, 0, 0, 0]),
    ...sec(5, [1, 0x01, 1, 1]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 2]),
    ...sec(10, [
      3,
      ...bodyOf([0x00, 0x41, 0x00, 0x41, 0x07, 0x36, 0x02, 0x00, 0x0b]),
      ...bodyOf([0x00, 0x10, 0x00, 0x0b]),
      ...bodyOf([0x00, 0x10, 0x01, 0x0b]),
    ]),
  ];
  const rPure = verifyWasmModuleLeaf(pureOnlyMod, {
    profile: WASM32_LEAF_PROFILE,
    funcSelector: "entry",
  });
  assert.equal(rPure.ok, false, "pure-only profile must refuse calling a wrapper around a memory writer");
  assert.equal(rPure.code, "side-effect-disallowed");
});

test("security review: struct bounds facts are dropped on memory.grow and growable subregion mismatch", () => {
  const bounds: WasmStructBoundsSpec = {
    params: [{ param: 0, struct: "Root" }],
    structs: [
      {
        name: "Root",
        size: 32,
        access: "read_write",
        pointerFields: [{ offset: 0, target: "Child" }],
        intFields: [{ offset: 4, width: 1, lo: 0, hi: 3 }],
      },
      { name: "Child", size: 16, access: "read_write", pointerFields: [], intFields: [] },
    ],
  };

  // 1. Direct memory.grow inside function must drop struct-field bounds and struct_ptr bounds.
  const growReloadMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x01, 1, 2]), // min=1, max=2
    ...sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([
        0x00,
        0x41, 0x01, // i32.const 1
        0x40, 0x00, // memory.grow 0
        0x1a, // drop
        0x20, 0x00, // Root*
        0x28, 0x02, 0x00, // reload Root.pointerField(0)
        0x28, 0x02, 0x00, // dereference
        0x0f,
        0x0b,
      ]),
    ]),
  ];
  const rGrowReload = verifyWasmModuleLeaf(growReloadMod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    allowBoundedMemoryGrow: true,
    structBounds: bounds,
  });
  assert.equal(rGrowReload.ok, false, "struct bounds must not survive memory.grow");
  assert.equal(rGrowReload.code, "memory-out-of-bounds");

  // 2. Direct dereference of pre-existing struct_ptr after memory.grow must also fail closed.
  const growDerefMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x01, 1, 2]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([
        0x00,
        0x41, 0x01,
        0x40, 0x00,
        0x1a,
        0x20, 0x00, // Root*
        0x28, 0x02, 0x00, // direct load through Root* after growth
        0x0f,
        0x0b,
      ]),
    ]),
  ];
  const rGrowDeref = verifyWasmModuleLeaf(growDerefMod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    allowBoundedMemoryGrow: true,
    structBounds: bounds,
  });
  assert.equal(rGrowDeref.ok, false, "struct_ptr bounds must be dropped on memory.grow");
  assert.equal(rGrowDeref.code, "memory-out-of-bounds");

  // 3. Growable memory (min=1, max=2, exported -> host can grow) with subregion covering only min=1 page
  //    must refuse unpinned struct_ptr access because grown pages lie outside declared subregions.
  const hostGrowSubRegionMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x01, 1, 2]), // min=1, max=2
    ...sec(7, [2, ...strBytes("mem"), 0x02, 0, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0f, 0x0b]),
    ]),
  ];
  const rSubGrow = verifyWasmModuleLeaf(hostGrowSubRegionMod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    memorySubRegions: [{ name: "all", base: 0, size: 65536, access: "read_write" }],
    structBounds: bounds,
  });
  assert.equal(rSubGrow.ok, false, "struct_ptr with subregions on host-growable memory must fail closed");
  assert.equal(rSubGrow.code, "memory-region-violation");

  // Positive control: fixed-size (min=1, max=1) memory with full subregion still accepts struct_ptr.
  const fixedSubRegionMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x01, 1, 1]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0f, 0x0b]),
    ]),
  ];
  const rSubFixed = verifyWasmModuleLeaf(fixedSubRegionMod, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    memorySubRegions: [{ name: "all", base: 0, size: 65536, access: "read_write" }],
    structBounds: bounds,
  });
  assert.equal(rSubFixed.ok, true, `fixed-size memory with full subregion should allow struct_ptr: ${rSubFixed.message}`);

  // 4. Regression: browser host imports and WASI imports MUST validate struct_ptr against the
  //    maximum grown memory size (not just initial minBytes) when memory can grow!
  const hostSpec: BrowserHostImportSpec = {
    module: "env",
    name: "read_struct",
    params: ["i32", "i32"],
    results: ["i32"],
    memoryEffect: "read_declared",
    globalEffect: "none",
    tableEffect: "none",
    reentry: "none",
    declaredSpans: [{ ptrParam: 0, lenParam: 1, access: "read" }],
  };
  // func 0 = imported env.read_struct(i32, i32) -> i32; func 1 = entry(Root* p) -> i32: call 0(p, 16)
  const makeHostStructMod = (maxPages: number): number[] => [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, ...funcType([0x7f, 0x7f], [0x7f]), ...funcType([0x7f], [0x7f])]),
    ...sec(2, [1, ...strBytes("env"), ...strBytes("read_struct"), 0x00, 0]),
    ...sec(3, [1, 1]),
    ...sec(5, [1, 0x01, 1, maxPages]),
    ...sec(7, [2, ...strBytes("mem"), 0x02, 0, ...strBytes("entry"), 0x00, 1]),
    ...sec(10, [
      1,
      ...bodyOf([0x00, 0x20, 0x00, 0x41, 16, 0x10, 0, 0x0f, 0x0b]),
    ]),
  ];
  const hostGrowRefused = verifyWasmModuleLeaf(makeHostStructMod(2), {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    hostImports: [hostSpec],
    memorySubRegions: [{ name: "page0", base: 0, size: 65536, access: "read_write" }],
    structBounds: bounds,
  });
  assert.equal(hostGrowRefused.ok, false, "browser host import with struct_ptr on growable memory must fail when subregion covers only initial pages");
  assert.equal(hostGrowRefused.code, "memory-region-violation");

  const hostFixedOk = verifyWasmModuleLeaf(makeHostStructMod(1), {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "entry",
    hostImports: [hostSpec],
    memorySubRegions: [{ name: "page0", base: 0, size: 65536, access: "read_write" }],
    structBounds: bounds,
  });
  assert.equal(hostFixedOk.ok, true, `browser host import on fixed-size memory with full subregion must pass: ${hostFixedOk.message}`);

  // Same check for WASI import `random_get(buf, len) -> i32` receiving a struct_ptr on growable memory.
  const makeWasiStructMod = (maxPages: number): number[] => [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, ...funcType([0x7f, 0x7f], [0x7f]), ...funcType([0x7f], [0x7f])]),
    ...sec(2, [1, ...strBytes("wasi_snapshot_preview1"), ...strBytes("random_get"), 0x00, 0]),
    ...sec(3, [1, 1]),
    ...sec(5, [1, 0x01, 1, maxPages]),
    ...sec(7, [2, ...strBytes("memory"), 0x02, 0, ...strBytes("entry"), 0x00, 1]),
    ...sec(10, [
      1,
      ...bodyOf([0x00, 0x20, 0x00, 0x41, 16, 0x10, 0, 0x0f, 0x0b]),
    ]),
  ];
  const wasiGrowRefused = verifyWasmModuleLeaf(makeWasiStructMod(2), {
    profile: WASM32_WASI_PROFILE,
    funcSelector: "entry",
    memorySubRegions: [{ name: "page0", base: 0, size: 65536, access: "read_write" }],
    structBounds: bounds,
  });
  assert.equal(wasiGrowRefused.ok, false, "WASI import with struct_ptr on growable memory must fail when subregion covers only initial pages");
  assert.equal(wasiGrowRefused.code, "memory-region-violation");

  const wasiFixedOk = verifyWasmModuleLeaf(makeWasiStructMod(1), {
    profile: WASM32_WASI_PROFILE,
    funcSelector: "entry",
    memorySubRegions: [{ name: "page0", base: 0, size: 65536, access: "read_write" }],
    structBounds: bounds,
  });
  assert.equal(wasiFixedOk.ok, true, `WASI import on fixed-size memory with full subregion must pass: ${wasiFixedOk.message}`);
});

test("security review: shared-memory struct fields never earn trusted pointerField or intField bounds", () => {
  const bounds: WasmStructBoundsSpec = {
    params: [{ param: 0, struct: "Root" }],
    structs: [
      {
        name: "Root",
        size: 32,
        access: "read_write",
        pointerFields: [{ offset: 0, target: "Child" }],
        intFields: [{ offset: 4, width: 1, lo: 0, hi: 3 }],
      },
      { name: "Child", size: 16, access: "read_write", pointerFields: [], intFields: [] },
    ],
  };

  // Shared memory module (limits flag 0x03 = shared + has_max, min=1, max=1)
  const sharedPtrFieldMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x03, 1, 1]), // shared linear memory!
    ...sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([
        0x00,
        0x20, 0x00, // Root*
        0x28, 0x02, 0x00, // load pointerField(0) from shared memory -> must NOT be trusted as Child*!
        0x28, 0x02, 0x00, // dereference
        0x0f,
        0x0b,
      ]),
    ]),
  ];
  const rSharedPtr = verifyWasmModuleLeaf(sharedPtrFieldMod, {
    profile: WASM32_THREADS_PROFILE,
    funcSelector: "entry",
    structBounds: bounds,
  });
  assert.equal(rSharedPtr.ok, false, "shared-memory pointerField load must never be trusted");
  assert.equal(rSharedPtr.code, "memory-out-of-bounds");

  // Shared memory intField load must also NOT be trusted as [0..3]
  const sharedIntFieldMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(3, [1, 0]),
    ...sec(5, [1, 0x03, 1, 1]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([
        0x00,
        0x20, 0x00, // Root*
        0x20, 0x00, // Root*
        0x2d, 0x00, 0x04, // i32.load8_u offset=4 (intField [0..3] on unshared; [0..255] on shared!)
        0x41, 0x04,
        0x6c, // * 4 -> [0..1020] on shared (exceeds Root size 32!)
        0x6a, // Root* + offset
        0x28, 0x02, 0x00, // i32.load
        0x0f,
        0x0b,
      ]),
    ]),
  ];
  const rSharedInt = verifyWasmModuleLeaf(sharedIntFieldMod, {
    profile: WASM32_THREADS_PROFILE,
    funcSelector: "entry",
    structBounds: bounds,
  });
  assert.equal(rSharedInt.ok, false, "shared-memory intField load must never be trusted");
  assert.equal(rSharedInt.code, "memory-out-of-bounds");

  // Imported shared linear memory must also refuse trusting struct fields
  const importedSharedMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, ...funcType([0x7f], [0x7f])]),
    ...sec(2, [1, ...strBytes("env"), ...strBytes("memory"), 0x02, 0x03, 1, 1]),
    ...sec(3, [1, 0]),
    ...sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x28, 0x02, 0x00, 0x0f, 0x0b]),
    ]),
  ];
  const rSharedImported = verifyWasmModuleLeaf(importedSharedMod, {
    profile: WASM32_THREADS_PROFILE,
    funcSelector: "entry",
    structBounds: bounds,
  });
  assert.equal(rSharedImported.ok, false, "imported shared-memory struct fields must never be trusted");
  assert.equal(rSharedImported.code, "memory-out-of-bounds");
});
