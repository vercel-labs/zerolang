import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { decodeWasmModule } from "../src/wasm/decode.ts";
import { verifyWasmThreadsOwnership, type WasmOwnershipSpec } from "../src/wasm/ownership.ts";
import { WASM32_LEAF_PROFILE, WASM32_THREADS_PROFILE } from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";

const ROOT = new URL("..", import.meta.url).pathname;

function lebU32(n: number): number[] {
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

function lebS32(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function section(id: number, payload: number[]): number[] {
  return [id, ...lebU32(payload.length), ...payload];
}

function vec(items: number[][]): number[] {
  const out: number[] = [...lebU32(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function encodeStr(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...lebU32(bytes.length), ...bytes];
}

function buildSharedWasm(opts: {
  types: { params: number[]; results: number[] }[];
  importFunc?: { mod: string; name: string; typeIdx: number };
  funcTypes: number[];
  bodies: number[][];
  exportName?: string;
}): number[] {
  const typeEntries = opts.types.map((t) => [
    0x60,
    ...lebU32(t.params.length),
    ...t.params,
    ...lebU32(t.results.length),
    ...t.results,
  ]);
  const imports: number[][] = [];
  if (opts.importFunc !== undefined) {
    imports.push([
      ...encodeStr(opts.importFunc.mod),
      ...encodeStr(opts.importFunc.name),
      0x00,
      ...lebU32(opts.importFunc.typeIdx),
    ]);
  }
  const importSec = imports.length > 0 ? section(2, vec(imports)) : [];
  const funcSec = section(3, [...lebU32(opts.funcTypes.length), ...opts.funcTypes.flatMap((t) => lebU32(t))]);
  // Shared memory: flags=3 (has_max | shared), min=1, max=1 (65536 bytes)
  const memSec = section(5, [0x01, 0x03, 0x01, 0x01]);
  const exportFuncIdx = opts.importFunc !== undefined ? 1 : 0;
  const expSec = section(7, vec([[...encodeStr(opts.exportName ?? "worker"), 0x00, ...lebU32(exportFuncIdx)]]));
  const codeBodies = opts.bodies.map((b) => {
    const inner = [0x00, ...b, 0x0b]; // 0 locals + body + end
    return [...lebU32(inner.length), ...inner];
  });
  const codeSec = section(10, vec(codeBodies));
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, vec(typeEntries)),
    ...importSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ];
}

const I32 = 0x7f;

const BASE_OWNERSHIP: WasmOwnershipSpec = {
  tidParam: 0,
  maxThreads: 4,
  regions: [
    { name: "config_ro", kind: "shared_ro", base: 0, size: 64 },
    { name: "counters", kind: "atomic_only", base: 64, size: 64 },
    { name: "scratch", kind: "thread_private", base: 1024, size: 1024, stride: 256 },
  ],
};

test("P4.4 positive controls: shared_ro reads, atomic_only atomics, bounded thread_private slices, and immutable tid forwarding", () => {
  // Worker(tid: i32) -> i32:
  //   val = i32.load[0] (from shared_ro [0, 64))
  //   i32.store[1024 + tid * 256 + 4] = val  (thread_private [0..256), bytes [4..8) inside stride 256)
  //   return i32.atomic.rmw.add[64](1)       (atomic_only [64, 128))
  const workerBody = [
    // Bounds guard for verify-leaf memory safety: if (tid >= 4) return 0;
    0x20, 0x00,                       // local.get 0 (tid)
    0x41, ...lebS32(4),               // i32.const 4
    0x4f,                             // i32.ge_u
    0x04, 0x40,                       // if (void)
      0x41, 0x00,                     //   i32.const 0
      0x0f,                           //   return
    0x0b,                             // end
    // store addr = 1024 + (tid * 256)
    0x20, 0x00,                       // local.get 0 (tid)
    0x41, ...lebS32(256),             // i32.const 256
    0x6c,                             // i32.mul
    0x41, ...lebS32(1024),            // i32.const 1024
    0x6a,                             // i32.add -> private_addr(base=1024, stride=256, [0,0])
    // value = i32.load(0) from shared_ro
    0x41, 0x00,                       // i32.const 0
    0x28, 0x02, 0x00,                 // i32.load align=2 offset=0
    // store into private slice at memarg offset=4 (bytes [4..8) <= 256)
    0x36, 0x02, 0x04,                 // i32.store align=2 offset=4
    // atomic RMW add on atomic_only at offset 64
    0x41, ...lebS32(64),              // i32.const 64
    0x41, 0x01,                       // i32.const 1
    0xfe, 0x1e, 0x02, 0x00,           // i32.atomic.rmw.add align=2 offset=0
  ];
  const modBytes = buildSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0],
    bodies: [workerBody],
  });

  const res = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_THREADS_PROFILE,
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(res.ok, true, res.message);
  assert.equal(res.race_freedom, "verified-static-conditional");
  assert.ok(Array.isArray(res.race_freedom_assumptions) && res.race_freedom_assumptions.length >= 3);

  // Positive 2: internal helper call forwarding immutable tid verbatim (`local.get 0; call 1`)
  const callerWithHelper = buildSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    bodies: [
      [0x20, 0x00, 0x10, 0x01], // worker(tid): call helper(tid)
      workerBody,                // helper(tid)
    ],
  });
  const res2 = verifyWasmModuleLeaf(callerWithHelper, {
    profile: WASM32_THREADS_PROFILE,
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(res2.ok, true, res2.message);
  assert.equal(res2.race_freedom, "verified-static-conditional");

  // Positive 3: CLI `zero verify-wasm-leaf --wasm <file> --target wasm32-core-threads --check-race-freedom --ownership <json>`
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-own-"));
  try {
    const wasmPath = join(dir, "worker.wasm");
    const ownPath = join(dir, "ownership.json");
    writeFileSync(wasmPath, Buffer.from(modBytes));
    writeFileSync(
      ownPath,
      JSON.stringify({
        tid_param: 0,
        max_threads: 4,
        regions: BASE_OWNERSHIP.regions,
      }),
      "utf8",
    );
    const cli = spawnSync(
      process.execPath,
      [
        join(ROOT, "src", "cli.ts"),
        "verify-wasm-leaf",
        "--wasm", wasmPath,
        "--target", "wasm32-core-threads",
        "--check-race-freedom",
        "--ownership", ownPath,
      ],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const out = JSON.parse(cli.stdout) as { ok: boolean; race_freedom: string; race_freedom_assumptions: string[] };
    assert.equal(out.ok, true);
    assert.equal(out.race_freedom, "verified-static-conditional");
    assert.ok(out.race_freedom_assumptions.length >= 3);

    // Negative CLI control: symlink to --ownership must be refused with exit 2
    const symOwn = join(dir, "link-own.json");
    symlinkSync(ownPath, symOwn);
    const symCli = spawnSync(
      process.execPath,
      [
        join(ROOT, "src", "cli.ts"),
        "verify-wasm-leaf",
        "--wasm", wasmPath,
        "--target", "wasm32-core-threads",
        "--check-race-freedom",
        "--ownership", symOwn,
      ],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(symCli.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P4.4 negative controls: fail closed on shared_ro writes/atomics, atomic_only plain access, out-of-slice writes, tid mutation, bad call forwarding, and imported callbacks", () => {
  const check = (body: number[], extra?: { importFunc?: { mod: string; name: string; typeIdx: number }; extraBody?: number[] }) => {
    const modBytes = buildSharedWasm({
      types: [{ params: [I32], results: [I32] }],
      importFunc: extra?.importFunc,
      funcTypes: extra?.extraBody !== undefined ? [0, 0] : [0],
      bodies: extra?.extraBody !== undefined ? [body, extra.extraBody] : [body],
    });
    const dec = decodeWasmModule(Uint8Array.from(modBytes), { threads: true });
    assert.equal(dec.ok, true);
    if (!dec.ok) throw new Error("decode failed");
    return verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
  };

  // 1. Plain write to shared_ro -> refused
  const rRoPlain = check([0x41, 0x00, 0x41, 0x07, 0x36, 0x02, 0x00, 0x41, 0x00]);
  assert.equal(rRoPlain.ok, false);
  if (!rRoPlain.ok) assert.match(rRoPlain.message, /shared_ro/);

  // 2. Atomic RMW write to shared_ro -> refused (zero writes INCLUDING atomics!)
  const rRoAtomic = check([0x41, 0x00, 0x41, 0x01, 0xfe, 0x1e, 0x02, 0x00]);
  assert.equal(rRoAtomic.ok, false);
  if (!rRoAtomic.ok) assert.match(rRoAtomic.message, /shared_ro/);

  // 3. Plain load from atomic_only -> refused
  const rAtomPlain = check([0x41, ...lebS32(64), 0x28, 0x02, 0x00]);
  assert.equal(rAtomPlain.ok, false);
  if (!rAtomPlain.ok) assert.match(rAtomPlain.message, /atomic_only/);

  // 4. Out-of-slice upper bound write on thread_private (`offset = 256` spills into `tid + 1`'s slice!) -> refused
  const rUpperSpill = check([
    0x20, 0x00,
    0x41, ...lebS32(256),
    0x6c,
    0x41, ...lebS32(1024),
    0x6a,
    0x41, 0x01,
    0x36, 0x02, ...lebU32(256), // offset=256 -> [256..260) violates stride=256!
    0x41, 0x00,
  ]);
  assert.equal(rUpperSpill.ok, false);
  if (!rUpperSpill.ok) assert.match(rUpperSpill.message, /thread_private slice bounds/);

  // 5. Constant address write inside thread_private (not keyed by tid!) -> refused
  const rConstPriv = check([0x41, ...lebS32(1024), 0x41, 0x05, 0x36, 0x02, 0x00, 0x41, 0x00]);
  assert.equal(rConstPriv.ok, false);
  if (!rConstPriv.ok) assert.match(rConstPriv.message, /independent of tid/);

  // 6. Mutating tid_param via local.set 0 -> refused
  const rMutTid = check([0x41, 0x00, 0x21, 0x00, 0x41, 0x00]);
  assert.equal(rMutTid.ok, false);
  if (!rMutTid.ok) assert.match(rMutTid.message, /mutates immutable worker tid_param/);

  // 7. Internal call NOT forwarding immutable tid (`i32.const 0; call 1`) -> refused
  const rBadCall = check([0x41, 0x00, 0x10, 0x01], { extraBody: [0x41, 0x00] });
  assert.equal(rBadCall.ok, false);
  if (!rBadCall.ok) assert.match(rBadCall.message, /does not forward immutable worker tid/);

  // 8. Imported host callback function -> refused
  const rImp = check([0x41, 0x00], { importFunc: { mod: "env", name: "cb", typeIdx: 0 } });
  assert.equal(rImp.ok, false);
  if (!rImp.ok) assert.match(rImp.message, /imported function/);

  // 9. Non-threads profile with checkRaceFreedom -> invalid-ownership-spec
  const modBytes = buildSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0],
    bodies: [[0x41, 0x00]],
  });
  const dec = decodeWasmModule(Uint8Array.from(modBytes), { threads: true });
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const rNonThr = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_LEAF_PROFILE);
    assert.equal(rNonThr.ok, false);
    if (!rNonThr.ok) assert.equal(rNonThr.code, "invalid-ownership-spec");
  }

  // 10. Stride mismatch (`tid * 4 + 1024` on stride-256 region overlaps adjacent threads) -> refused
  const rBadStride = check([
    0x20, 0x00,
    0x41, ...lebS32(4),
    0x6c,
    0x41, ...lebS32(1024),
    0x6a,
    0x41, 0x01,
    0x36, 0x02, 0x00,
    0x41, 0x00,
  ]);
  assert.equal(rBadStride.ok, false);
  if (!rBadStride.ok) assert.match(rBadStride.message, /matches no declared thread_private region/);

  // 11. Tail call (`return_call`) not forwarding immutable tid -> refused
  const tailModBytes = buildSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    bodies: [
      [0x41, 0x00, 0x12, 0x01],
      [0x41, 0x00],
    ],
  });
  const tailDec = decodeWasmModule(Uint8Array.from(tailModBytes), { threads: true, features: { tailCall: true, relaxedSimd: false } });
  assert.equal(tailDec.ok, true);
  if (tailDec.ok) {
    const rBadTail = verifyWasmThreadsOwnership(tailDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rBadTail.ok, false);
    if (!rBadTail.ok) assert.match(rBadTail.message, /does not forward immutable worker tid/);
  }
});
