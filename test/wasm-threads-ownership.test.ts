import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { decodeWasmModule } from "../src/wasm/decode.ts";
import {
  DEFAULT_OWNERSHIP_WORK_BUDGET,
  parseWasmOwnershipJson,
  verifyWasmThreadsOwnership,
  type WasmOwnershipSpec,
} from "../src/wasm/ownership.ts";
import { WASM32_LEAF_PROFILE, WASM32_THREADS_PROFILE, WASM64_THREADS_PROFILE } from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";
import { runCli } from "./harness.ts";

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
  assert.ok(Array.isArray(res.race_freedom_assumptions) && res.race_freedom_assumptions.length >= 4);
  assert.ok(
    res.race_freedom_assumptions.some((a) => a.includes("atomic_only") && a.includes("atomic operations only")),
    "conditional assumptions must require host accesses to atomic_only regions to be atomic",
  );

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

  // 7. Internal call to a thread_private-accessing helper NOT forwarding immutable tid (`i32.const 0; call 1`) -> refused
  const privHelperBody = [
    0x20, 0x00,
    0x41, ...lebS32(256),
    0x6c,
    0x41, ...lebS32(1024),
    0x6a,
    0x28, 0x02, 0x00,
  ];
  const rBadCall = check([0x41, 0x00, 0x10, 0x01], { extraBody: privHelperBody });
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

  // 11. Tail call (`return_call`) to a thread_private-accessing helper not forwarding immutable tid -> refused
  const tailModBytes = buildSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    bodies: [
      [0x41, 0x00, 0x12, 0x01],
      privHelperBody,
    ],
  });
  const tailDec = decodeWasmModule(Uint8Array.from(tailModBytes), { threads: true, features: { tailCall: true, relaxedSimd: false, wideArithmetic: false } });
  assert.equal(tailDec.ok, true);
  if (tailDec.ok) {
    const rBadTail = verifyWasmThreadsOwnership(tailDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rBadTail.ok, false);
    if (!rBadTail.ok) assert.match(rBadTail.message, /does not forward immutable worker tid/);
  }
});

test("P4.4 security & review regressions: typed loop param widening, reachable-only/linear/budgeted ownership, and --hex/--file refusal", () => {
  // 1. Security Finding (1): typed loop `(loop (param i32) ...)` must widen loop-carried stack params to TOP
  //    so iteration 1 cannot push `tid` and iteration 2 forge `0` across the back-edge!
  //    type 0: (i32) -> (i32)
  //    type 1: (i32) -> ()   (typed loop blocktype!)
  //    func 0 (worker): local.get 0; loop (type 1) [call 1; drop; i32.const 0; br 0] end; i32.const 0
  //    func 1 (helper): writes to 1024 + param0 * 256
  const forgedLoopMod = buildSharedWasm({
    types: [
      { params: [I32], results: [I32] },
      { params: [I32], results: [] },
    ],
    funcTypes: [0, 0],
    bodies: [
      [
        0x20, 0x00,       // local.get 0 (real tid on iter 1)
        0x03, 0x01,       // loop (type 1: param i32 -> [])
          0x10, 0x01,     //   call 1 (receives loop-carried param, which becomes 0 on iter 2!)
          0x1a,           //   drop
          0x41, 0x00,     //   i32.const 0 (forged tid for iter 2)
          0x0c, 0x00,     //   br 0
        0x0b,             // end
        0x41, 0x00,       // i32.const 0
      ],
      [
        0x20, 0x00,
        0x41, ...lebS32(256),
        0x6c,
        0x41, ...lebS32(1024),
        0x6a,
        0x41, 0x07,
        0x36, 0x02, 0x00,
        0x41, 0x00,
      ],
    ],
  });
  const forgedDec = decodeWasmModule(Uint8Array.from(forgedLoopMod), { threads: true });
  assert.equal(forgedDec.ok, true);
  if (forgedDec.ok) {
    const rForged = verifyWasmThreadsOwnership(forgedDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rForged.ok, false, "typed loop smuggling tid=0 on back-edge must be refused");
    if (!rForged.ok) assert.match(rForged.message, /does not forward immutable worker tid/);
  }

  // 2. Security Finding (2a): unselected/uncalled dead function with illegal write is NOT analyzed when --func selects worker
  const uncalledBadMod = buildSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    bodies: [
      [0x41, 0x00], // func 0 ("worker"): clean
      [0x41, 0x00, 0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00], // func 1 (uncalled): illegal plain write to shared_ro
    ],
  });
  const uncalledRes = verifyWasmModuleLeaf(uncalledBadMod, {
    profile: WASM32_THREADS_PROFILE,
    funcSelector: "worker",
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(uncalledRes.ok, true, uncalledRes.message);

  // 3. Security Finding (2b): linear-time loop widening + fail-closed instruction budget
  //    Build a reachable body with 300 sequential loops + 64 mutated locals: must stay linear (< 500 ms)
  const manyLoopBody: number[] = [];
  for (let i = 0; i < 300; i++) {
    manyLoopBody.push(0x03, 0x40, 0x41, 0x01, 0x21, ...lebU32(1 + (i % 64)), 0x0b);
  }
  manyLoopBody.push(0x41, 0x00);
  // Build raw module with 64 extra i32 locals on func 0
  const typeSec = section(1, [1, 0x60, 1, I32, 1, I32]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 0x03, ...lebU32(1), ...lebU32(1)]);
  const expSec = section(7, [1, 6, 0x77, 0x6f, 0x72, 0x6b, 0x65, 0x72, 0x00, 0]);
  const bodyPayload = [1, ...lebU32(64), I32, ...manyLoopBody, 0x0b];
  const codeSec = section(10, [1, ...lebU32(bodyPayload.length), ...bodyPayload]);
  const linearMod = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec];
  const linearDec = decodeWasmModule(Uint8Array.from(linearMod), { threads: true });
  assert.equal(linearDec.ok, true);
  if (linearDec.ok) {
    const t0 = Date.now();
    const linRes = verifyWasmThreadsOwnership(linearDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    const dt = Date.now() - t0;
    assert.equal(linRes.ok, true, linRes.ok ? "" : linRes.message);
    assert.ok(dt < 500, `linear loop widening should stay fast, took ${String(dt)} ms`);

    // Tight budget must fail closed with ownership-budget-exceeded
    const budgetRes = verifyWasmThreadsOwnership(linearDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      maxTotalInstructions: 10,
    });
    assert.equal(budgetRes.ok, false);
    if (!budgetRes.ok) assert.equal(budgetRes.code, "ownership-budget-exceeded");
  }

  // 4. Review Comment 1: CLI --check-race-freedom / --ownership with --hex or non-threads profile must fail closed (exit 2)
  const dir = mkdtempSync(join(tmpdir(), "zerolang-own-cli-"));
  try {
    const ownPath = join(dir, "own.json");
    writeFileSync(ownPath, JSON.stringify({
      schema: "zero-wasm-ownership-v1",
      max_threads: 4,
      tid_param: 0,
      regions: [{ name: "ro", kind: "shared_ro", base: 0, size: 64 }],
    }));
    const nonThreadsHex = spawnSync(
      process.execPath,
      [join(ROOT, "src", "cli.ts"), "verify-wasm-leaf", "--hex", "41 00 0b", "--check-race-freedom", "--ownership", ownPath],
      { encoding: "utf8" },
    );
    assert.equal(nonThreadsHex.status, 2, "non-threads --hex with --check-race-freedom must exit 2");
    assert.match(nonThreadsHex.stderr + nonThreadsHex.stdout, /threads target\/profile/);

    const threadsHex = spawnSync(
      process.execPath,
      [join(ROOT, "src", "cli.ts"), "verify-wasm-leaf", "--target", WASM32_THREADS_PROFILE.target, "--hex", "41 00 0b", "--check-race-freedom", "--ownership", ownPath],
      { encoding: "utf8" },
    );
    assert.equal(threadsHex.status, 2, "threads --hex without --wasm must exit 2");
    assert.match(threadsHex.stderr + threadsHex.stdout, /require --wasm/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // 5. Security Finding (exported funcref table): a racy non-exported worker reachable ONLY through an exported funcref
  //    table (active element segment) must be checked and refused by default (never silently skipped!).
  //    func 0 ("worker", exported): clean (`i32.const 0`)
  //    func 1 (table-only, NOT exported): plain write to shared_ro (`i32.const 0; i32.const 1; i32.store; i32.const 0`)
  const tblTypeSec = section(1, [1, 0x60, 1, I32, 1, I32]);
  const tblFuncSec = section(3, [2, 0, 0]);
  // table 0: funcref (0x70), limits min=1 max=1 (0x01, 1, 1)
  const tblSec = section(4, [1, 0x70, 0x01, 1, 1]);
  const tblMemSec = section(5, [1, 0x03, ...lebU32(1), ...lebU32(1)]);
  // export "worker" -> func 0, export "tbl" -> table 0 (kind=0x01)
  const tblExpSec = section(7, [
    2,
    6, 0x77, 0x6f, 0x72, 0x6b, 0x65, 0x72, 0x00, 0,
    3, 0x74, 0x62, 0x6c, 0x01, 0,
  ]);
  // element segment: flags=0 (active table 0), offset=i32.const 0 end, 1 func index = [1]
  const tblElemSec = section(9, [1, 0x00, 0x41, 0x00, 0x0b, 1, 1]);
  const cleanBody = [0, 0x41, 0x00, 0x0b];
  const racyBody = [0, 0x41, 0x00, 0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00, 0x0b];
  const tblCodeSec = section(10, [2, ...lebU32(cleanBody.length), ...cleanBody, ...lebU32(racyBody.length), ...racyBody]);
  const tblMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...tblTypeSec, ...tblFuncSec, ...tblSec, ...tblMemSec, ...tblExpSec, ...tblElemSec, ...tblCodeSec,
  ];
  const tblDec = decodeWasmModule(Uint8Array.from(tblMod), { threads: true });
  assert.equal(tblDec.ok, true, tblDec.ok ? "" : tblDec.message);
  if (tblDec.ok) {
    const rTbl = verifyWasmThreadsOwnership(tblDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rTbl.ok, false, "racy worker reachable through exported funcref table must be refused");
    if (!rTbl.ok) {
      assert.equal(rTbl.code, "ownership-violation");
      assert.equal(rTbl.funcIndex, 1);
    }
  }
});

test("unscoped verify-wasm-leaf CLI honors --check-race-freedom and --ownership (refuses racy modules and missing/non-wasm usage)", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-unscoped-race-"));
  try {
    const ownPath = join(dir, "ownership.json");
    writeFileSync(
      ownPath,
      JSON.stringify(
        {
          schema: "zero-wasm-ownership-v1",
          max_threads: 4,
          tid_param: 0,
          regions: [
            { name: "ro", kind: "shared_ro", base: 0, size: 64 },
            { name: "atom", kind: "atomic_only", base: 64, size: 64 },
            { name: "priv", kind: "thread_private", base: 1024, size: 1024, stride: 256, max_threads: 4 },
          ],
        },
        null,
        2,
      ),
      "utf8",
    );

    // Racy worker writing directly to shared_ro ([0..64))
    const racyWasm = join(dir, "racy.wasm");
    writeFileSync(
      racyWasm,
      Uint8Array.from(
        buildSharedWasm({
          types: [{ params: [0x7f], results: [0x7f] }],
          funcTypes: [0],
          bodies: [[0x41, 0x00, 0x41, 0x07, 0x36, 0x02, 0x00, 0x41, 0x00]],
        }),
      ),
    );

    const racyRes = runCli([
      "verify-wasm-leaf",
      "--wasm",
      racyWasm,
      "--target",
      WASM32_THREADS_PROFILE.target,
      "--check-race-freedom",
      "--ownership",
      ownPath,
    ]);
    assert.equal(racyRes.status, 1, racyRes.stdout + racyRes.stderr);
    const racyJson = JSON.parse(racyRes.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(racyJson.ok, false);
    assert.equal(racyJson.code, "ownership-violation");

    // Missing --ownership with --check-race-freedom must exit 2 (usage error)
    const missingOwn = runCli([
      "verify-wasm-leaf",
      "--wasm",
      racyWasm,
      "--target",
      WASM32_THREADS_PROFILE.target,
      "--check-race-freedom",
    ]);
    assert.equal(missingOwn.status, 2, missingOwn.stdout + missingOwn.stderr);

    // Passing --check-race-freedom on bare --hex (non-module) must exit 2 (usage error)
    const hexRace = runCli([
      "verify-wasm-leaf",
      "--hex",
      "00 20 01 0f",
      "--target",
      WASM32_THREADS_PROFILE.target,
      "--check-race-freedom",
      "--ownership",
      ownPath,
    ]);
    assert.equal(hexRace.status, 2, hexRace.stdout + hexRace.stderr);

    // Clean race-free module passes with race_freedom === "proved"
    const cleanWasm = join(dir, "clean.wasm");
    writeFileSync(
      cleanWasm,
      Uint8Array.from(
        buildSharedWasm({
          types: [{ params: [0x7f], results: [0x7f] }],
          funcTypes: [0],
          bodies: [[0x41, 0x00]],
        }),
      ),
    );
    const cleanRes = runCli([
      "verify-wasm-leaf",
      "--wasm",
      cleanWasm,
      "--target",
      WASM32_THREADS_PROFILE.target,
      "--check-race-freedom",
      "--ownership",
      ownPath,
    ]);
    assert.equal(cleanRes.status, 0, cleanRes.stdout + cleanRes.stderr);
    const cleanJson = JSON.parse(cleanRes.stdout) as { ok: boolean; race_freedom?: string };
    assert.equal(cleanJson.ok, true);
    assert.equal(cleanJson.race_freedom, "verified-static-conditional");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("dynamic base_param ownership regions: positive controls and fail-closed negative controls", () => {
  const parsedOk = parseWasmOwnershipJson(
    JSON.stringify({
      schema: "zerolang-wasm-ownership-v1",
      tid_param: 1,
      max_threads: 4,
      regions: [
        { name: "hdr_ro", kind: "shared_ro", base_param: 0, base: 0, size: 16 },
        { name: "hdr_atomics", kind: "atomic_only", base_param: 0, base: 16, size: 16 },
      ],
    }),
  );
  assert.equal(parsedOk.ok, true);
  if (!parsedOk.ok) return;

  // Reject base_param === tid_param
  const badSameTid = parseWasmOwnershipJson(
    JSON.stringify({
      tid_param: 0,
      max_threads: 4,
      regions: [{ name: "a", kind: "atomic_only", base_param: 0, size: 16 }],
    }),
  );
  assert.equal(badSameTid.ok, false);

  // Positive: worker(hdr: i32, tid: i32) reads shared_ro at hdr+0, atomic RMW at hdr+16, and forwards hdr+tid verbatim to helper
  const goodMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0, 0],
        bodies: [
          // func 0 (worker): read hdr+0, call helper(hdr, tid), return sum
          [
            0x20, 0x00, 0x28, 0x02, 0x00, // i32.load [hdr + 0]
            0x20, 0x00, 0x20, 0x01, 0x10, 0x01, // call helper(hdr, tid)
            0x6a, // i32.add
          ],
          // func 1 (helper): i32.atomic.rmw.add [hdr + 16], 1
          [
            0x20, 0x00, 0x41, 16, 0x6a, // hdr + 16
            0x41, 1,
            0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add align=4 offset=0
          ],
        ],
      }),
    ),
    { threads: true },
  );
  assert.equal(goodMod.ok, true);
  if (!goodMod.ok) return;
  const goodRes = verifyWasmThreadsOwnership(goodMod.module, parsedOk.spec, WASM32_THREADS_PROFILE);
  assert.equal(goodRes.ok, true, goodRes.ok ? "" : goodRes.message);
  if (goodRes.ok) {
    assert.ok(
      goodRes.assumptions.some((a) => a.includes("base_param 0") && a.includes("hdr_atomics")),
      "dynamic base_param regions must record explicit host assumptions",
    );
  }

  // Negative 1: mutating base_param with local.set fails closed
  const mutMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0],
        bodies: [[0x41, 0x00, 0x21, 0x00, 0x41, 0x00]],
      }),
    ),
    { threads: true },
  );
  assert.equal(mutMod.ok, true);
  if (mutMod.ok) {
    const r = verifyWasmThreadsOwnership(mutMod.module, parsedOk.spec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 2: non-atomic load on dynamic atomic_only region fails closed
  const nonAtomicMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0],
        bodies: [[0x20, 0x00, 0x28, 0x02, 16]], // i32.load offset=16
      }),
    ),
    { threads: true },
  );
  assert.equal(nonAtomicMod.ok, true);
  if (nonAtomicMod.ok) {
    const r = verifyWasmThreadsOwnership(nonAtomicMod.module, parsedOk.spec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 3: write to dynamic shared_ro region fails closed
  const writeRoMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0],
        bodies: [[0x20, 0x00, 0x41, 1, 0x36, 0x02, 0x00, 0x41, 0x00]],
      }),
    ),
    { threads: true },
  );
  assert.equal(writeRoMod.ok, true);
  if (writeRoMod.ok) {
    const r = verifyWasmThreadsOwnership(writeRoMod.module, parsedOk.spec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 4: out-of-bounds offset past dynamic region size fails closed
  const oobMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0],
        bodies: [[0x20, 0x00, 0xfe, 0x10, 0x02, 32]], // i32.atomic.load [hdr + 32] (past [16, 32))
      }),
    ),
    { threads: true },
  );
  assert.equal(oobMod.ok, true);
  if (oobMod.ok) {
    const r = verifyWasmThreadsOwnership(oobMod.module, parsedOk.spec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 5: call passing hdr+4 instead of verbatim hdr to a dynamic-base helper fails closed
  const badCallMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0, 0],
        bodies: [
          [0x20, 0x00, 0x41, 4, 0x6a, 0x20, 0x01, 0x10, 0x01],
          [0x20, 0x00, 0x28, 0x02, 0x00],
        ],
      }),
    ),
    { threads: true },
  );
  assert.equal(badCallMod.ok, true);
  if (badCallMod.ok) {
    const r = verifyWasmThreadsOwnership(badCallMod.module, parsedOk.spec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 6: overlapping regions sharing the same base_param fail closed
  const overlapSpec: WasmOwnershipSpec = {
    tidParam: 1,
    maxThreads: 4,
    regions: [
      { name: "a", kind: "shared_ro", baseParam: 0, base: 0, size: 16 },
      { name: "b", kind: "atomic_only", baseParam: 0, base: 8, size: 16 },
    ],
  };
  const rOverlap = verifyWasmThreadsOwnership(goodMod.module, overlapSpec, WASM32_THREADS_PROFILE);
  assert.equal(rOverlap.ok, false);
  if (!rOverlap.ok) assert.equal(rOverlap.code, "invalid-ownership-spec");

  // Finding 2 regression: dynamic thread_private region MUST emit explicit shared-base-across-all-workers premise
  const dynPrivParsed = parseWasmOwnershipJson(
    JSON.stringify({
      schema: "zerolang-wasm-ownership-v1",
      tid_param: 1,
      max_threads: 4,
      regions: [{ name: "dyn_priv", kind: "thread_private", base_param: 0, base: 0, size: 64, stride: 16 }],
    }),
  );
  assert.equal(dynPrivParsed.ok, true);
  if (!dynPrivParsed.ok) return;
  // Worker(base: i32, tid: i32) -> i32: *(u32*)(base + tid * 16) = 7; return *(u32*)(base + tid * 16)
  const dynPrivGoodMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0],
        bodies: [
          [
            0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a, // base + tid * 16
            0x41, 7,
            0x36, 0x02, 0x00, // i32.store
            0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a,
            0x28, 0x02, 0x00, // i32.load
          ],
        ],
      }),
    ),
    { threads: true },
  );
  assert.equal(dynPrivGoodMod.ok, true);
  if (dynPrivGoodMod.ok) {
    const rPriv = verifyWasmThreadsOwnership(dynPrivGoodMod.module, dynPrivParsed.spec, WASM32_THREADS_PROFILE);
    assert.equal(rPriv.ok, true, rPriv.ok ? "" : rPriv.message);
    if (rPriv.ok) {
      assert.ok(
        rPriv.assumptions.some((a) => a.includes("identical shared base_param 0") && a.includes("all concurrent workers")),
        "dynamic base_param certificate MUST require all concurrent workers to share the identical base_param value",
      );
      assert.ok(
        rPriv.assumptions.some((a) => a.includes("dyn_priv") && a.includes("disjoint per-thread slices of stride 16")),
        "dynamic thread_private certificate MUST state per-thread slice disjointness under the shared base",
      );
    }
  }
  // Negative: out-of-stride write (offset 16 in stride 16) fails closed
  const dynPrivOobMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0],
        bodies: [
          [
            0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a,
            0x41, 7,
            0x36, 0x02, 16, // offset=16 escapes stride 16!
            0x41, 0,
          ],
        ],
      }),
    ),
    { threads: true },
  );
  assert.equal(dynPrivOobMod.ok, true);
  if (dynPrivOobMod.ok) {
    const rOob = verifyWasmThreadsOwnership(dynPrivOobMod.module, dynPrivParsed.spec, WASM32_THREADS_PROFILE);
    assert.equal(rOob.ok, false);
    if (!rOob.ok) assert.equal(rOob.code, "ownership-violation");
  }
});

test("ownership verifier uses deterministic work counter instead of wall-clock timer", () => {
  // Build a valid worker module with locals, private store, shared_ro load, and atomic RMW.
  const workerBody = [
    0x20, 0x00,                       // local.get 0 (tid)
    0x41, ...lebS32(256),             // i32.const 256
    0x6c,                             // i32.mul
    0x41, ...lebS32(1024),            // i32.const 1024
    0x6a,                             // i32.add -> private_addr
    0x21, 0x01,                       // local.set 1
    0x20, 0x01,                       // local.get 1
    0x41, 0x00,                       // i32.const 0
    0x28, 0x02, 0x00,                 // i32.load from shared_ro
    0x36, 0x02, 0x04,                 // i32.store into thread_private
    0x41, ...lebS32(64),              // i32.const 64
    0x41, 0x01,                       // i32.const 1
    0xfe, 0x1e, 0x02, 0x00,           // i32.atomic.rmw.add on atomic_only
  ];
  const typeSec = section(1, [1, 0x60, 1, I32, 1, I32]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 0x03, ...lebU32(1), ...lebU32(1)]);
  const expSec = section(7, [1, ...encodeStr("worker"), 0x00, 0]);
  const bodyPayload = [1, ...lebU32(1), I32, ...workerBody, 0x0b];
  const codeSec = section(10, [1, ...lebU32(bodyPayload.length), ...bodyPayload]);
  const modBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec,
  ];
  const dec = decodeWasmModule(Uint8Array.from(modBytes), { threads: true });
  assert.equal(dec.ok, true);
  if (!dec.ok) throw new Error("decode failed");

  // 1. Positive: exact deterministic work accounting, immune to wall-clock jumps.
  const b1 = { remaining: DEFAULT_OWNERSHIP_WORK_BUDGET };
  const r1 = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
    workBudget: b1,
  });
  assert.equal(r1.ok, true, r1.ok ? "" : r1.message);
  const usedUnits = DEFAULT_OWNERSHIP_WORK_BUDGET - b1.remaining;
  assert.ok(usedUnits > 0, "work budget must charge positive units");

  const origDateNow = Date.now;
  let fakeNow = origDateNow();
  Date.now = () => {
    fakeNow += 60_000;
    return fakeNow;
  };
  try {
    const b2 = { remaining: DEFAULT_OWNERSHIP_WORK_BUDGET };
    const r2 = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      workBudget: b2,
    });
    assert.equal(r2.ok, true, r2.ok ? "" : r2.message);
    assert.equal(b2.remaining, b1.remaining, "work-unit consumption must be bit-for-bit deterministic");
  } finally {
    Date.now = origDateNow;
  }

  // Exact boundary: `usedUnits` passes, `usedUnits - 1` fails closed deterministically.
  const exactPass = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
    maxWorkUnits: usedUnits,
  });
  assert.equal(exactPass.ok, true, exactPass.ok ? "" : exactPass.message);
  const exactFail = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
    maxWorkUnits: usedUnits - 1,
  });
  assert.equal(exactFail.ok, false);
  if (!exactFail.ok) {
    assert.equal(exactFail.code, "ownership-budget-exceeded");
    assert.match(exactFail.message, /work budget/);
    assert.equal(exactFail.funcIndex, 0);
    assert.notEqual(exactFail.offset, null);
  }

  // 2. Negative: invalid, non-positive, or pre-exhausted budgets fail closed (never widen to default).
  for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    const rBad = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      maxWorkUnits: bad,
    });
    assert.equal(rBad.ok, false);
    if (!rBad.ok) assert.equal(rBad.code, "ownership-budget-exceeded");
  }
  for (const badRem of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
    const rBadShared = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      workBudget: { remaining: badRem },
    });
    assert.equal(rBadShared.ok, false);
    if (!rBadShared.ok) assert.equal(rBadShared.code, "ownership-budget-exceeded");
  }

  // 3. Negative: locals * control-flow blocks work blowup (well under MAX_OWNERSHIP_TOTAL_INSNS)
  //    is caught deterministically by the work counter rather than a wall-clock deadline.
  const blockInsns: number[] = [];
  for (let i = 0; i < 200; i++) {
    blockInsns.push(0x02, 0x40, 0x0b); // block (void) ... end
  }
  blockInsns.push(0x41, 0x00);
  const bigLocalsBody = [1, ...lebU32(128), I32, ...blockInsns, 0x0b];
  const bigLocalsMod = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...memSec, ...expSec,
    ...section(10, [1, ...lebU32(bigLocalsBody.length), ...bigLocalsBody]),
  ];
  const bigLocalsDec = decodeWasmModule(Uint8Array.from(bigLocalsMod), { threads: true });
  assert.equal(bigLocalsDec.ok, true);
  if (bigLocalsDec.ok) {
    const bTrack = { remaining: DEFAULT_OWNERSHIP_WORK_BUDGET };
    const rOk = verifyWasmThreadsOwnership(bigLocalsDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      workBudget: bTrack,
    });
    assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
    const blocksWork = DEFAULT_OWNERSHIP_WORK_BUDGET - bTrack.remaining;
    assert.ok(blocksWork > 50_000, `expected >50_000 work units for 200 blocks x 129 locals, got ${String(blocksWork)}`);

    const rCap = verifyWasmThreadsOwnership(bigLocalsDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      maxWorkUnits: 10_000,
    });
    assert.equal(rCap.ok, false);
    if (!rCap.ok) {
      assert.equal(rCap.code, "ownership-budget-exceeded");
      assert.equal(rCap.funcIndex, 0);
      assert.notEqual(rCap.offset, null);
    }
  }

  // 4. Positive + Negative: br_table with duplicate targets charges target-list work and preserves soundness.
  const buildBrTableMod = (corruptOnInnerPath: boolean): number[] => {
    const targets: number[] = [];
    for (let i = 0; i < 64; i++) targets.push(1); // duplicate target depth 1 ($outer)
    targets.push(0);                              // target depth 0 ($inner)
    const body = [
      // local 1 = 1024 + tid * 256 (valid thread_private address)
      0x20, 0x00,
      0x41, ...lebS32(256),
      0x6c,
      0x41, ...lebS32(1024),
      0x6a,
      0x21, 0x01,
      0x02, 0x40,                                 // block $outer
        0x02, 0x40,                               //   block $inner
          0x20, 0x00,                             //     br_table selector (tid)
          0x0e, ...lebU32(targets.length), ...targets.flatMap((t) => lebU32(t)), ...lebU32(1),
        0x0b,                                     //   end $inner
        ...(corruptOnInnerPath
          ? [0x41, ...lebS32(1024), 0x21, 0x01]   //   racy: overwrite local 1 with constant 1024
          : [0x20, 0x01, 0x41, 0x04, 0x6a, 0x21, 0x01]), // safe: private_addr + 4
      0x0b,                                       // end $outer
      0x20, 0x01,
      0x41, 0x07,
      0x36, 0x02, 0x00,                           // i32.store [local 1] = 7
      0x41, 0x00,
    ];
    const payload = [1, ...lebU32(1), I32, ...body, 0x0b];
    return [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...typeSec, ...funcSec, ...memSec, ...expSec,
      ...section(10, [1, ...lebU32(payload.length), ...payload]),
    ];
  };

  const safeBrDec = decodeWasmModule(Uint8Array.from(buildBrTableMod(false)), { threads: true });
  assert.equal(safeBrDec.ok, true);
  if (safeBrDec.ok) {
    const rSafe = verifyWasmThreadsOwnership(safeBrDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rSafe.ok, true, rSafe.ok ? "" : rSafe.message);

    // Tight budget must fail closed on the 65-entry br_table scan.
    const rTightBr = verifyWasmThreadsOwnership(safeBrDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE, {
      maxWorkUnits: 120,
    });
    assert.equal(rTightBr.ok, false);
    if (!rTightBr.ok) assert.equal(rTightBr.code, "ownership-budget-exceeded");
  }

  const racyBrDec = decodeWasmModule(Uint8Array.from(buildBrTableMod(true)), { threads: true });
  assert.equal(racyBrDec.ok, true);
  if (racyBrDec.ok) {
    const rRacy = verifyWasmThreadsOwnership(racyBrDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rRacy.ok, false, "racy local joined across br_table with duplicate targets must still be refused");
    if (!rRacy.ok) assert.equal(rRacy.code, "ownership-violation");
  }
});

const I64 = 0x7e;
const F32 = 0x7d;

function buildCustomSharedWasm(opts: {
  types: { params: number[]; results: number[] }[];
  funcTypes: number[];
  bodies: { locals: { count: number; type: number }[]; insns: number[] }[];
  tables?: { min: number; max?: number; exported?: boolean; exportName?: string }[];
  elements?: { tableIdx: number; offset: number; funcIndices: number[] }[];
  memory64?: boolean;
  maxPages?: number;
  exports?: { name: string; kind: number; index: number }[];
}): number[] {
  const typeEntries = opts.types.map((t) => [
    0x60,
    ...lebU32(t.params.length),
    ...t.params,
    ...lebU32(t.results.length),
    ...t.results,
  ]);
  const funcSec = section(3, [...lebU32(opts.funcTypes.length), ...opts.funcTypes.flatMap((t) => lebU32(t))]);
  const tableSec =
    opts.tables && opts.tables.length > 0
      ? section(
          4,
          vec(
            opts.tables.map((t) =>
              t.max !== undefined
                ? [0x70, 0x01, ...lebU32(t.min), ...lebU32(t.max)]
                : [0x70, 0x00, ...lebU32(t.min)],
            ),
          ),
        )
      : [];
  // Shared memory: 32-bit flags=3 (has_max | shared), 64-bit flags=7 (has_max | shared | memory64)
  const maxP = opts.maxPages ?? 1;
  const memSec = section(5, [0x01, opts.memory64 ? 0x07 : 0x03, ...lebU32(1), ...lebU32(maxP)]);
  const exportEntries: number[][] = [];
  if (opts.exports !== undefined) {
    for (const ex of opts.exports) {
      exportEntries.push([...encodeStr(ex.name), ex.kind, ...lebU32(ex.index)]);
    }
  } else {
    exportEntries.push([...encodeStr("worker"), 0x00, 0x00]);
  }
  if (opts.tables) {
    for (let ti = 0; ti < opts.tables.length; ti++) {
      const t = opts.tables[ti]!;
      if (t.exported) {
        exportEntries.push([...encodeStr(t.exportName ?? `tbl${String(ti)}`), 0x01, ...lebU32(ti)]);
      }
    }
  }
  const expSec = section(7, vec(exportEntries));
  const elemSec =
    opts.elements && opts.elements.length > 0
      ? section(
          9,
          vec(
            opts.elements.map((el) =>
              el.tableIdx === 0
                ? [0x00, 0x41, ...lebS32(el.offset), 0x0b, ...lebU32(el.funcIndices.length), ...el.funcIndices.flatMap((f) => lebU32(f))]
                : [0x02, ...lebU32(el.tableIdx), 0x41, ...lebS32(el.offset), 0x0b, 0x00, ...lebU32(el.funcIndices.length), ...el.funcIndices.flatMap((f) => lebU32(f))],
            ),
          ),
        )
      : [];
  const codeBodies = opts.bodies.map((b) => {
    const locVec = [...lebU32(b.locals.length), ...b.locals.flatMap((g) => [...lebU32(g.count), g.type])];
    const inner = [...locVec, ...b.insns, 0x0b];
    return [...lebU32(inner.length), ...inner];
  });
  const codeSec = section(10, vec(codeBodies));
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, vec(typeEntries)),
    ...funcSec,
    ...tableSec,
    ...memSec,
    ...expSec,
    ...elemSec,
    ...codeSec,
  ];
}

test("ownership loop and branch refinement proves thread_private worker loops without per-access masks and rejects OOB/unaligned loops", () => {
  // Positive 1a: Bottom-tested ascending index loop over thread_private slice [0..256) in 64 x 4-byte steps (no `&` mask!)
  //   worker(tid: i32) -> i32:
  //     if (tid >= 4) return 0
  //     base = 1024 + tid * 256; i = 0
  //     loop: i32.store [base + (i << 2)] = i; i = i + 1; br_if (i <u 64) 0
  //     return 0
  const makeBottomLoopMod = (bound: number): number[] =>
    buildCustomSharedWasm({
      types: [{ params: [I32], results: [I32] }],
      funcTypes: [0],
      bodies: [
        {
          locals: [{ count: 2, type: I32 }], // local 1 = base, local 2 = i
          insns: [
            0x20, 0x00, 0x41, ...lebS32(4), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
            0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x01,
            0x41, 0x00, 0x21, 0x02,
            0x03, 0x40,
              0x20, 0x01,
              0x20, 0x02, 0x41, 0x02, 0x74, 0x6a, // base + (i << 2)
              0x20, 0x02,
              0x36, 0x02, 0x00,
              0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02,
              0x41, ...lebS32(bound), 0x49, // i <u bound
              0x0d, 0x00,
            0x0b,
            0x41, 0x00,
          ],
        },
      ],
    });

  const bottomOkBytes = makeBottomLoopMod(64);
  const bottomOkLeaf = verifyWasmModuleLeaf(bottomOkBytes, {
    profile: WASM32_THREADS_PROFILE,
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(bottomOkLeaf.ok, true, bottomOkLeaf.message);
  assert.equal(bottomOkLeaf.race_freedom, "verified-static-conditional");

  // Negative 1a: Off-by-one loop bound (65 -> i=64 writes [256..260), spilling into tid+1!) -> refused
  const bottomOobDec = decodeWasmModule(Uint8Array.from(makeBottomLoopMod(65)), { threads: true });
  assert.equal(bottomOobDec.ok, true);
  if (bottomOobDec.ok) {
    const rOob = verifyWasmThreadsOwnership(bottomOobDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rOob.ok, false, "off-by-one loop bound must fail closed");
    if (!rOob.ok) assert.match(rOob.message, /thread_private slice bounds/);
  }

  // Positive 1b: Top-tested `while` byte-offset loop (`i = 0; while (i < 256) { store [base + i]; i += 4 }`) relying on tnum alignment mod 4
  const makeTopByteLoopMod = (startByte: number): number[] =>
    buildCustomSharedWasm({
      types: [{ params: [I32], results: [I32] }],
      funcTypes: [0],
      bodies: [
        {
          locals: [{ count: 2, type: I32 }],
          insns: [
            0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x01,
            0x41, ...lebS32(startByte), 0x21, 0x02,
            0x02, 0x40,
              0x03, 0x40,
                0x20, 0x02, 0x41, ...lebS32(256), 0x4f, 0x0d, 0x01, // if (i >=u 256) br $exit
                0x20, 0x01, 0x20, 0x02, 0x6a, 0x41, 0x09, 0x36, 0x02, 0x00,
                0x20, 0x02, 0x41, 0x04, 0x6a, 0x21, 0x02,
                0x0c, 0x00,
              0x0b,
            0x0b,
            0x41, 0x00,
          ],
        },
      ],
    });
  const topAlignedDec = decodeWasmModule(Uint8Array.from(makeTopByteLoopMod(0)), { threads: true });
  assert.equal(topAlignedDec.ok, true);
  if (topAlignedDec.ok) {
    const r = verifyWasmThreadsOwnership(topAlignedDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }
  // Negative 1b: Unaligned byte-offset start=1 (`i = 253` accesses `[253..257) > 256`!) -> refused
  const topUnalignedDec = decodeWasmModule(Uint8Array.from(makeTopByteLoopMod(1)), { threads: true });
  assert.equal(topUnalignedDec.ok, true);
  if (topUnalignedDec.ok) {
    const r = verifyWasmThreadsOwnership(topUnalignedDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "unaligned byte-step loop overflowing stride must fail closed");
    if (!r.ok) assert.match(r.message, /thread_private slice bounds/);
  }

  // Positive 1c: Pointer-stepping loop (`p = 1024 + tid*256; end = p + 256; loop { store [p]; p += 4; br_if (p <u end) }`)
  const makePtrStepMod = (endDelta: number): number[] =>
    buildCustomSharedWasm({
      types: [{ params: [I32], results: [I32] }],
      funcTypes: [0],
      bodies: [
        {
          locals: [{ count: 2, type: I32 }], // local 1 = p, local 2 = end
          insns: [
            0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x22, 0x01,
            0x41, ...lebS32(endDelta), 0x6a, 0x21, 0x02,
            0x03, 0x40,
              0x20, 0x01, 0x41, 0x03, 0x36, 0x02, 0x00,
              0x20, 0x01, 0x41, 0x04, 0x6a, 0x22, 0x01,
              0x20, 0x02, 0x49, // p <u end
              0x0d, 0x00,
            0x0b,
            0x41, 0x00,
          ],
        },
      ],
    });
  const ptrOkDec = decodeWasmModule(Uint8Array.from(makePtrStepMod(256)), { threads: true });
  assert.equal(ptrOkDec.ok, true);
  if (ptrOkDec.ok) {
    const r = verifyWasmThreadsOwnership(ptrOkDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }
  // Negative 1c: Pointer-stepping loop with `end = p + 260` -> refused
  const ptrBadDec = decodeWasmModule(Uint8Array.from(makePtrStepMod(260)), { threads: true });
  assert.equal(ptrBadDec.ok, true);
  if (ptrBadDec.ok) {
    const r = verifyWasmThreadsOwnership(ptrBadDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "pointer-stepping loop past stride must fail closed");
    if (!r.ok) assert.match(r.message, /thread_private slice bounds/);
  }

  // Positive 1d: Descending loop (`i = 252; block $exit { loop { store [base + i]; if (i == 0) br $exit; i -= 4; br 0 } }`)
  const descMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0],
    bodies: [
      {
        locals: [{ count: 2, type: I32 }],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x01,
          0x41, ...lebS32(252), 0x21, 0x02,
          0x02, 0x40,
            0x03, 0x40,
              0x20, 0x01, 0x20, 0x02, 0x6a, 0x41, 0x05, 0x36, 0x02, 0x00,
              0x20, 0x02, 0x45, 0x0d, 0x01, // if (i == 0) br $exit
              0x20, 0x02, 0x41, 0x04, 0x6b, 0x21, 0x02, // i -= 4
              0x0c, 0x00,
            0x0b,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const descDec = decodeWasmModule(Uint8Array.from(descMod), { threads: true });
  assert.equal(descDec.ok, true);
  if (descDec.ok) {
    const r = verifyWasmThreadsOwnership(descDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }

  // Positive 1e: Branch guard refinement (`if (idx >=u 64) return 0;`) and condition-refined `select` clamp
  const branchAndSelectMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32, I32], results: [I32] }], // (tid, idx1, idx2) -> i32
    funcTypes: [0],
    bodies: [
      {
        locals: [{ count: 1, type: I32 }], // local 3 = base
        insns: [
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x03,
          // if (idx1 >=u 64) return 0;
          0x20, 0x01, 0x41, ...lebS32(64), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          // store [base + (idx1 << 2)] = 1
          0x20, 0x03, 0x20, 0x01, 0x41, 0x02, 0x74, 0x6a, 0x41, 0x01, 0x36, 0x02, 0x00,
          // branchless clamp: c = select(idx2, 63, idx2 <u 64)
          0x20, 0x03,
          0x20, 0x02, 0x41, ...lebS32(63), 0x20, 0x02, 0x41, ...lebS32(64), 0x49, 0x1b,
          0x41, 0x02, 0x74, 0x6a, 0x41, 0x02, 0x36, 0x02, 0x00,
          0x41, 0x00,
        ],
      },
    ],
  });
  const branchDec = decodeWasmModule(Uint8Array.from(branchAndSelectMod), { threads: true });
  assert.equal(branchDec.ok, true);
  if (branchDec.ok) {
    const r = verifyWasmThreadsOwnership(branchDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }

  // Positive 1f: wasm64-core-threads 64-bit loop over thread_private slice
  const wasm64LoopMod = buildCustomSharedWasm({
    types: [{ params: [I64], results: [I32] }],
    funcTypes: [0],
    memory64: true,
    bodies: [
      {
        locals: [{ count: 2, type: I64 }], // local 1 = base, local 2 = i
        insns: [
          0x20, 0x00, 0x42, ...lebS32(256), 0x7e, 0x42, ...lebS32(1024), 0x7c, 0x21, 0x01,
          0x42, 0x00, 0x21, 0x02,
          0x03, 0x40,
            0x20, 0x01, 0x20, 0x02, 0x42, 0x02, 0x86, 0x7c, // base + (i << 2)
            0x41, 0x07,
            0x36, 0x02, 0x00,
            0x20, 0x02, 0x42, 0x01, 0x7c, 0x22, 0x02,
            0x42, ...lebS32(64), 0x54, // i64.lt_u
            0x0d, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const wasm64Dec = decodeWasmModule(Uint8Array.from(wasm64LoopMod), { threads: true, memory64: true });
  assert.equal(wasm64Dec.ok, true);
  if (wasm64Dec.ok) {
    const r64 = verifyWasmThreadsOwnership(wasm64Dec.module, BASE_OWNERSHIP, WASM64_THREADS_PROFILE);
    assert.equal(r64.ok, true, r64.ok ? "" : r64.message);
  }

  // Negative 1d: Unguarded loop (`br 0` without upper bound on i) -> refused
  const unguardedLoopMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0],
    bodies: [
      {
        locals: [{ count: 2, type: I32 }],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x01,
          0x41, 0x00, 0x21, 0x02,
          0x03, 0x40,
            0x20, 0x01, 0x20, 0x02, 0x6a, 0x41, 0x01, 0x36, 0x02, 0x00,
            0x20, 0x02, 0x41, 0x04, 0x6a, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const ungDec = decodeWasmModule(Uint8Array.from(unguardedLoopMod), { threads: true });
  assert.equal(ungDec.ok, true);
  if (ungDec.ok) {
    const rUng = verifyWasmThreadsOwnership(ungDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(rUng.ok, false, "unguarded loop advancing offset without bound must fail closed");
    if (!rUng.ok) assert.equal(rUng.code, "ownership-violation");
  }
});

test("ownership optional tidParam allows pure, shared_ro, and atomic_only helpers to omit tid while enforcing tid transitively on thread_private helpers", () => {
  // Positive: worker(tid: i32) -> i32 calls:
  //   func 1: zero_arg_atomic() -> i32              (0 params! atomic_only RMW at 64)
  //   func 2: pure_add_mut(a: i32, b: i32) -> i32   (param 0 is NOT tid, mutates local 0!)
  //   func 3: ro_lookup(idx: i32) -> i32            (reads shared_ro [0..64) with guard idx < 16)
  //   func 4: f32_helper(x: f32) -> f32             (param 0 has type f32, not i32)
  const modBytes = buildCustomSharedWasm({
    types: [
      { params: [I32], results: [I32] },         // type 0: (i32) -> (i32)
      { params: [], results: [I32] },            // type 1: () -> (i32)
      { params: [I32, I32], results: [I32] },    // type 2: (i32, i32) -> (i32)
      { params: [F32], results: [F32] },         // type 3: (f32) -> (f32)
    ],
    funcTypes: [0, 1, 2, 0, 3],
    bodies: [
      // func 0 (worker)
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(4), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          // store into thread_private using result of pure_add_mut(zero_arg_atomic(), ro_lookup(3))
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x10, 0x01,                               // call zero_arg_atomic()
          0x41, 0x03, 0x10, 0x03,                   // call ro_lookup(3)
          0x10, 0x02,                               // call pure_add_mut(a, b)
          0x36, 0x02, 0x00,                         // i32.store into thread_private
          0x43, 0x00, 0x00, 0x80, 0x3f, 0x10, 0x04, // f32.const 1.0; call f32_helper
          0xbc,                                     // i32.reinterpret_f32
        ],
      },
      // func 1 (zero_arg_atomic)
      {
        locals: [],
        insns: [0x41, ...lebS32(64), 0x41, 0x01, 0xfe, 0x1e, 0x02, 0x00],
      },
      // func 2 (pure_add_mut): a = a + b; return a
      {
        locals: [],
        insns: [0x20, 0x00, 0x20, 0x01, 0x6a, 0x22, 0x00],
      },
      // func 3 (ro_lookup): if (idx >=u 16) return 0; return i32.load [idx << 2]
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(16), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x02, 0x74, 0x28, 0x02, 0x00,
        ],
      },
      // func 4 (f32_helper): return x
      {
        locals: [],
        insns: [0x20, 0x00],
      },
    ],
  });
  const dec = decodeWasmModule(Uint8Array.from(modBytes), { threads: true });
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const r = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
    if (r.ok) assert.equal(r.checked_functions, 5);
  }
  const leafRes = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_THREADS_PROFILE,
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(leafRes.ok, true, leafRes.message);

  // Negative 2a: 0-arg helper tries to write to thread_private at constant 1024 -> refused
  const badZeroArg = buildCustomSharedWasm({
    types: [
      { params: [I32], results: [I32] },
      { params: [], results: [I32] },
    ],
    funcTypes: [0, 1],
    bodies: [
      { locals: [], insns: [0x10, 0x01] },
      { locals: [], insns: [0x41, ...lebS32(1024), 0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00] },
    ],
  });
  const badZeroDec = decodeWasmModule(Uint8Array.from(badZeroArg), { threads: true });
  assert.equal(badZeroDec.ok, true);
  if (badZeroDec.ok) {
    const r = verifyWasmThreadsOwnership(badZeroDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.match(r.message, /independent of tid/);
  }

  // Negative 2b: Transitive tid requirement: worker calls mid(0), mid(x) calls leaf(x) which writes thread_private -> refused!
  const badTransitive = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0, 0],
    bodies: [
      { locals: [], insns: [0x41, 0x00, 0x10, 0x01] }, // worker passes 0 instead of tid!
      { locals: [], insns: [0x20, 0x00, 0x10, 0x02] }, // mid forwards param 0 to leaf
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00,
        ],
      },
    ],
  });
  const badTransDec = decodeWasmModule(Uint8Array.from(badTransitive), { threads: true });
  assert.equal(badTransDec.ok, true);
  if (badTransDec.ok) {
    const r = verifyWasmThreadsOwnership(badTransDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "transitive thread_private helper must require immutable tid from caller");
    if (!r.ok) assert.match(r.message, /does not forward immutable worker tid/);
  }
});

test("ownership bulk memory.copy and memory.fill allow proved shared_ro/thread_private ranges and refuse unsafe regions/lengths/memory.init", () => {
  // Positive 3a: copy shared_ro[0..64) -> private[0..64), copy private[0..64) -> private[64..128), fill private[128..256)
  //              plus dynamic bounded length copy (`if (n >u 64) return 0; memory.copy(slice, 0, n)`)
  const bulkOkMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32], results: [I32] }], // (tid, n) -> i32
    funcTypes: [0],
    bodies: [
      {
        locals: [{ count: 1, type: I32 }], // local 2 = slice base
        insns: [
          0x20, 0x00, 0x41, ...lebS32(4), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x01, 0x41, ...lebS32(64), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 64) return 0
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x02,
          // memory.copy(slice, 0, n)
          0x20, 0x02, 0x41, 0x00, 0x20, 0x01, 0xfc, 0x0a, 0x00, 0x00,
          // memory.copy(slice + 64, slice, 64)
          0x20, 0x02, 0x41, ...lebS32(64), 0x6a, 0x20, 0x02, 0x41, ...lebS32(64), 0xfc, 0x0a, 0x00, 0x00,
          // memory.fill(slice + 128, 0, 128)
          0x20, 0x02, 0x41, ...lebS32(128), 0x6a, 0x41, 0x00, 0x41, ...lebS32(128), 0xfc, 0x0b, 0x00,
          0x41, 0x00,
        ],
      },
    ],
  });
  const bulkLeaf = verifyWasmModuleLeaf(bulkOkMod, {
    profile: WASM32_THREADS_PROFILE,
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(bulkLeaf.ok, true, bulkLeaf.message);
  assert.equal(bulkLeaf.race_freedom, "verified-static-conditional");

  const checkBulkNeg = (insns: number[], pattern: RegExp): void => {
    const m = buildCustomSharedWasm({
      types: [{ params: [I32, I32], results: [I32] }],
      funcTypes: [0],
      bodies: [{ locals: [{ count: 1, type: I32 }], insns }],
    });
    const d = decodeWasmModule(Uint8Array.from(m), { threads: true });
    assert.equal(d.ok, true);
    if (d.ok) {
      const r = verifyWasmThreadsOwnership(d.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
      assert.equal(r.ok, false, `expected failure matching ${String(pattern)}`);
      if (!r.ok) assert.match(r.message, pattern);
    }
  };
  const setSlice = [0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a, 0x21, 0x02];

  // Negative 3a: memory.copy writing to shared_ro
  checkBulkNeg([...setSlice, 0x41, 0x00, 0x20, 0x02, 0x41, 0x04, 0xfc, 0x0a, 0x00, 0x00, 0x41, 0x00], /writes to shared_ro/);
  // Negative 3b: memory.copy reading from atomic_only (non-atomic bulk read!)
  checkBulkNeg([...setSlice, 0x20, 0x02, 0x41, ...lebS32(64), 0x41, 0x04, 0xfc, 0x0a, 0x00, 0x00, 0x41, 0x00], /non-atomic read on atomic_only/);
  // Negative 3c: memory.fill writing to atomic_only
  checkBulkNeg([...setSlice, 0x41, ...lebS32(64), 0x41, 0x00, 0x41, 0x04, 0xfc, 0x0b, 0x00, 0x41, 0x00], /non-atomic write on atomic_only/);
  // Negative 3d: memory.fill overflowing thread_private stride (offset 200 + len 64 = 264 > 256)
  checkBulkNeg([...setSlice, 0x20, 0x02, 0x41, ...lebS32(200), 0x6a, 0x41, 0x00, 0x41, ...lebS32(64), 0xfc, 0x0b, 0x00, 0x41, 0x00], /thread_private slice bounds/);
  // Negative 3e: memory.copy with unbounded TOP length
  checkBulkNeg([...setSlice, 0x20, 0x02, 0x41, 0x00, 0x20, 0x01, 0xfc, 0x0a, 0x00, 0x00, 0x41, 0x00], /length could not be statically proved/);
  // Negative 3f: memory.fill writing to constant address in thread_private (independent of tid)
  checkBulkNeg([0x41, ...lebS32(1024), 0x41, 0x00, 0x41, 0x04, 0xfc, 0x0b, 0x00, 0x41, 0x00], /independent of tid/);
  // Negative 3g: memory.init remains refused fail-closed
  checkBulkNeg([0x41, 0x00, 0x41, 0x00, 0x41, 0x00, 0xfc, 0x08, 0x00, 0x00, 0x41, 0x00], /memory\.init is disallowed/);
});

test("ownership immutable-table call_indirect and return_call_indirect resolve targets and fail closed on exported/mutated/racy/bad-tid tables", () => {
  // Positive 4a: Non-exported immutable table 0 with 2 tid-taking thread_private helpers + 1 pure helper
  //   worker(tid, sel) calls table[sel & 1](tid) (thread_private helpers) AND table[2](7, 8) (pure helper!)
  const immGoodMod = buildCustomSharedWasm({
    types: [
      { params: [I32, I32], results: [I32] }, // type 0: (i32, i32) -> (i32)
      { params: [I32], results: [I32] },      // type 1: (i32) -> (i32)
    ],
    funcTypes: [0, 1, 1, 0],
    tables: [{ min: 3, max: 3 }],
    elements: [{ tableIdx: 0, offset: 0, funcIndices: [1, 2, 3] }],
    bodies: [
      // func 0 (worker): call_indirect type 1 (tid, sel & 1) + call_indirect type 0 (7, 8, 2)
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(4), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00,
          0x20, 0x01, 0x41, 0x01, 0x71, // sel & 1 in [0, 1]
          0x11, 0x01, 0x00,             // call_indirect type=1 table=0
          0x41, 0x07, 0x41, 0x08, 0x41, 0x02,
          0x11, 0x00, 0x00,             // call_indirect type=0 table=0 (const slot 2 = pure func 3!)
          0x6a,
        ],
      },
      // func 1 (private helper A)
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(4), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x01,
        ],
      },
      // func 2 (private helper B)
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(4), 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x41, 0x02, 0x36, 0x02, 0x04, 0x41, 0x02,
        ],
      },
      // func 3 (pure helper: a + b, omits tid!)
      {
        locals: [],
        insns: [0x20, 0x00, 0x20, 0x01, 0x6a],
      },
    ],
  });
  const immLeaf = verifyWasmModuleLeaf(immGoodMod, {
    profile: WASM32_THREADS_PROFILE,
    checkRaceFreedom: true,
    ownership: BASE_OWNERSHIP,
  });
  assert.equal(immLeaf.ok, true, immLeaf.message);

  // Positive 4b: return_call_indirect through immutable table + per-table isolation (table 1 mutated does NOT poison table 0!)
  const tailAndMultiTableMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    tables: [{ min: 1, max: 1 }, { min: 1, max: 1 }],
    elements: [{ tableIdx: 0, offset: 0, funcIndices: [1] }],
    bodies: [
      {
        locals: [],
        insns: [
          // mutate table 1 with table.set 1 (does NOT poison immutable table 0!)
          0x41, 0x00, 0xd0, 0x70, 0x26, 0x01,
          // return_call_indirect type=0 table=0 (forwarding tid)
          0x20, 0x00, 0x41, 0x00, 0x13, 0x00, 0x00,
        ],
      },
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00,
        ],
      },
    ],
  });
  const tailTblDec = decodeWasmModule(Uint8Array.from(tailAndMultiTableMod), {
    threads: true,
    features: { tailCall: true, relaxedSimd: false, wideArithmetic: false },
  });
  assert.equal(tailTblDec.ok, true);
  if (tailTblDec.ok) {
    const r = verifyWasmThreadsOwnership(tailTblDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }

  // Negative 4a: call_indirect through exported table -> refused
  const expTableMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    tables: [{ min: 1, max: 1, exported: true }],
    elements: [{ tableIdx: 0, offset: 0, funcIndices: [1] }],
    bodies: [
      { locals: [], insns: [0x20, 0x00, 0x41, 0x00, 0x11, 0x00, 0x00] },
      { locals: [], insns: [0x41, 0x00] },
    ],
  });
  const expTblDec = decodeWasmModule(Uint8Array.from(expTableMod), { threads: true });
  assert.equal(expTblDec.ok, true);
  if (expTblDec.ok) {
    const r = verifyWasmThreadsOwnership(expTblDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.match(r.message, /not a provably immutable local funcref table/);
  }

  // Negative 4b: call_indirect through table mutated by table.set -> refused
  const mutTableMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    tables: [{ min: 1, max: 1 }],
    elements: [{ tableIdx: 0, offset: 0, funcIndices: [1] }],
    bodies: [
      { locals: [], insns: [0x41, 0x00, 0xd0, 0x70, 0x26, 0x00, 0x20, 0x00, 0x41, 0x00, 0x11, 0x00, 0x00] },
      { locals: [], insns: [0x41, 0x00] },
    ],
  });
  const mutTblDec = decodeWasmModule(Uint8Array.from(mutTableMod), { threads: true });
  assert.equal(mutTblDec.ok, true);
  if (mutTblDec.ok) {
    const r = verifyWasmThreadsOwnership(mutTblDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.match(r.message, /not a provably immutable local funcref table/);
  }

  // Negative 4c: call_indirect to immutable table containing thread_private helper WITHOUT forwarding tid -> refused
  const badTidIndirectMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0],
    tables: [{ min: 1, max: 1 }],
    elements: [{ tableIdx: 0, offset: 0, funcIndices: [1] }],
    bodies: [
      { locals: [], insns: [0x41, 0x00, 0x41, 0x00, 0x11, 0x00, 0x00] }, // passes 0 instead of tid!
      {
        locals: [],
        insns: [
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00,
        ],
      },
    ],
  });
  const badTidIndDec = decodeWasmModule(Uint8Array.from(badTidIndirectMod), { threads: true });
  assert.equal(badTidIndDec.ok, true);
  if (badTidIndDec.ok) {
    const r = verifyWasmThreadsOwnership(badTidIndDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.match(r.message, /does not forward immutable worker tid/);
  }

  // Negative 4d: call_indirect to immutable table where one target writes to shared_ro -> refused
  const racyTargetMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0, 0, 0],
    tables: [{ min: 2, max: 2 }],
    elements: [{ tableIdx: 0, offset: 0, funcIndices: [1, 2] }],
    bodies: [
      { locals: [], insns: [0x20, 0x00, 0x20, 0x00, 0x11, 0x00, 0x00] },
      { locals: [], insns: [0x41, 0x00] },
      { locals: [], insns: [0x41, 0x00, 0x41, 0x01, 0x36, 0x02, 0x00, 0x41, 0x00] }, // racy write to shared_ro!
    ],
  });
  const racyTgtDec = decodeWasmModule(Uint8Array.from(racyTargetMod), { threads: true });
  assert.equal(racyTgtDec.ok, true);
  if (racyTgtDec.ok) {
    const r = verifyWasmThreadsOwnership(racyTgtDec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false);
    if (!r.ok) assert.match(r.message, /shared_ro/);
  }
});

test("ownership exact stack arity preserves private_addr beneath unmodeled scalar/FP/SIMD ops and tracks SIMD extract_lane_u range", () => {
  // Push private_addr onto vstack, then compute value via f32.const/f32.add/i32.reinterpret_f32 and i32.sub/or/xor/shr_u,
  // then i32.store — previously the unmodeled op wiped vstack and lost private_addr!
  // Also compute byte index via v128.const + i8x16.extract_lane_u 0 -> [0, 255] -> i32.store8 into 256-byte private slice!
  const v128Zero = [0xfd, 0x0c, ...new Array<number>(16).fill(0)];
  const arityMod = buildCustomSharedWasm({
    types: [{ params: [I32], results: [I32] }],
    funcTypes: [0],
    bodies: [
      {
        locals: [],
        insns: [
          // private_addr on vstack underneath f32 arithmetic:
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          0x43, 0x00, 0x00, 0x80, 0x3f, // f32.const 1.0
          0x43, 0x00, 0x00, 0x00, 0x40, // f32.const 2.0
          0x92,                         // f32.add (arity 2->1, MUST NOT wipe private_addr below!)
          0xbc,                         // i32.reinterpret_f32 (arity 1->1)
          0x41, 0x01, 0x76,             // i32.shr_u
          0x41, 0x03, 0x72,             // i32.or
          0x41, 0x01, 0x6b,             // i32.sub
          0x36, 0x02, 0x00,             // i32.store [private_addr]
          // private_addr + i8x16.extract_lane_u(0) in [0, 255] -> i32.store8 into 256-byte slice without `& 0xff`:
          0x20, 0x00, 0x41, ...lebS32(256), 0x6c, 0x41, ...lebS32(1024), 0x6a,
          ...v128Zero,
          0xfd, 0x16, 0x00,             // i8x16.extract_lane_u 0 -> [0, 255]
          0x6a,                         // private_addr + [0, 255]
          0x41, 0x2a,
          0x3a, 0x00, 0x00,             // i32.store8 (width 1: [0, 256) <= 256!)
          0x41, 0x00,
        ],
      },
    ],
  });
  const dec = decodeWasmModule(Uint8Array.from(arityMod), { threads: true, simd: true });
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const r = verifyWasmThreadsOwnership(dec.module, BASE_OWNERSHIP, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }
});

test("dynamic base_param pointer comparison refinement refuses 32-bit wrapping addresses on >2 GiB wasm32 memories", () => {
  const dynPrivSpec: WasmOwnershipSpec = {
    tidParam: 1,
    maxThreads: 4,
    regions: [
      { name: "dyn_priv", kind: "thread_private", baseParam: 0, base: 0, size: 64, stride: 16 },
    ],
  };
  const dynAtomSpec: WasmOwnershipSpec = {
    tidParam: 1,
    maxThreads: 4,
    regions: [
      { name: "dyn_atom", kind: "atomic_only", baseParam: 0, base: 0, size: 64 },
    ],
  };

  // Negative 1: 3 GiB wasm32 shared memory (49152 pages = 0xc000_0000 bytes).
  //   With a high shared base_param (e.g. 0x8000_0000) and bounded offset 0x8000_0000,
  //   `p = base + tid * 16 + off` wraps modulo 2^32 to `tid * 16` (< end = 0x8000_0000 + tid*16 + 16),
  //   so `if (p <u end)` executes an out-of-partition write at `tid * 16`! MUST fail closed.
  const wrapPrivMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32, I32], results: [I32] }], // (base, tid, off) -> i32
    funcTypes: [0],
    maxPages: 49152, // 3 GiB
    bodies: [
      {
        locals: [{ count: 3, type: I32 }], // local 3 = p0, local 4 = end, local 5 = p
        insns: [
          // p0 = base + tid * 16; end = p0 + 16
          0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a, 0x22, 0x03,
          0x41, 16, 0x6a, 0x21, 0x04,
          // if (off >u 0x8000_0000) return 0  -> off in [0, 0x8000_0000]
          0x20, 0x02, 0x41, ...lebS32(0x80000000 | 0), 0x4b,
          0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          // p = p0 + off (CAN WRAP 32 bits for base = 0x8000_0000!)
          0x20, 0x03, 0x20, 0x02, 0x6a, 0x21, 0x05,
          // if (p <u end) { i32.store [p] = 7 }
          0x20, 0x05, 0x20, 0x04, 0x49,
          0x04, 0x40,
            0x20, 0x05, 0x41, 0x07, 0x36, 0x02, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const wrapPrivDec = decodeWasmModule(Uint8Array.from(wrapPrivMod), { threads: true });
  assert.equal(wrapPrivDec.ok, true);
  if (wrapPrivDec.ok) {
    const r = verifyWasmThreadsOwnership(wrapPrivDec.module, dynPrivSpec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "wrapping dynamic private_addr guarded by p <u end on 3 GiB wasm32 memory must fail closed");
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 2: Two-step addition wrapping on 3 GiB memory (`p = (p0 + 0x3000_0000) + 0x3000_0000`) -> refused
  const twoStepWrapMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcTypes: [0],
    maxPages: 49152, // 3 GiB
    bodies: [
      {
        locals: [{ count: 3, type: I32 }],
        insns: [
          0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a, 0x22, 0x02,
          0x41, 16, 0x6a, 0x21, 0x03,
          0x20, 0x02, 0x41, ...lebS32(0x30000000), 0x6a, 0x41, ...lebS32(0x30000000), 0x6a, 0x21, 0x04,
          0x20, 0x04, 0x20, 0x03, 0x49,
          0x04, 0x40,
            0x20, 0x04, 0x41, 0x07, 0x36, 0x02, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const twoStepDec = decodeWasmModule(Uint8Array.from(twoStepWrapMod), { threads: true });
  assert.equal(twoStepDec.ok, true);
  if (twoStepDec.ok) {
    const r = verifyWasmThreadsOwnership(twoStepDec.module, dynPrivSpec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "two-step wrapping dynamic private_addr on 3 GiB memory must fail closed");
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 3: Wrapping dynamic `param_addr` (`base + off` with `off <= 0x8000_0000`) on 3 GiB memory -> refused
  const wrapParamMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32, I32], results: [I32] }],
    funcTypes: [0],
    maxPages: 49152, // 3 GiB
    bodies: [
      {
        locals: [{ count: 2, type: I32 }], // local 3 = end, local 4 = q
        insns: [
          0x20, 0x00, 0x41, 64, 0x6a, 0x21, 0x03,
          0x20, 0x02, 0x41, ...lebS32(0x80000000 | 0), 0x4b,
          0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x20, 0x02, 0x6a, 0x21, 0x04,
          0x20, 0x04, 0x20, 0x03, 0x49,
          0x04, 0x40,
            0x20, 0x04, 0xfe, 0x10, 0x02, 0x00, 0x1a,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const wrapParamDec = decodeWasmModule(Uint8Array.from(wrapParamMod), { threads: true });
  assert.equal(wrapParamDec.ok, true);
  if (wrapParamDec.ok) {
    const r = verifyWasmThreadsOwnership(wrapParamDec.module, dynAtomSpec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "wrapping dynamic param_addr on 3 GiB memory must fail closed");
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Negative 4: 4 GiB wasm32 shared memory (65536 pages = 0x1_0000_0000 bytes) exclusive end `p0 + 16` can wrap to 0
  //   when base = 4 GiB - 64 and tid = 3 -> pointer-stepping loop using `p <u p0 + 16` MUST fail closed.
  const full4GiBEndWrapMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcTypes: [0],
    maxPages: 65536, // 4 GiB
    bodies: [
      {
        locals: [{ count: 2, type: I32 }], // local 2 = p, local 3 = end
        insns: [
          0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a, 0x22, 0x02,
          0x41, 16, 0x6a, 0x21, 0x03,
          0x03, 0x40,
            0x20, 0x02, 0x41, 0x07, 0x36, 0x02, 0x00,
            0x20, 0x02, 0x41, 0x04, 0x6a, 0x22, 0x02,
            0x20, 0x03, 0x49,
            0x0d, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const full4GiBDec = decodeWasmModule(Uint8Array.from(full4GiBEndWrapMod), { threads: true });
  assert.equal(full4GiBDec.ok, true);
  if (full4GiBDec.ok) {
    const r = verifyWasmThreadsOwnership(full4GiBDec.module, dynPrivSpec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, false, "exclusive end pointer wrapping at exact 4 GiB ceiling must fail closed");
    if (!r.ok) assert.equal(r.code, "ownership-violation");
  }

  // Positive control: legitimate dynamic pointer-stepping loop (`p = base + tid*16; end = p + 16; loop { store [p]; p += 4; br_if (p <u end) }`)
  //   on the SAME 3 GiB memory (maxParam = 0xbfff_ffc0, tidSpan = 48, offMax = 16 -> worst = 0xc000_0000 <= 0xffff_ffff: provably non-wrapping!)
  const safe3GiBLoopMod = buildCustomSharedWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcTypes: [0],
    maxPages: 49152, // 3 GiB
    bodies: [
      {
        locals: [{ count: 2, type: I32 }], // local 2 = p, local 3 = end
        insns: [
          0x20, 0x00, 0x20, 0x01, 0x41, 16, 0x6c, 0x6a, 0x22, 0x02,
          0x41, 16, 0x6a, 0x21, 0x03,
          0x03, 0x40,
            0x20, 0x02, 0x41, 0x07, 0x36, 0x02, 0x00,
            0x20, 0x02, 0x41, 0x04, 0x6a, 0x22, 0x02,
            0x20, 0x03, 0x49,
            0x0d, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const safe3GiBDec = decodeWasmModule(Uint8Array.from(safe3GiBLoopMod), { threads: true });
  assert.equal(safe3GiBDec.ok, true);
  if (safe3GiBDec.ok) {
    const r = verifyWasmThreadsOwnership(safe3GiBDec.module, dynPrivSpec, WASM32_THREADS_PROFILE);
    assert.equal(r.ok, true, r.ok ? "" : r.message);
  }
});
