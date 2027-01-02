import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { decodeWasmModule } from "../src/wasm/decode.ts";
import {
  DEFAULT_OWNERSHIP_WORK_BUDGET,
  parseWasmOwnershipJson,
  verifyWasmThreadsOwnership,
  type WasmOwnershipSpec,
} from "../src/wasm/ownership.ts";
import { WASM32_LEAF_PROFILE, WASM32_THREADS_PROFILE } from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";
import { runCli } from "./harness.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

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

  // Negative 5: call passing hdr+4 instead of verbatim hdr fails closed
  const badCallMod = decodeWasmModule(
    Uint8Array.from(
      buildSharedWasm({
        types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
        funcTypes: [0, 0],
        bodies: [
          [0x20, 0x00, 0x41, 4, 0x6a, 0x20, 0x01, 0x10, 0x01],
          [0x41, 0x00],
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
