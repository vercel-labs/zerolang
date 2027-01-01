import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const ROUTINES = [
  "mutex_try_lock",
  "mutex_unlock",
  "rwlock_try_rdlock",
  "rwlock_try_wrlock",
  "rwlock_unlock",
  "once_begin",
  "sem_try_acquire",
  "sem_release",
  "waitgroup_add",
  "barrier_arrive",
  "condvar_signal",
  "seqlock_step",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const cmd = zeroBin ? zeroBin : process.execPath;
  const cmdArgs = zeroBin ? args : [join(ROOT, "src/cli.ts"), ...args];
  const res = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

function instantiateWasm(routine: (typeof ROUTINES)[number]): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, "catalog", "sync", `${routine}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `failed to parse wasm32 hex for ${routine}`);
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(new Uint8Array(parsed.bytes)));
}

describe("catalog/sync stdlib area (Area 24: mutex, rwlock, once, semaphore, waitgroup, barrier, condvar, seqlock)", () => {
  it("validates, verifies, and executes all public cases across x86_64, arm64, and wasm32", () => {
    for (const routine of ROUTINES) {
      const base = join("catalog", "sync", `${routine}@0.0.0`);
      const val = runCli(["catalog", "validate", "--dir", base, "--json"]);
      assert.equal(val.status, 0, `catalog validate failed for ${routine}: ${val.stdout}${val.stderr}`);
      const valJson = JSON.parse(val.stdout) as { ok: boolean };
      assert.equal(valJson.ok, true);

      for (const arch of ARCHES) {
        const ver = runCli(["catalog", "verify", "--dir", join(base, arch), "--json"]);
        assert.equal(ver.status, 0, `catalog verify failed for ${routine}/${arch}: ${ver.stdout}${ver.stderr}`);
        const verJson = JSON.parse(ver.stdout) as {
          ok: boolean;
          cases?: { executed: number; skipped: number; failed: number };
        };
        assert.equal(verJson.ok, true, `catalog verify returned ok=false for ${routine}/${arch}`);
        assert.equal(verJson.cases?.failed ?? 0, 0, `failed cases for ${routine}/${arch}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.ok((verJson.cases?.executed ?? 0) > 0, `expected executed cases for ${routine}/${arch}`);
          assert.equal(verJson.cases?.skipped ?? 0, 0, `expected zero skipped cases for ${routine}/${arch}`);
        }
      }
    }
  });

  it("exercises full state-machine protocols across all 12 wasm32 synchronization primitives", () => {
    // 1. Futex 3-state Mutex
    const ml = instantiateWasm("mutex_try_lock");
    const mu = instantiateWasm("mutex_unlock");
    const mlU64 = new BigUint64Array((ml.exports.memory as WasmMemoryLike).buffer);
    const muU64 = new BigUint64Array((mu.exports.memory as WasmMemoryLike).buffer);
    const tryLock = ml.exports.mutex_try_lock as (p: number) => number;
    const unlock = mu.exports.mutex_unlock as (p: number) => number;
    assert.equal(tryLock(0), 1);
    assert.equal(mlU64[0], 1n);
    assert.equal(tryLock(0), 0); // already locked
    muU64[0] = 2n; // contended
    assert.equal(unlock(0), 1); // wake waiter!
    assert.equal(muU64[0], 0n);
    assert.equal(unlock(0), 2); // ERR_NOT_LOCKED

    // 2. RwLock (multiple readers -> writer blocked -> last reader wakes writer -> writer wakes all)
    const rdl = instantiateWasm("rwlock_try_rdlock");
    const wrl = instantiateWasm("rwlock_try_wrlock");
    const rwu = instantiateWasm("rwlock_unlock");
    const rdlU64 = new BigUint64Array((rdl.exports.memory as WasmMemoryLike).buffer);
    const wrlU64 = new BigUint64Array((wrl.exports.memory as WasmMemoryLike).buffer);
    const rwuU64 = new BigUint64Array((rwu.exports.memory as WasmMemoryLike).buffer);
    const tryRd = rdl.exports.rwlock_try_rdlock as (p: number, mx: number) => number;
    const tryWr = wrl.exports.rwlock_try_wrlock as (p: number) => number;
    const rwUnlock = rwu.exports.rwlock_unlock as (p: number) => number;
    assert.equal(tryRd(0, 2), 1);
    assert.equal(tryRd(0, 2), 1);
    assert.equal(tryRd(0, 2), 0); // at max_readers=2
    wrlU64[0] = rdlU64[0]!;
    assert.equal(tryWr(0), 0); // blocked by readers
    rwuU64[0] = rdlU64[0]!;
    assert.equal(rwUnlock(0), 0); // 1 reader remains
    assert.equal(rwUnlock(0), 1); // last reader -> wake writer!
    wrlU64[0] = rwuU64[0]!;
    assert.equal(tryWr(0), 1);
    assert.equal(wrlU64[0], 0x40000000n);
    rwuU64[0] = wrlU64[0]!;
    assert.equal(rwUnlock(0), 2); // writer -> wake all!

    // 3. OnceLock
    const oc = instantiateWasm("once_begin");
    const ocU64 = new BigUint64Array((oc.exports.memory as WasmMemoryLike).buffer);
    const onceBegin = oc.exports.once_begin as (p: number) => number;
    assert.equal(onceBegin(0), 1); // RUN_INIT
    assert.equal(onceBegin(0), 2); // WAIT_RUNNING
    ocU64[0] = 2n; // DONE
    assert.equal(onceBegin(0), 0); // ALREADY_DONE

    // 4. Counting Semaphore
    const sa = instantiateWasm("sem_try_acquire");
    const sr = instantiateWasm("sem_release");
    const saU64 = new BigUint64Array((sa.exports.memory as WasmMemoryLike).buffer);
    const srU64 = new BigUint64Array((sr.exports.memory as WasmMemoryLike).buffer);
    const semAcq = sa.exports.sem_try_acquire as (p: number, c: bigint) => number;
    const semRel = sr.exports.sem_release as (p: number, c: bigint, m: bigint) => number;
    assert.equal(semRel(0, 4n, 4n), 1);
    assert.equal(semRel(0, 1n, 4n), 0); // cap=4 reached
    saU64[0] = srU64[0]!;
    assert.equal(semAcq(0, 3n), 1);
    assert.equal(semAcq(0, 2n), 0); // only 1 left
    assert.equal(semAcq(0, 1n), 1);
    assert.equal(saU64[0], 0n);

    // 5. WaitGroup
    const wg = instantiateWasm("waitgroup_add");
    const wgAdd = wg.exports.waitgroup_add as (p: number, d: number, done: number) => number;
    assert.equal(wgAdd(0, 3, 0), 3);
    assert.equal(wgAdd(0, 1, 1), 2);
    assert.equal(wgAdd(0, 2, 1), 0); // all done!
    assert.equal(wgAdd(0, 1, 1), 0x7fffffff); // underflow rejected

    // 6. Cyclic Barrier (3 parties, 2 full epochs)
    const br = instantiateWasm("barrier_arrive");
    const brU64 = new BigUint64Array((br.exports.memory as WasmMemoryLike).buffer);
    const arrive = br.exports.barrier_arrive as (p: number, parties: number) => number;
    assert.equal(arrive(0, 3), 1);
    assert.equal(arrive(0, 3), 1);
    assert.equal(arrive(0, 3), 2); // LEADER -> epoch 1!
    assert.equal(brU64[0], 0n);
    assert.equal(brU64[1], 1n);
    assert.equal(arrive(0, 3), 1);

    // 7. Condvar Signal & Broadcast
    const cv = instantiateWasm("condvar_signal");
    const cvU64 = new BigUint64Array((cv.exports.memory as WasmMemoryLike).buffer);
    const signal = cv.exports.condvar_signal as (p: number, bc: number) => bigint;
    cvU64[0] = 7n;
    cvU64[1] = 5n;
    assert.equal(signal(0, 0), 1n);
    assert.equal(cvU64[0], 8n);
    assert.equal(cvU64[1], 4n);
    assert.equal(signal(0, 1), 4n);
    assert.equal(cvU64[0], 9n);
    assert.equal(cvU64[1], 0n);
    assert.equal(signal(0, 1), 0n);

    // 8. SeqLock
    const sl = instantiateWasm("seqlock_step");
    const slU64 = new BigUint64Array((sl.exports.memory as WasmMemoryLike).buffer);
    const seqStep = sl.exports.seqlock_step as (p: number, wb: number) => number;
    assert.equal(seqStep(0, 0), 0); // cannot end when even
    assert.equal(seqStep(0, 1), 1); // 0 -> 1 (writer active)
    assert.equal(seqStep(0, 1), 0); // cannot begin twice
    assert.equal(seqStep(0, 2), 0); // nonzero even is still begin, must not end active writer
    assert.equal(seqStep(0, 0), 1); // 1 -> 2 (published)
    assert.equal(slU64[0], 2n);
    assert.equal(seqStep(0, 2), 1); // nonzero even begins from even (2 -> 3)
    assert.equal(slU64[0], 3n);
  });

  it("qualifies all 12 catalog/sync routines across x86_64 and arm64", () => {
    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true);
    assert.equal(qual.unqualified, 0);
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const routine of ROUTINES) {
      assert.equal(qualIds.has(`sync/${routine}`), true, `sync/${routine} not qualified`);
      assert.equal(qualIds.has(`sync-arm64/${routine}`), true, `sync-arm64/${routine} not qualified`);
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "sync-tamper-"));
    try {
      const dst = join(tmp, "mutex_try_lock@0.0.0");
      cpSync(join(ROOT, "catalog/sync/mutex_try_lock@0.0.0"), dst, { recursive: true });
      const hexPath = join(dst, "x86_64/code.hex");
      writeFileSync(hexPath, readFileSync(hexPath, "utf8").replace("b8 01 00 00 00", "b8 02 00 00 00"));
      const val = runCli(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(val.status, 0, "tampered bundle must fail catalog validate");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 36 catalog/sync bundles live with Z3 when available", () => {
    const probe = spawnSync("z3", ["--version"], { encoding: "utf8" });
    if (probe.status !== 0) return;
    const tmp = mkdtempSync(join(tmpdir(), "sync-z3-"));
    try {
      for (const routine of ROUTINES) {
        const dir = join(ROOT, "catalog/sync", `${routine}@0.0.0`);
        const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
          arches: Record<string, { contract: unknown }>;
        };
        for (const [arch, tgt] of [
          ["x86_64", "linux-x86_64"],
          ["arm64", "linux-aarch64"],
          ["wasm32", "wasm32"],
        ] as const) {
          const args = [
            "prove",
            "--target",
            tgt,
            "--hex",
            join(dir, arch, "code.hex"),
            "--spec",
            join(dir, arch, "spec.json"),
            "--rlimit",
            "100000000",
            "--timeout-ms",
            "60000",
            "--no-cache",
            "--json",
          ];
          if (arch !== "wasm32") {
            const cf = join(tmp, `${routine}-${arch}-contract.json`);
            writeFileSync(cf, JSON.stringify(manifest.arches[arch]!.contract));
            args.push("--contract", cf);
          } else {
            args.push("--func", routine);
          }
          const res = runCli(args);
          assert.equal(res.status, 0, `prove failed for ${routine}/${arch}: ${res.stdout}${res.stderr}`);
          const j = JSON.parse(res.stdout) as { verdict?: string };
          assert.equal(j.verdict, "PROVED", `expected PROVED for ${routine}/${arch}, got ${String(j.verdict)}`);
        }
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
