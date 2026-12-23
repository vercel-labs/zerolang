/**
 * Bounded sparse per-location conflict lint for cooperative WebAssembly Threads execution.
 *
 * Design & soundness scope (per WebAssembly Threads draft `exec/relaxed.html`):
 *   - NO global sequential-consistency clock.
 *   - `atomic.fence` is a strict NO-OP for happens-before (never suppresses a conflict!).
 *   - Release/acquire synchronization clocks key strictly on exact `(addr, width)` ranges.
 *   - Failed `cmpxchg` (`atomic-cas-fail`) is read-only (acquire only, never writes or releases).
 *   - Records plain AND atomic accesses across scalar, SIMD, bulk `memory.copy`/`memory.fill`/
 *     `memory.init`, and host writes using per-byte concurrent multi-writer and multi-reader
 *     thread-epoch vectors so mixed-width overlapping ranges (`4 B` atomic store vs `1 B` plain
 *     load) and concurrent multi-writer/multi-reader races are all caught.
 *   - Single unified shadow memory cap (64 MiB default) covering BOTH per-byte conflict history
 *     and exact-range release clocks; exceeding the cap sets `status = "incomplete"`, never `"clean"`.
 *   - Labeled explicitly as a conflict diagnostic lint (whole-instruction SC stepping cannot
 *     observe byte tearing or partial bulk-op interleaving).
 */
import type { RaceAccessKind } from "./types.ts";

export const DEFAULT_MAX_RACE_SHADOW_BYTES = 64 * 1024 * 1024;
export const MAX_REPORTED_CONFLICTS = 256;

export type RaceDetectionStatus = "clean" | "conflicts-found" | "incomplete";

export type RaceConflict = {
  addr: number;
  width: number;
  tidA: number;
  opA: string;
  tidB: number;
  opB: string;
};

type ByteShadow = {
  plainWrite: Int32Array;
  plainRead: Int32Array;
  atomicWrite: Int32Array;
  atomicRead: Int32Array;
};

export type RaceLintReport = {
  status: RaceDetectionStatus;
  conflicts: RaceConflict[];
  conflictsTruncated: boolean;
  shadowBytesUsed: number;
  maxShadowBytes: number;
  diagnosticNote: string;
};

function cloneVc(vc: Int32Array): Int32Array {
  const out = new Int32Array(vc.length);
  for (let i = 0; i < vc.length; i++) out[i] = vc[i] as number;
  return out;
}

function joinVcInto(dst: Int32Array, src: Int32Array): void {
  const n = dst.length;
  for (let i = 0; i < n; i++) {
    const sv = src[i] as number;
    if (sv > (dst[i] as number)) dst[i] = sv;
  }
}

export class SparseRaceLinter {
  readonly numThreads: number;
  readonly maxShadowBytes: number;
  private readonly vcs: Int32Array[];
  private readonly byteShadow: Map<number, ByteShadow>;
  private readonly releaseClocks: Map<string, Int32Array>;
  private readonly conflicts: RaceConflict[];
  private readonly seenConflictKeys: Set<string>;
  private conflictsTruncated: boolean;
  private shadowBytesUsed: number;
  private incomplete: boolean;
  private readonly bytesPerByteShadow: number;
  private readonly bytesPerReleaseClock: number;

  constructor(numThreads: number, maxShadowBytes: number = DEFAULT_MAX_RACE_SHADOW_BYTES) {
    this.numThreads = numThreads;
    this.maxShadowBytes = maxShadowBytes;
    this.vcs = [];
    for (let t = 0; t < numThreads; t++) {
      const vc = new Int32Array(numThreads);
      vc[t] = 1;
      this.vcs.push(vc);
    }
    this.byteShadow = new Map<number, ByteShadow>();
    this.releaseClocks = new Map<string, Int32Array>();
    this.conflicts = [];
    this.seenConflictKeys = new Set<string>();
    this.conflictsTruncated = false;
    this.shadowBytesUsed = 0;
    this.incomplete = false;
    this.bytesPerByteShadow = numThreads * 16 + 64;
    this.bytesPerReleaseClock = numThreads * 4 + 48;
  }

  /** Copy parent thread's pre-spawn vector clock into child thread, then bump parent & child epochs so post-spawn accesses are concurrent. */
  recordSpawn(parentTid: number, childTid: number): void {
    const pVc = this.vcs[parentTid];
    const cVc = this.vcs[childTid];
    if (pVc === undefined || cVc === undefined) return;
    joinVcInto(cVc, pVc);
    pVc[parentTid] = (pVc[parentTid] as number) + 1;
    cVc[childTid] = (cVc[childTid] as number) + 1;
  }

  /** Record a `memory.atomic.notify` release clock to pass to each woken waiter (publish, then advance notifier epoch). */
  recordNotify(notifierTid: number): Int32Array {
    const vc = this.vcs[notifierTid];
    if (vc === undefined) return new Int32Array(this.numThreads);
    const published = cloneVc(vc);
    vc[notifierTid] = (vc[notifierTid] as number) + 1;
    return published;
  }

  /** Join the notifier's clock into a thread woken by `memory.atomic.notify`. */
  recordWake(waiterTid: number, notifyClock: Int32Array): void {
    const vc = this.vcs[waiterTid];
    if (vc === undefined) return;
    joinVcInto(vc, notifyClock);
    vc[waiterTid] = (vc[waiterTid] as number) + 1;
  }

  private pushConflict(addr: number, width: number, tidA: number, opA: string, tidB: number, opB: string): void {
    const key = `${String(addr)}:${String(tidA)}:${opA}:${String(tidB)}:${opB}`;
    if (this.seenConflictKeys.has(key)) return;
    if (this.conflicts.length >= MAX_REPORTED_CONFLICTS) {
      this.conflictsTruncated = true;
      return;
    }
    this.seenConflictKeys.add(key);
    this.conflicts.push({ addr, width, tidA, opA, tidB, opB });
  }

  private getOrAllocByteShadow(byteAddr: number): ByteShadow | null {
    const existing = this.byteShadow.get(byteAddr);
    if (existing !== undefined) return existing;
    if (this.shadowBytesUsed + this.bytesPerByteShadow > this.maxShadowBytes) {
      this.incomplete = true;
      return null;
    }
    this.shadowBytesUsed += this.bytesPerByteShadow;
    const created: ByteShadow = {
      plainWrite: new Int32Array(this.numThreads),
      plainRead: new Int32Array(this.numThreads),
      atomicWrite: new Int32Array(this.numThreads),
      atomicRead: new Int32Array(this.numThreads),
    };
    this.byteShadow.set(byteAddr, created);
    return created;
  }

  private writeReleaseClock(key: string, vc: Int32Array): void {
    const existing = this.releaseClocks.get(key);
    if (existing !== undefined) {
      for (let i = 0; i < vc.length; i++) existing[i] = vc[i] as number;
      return;
    }
    if (this.shadowBytesUsed + this.bytesPerReleaseClock > this.maxShadowBytes) {
      this.incomplete = true;
      return;
    }
    this.shadowBytesUsed += this.bytesPerReleaseClock;
    this.releaseClocks.set(key, cloneVc(vc));
  }

  /** Record a memory access (plain or atomic) from `tid`. */
  recordAccess(tid: number, addr: number, width: number, kind: RaceAccessKind): void {
    // `atomic.fence` is a strict NO-OP for happens-before under Wasm relaxed semantics!
    if (kind === "atomic-fence" || width <= 0) return;

    const vc = this.vcs[tid];
    if (vc === undefined) return;

    const rangeKey = `${String(addr)}:${String(width)}`;
    const isPlain = kind === "plain-read" || kind === "plain-write";
    const isAtomicAcquire =
      kind === "atomic-read" ||
      kind === "atomic-rmw" ||
      kind === "atomic-cas-ok" ||
      kind === "atomic-cas-fail";
    const isAtomicRelease =
      kind === "atomic-write" ||
      kind === "atomic-rmw" ||
      kind === "atomic-cas-ok";

    // 1. Exact `(addr, width)` acquire BEFORE conflict checks.
    if (isAtomicAcquire) {
      const rel = this.releaseClocks.get(rangeKey);
      if (rel !== undefined) {
        joinVcInto(vc, rel);
      }
    }

    const myEpoch = vc[tid] as number;

    // 2. Per-byte conflict checks & history updates across `[addr, addr + width)`.
    for (let off = 0; off < width; off++) {
      const bAddr = addr + off;
      const sh = this.getOrAllocByteShadow(bAddr);
      if (sh === null) break;

      if (kind === "plain-read") {
        for (let o = 0; o < this.numThreads; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((sh.plainWrite[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, "plain-read");
          }
          if ((sh.atomicWrite[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "atomic-write", tid, "plain-read");
          }
        }
        sh.plainRead[tid] = myEpoch;
      } else if (kind === "plain-write") {
        for (let o = 0; o < this.numThreads; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((sh.plainWrite[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, "plain-write");
          }
          if ((sh.plainRead[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-read", tid, "plain-write");
          }
          if ((sh.atomicWrite[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "atomic-write", tid, "plain-write");
          }
          if ((sh.atomicRead[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "atomic-read", tid, "plain-write");
          }
        }
        sh.plainWrite[tid] = myEpoch;
      } else if (kind === "atomic-read" || kind === "atomic-cas-fail") {
        for (let o = 0; o < this.numThreads; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((sh.plainWrite[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, kind);
          }
        }
        sh.atomicRead[tid] = myEpoch;
      } else if (!isPlain) {
        // atomic-write, atomic-rmw, atomic-cas-ok
        for (let o = 0; o < this.numThreads; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((sh.plainWrite[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, kind);
          }
          if ((sh.plainRead[o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-read", tid, kind);
          }
        }
        sh.atomicWrite[tid] = myEpoch;
        if (kind === "atomic-rmw" || kind === "atomic-cas-ok") {
          sh.atomicRead[tid] = myEpoch;
        }
      }
    }

    // 3. Exact `(addr, width)` release AFTER conflict checks, then advance local epoch so
    // subsequent accesses by `tid` are strictly after the released snapshot.
    if (isAtomicRelease) {
      this.writeReleaseClock(rangeKey, vc);
      vc[tid] = (vc[tid] as number) + 1;
    }
  }

  /** Record a pre-execution host write across `[addr, addr + width)` as thread 0 before spawn. */
  recordHostInitWrite(addr: number, width: number): void {
    // Host pre-init happens-before all workers; no conflict possible, just advance tid 0 before spawn.
    if (width <= 0 || addr < 0) return;
    const vc0 = this.vcs[0];
    if (vc0 !== undefined) vc0[0] = (vc0[0] as number) + 1;
  }

  report(): RaceLintReport {
    const status: RaceDetectionStatus = this.incomplete
      ? "incomplete"
      : this.conflicts.length > 0
        ? "conflicts-found"
        : "clean";
    return {
      status,
      conflicts: this.conflicts,
      conflictsTruncated: this.conflictsTruncated,
      shadowBytesUsed: this.shadowBytesUsed,
      maxShadowBytes: this.maxShadowBytes,
      diagnosticNote:
        "conflict diagnostic lint over whole-instruction cooperative stepping (cannot observe byte tearing or partial bulk-op interleaving)",
    };
  }
}
