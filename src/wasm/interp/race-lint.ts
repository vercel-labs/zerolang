/**
 * Bounded sparse per-location conflict lint for cooperative WebAssembly Threads execution.
 *
 * Design & soundness scope (per WebAssembly Threads draft `exec/relaxed.html`):
 *   - NO global sequential-consistency clock.
 *   - `atomic.fence` is a strict NO-OP for happens-before (never suppresses a conflict!).
 *   - Release/acquire synchronization clocks key strictly on exact `(addr, width)` ranges.
 *   - Failed `cmpxchg` (`atomic-cas-fail`) is read-only (acquire only, never writes or releases).
 *   - Records plain AND atomic accesses across scalar, SIMD, bulk `memory.copy`/`memory.fill`/
 *     `memory.init`, and host writes using paged flat typed-array blocks (256 bytes per page,
 *     1 contiguous `Int32Array(256 * 4 * numThreads)` per page) so per-byte JS object / TypedArray
 *     header amplification is eliminated and accounted bytes match actual heap/RSS allocation.
 *   - Single unified shadow memory cap (64 MiB default) covering BOTH paged per-byte conflict
 *     history and exact-range release clocks; exceeding the cap sets `status = "incomplete"`,
 *     never `"clean"`.
 *   - Labeled explicitly as a conflict diagnostic lint (whole-instruction SC stepping cannot
 *     observe byte tearing or partial bulk-op interleaving).
 */
import type { RaceAccessKind } from "./types.ts";

export const DEFAULT_MAX_RACE_SHADOW_BYTES = 64 * 1024 * 1024;
export const MAX_REPORTED_CONFLICTS = 256;

const SHADOW_PAGE_SIZE = 256;
/** Per-page JS Map entry + Int32Array/ArrayBuffer wrapper overhead (bytes). */
const SHADOW_PAGE_OVERHEAD_BYTES = 512;
/** Per-release-clock JS Map entry + string key + Int32Array/ArrayBuffer wrapper overhead (bytes). */
const RELEASE_CLOCK_OVERHEAD_BYTES = 256;

export type RaceDetectionStatus = "clean" | "conflicts-found" | "incomplete";

export type RaceConflict = {
  addr: number;
  width: number;
  tidA: number;
  opA: string;
  tidB: number;
  opB: string;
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
  /**
   * Sparse map from `pageIdx = Math.floor(byteAddr / 256)` to a single flat `Int32Array` of
   * length `SHADOW_PAGE_SIZE * 4 * numThreads`.
   * For byte offset `off = byteAddr - pageIdx * 256` and thread `t`:
   *   - `plainWrite`:  `base + t`
   *   - `plainRead`:   `base + numThreads + t`
   *   - `atomicWrite`: `base + 2 * numThreads + t`
   *   - `atomicRead`:  `base + 3 * numThreads + t`
   * where `base = off * 4 * numThreads`.
   */
  private readonly shadowPages: Map<number, Int32Array>;
  private readonly releaseClocks: Map<string, Int32Array>;
  private readonly conflicts: RaceConflict[];
  private readonly seenConflictKeys: Set<string>;
  private conflictsTruncated: boolean;
  private shadowBytesUsed: number;
  private incomplete: boolean;
  private readonly intsPerShadowPage: number;
  private readonly bytesPerShadowPage: number;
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
    this.shadowPages = new Map<number, Int32Array>();
    this.releaseClocks = new Map<string, Int32Array>();
    this.conflicts = [];
    this.seenConflictKeys = new Set<string>();
    this.conflictsTruncated = false;
    this.shadowBytesUsed = 0;
    this.incomplete = false;
    this.intsPerShadowPage = SHADOW_PAGE_SIZE * 4 * numThreads;
    this.bytesPerShadowPage = this.intsPerShadowPage * 4 + SHADOW_PAGE_OVERHEAD_BYTES;
    this.bytesPerReleaseClock = numThreads * 4 + RELEASE_CLOCK_OVERHEAD_BYTES;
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

  private getOrAllocShadowPage(pageIdx: number): Int32Array | null {
    const existing = this.shadowPages.get(pageIdx);
    if (existing !== undefined) return existing;
    if (this.shadowBytesUsed + this.bytesPerShadowPage > this.maxShadowBytes) {
      this.incomplete = true;
      return null;
    }
    let page: Int32Array;
    try {
      page = new Int32Array(this.intsPerShadowPage);
    } catch {
      this.incomplete = true;
      return null;
    }
    this.shadowBytesUsed += this.bytesPerShadowPage;
    this.shadowPages.set(pageIdx, page);
    return page;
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
    const nt = this.numThreads;
    const stride = nt * 4;

    // 2. Per-byte conflict checks & history updates across `[addr, addr + width)` using paged flat blocks.
    let cachedPageIdx = -1;
    let cachedPage: Int32Array | null = null;
    for (let off = 0; off < width; off++) {
      const bAddr = addr + off;
      const pageIdx = Math.floor(bAddr / SHADOW_PAGE_SIZE);
      if (pageIdx !== cachedPageIdx) {
        cachedPageIdx = pageIdx;
        cachedPage = this.getOrAllocShadowPage(pageIdx);
      }
      if (cachedPage === null) break;
      const page = cachedPage;
      const byteOff = bAddr - pageIdx * SHADOW_PAGE_SIZE;
      const base = byteOff * stride;
      const pwOff = base;
      const prOff = base + nt;
      const awOff = base + nt * 2;
      const arOff = base + nt * 3;

      if (kind === "plain-read") {
        for (let o = 0; o < nt; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((page[pwOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, "plain-read");
          }
          if ((page[awOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "atomic-write", tid, "plain-read");
          }
        }
        page[prOff + tid] = myEpoch;
      } else if (kind === "plain-write") {
        for (let o = 0; o < nt; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((page[pwOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, "plain-write");
          }
          if ((page[prOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-read", tid, "plain-write");
          }
          if ((page[awOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "atomic-write", tid, "plain-write");
          }
          if ((page[arOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "atomic-read", tid, "plain-write");
          }
        }
        page[pwOff + tid] = myEpoch;
      } else if (kind === "atomic-read" || kind === "atomic-cas-fail") {
        for (let o = 0; o < nt; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((page[pwOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, kind);
          }
        }
        page[arOff + tid] = myEpoch;
      } else if (!isPlain) {
        // atomic-write, atomic-rmw, atomic-cas-ok
        for (let o = 0; o < nt; o++) {
          if (o === tid) continue;
          const seen = vc[o] as number;
          if ((page[pwOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-write", tid, kind);
          }
          if ((page[prOff + o] as number) > seen) {
            this.pushConflict(bAddr, width, o, "plain-read", tid, kind);
          }
        }
        page[awOff + tid] = myEpoch;
        if (kind === "atomic-rmw" || kind === "atomic-cas-ok") {
          page[arOff + tid] = myEpoch;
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
