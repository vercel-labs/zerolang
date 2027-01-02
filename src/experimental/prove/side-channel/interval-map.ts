/**
 * Disjoint sorted half-open byte-interval taint map (`[start, end)`) for side-channel
 * memory-region taint tracking and span erasure across x86-64, AArch64, and WebAssembly.
 *
 * Precedent:
 *   - Cousot & Cousot (POPL 1977), abstract interpretation over bounded disjunctive interval sets.
 *   - Reps, Balakrishnan, Lim (VSA, VMCAI 2006 / TOPLAS 2010), region-partitioned byte-range stores.
 *   - LLVM MemoryLocation / DeadStoreElimination exact byte-interval tracking.
 *
 * Representation (`RegionTaintMap`):
 *   - `uniform === true`: the entire region (including unknown/dynamic spans `[0, spanParam)`) is
 *     secret-tainted. For a fixed-span region of size `N`, `uniform === true` represents `[0, N)`.
 *   - `uniform === false && intervals.length === 0`: every byte in the region is Public (`0`).
 *   - `uniform === false && intervals.length > 0`: strictly sorted, disjoint, non-adjacent
 *     half-open intervals `[start, end)` (`0 <= start < end`, `iv[i].end < iv[i+1].start`) of
 *     secret-tainted bytes; every byte outside those intervals is Public (`0`).
 *
 * Fail-closed boundedness:
 *   - At most `MAX_REGION_TAINT_INTERVALS` intervals are kept per region; exceeding the cap
 *     soundly widens to `uniform = true` (`⊤`).
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */

export type ByteInterval = {
  readonly start: number;
  readonly end: number;
};

export type RegionTaintMap = {
  readonly uniform: boolean;
  readonly intervals: readonly ByteInterval[];
};

export const MAX_REGION_TAINT_INTERVALS = 128;

/** Approximate memory cost (bytes) charged per stored interval against the taint byte budget. */
export const BYTES_PER_TAINT_INTERVAL = 16;

export const EMPTY_REGION_TAINT: RegionTaintMap = {
  uniform: false,
  intervals: [],
};

export const UNIFORM_REGION_TAINT: RegionTaintMap = {
  uniform: true,
  intervals: [],
};

export function regionTaintIsDirty(m: RegionTaintMap): boolean {
  return m.uniform || m.intervals.length > 0;
}

export function regionTaintEquals(a: RegionTaintMap, b: RegionTaintMap): boolean {
  if (a === b) return true;
  if (a.uniform !== b.uniform) return false;
  if (a.uniform) return true;
  if (a.intervals.length !== b.intervals.length) return false;
  for (let i = 0; i < a.intervals.length; i++) {
    const ai = a.intervals[i] as ByteInterval;
    const bi = b.intervals[i] as ByteInterval;
    if (ai.start !== bi.start || ai.end !== bi.end) return false;
  }
  return true;
}

export function regionTaintOverlapsRange(m: RegionTaintMap, start: number, end: number): boolean {
  if (end <= start) return false;
  if (m.uniform) return true;
  for (let i = 0; i < m.intervals.length; i++) {
    const iv = m.intervals[i] as ByteInterval;
    if (iv.end <= start) continue;
    if (iv.start >= end) break;
    return true;
  }
  return false;
}

function finalizeIntervals(
  merged: ByteInterval[],
  fixedSpan: number | null,
): RegionTaintMap {
  if (merged.length === 0) return EMPTY_REGION_TAINT;
  if (
    fixedSpan !== null &&
    fixedSpan > 0 &&
    merged.length === 1 &&
    (merged[0] as ByteInterval).start === 0 &&
    (merged[0] as ByteInterval).end >= fixedSpan
  ) {
    return UNIFORM_REGION_TAINT;
  }
  if (merged.length > MAX_REGION_TAINT_INTERVALS) {
    return UNIFORM_REGION_TAINT;
  }
  return { uniform: false, intervals: merged };
}

export function regionTaintAddRange(
  m: RegionTaintMap,
  rawStart: number,
  rawEnd: number,
  fixedSpan: number | null,
): RegionTaintMap {
  if (rawEnd <= rawStart) return m;
  if (m.uniform) return m;
  const start = rawStart < 0 ? 0 : rawStart;
  const end = fixedSpan !== null && rawEnd > fixedSpan ? fixedSpan : rawEnd;
  if (end <= start) return m;

  const out: ByteInterval[] = [];
  let insStart = start;
  let insEnd = end;
  let inserted = false;

  for (let i = 0; i < m.intervals.length; i++) {
    const iv = m.intervals[i] as ByteInterval;
    if (iv.end < insStart) {
      out.push(iv);
    } else if (iv.start > insEnd) {
      if (!inserted) {
        out.push({ start: insStart, end: insEnd });
        inserted = true;
      }
      out.push(iv);
    } else {
      if (iv.start < insStart) insStart = iv.start;
      if (iv.end > insEnd) insEnd = iv.end;
    }
  }
  if (!inserted) {
    out.push({ start: insStart, end: insEnd });
  }
  return finalizeIntervals(out, fixedSpan);
}

export function regionTaintSubtractRange(
  m: RegionTaintMap,
  start: number,
  end: number,
  fixedSpan: number | null,
): RegionTaintMap {
  if (end <= start) return m;
  if (!m.uniform && m.intervals.length === 0) return m;

  let src: readonly ByteInterval[];
  if (m.uniform) {
    // Dynamic-span uniform taint (`fixedSpan === null`) cannot be partially cleared by a constant byte write.
    if (fixedSpan === null) return m;
    if (fixedSpan <= 0) return EMPTY_REGION_TAINT;
    if (start <= 0 && end >= fixedSpan) return EMPTY_REGION_TAINT;
    src = [{ start: 0, end: fixedSpan }];
  } else {
    src = m.intervals;
  }

  const out: ByteInterval[] = [];
  for (let i = 0; i < src.length; i++) {
    const iv = src[i] as ByteInterval;
    if (iv.end <= start || iv.start >= end) {
      out.push(iv);
    } else {
      if (iv.start < start) {
        out.push({ start: iv.start, end: start });
      }
      if (iv.end > end) {
        out.push({ start: end, end: iv.end });
      }
    }
  }
  return finalizeIntervals(out, fixedSpan);
}

export function regionTaintJoin(
  a: RegionTaintMap,
  b: RegionTaintMap,
  fixedSpan: number | null,
): RegionTaintMap {
  if (a.uniform || b.uniform) return UNIFORM_REGION_TAINT;
  if (a.intervals.length === 0) return b;
  if (b.intervals.length === 0) return a;
  if (a === b) return a;

  const out: ByteInterval[] = [];
  let ia = 0;
  let ib = 0;
  const pushMerged = (iv: ByteInterval): void => {
    if (out.length === 0) {
      out.push(iv);
      return;
    }
    const last = out[out.length - 1] as ByteInterval;
    if (iv.start <= last.end) {
      if (iv.end > last.end) {
        out[out.length - 1] = { start: last.start, end: iv.end };
      }
    } else {
      out.push(iv);
    }
  };

  while (ia < a.intervals.length && ib < b.intervals.length) {
    const va = a.intervals[ia] as ByteInterval;
    const vb = b.intervals[ib] as ByteInterval;
    if (va.start <= vb.start) {
      pushMerged(va);
      ia += 1;
    } else {
      pushMerged(vb);
      ib += 1;
    }
  }
  while (ia < a.intervals.length) {
    pushMerged(a.intervals[ia] as ByteInterval);
    ia += 1;
  }
  while (ib < b.intervals.length) {
    pushMerged(b.intervals[ib] as ByteInterval);
    ib += 1;
  }
  return finalizeIntervals(out, fixedSpan);
}

/**
 * Sorts and coalesces a list of raw half-open byte intervals into canonical disjoint intervals.
 */
export function normalizeByteIntervals(raw: readonly ByteInterval[]): ByteInterval[] {
  const valid: ByteInterval[] = [];
  for (let i = 0; i < raw.length; i++) {
    const iv = raw[i] as ByteInterval;
    if (iv.start >= 0 && iv.end > iv.start) {
      valid.push(iv);
    }
  }
  for (let i = 1; i < valid.length; i++) {
    const cur = valid[i] as ByteInterval;
    let j = i - 1;
    while (j >= 0 && (valid[j] as ByteInterval).start > cur.start) {
      valid[j + 1] = valid[j] as ByteInterval;
      j -= 1;
    }
    valid[j + 1] = cur;
  }
  const merged: ByteInterval[] = [];
  for (let i = 0; i < valid.length; i++) {
    const iv = valid[i] as ByteInterval;
    if (merged.length === 0) {
      merged.push(iv);
    } else {
      const last = merged[merged.length - 1] as ByteInterval;
      if (iv.start <= last.end) {
        if (iv.end > last.end) {
          merged[merged.length - 1] = { start: last.start, end: iv.end };
        }
      } else {
        merged.push(iv);
      }
    }
  }
  return merged;
}

/**
 * Returns the lowest tainted byte offset in `m` not covered by canonical sorted `covered`,
 * or `-1` when every byte in `m` is covered. Caller handles `m.uniform === true` separately.
 */
export function firstUncoveredTaintedByte(
  m: RegionTaintMap,
  covered: readonly ByteInterval[],
): number {
  if (m.uniform) return 0;
  let ci = 0;
  for (let i = 0; i < m.intervals.length; i++) {
    const iv = m.intervals[i] as ByteInterval;
    let reach = iv.start;
    while (ci < covered.length && (covered[ci] as ByteInterval).end <= reach) {
      ci += 1;
    }
    let cj = ci;
    while (reach < iv.end && cj < covered.length) {
      const cov = covered[cj] as ByteInterval;
      if (cov.start > reach) return reach;
      if (cov.end > reach) reach = cov.end;
      if (reach < iv.end) cj += 1;
    }
    if (reach < iv.end) return reach;
  }
  return -1;
}
