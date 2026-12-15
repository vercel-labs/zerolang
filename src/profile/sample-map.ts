/**
 * Maps recorded sample addresses to the lines, labels, and label ranges of a hex
 * source, using the line framing `parseHexWithMap` builds.
 *
 * Nothing here decodes an instruction or changes a byte. An address becomes an offset
 * by subtracting the load address; the offset becomes a line by a binary search over
 * the byte map; the offset becomes a label range by the nearest label at or before it.
 * A sample outside the bytes is counted as unmapped with the reason, so the totals
 * always add up.
 *
 * A label range starts at the label's first byte and ends where the next label starts,
 * or at the end of the bytes. `rangeId` is the label that starts the range, which is the
 * only range identity a hex source has.
 */
import { lineAtOffset, type ByteSourceMap } from "../verify/source-map.ts";
import type { PerfSample } from "./perf-script.ts";

/** One source line that received samples, with the annotation the line carries. */
export type HotLine = {
  file: string;
  line: number;
  offset: number;
  spanKind: string;
  label: string | null;
  rangeId: string | null;
  authorComment: string;
  samples: number;
  period: number;
  sharePermille: number;
  periodSharePermille: number;
};

/** One labeled range of bytes that received samples. */
export type HotRange = {
  rangeId: string;
  startOffset: number;
  endOffset: number;
  samples: number;
  period: number;
  sharePermille: number;
  periodSharePermille: number;
};

/** An address that does not fall inside the bytes, and why. */
export type UnmappedIp = { ip: string; samples: number; period: number; reason: string };

/** The address map, totals, hot lines, hot ranges, and annotated listing. */
export type ProfileReport = {
  ok: true;
  code: "profiled";
  file: string;
  loadVa: string;
  samples: number;
  period: number;
  mappedSamples: number;
  mappedPeriod: number;
  unmappedSamples: number;
  unmappedPeriod: number;
  unmappedIps: UnmappedIp[];
  hotLines: HotLine[];
  hotRanges: HotRange[];
  listing: string[];
  limits: { hotLines: number; hotRanges: number };
};

const BELOW_LOAD_VA = "below-load-va";
const PAST_END = "past-end";

/** A part's share of a total in tenths of a percent, as `x.y%`. */
function percent(part: number, total: number): string {
  const permille = share(part, total);
  return String(Math.floor(permille / 10)) + "." + String(permille % 10) + "%";
}

/** A part's share of a total in permille, rounded to the nearest one. */
function share(part: number, total: number): number {
  return total === 0 ? 0 : Math.round((part / total) * 1000);
}

type Accumulator = { samples: number; period: number };

type LabelRange = {
  label: string;
  startByte: number;
  endByte: number;
  samples: number;
  period: number;
};

/** Every label opens a range that runs to the next label, or to the end of the bytes. */
function labelRanges(map: ByteSourceMap): LabelRange[] {
  const out: LabelRange[] = [];
  for (const record of map.lines) {
    if (record.label === null) {
      continue;
    }
    const previous = out.length > 0 ? (out[out.length - 1] as LabelRange) : null;
    if (previous !== null) {
      previous.endByte = record.startByte;
    }
    out.push({
      label: record.label,
      startByte: record.startByte,
      endByte: map.bytes.length,
      samples: 0,
      period: 0,
    });
  }
  return out;
}

/** The last range whose first byte is at or before the offset, by binary search. */
function rangeAt(ranges: readonly LabelRange[], offset: number): LabelRange | null {
  let low = 0;
  let high = ranges.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if ((ranges[mid] as LabelRange).startByte <= offset) {
      low = mid + 1;
    } else {
      high = mid;
    }
  }
  return low === 0 ? null : (ranges[low - 1] as LabelRange);
}

function addUnmapped(table: Map<string, UnmappedIp>, sample: PerfSample, reason: string): void {
  const key = "0x" + sample.ip.toString(16);
  const found = table.get(key);
  if (found === undefined) {
    table.set(key, { ip: key, samples: 1, period: sample.period, reason });
    return;
  }
  found.samples += 1;
  found.period += sample.period;
}

function sortUnmapped(table: Map<string, UnmappedIp>): UnmappedIp[] {
  const out: UnmappedIp[] = [];
  table.forEach((found) => {
    out.push(found);
  });
  out.sort((a, b) => (b.period !== a.period ? b.period - a.period : a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0));
  return out;
}

/**
 * Builds the report. `top` is how many hot lines and hot ranges the report keeps; the
 * totals, the unmapped addresses, and the listing always cover every sample.
 */
export function profileWithMap(map: ByteSourceMap, samples: readonly PerfSample[], loadVa: number, top: number): ProfileReport {
  const lines = new Map<number, Accumulator>();
  const ranges = labelRanges(map);
  const unmapped = new Map<string, UnmappedIp>();
  let totalPeriod = 0;
  let mappedSamples = 0;
  let mappedPeriod = 0;

  for (const sample of samples) {
    totalPeriod += sample.period;
    if (Number.isSafeInteger(sample.ip) === false || sample.ip < loadVa) {
      addUnmapped(unmapped, sample, BELOW_LOAD_VA);
      continue;
    }
    const offset = sample.ip - loadVa;
    const line = offset < map.bytes.length ? lineAtOffset(map, offset) : null;
    if (line === null) {
      addUnmapped(unmapped, sample, PAST_END);
      continue;
    }
    mappedSamples += 1;
    mappedPeriod += sample.period;
    const found = lines.get(line.line);
    if (found === undefined) {
      lines.set(line.line, { samples: 1, period: sample.period });
    } else {
      found.samples += 1;
      found.period += sample.period;
    }
    const range = rangeAt(ranges, offset);
    if (range !== null) {
      range.samples += 1;
      range.period += sample.period;
    }
  }

  const hotLines: HotLine[] = [];
  for (const record of map.lines) {
    const found = lines.get(record.line);
    if (found === undefined) {
      continue;
    }
    hotLines.push({
      file: record.file,
      line: record.line,
      offset: record.startByte,
      spanKind: record.spanKind,
      label: record.label,
      rangeId: enclosingLabel(ranges, record.startByte),
      authorComment: record.comment,
      samples: found.samples,
      period: found.period,
      sharePermille: share(found.samples, samples.length),
      periodSharePermille: share(found.period, totalPeriod),
    });
  }
  hotLines.sort((a, b) => {
    if (b.samples !== a.samples) {
      return b.samples - a.samples;
    }
    if (b.period !== a.period) {
      return b.period - a.period;
    }
    return a.offset - b.offset;
  });

  const hotRanges: HotRange[] = [];
  for (const range of ranges) {
    hotRanges.push({
      rangeId: range.label,
      startOffset: range.startByte,
      endOffset: range.endByte,
      samples: range.samples,
      period: range.period,
      sharePermille: share(range.samples, samples.length),
      periodSharePermille: share(range.period, totalPeriod),
    });
  }
  hotRanges.sort((a, b) => {
    if (b.samples !== a.samples) {
      return b.samples - a.samples;
    }
    if (b.period !== a.period) {
      return b.period - a.period;
    }
    return a.startOffset - b.startOffset;
  });

  return {
    ok: true,
    code: "profiled",
    file: map.file,
    loadVa: "0x" + loadVa.toString(16),
    samples: samples.length,
    period: totalPeriod,
    mappedSamples,
    mappedPeriod,
    unmappedSamples: samples.length - mappedSamples,
    unmappedPeriod: totalPeriod - mappedPeriod,
    unmappedIps: sortUnmapped(unmapped),
    hotLines: hotLines.slice(0, top),
    hotRanges: hotRanges.slice(0, top),
    listing: listing(map, lines, samples.length),
    limits: { hotLines: top, hotRanges: top },
  };
}

function enclosingLabel(ranges: readonly LabelRange[], offset: number): string | null {
  const found = rangeAt(ranges, offset);
  return found === null ? null : found.label;
}

/** Every source line, prefixed with its sample share and count. */
function listing(map: ByteSourceMap, lines: Map<number, Accumulator>, total: number): string[] {
  const out: string[] = [];
  for (const record of map.lines) {
    const found = lines.get(record.line);
    const samples = found === undefined ? 0 : found.samples;
    out.push(percent(samples, total).padStart(6, " ") + " " + String(samples).padStart(6, " ") + " " + record.rawText);
  }
  return out;
}
