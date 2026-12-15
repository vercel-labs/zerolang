/**
 * Reads a recorded sample stream from `perf script`.
 *
 * Two layouts are accepted, both written by `perf script` on Linux x86_64:
 *
 *   `ip period event`       from `perf script -F ip,period,event`. The period is
 *                           optional; anything after it is read as the event name.
 *
 *   a header line           from `perf script` with its default fields. The header
 *                           holds `<period> <event>:`, and the instruction pointer is
 *                           the first address after it; the symbol and the object
 *                           follow, and are not read.
 *
 * Blank lines and lines starting with `#` are ignored. An address is hex, with or
 * without `0x`, and the field after a header's event is never read as a period. A line
 * that fits neither layout is refused with its line number and the token that was not
 * an address. A sample with no period counts once; a recording with no samples is
 * refused.
 *
 * The period is the weight `perf` recorded for the sample. Nothing here decodes an
 * instruction, moves a byte, or consults a decoder.
 */

/** One sample: the instruction pointer, its period, and the event it counts. */
export type PerfSample = { ip: number; period: number; event: string };

export type PerfScriptResult = { ok: true; samples: PerfSample[] } | { ok: false; line: number; text: string };

/** The code a refused recording reports. */
export const PERF_BAD_IP = "perf-bad-ip";
/** The code a recording with no samples reports. */
export const PERF_EMPTY = "perf-empty";

type LineRead = { kind: "skip" } | { kind: "sample"; sample: PerfSample } | { kind: "bad"; token: string };

type Header = { period: number; event: string; next: number };

const HEX = /^[0-9a-fA-F]{1,16}$/;
const COUNT = /^[0-9]{1,15}$/;

/** Reads a hex address with or without `0x`, or null when the token is not one. */
function readAddress(token: string): number | null {
  const digits = token.startsWith("0x") || token.startsWith("0X") ? token.slice(2) : token;
  if (HEX.test(digits) === false) {
    return null;
  }
  const value = parseInt(digits, 16);
  return Number.isSafeInteger(value) ? value : null;
}

function readCount(token: string): number | null {
  if (COUNT.test(token) === false) {
    return null;
  }
  const value = Number(token);
  return Number.isSafeInteger(value) ? value : null;
}

/**
 * Finds the header's period: the field before the one that ends in `:`. The field after
 * the event is the address the header names, or the symbol when the address came first.
 */
function readHeader(tokens: readonly string[]): Header | null {
  for (let index = 1; index < tokens.length; index++) {
    const before = tokens[index - 1] as string;
    if (before.length < 2 || before.endsWith(":") === false) {
      continue;
    }
    const period = readCount(tokens[index] as string);
    if (period === null) {
      return null;
    }
    return { period, event: before.slice(0, before.length - 1), next: index + 1 };
  }
  return null;
}

/** The first address after the header, before any symbol or `(` dso field. */
function readHeaderAddress(tokens: readonly string[], from: number): number | null {
  for (let index = from; index < tokens.length; index++) {
    const token = tokens[index] as string;
    if (token.startsWith("(")) {
      return null;
    }
    const address = readAddress(token);
    if (address !== null) {
      return address;
    }
  }
  return null;
}

/**
 * The line is a sample from `-F ip,period,event`, or a header line that carries its
 * address after the event.
 */
function readLine(raw: string): LineRead {
  const text = raw.trim();
  if (text.length === 0 || text.startsWith("#")) {
    return { kind: "skip" };
  }
  const tokens = text.split(/\s+/);
  const header = readHeader(tokens);
  if (header !== null) {
    const ip = readHeaderAddress(tokens, header.next);
    if (ip === null) {
      const shown = header.next < tokens.length ? (tokens[header.next] as string) : (tokens[0] as string);
      return { kind: "bad", token: shown };
    }
    return { kind: "sample", sample: { ip, period: header.period, event: header.event } };
  }

  const leading = readAddress(tokens[0] as string);
  if (leading === null) {
    return { kind: "bad", token: tokens[0] as string };
  }
  const period = tokens.length > 1 ? readCount(tokens[1] as string) : null;
  if (period === null) {
    /* The field after the address is a symbol, as in `ip sym (dso)`, so the line
     * carries no period of its own: the sample counts once. */
    return { kind: "sample", sample: { ip: leading, period: 1, event: "" } };
  }
  const event = tokens.length > 2 ? (tokens[2] as string) : "";
  return { kind: "sample", sample: { ip: leading, period, event } };
}

export function parsePerfScript(text: string): PerfScriptResult {
  const lines = text.split("\n");
  const samples: PerfSample[] = [];

  for (let index = 0; index < lines.length; index++) {
    const read = readLine(lines[index] as string);
    if (read.kind === "skip") {
      continue;
    }
    if (read.kind === "bad") {
      return { ok: false, line: index + 1, text: read.token };
    }
    samples.push(read.sample);
  }

  if (samples.length === 0) {
    return { ok: false, line: 0, text: "" };
  }
  return { ok: true, samples };
}
