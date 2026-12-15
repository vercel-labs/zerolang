/**
 * Reads a recorded sample stream from `perf script`.
 *
 * `perf script` prints its fields in a fixed order, whatever order `-F` names them in.
 * On Linux x86_64 that order puts the period first and the address last:
 *
 *   `period event: address`   `perf script -F ip,period,event`, then the symbol and the
 *                             object it came from when those fields are asked for.
 *   `period address`          `perf script -F ip,period`, with no event field.
 *   `address`                 `perf script -F ip`.
 *   `comm tid time: period    `perf script` with its default fields.
 *    event: address sym (dso)`
 *
 * A hand-written pair list is also read, as `address period [event]`. The two orders are
 * told apart without guessing: a field starting with `0x` is an address, a field holding
 * only decimal digits is a period, and a field holding a hex digit is an address.
 *
 * Blank lines and lines starting with `#` are ignored. An address is hex, up to 16
 * digits, with or without `0x`. An address above 2^53 - 1 cannot be held exactly by a
 * JavaScript number; it is still a sample, and it is reported by the digits written, so
 * a kernel address is counted rather than refused. A line that fits no layout is refused
 * with its line number and the field that should have been an address, and a recording
 * with no samples is refused. Nothing here decodes an instruction or moves a byte.
 */

/** One sample: the address as written, its value, its period, and the event it counts. */
export type PerfSample = {
  /** The address as a number. Exact up to 2^53 - 1; above that it is only an upper bound. */
  ip: number;
  /** The address as written, lowercase hex without `0x`, so a wide address is exact. */
  ipText: string;
  /** The weight `perf` recorded. A sample with no period counts once. */
  period: number;
  /** The event name `perf` wrote, without its trailing colon; empty when absent. */
  event: string;
};

export type PerfScriptResult = { ok: true; samples: PerfSample[] } | { ok: false; line: number; text: string };

/** The code a refused recording reports. */
export const PERF_BAD_IP = "perf-bad-ip";
/** The code a recording with no samples reports. */
export const PERF_EMPTY = "perf-empty";

type LineRead = { kind: "skip" } | { kind: "sample"; sample: PerfSample } | { kind: "bad"; token: string };

type Address = { value: number; text: string };

const HEX = /^[0-9a-fA-F]{1,16}$/;
const DECIMAL = /^[0-9]{1,15}$/;

/** Reads a hex address with or without `0x`, or null when the field is not one. */
function readAddress(field: string): Address | null {
  const digits = field.startsWith("0x") || field.startsWith("0X") ? field.slice(2) : field;
  if (HEX.test(digits) === false) {
    return null;
  }
  return { value: parseInt(digits, 16), text: digits.toLowerCase() };
}

function readCount(field: string): number | null {
  if (DECIMAL.test(field) === false) {
    return null;
  }
  const value = Number(field);
  return Number.isSafeInteger(value) ? value : null;
}

function sample(address: Address, period: number, event: string): LineRead {
  return { kind: "sample", sample: { ip: address.value, ipText: address.text, period, event } };
}

/**
 * `period event: address`, scanning from the right so the event field nearest the address
 * wins and the timestamp of the default layout is passed over.
 */
function readEventForm(tokens: readonly string[]): LineRead | null {
  for (let index = tokens.length - 2; index >= 1; index--) {
    const event = tokens[index] as string;
    if (event.length < 2 || event.endsWith(":") === false) {
      continue;
    }
    const period = readCount(tokens[index - 1] as string);
    if (period === null) {
      continue;
    }
    const address = readAddress(tokens[index + 1] as string);
    if (address === null) {
      continue;
    }
    return sample(address, period, event.slice(0, event.length - 1));
  }
  return null;
}

/**
 * `period address`, `address period [event]`, `address`, or `address sym (dso)`.
 *
 * A two-field line is read in `perf`'s order, period first, unless the address carries
 * an `0x` prefix. A first field holding only decimal digits is therefore a period, and
 * `0x` is how a hand-written pair list says that its address comes first.
 */
function readFields(tokens: readonly string[]): LineRead {
  const first = tokens[0] as string;
  const second = tokens.length > 1 ? (tokens[1] as string) : null;
  const third = tokens.length > 2 ? (tokens[2] as string) : "";
  const address = readAddress(first);

  if (second === null) {
    return address === null ? { kind: "bad", token: first } : sample(address, 1, "");
  }

  if (first.startsWith("0x")) {
    if (address === null) {
      return { kind: "bad", token: first };
    }
    const period = readCount(second);
    return sample(address, period === null ? 1 : period, third);
  }

  if (DECIMAL.test(first)) {
    const late = readAddress(second);
    if (late !== null) {
      /* `perf script -F ip,period` with no event field. */
      return sample(late, Number(first), third);
    }
    const shown = second.endsWith(":") && tokens.length > 2 ? (tokens[2] as string) : second;
    return { kind: "bad", token: shown };
  }

  if (address === null) {
    return { kind: "bad", token: first };
  }
  if (DECIMAL.test(second)) {
    return sample(address, Number(second), third);
  }
  if (readAddress(second) !== null) {
    return { kind: "bad", token: second };
  }
  if (second.endsWith(":")) {
    /* An event field with nothing usable after it. */
    return { kind: "bad", token: tokens.length > 2 ? (tokens[2] as string) : second };
  }
  /* No period was written: an address followed by a symbol. */
  return sample(address, 1, "");
}

function readLine(raw: string): LineRead {
  const text = raw.trim();
  if (text.length === 0 || text.startsWith("#")) {
    return { kind: "skip" };
  }
  const tokens = text.split(/\s+/);
  const eventForm = readEventForm(tokens);
  if (eventForm !== null) {
    return eventForm;
  }
  return readFields(tokens);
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
