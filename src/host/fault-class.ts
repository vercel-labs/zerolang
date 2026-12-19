/**
 * What a faulting address means.
 *
 * A fault arrives as a signal, a faulting address, and the stop the tracer took. The
 * region table the helper reports says what lives at that address: the code, the input and
 * the guard page after it, the stack and the guard page below it, or a segment of a whole
 * program. The classifier reads the address and that table, and nothing else. It does not
 * decode the instruction at the faulting `rip`, and it needs no verifier profile.
 *
 * The classes are properties of the address:
 *
 *   `null-near-deref`      the address is below 4096, the range a null access reaches.
 *   `input-oob-past-end`   the address is in the guard page after the input.
 *   `input-write-readonly` the address is in the read-only input.
 *   `stack-guard-overflow` the address is in the guard page below the stack.
 *   `code-write-wx`        the address is in a readable, executable region.
 *   `unmapped`             no class claims the address.
 *
 * The last three are named from the region alone. A readable region refuses only a write,
 * so a fault inside one can only be a write; nothing in the stop is needed to say so, and
 * `unmapped` covers an address that is not in the table, including one inside a writable
 * region, where no class in this vocabulary applies.
 */
import { DEFAULT_ARCH } from "../arch/descriptor.ts";
import type { GuestRegion, GuestRun } from "./protocol.ts";

export type { GuestRegion };

export type FaultClass =
  | "null-near-deref"
  | "input-oob-past-end"
  | "input-write-readonly"
  | "stack-guard-overflow"
  | "segment-guard-oob"
  | "code-write-wx"
  | "unmapped";

export type FaultInput = {
  outcome: string;
  signal: number;
  addr: string;
  rip: string;
  registers: Record<string, string>;
  regions: readonly GuestRegion[];
};

/** The first page a null access reaches. */
const NULL_PAGE: number = DEFAULT_ARCH.pageBytes;
const SIGILL: number = 4;
const SIGFPE: number = 8;

/** Parse a `0x`-prefixed or bare hex address; null when it is neither. */
export function parseAddress(text: string): number | null {
  if (typeof text !== "string") return null;
  const digits: string = text.startsWith("0x") || text.startsWith("0X") ? text.slice(2) : text;
  if (/^[0-9a-fA-F]+$/.test(digits) === false) return null;
  const value: number = parseInt(digits, 16);
  return Number.isSafeInteger(value) ? value : null;
}

/** The region that holds `addr`, or null. `[base, base + size)` with no gaps. */
export function regionOf(regions: readonly GuestRegion[], addr: number): GuestRegion | null {
  for (const region of regions) {
    const base: number | null = parseAddress(region.base);
    if (base === null) continue;
    if (addr >= base && addr < base + region.size) return region;
  }
  return null;
}

/**
 * One class for a memory fault, or null when the run did not fault and when the signal
 * came from an instruction rather than a data access: an illegal instruction or an
 * arithmetic exception has no address to classify.
 */
export function classifyFault(input: FaultInput): FaultClass | null {
  if (input.outcome !== "fault") return null;
  if (input.signal === SIGILL || input.signal === SIGFPE) return null;
  const addr: number | null = parseAddress(input.addr);
  if (addr === null) return "unmapped";
  if (addr < NULL_PAGE) return "null-near-deref";
  const region: GuestRegion | null = regionOf(input.regions, addr);
  if (region === null) return "unmapped";
  if (region.name === "input-guard") return "input-oob-past-end";
  if (region.name === "stack-guard") return "stack-guard-overflow";
  if (region.name === "segment-guard") return "segment-guard-oob";
  if (region.perms === "rx") return "code-write-wx";
  if (region.name === "input") return "input-write-readonly";
  return "unmapped";
}

/**
 * The offset in the program's source that a fault names. A whole program runs at the
 * addresses its headers give, so the byte it stopped on is the file offset of the region
 * that holds it plus the distance from that region's start. An address in no region has no
 * source line.
 */
export function imageOffsetOf(run: GuestRun): number | null {
  if (run.fault === null) return null;
  const rip: number | null = parseAddress(run.fault.rip);
  if (rip === null) return null;
  const region: GuestRegion | null = regionOf(run.regions, rip);
  if (region === null) return null;
  const base: number | null = parseAddress(region.base);
  if (base === null || region.fileOffset === null || rip < base) return null;
  return region.fileOffset + (rip - base);
}

/** What a reader wants from one run: the class of the fault and the region it landed in. */
export type FaultTriage = {
  faultClass: FaultClass | null;
  faultRegion: GuestRegion | null;
};

/**
 * Triage one run. A run that did not fault reports two nulls, so a report has one shape
 * whether the guest failed or finished.
 */
export function triageRun(run: GuestRun): FaultTriage {
  if (run.fault === null) return { faultClass: null, faultRegion: null };
  const faultClass: FaultClass | null = classifyFault({
    outcome: run.outcome,
    signal: run.signal ?? 0,
    addr: run.fault.addr,
    rip: run.fault.rip,
    registers: run.fault.registers,
    regions: run.regions,
  });
  const addr: number | null = parseAddress(run.fault.addr);
  const faultRegion: GuestRegion | null = addr === null ? null : regionOf(run.regions, addr);
  return { faultClass, faultRegion };
}
