/**
 * Contract-driven planning for catalog cases.
 *
 * A plan turns one `zerolang-catalog-cases-v2` case into the exact machine state its
 * contract names: a single input image holding every named buffer, one register value per
 * parameter, and the expected return values and post images to compare afterwards. The
 * planner is pure, so both execution backends (guest-exec for Linux x86-64 and the built-in
 * AArch64 emulator) consume the same plan and a test can check the layout without a guest.
 */
import { parseHexInput } from "../verify/parse-hex.ts";
import type { BufferSpec, BufferWord, CaseParamArg, CaseReturnExpectation, CatalogCase } from "./cases.ts";
import type { ContractParam, RoutineContract } from "./schema.ts";

export type PlannedRegister = { name: string; kind: "int"; reg: string; lo: number; hi: number };
export type PlannedSpan = { name: string; kind: "span"; reg: string; offset: number; len: number };
/** A float or four-float parameter, which the ABI passes in a vector register. */
export type PlannedVector = { name: string; kind: "vec"; reg: string; bytes: number[] };
export type PlannedParam = PlannedRegister | PlannedSpan | PlannedVector;

export type PlannedBuffer = { name: string; offset: number; bytes: number[]; writable: boolean };

export type PlannedExpectation =
  | { name: string; kind: "null" }
  | { name: string; kind: "int"; dec: string; lo: number; hi: number }
  | { name: string; kind: "ptr"; buffer: string; offset: number }
  | { name: string; kind: "param"; param: string }
  | { name: string; kind: "f32" | "f64" | "vec4f"; bytes: number[]; tolerance?: number };

export type CasePlan = {
  name: string;
  image: number[];
  buffers: PlannedBuffer[];
  params: PlannedParam[];
  returns: PlannedExpectation[];
  /** The contract register each named return is read from. */
  returnRegs: Record<string, string>;
  /** Initial vector registers, by name, each padded to the 16-byte register width. */
  vecs: Record<string, number[]>;
  post: { buffer: string; bytes: number[] }[];
  /** When set, post images are compared as float lanes within this tolerance. */
  postTolerance?: number;
  /** Set when the image holds pointers into itself, so the run must land where the case says. */
  inputAddr?: number;
  /** Syscalls the case lets its leaf call, beyond the leaf's own set. */
  syscalls?: readonly string[];
  /** True when the case's steps are calls of one process rather than separate runs. */
  sameProcess?: boolean;
  /** The bytes the routine reads at fd 3, and what it must write to fd 4. */
  pipeIn?: string;
  pipeOut?: string;
  /** True when the case gives the routine its output pipe and discards what it writes. */
  pipeOutSink?: boolean;
  /** True when the case asks for a writable mapping even though its contract reads the buffer. */
  rwInput?: boolean;
  /** Files the guest must find in its read-only fixture directory. */
  files?: Record<string, string>;
  /** Code the case supplies, as plain hex, and the base the helper maps it at. */
  extraCode?: string;
  extraCodeBase: number;
  target: string;
};

export type PlanResult = { ok: true; plan: CasePlan } | { ok: false; code: string; message: string };

const BUFFER_ALIGN = 16;

/**
 * Where the helper maps the code a case supplies. The mapping owns a guard page below the code,
 * so its first byte is one page above the base the helper is given; both sides read this
 * constant, and the helper's own comment says the same.
 */
export const EXTRA_CODE_ADDRESS = 0x11001000;

function bytesOf(hex: string): number[] | null {
  if (hex.trim().length === 0) return [];
  const parsed = parseHexInput(hex);
  return parsed.ok ? parsed.bytes : null;
}

/** Splits a canonical decimal string into 64-bit low and high words without BigInt. */
export function splitU64(dec: string): { lo: number; hi: number } {
  let hi = 0;
  let rem = "";
  for (const ch of dec) {
    const cur = rem + ch;
    const q = Math.floor(Number(cur) / 4294967296);
    const r = Number(cur) - q * 4294967296;
    hi = hi * 10 + q;
    rem = String(r);
  }
  return { lo: Number(rem), hi };
}

function alignUp(value: number, align: number): number {
  return align <= 1 ? value : Math.ceil(value / align) * align;
}

function isWritable(param: ContractParam): boolean {
  return (param.kind === "ptr" || param.kind === "struct_ptr") && (param.access === "write" || param.access === "readwrite");
}

/**
 * Plans one case against its contract. Buffers are laid out in declaration order, each
 * aligned to the strictest alignment any parameter pointing into it declares. A parameter
 * shape the backends cannot marshal yet is refused as `case-unsupported`, never skipped.
 */
/**
 * Every call a case makes, in order. A single-call case yields one plan; a case with steps
 * yields one plan per step, all over the same buffer layout, so the image a step leaves
 * behind is the image the next step reads.
 */
type CaseLayout = {
  buffers: PlannedBuffer[];
  bufferByName: Map<string, PlannedBuffer>;
  image: number[];
  pinned: boolean;
  base: number;
  /** Where the case's own code is mapped, so a parameter naming it gets a real address. */
  extraCodeBase: number;
};

/** One step's worth of expectations, as the planner reads them. */
type PlannedStep = {
  params: Record<string, CaseParamArg>;
  returns: Record<string, CaseReturnExpectation>;
  post: Record<string, BufferSpec>;
  postTolerance?: number;
};

/** Where a pinned run places its image, matching the helper's right-aligned mapping. */
const PAGE_BYTES = 4096;
/* A hole in a leaf run's address space, well clear of the code, stack and input defaults. */
const INPUT_PIN = 0x2000_0000_0000;

function inputBaseFor(pin: number, length: number): number {
  const pages = length === 0 ? 0 : Math.ceil(length / PAGE_BYTES) * PAGE_BYTES;
  return pin + PAGE_BYTES + pages - length;
}

/** A word as a 64-bit value: a literal, or the address of a buffer plus an offset. */
function wordValue(word: BufferWord, layout: CaseLayout): number | null {
  if (typeof word === "number") return Number.isSafeInteger(word) && word >= 0 ? word : null;
  const target = layout.bufferByName.get(word.buffer);
  if (target === undefined) return null;
  return layout.base + target.offset + word.offset;
}

/**
 * The image and buffer offsets for a whole case, shared by every step it makes. One layout for
 * the case is what keeps a pointer a step stored true for the steps after it, and gives every
 * step's parameters the alignment the offsets were chosen for.
 */
function planLayout(
  one: CatalogCase,
  contract: RoutineContract,
  steps: readonly PlannedStep[],
): { ok: true; layout: CaseLayout } | { ok: false; code: string; message: string } {
  const bufferNames = Object.keys(one.buffers);
  const alignFor = new Map<string, number>();
  for (const step of steps) {
    for (const p of contract.abi.params) {
      const arg = step.params[p.name];
      if (arg === undefined || arg.kind !== "span") continue;
      const current = alignFor.get(arg.buffer) ?? BUFFER_ALIGN;
      const own = p.kind === "ptr" || p.kind === "struct_ptr" ? p.align : 1;
      alignFor.set(arg.buffer, Math.max(current, own, BUFFER_ALIGN));
    }
  }

  const buffers: PlannedBuffer[] = [];
  const image: number[] = [];
  for (const name of bufferNames) {
    const spec = one.buffers[name] as BufferSpec;
    const bytes = typeof spec === "string" ? bytesOf(spec) : new Array<number>(spec.size).fill(0);
    if (bytes === null) return { ok: false, code: "case-buffer-hex", message: `buffer ${name} is not hexadecimal` };
    const offset = alignUp(image.length, alignFor.get(name) ?? BUFFER_ALIGN);
    while (image.length < offset) image.push(0);
    for (const byte of bytes) image.push(byte);
    let writable = false;
    for (const step of steps) {
      for (const p of contract.abi.params) {
        const arg = step.params[p.name];
        if (arg !== undefined && arg.kind === "span" && arg.buffer === name && isWritable(p)) writable = true;
      }
    }
    buffers.push({ name, offset, bytes, writable });
  }

  /* The guest right-aligns this image against the top of its input region, so the base moves
   * with the image length: a length that is not a multiple of the strictest alignment would
   * hand an aligned routine a misaligned pointer even though every declared offset is aligned.
   * Padding at the end keeps the base aligned and changes no buffer's bytes. */
  let imageAlign = BUFFER_ALIGN;
  for (const align of alignFor.values()) imageAlign = Math.max(imageAlign, align);
  while (image.length % imageAlign !== 0) image.push(0);

  const wordForm = (spec: BufferSpec): boolean => typeof spec !== "string";
  let pinned = bufferNames.some((name) => wordForm(one.buffers[name] as BufferSpec));
  for (const step of steps) {
    for (const name of Object.keys(step.post)) if (wordForm(step.post[name] as BufferSpec)) pinned = true;
    for (const arg of Object.values(step.params)) if (arg.kind === "buffer_addr") pinned = true;
  }
  if (process.env.FX_PLAN_DEBUG === "1") process.stderr.write("PINNED " + String(pinned) + " steps " + String(steps.length) + "\n");
  const bufferByName = new Map<string, PlannedBuffer>();
  for (const b of buffers) bufferByName.set(b.name, b);
  const layout: CaseLayout = {
    buffers,
    bufferByName,
    image,
    pinned,
    base: pinned ? inputBaseFor(INPUT_PIN, image.length) : 0,
    extraCodeBase: EXTRA_CODE_ADDRESS,
  };

  if (pinned) {
    for (const buffer of buffers) {
      const spec = one.buffers[buffer.name] as BufferSpec;
      if (typeof spec === "string") continue;
      for (let i = 0; i < spec.words.length; i++) {
        const value = wordValue(spec.words[i] as BufferWord, layout);
        if (value === null) {
          return { ok: false, code: "case-buffer-word", message: `buffer ${buffer.name} has a word that is not a number or a pointer` };
        }
        const at = buffer.offset + i * 8;
        for (let k = 0; k < 8; k++) image[at + k] = Number((BigInt(value) >> BigInt(k * 8)) & BigInt(255));
        for (let k = 0; k < 8; k++) buffer.bytes[i * 8 + k] = image[at + k] as number;
      }
    }
  }
  return { ok: true, layout };
}

/** One step planned against the case's layout. */
function planStep(
  one: CatalogCase,
  step: PlannedStep,
  layout: CaseLayout,
  contract: RoutineContract,
): PlanResult {
  const params: PlannedParam[] = [];
  const vecs: Record<string, number[]> = {};
  for (const p of contract.abi.params) {
    const arg = step.params[p.name] as CaseParamArg;
    if (arg.kind === "u64") {
      const split = splitU64(arg.dec);
      params.push({ name: p.name, kind: "int", reg: p.reg, lo: split.lo, hi: split.hi });
      continue;
    }
    if (arg.kind === "buffer_addr") {
      const buffer = layout.buffers.find((b) => b.name === arg.buffer);
      if (buffer === undefined) {
        return { ok: false, code: "case-missing-buffer", message: `parameter ${p.name} names an undeclared buffer` };
      }
      if (process.env.FX_PLAN_DEBUG === "1") process.stderr.write("ADDR pinned=" + String(layout.pinned) + " base=" + String(layout.base) + " bufoff=" + String(buffer.offset) + "\n");
      const split = splitU64((BigInt(layout.pinned ? layout.base : 0) + BigInt(buffer.offset + arg.offset)).toString(10));
      params.push({ name: p.name, kind: "int", reg: p.reg, lo: split.lo, hi: split.hi });
      continue;
    }
    if (arg.kind === "code") {
      /* The offset the case wrote, turned into the address the helper maps that code at. */
      const split = splitU64((BigInt(layout.extraCodeBase) + BigInt(arg.dec)).toString(10));
      params.push({ name: p.name, kind: "int", reg: p.reg, lo: split.lo, hi: split.hi });
      continue;
    }
    if (arg.kind === "address") {
      const split = splitU64(arg.dec);
      params.push({ name: p.name, kind: "int", reg: p.reg, lo: split.lo, hi: split.hi });
      continue;
    }
    if (arg.kind === "span") {
      const buffer = layout.buffers.find((b) => b.name === arg.buffer);
      if (buffer === undefined) return { ok: false, code: "case-missing-buffer", message: `parameter ${p.name} points at an undeclared buffer` };
      params.push({ name: p.name, kind: "span", reg: p.reg, offset: buffer.offset + arg.offset, len: arg.len });
      continue;
    }
    if (arg.kind === "f32" || arg.kind === "f64" || arg.kind === "vec4f") {
      const bytes = bytesOf(arg.hex);
      if (bytes === null) return { ok: false, code: "case-param-hex", message: `parameter ${p.name} is not hexadecimal` };
      const width = p.kind === "f32" ? 4 : p.kind === "f64" ? 8 : 16;
      if (bytes.length !== width) {
        return { ok: false, code: "case-param-width", message: `parameter ${p.name} needs ${String(width)} bytes, the case gives ${String(bytes.length)}` };
      }
      while (bytes.length < 16) bytes.push(0);
      vecs[p.reg] = bytes;
      params.push({ name: p.name, kind: "vec", reg: p.reg, bytes });
      continue;
    }
    return { ok: false, code: "case-unsupported", message: `parameter ${p.name} is not a shape the backends marshal` };
  }

  const returns: PlannedExpectation[] = [];
  const returnRegs: Record<string, string> = {};
  for (const r of contract.abi.returns) {
    const expected: CaseReturnExpectation | undefined = step.returns[r.name];
    if (expected === undefined) continue;
    if (expected.kind === "unchecked") continue;
    if (expected.kind === "u64") {
      const split = splitU64(expected.dec);
      returns.push({ name: r.name, kind: "int", dec: expected.dec, lo: split.lo, hi: split.hi });
      returnRegs[r.name] = r.reg;
      continue;
    }
    if (expected.kind === "span") {
      returns.push({ name: r.name, kind: "ptr", buffer: expected.buffer, offset: expected.offset });
      returnRegs[r.name] = r.reg;
      continue;
    }
    if (expected.kind === "param") {
      returns.push({ name: r.name, kind: "param", param: expected.param });
      returnRegs[r.name] = r.reg;
      continue;
    }
    if (expected.kind === "null") {
      returns.push({ name: r.name, kind: "null" });
      returnRegs[r.name] = r.reg;
      continue;
    }
    const bytes = bytesOf(expected.hex);
    if (bytes === null) return { ok: false, code: "case-return-hex", message: `return ${r.name} is not hexadecimal` };
    const width = expected.kind === "f32" ? 4 : expected.kind === "f64" ? 8 : 16;
    if (bytes.length !== width) {
      return { ok: false, code: "case-return-width", message: `return ${r.name} needs ${String(width)} bytes, the case gives ${String(bytes.length)}` };
    }
    returns.push({ name: r.name, kind: expected.kind, bytes, tolerance: expected.tolerance });
    returnRegs[r.name] = r.reg;
  }

  const post: { buffer: string; bytes: number[] }[] = [];
  for (const name of Object.keys(step.post)) {
    const spec = step.post[name] as BufferSpec;
    if (typeof spec === "string") {
      const bytes = bytesOf(spec);
      if (bytes === null) return { ok: false, code: "case-post-hex", message: `post image for ${name} is not hexadecimal` };
      post.push({ buffer: name, bytes });
      continue;
    }
    {
      const bytes = new Array<number>(spec.size).fill(0);
      if (layout.pinned) {
        for (let i = 0; i < spec.words.length; i++) {
          const value = wordValue(spec.words[i] as BufferWord, layout);
          if (value === null) return { ok: false, code: "case-post-word", message: `post image for ${name} has a word that is not a number or a pointer` };
          for (let k = 0; k < 8; k++) bytes[i * 8 + k] = Number((BigInt(value) >> BigInt(k * 8)) & BigInt(255));
        }
      }
      post.push({ buffer: name, bytes });
    }
  }

  return {
    ok: true,
    plan: {
      name: one.name,
      image: layout.image,
      buffers: layout.buffers,
      params,
      returns,
      returnRegs,
      vecs,
      post,
      postTolerance: step.postTolerance,
      inputAddr: layout.pinned ? INPUT_PIN : undefined,
      extraCode: one.extraCode,
      extraCodeBase: layout.extraCodeBase,
      syscalls: one.syscalls,
      sameProcess: one.sameProcess === true,
      pipeIn: one.pipeIn,
      pipeOut: one.pipeOut,
      pipeOutSink: one.pipeOutSink === true,
      rwInput: one.rwInput === true,
      files: one.files,
      target: contract.target,
    },
  };
}

/**
 * Plans one case against its contract. Buffers are laid out in declaration order, each
 * aligned to the strictest alignment any parameter pointing into it declares. A parameter
 * shape the backends cannot marshal yet is refused as `case-unsupported`, never skipped.
 */
export function planCase(one: CatalogCase, contract: RoutineContract): PlanResult {
  const layout = planLayout(one, contract, [one]);
  if (!layout.ok) return layout;
  return planStep(one, one, layout.layout, contract);
}

/**
 * Every call a case makes, in order. A single-call case yields one plan; a case with steps
 * yields one plan per step, all over the same buffer layout, so the image a step leaves
 * behind is the image the next step reads and the pinned address never moves.
 */
export type PlannedCase = {
  ok: true;
  count: number;
  planAt: (index: number) => PlanResult;
};

export function planCaseSteps(
  one: CatalogCase,
  contract: RoutineContract,
): PlannedCase | { ok: false; code: string; message: string } {
  if (one.steps === undefined) {
    return { ok: true, count: 1, planAt: () => planCase(one, contract) };
  }
  const layout = planLayout(one, contract, one.steps);
  if (!layout.ok) return layout;
  const shared = layout.layout;
  const steps = one.steps;
  /* Steps are planned when asked for, never all at once: a case may hold many steps over a
   * large buffer, and planning them together would copy that buffer's post image per step. */
  return {
    ok: true,
    count: steps.length,
    planAt: (index: number) => {
      const step = steps[index];
      if (step === undefined) return { ok: false, code: "case-step-missing", message: `step ${String(index)} does not exist` };
      return planStep(one, step, shared, contract);
    },
  };
}

/** Reads the 64-bit value a register holds, low and high words. */
export function joinU64(lo: number, hi: number): { dec: string } {
  // hi * 2^32 + lo as a decimal string, without BigInt.
  let dec = "1";
  for (let i = 0; i < 32; i++) dec = mulAdd(dec, 2, 0);
  dec = mulAdd(dec, hi, lo);
  return { dec };
}

function mulAdd(dec: string, mul: number, add: number): string {
  let carry = add;
  let out = "";
  for (let i = dec.length - 1; i >= 0; i--) {
    const v = Number(dec.charAt(i)) * mul + carry;
    out = String(v % 10) + out;
    carry = Math.floor(v / 10);
  }
  while (carry > 0) {
    out = String(carry % 10) + out;
    carry = Math.floor(carry / 10);
  }
  return out.replace(/^0+(?=.)/, "");
}

/** Why a case could not run, in the categories the report keeps separate. */
export type CaseStatus = "executed" | "unsupported" | "empty" | "failed" | "host_unavailable";

export type CaseOutcome = {
  name: string;
  status: CaseStatus;
  detail: string;
};

export type CaseSuiteReport = {
  bundle: string;
  target: string;
  executed: number;
  unsupported: number;
  empty: number;
  failed: number;
  hostUnavailable: number;
  cases: CaseOutcome[];
};
