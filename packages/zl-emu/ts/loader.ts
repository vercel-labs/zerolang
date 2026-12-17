/**
 * The host side of zl-emu: loads the freestanding wasm module, stages bytes in its
 * linear memory, and drives `zl_run` one stop at a time.
 *
 * The module has no imports and asks the host for nothing. Everything an operating
 * system would decide is a decision this file makes: a syscall stops the run and comes
 * back here, `runProgram` answers it, and the guest continues where it stopped. The same
 * module runs under Node and in a browser, so `loadZlEmu` takes bytes and nothing else.
 */

/** The stop reasons `zl_run` returns, in the order the ABI numbers them. */
export type StopKind = "syscall" | "returned" | "fault" | "budget";

export type FaultName =
  | "none"
  | "not-present"
  | "write-denied"
  | "exec-denied"
  | "illegal-instruction"
  | "divide-error"
  | "out-of-frames"
  | "write-xor-execute";

export type Fault = {
  kind: FaultName;
  /** The byte the failing access touched, or the instruction for a non-memory fault. */
  address: bigint;
  /** The instruction that was executing. */
  instruction: bigint;
};

export type Region = {
  name: RegionName;
  base: bigint;
  size: bigint;
  /** Permission letters in x86 order: r, w, x. */
  perms: string;
};

export type RegionName =
  | "text"
  | "data"
  | "rodata"
  | "bss"
  | "input"
  | "input-guard"
  | "stack"
  | "stack-guard"
  | "code"
  | "code-guard";

export type Stop =
  | { kind: "syscall"; number: number; args: bigint[]; steps: number }
  | { kind: "returned"; result: bigint; steps: number }
  | { kind: "fault"; fault: Fault; steps: number }
  | { kind: "budget"; steps: number };

export const REG = {
  rax: 0,
  rcx: 1,
  rdx: 2,
  rbx: 3,
  rsp: 4,
  rbp: 5,
  rsi: 6,
  rdi: 7,
  r8: 8,
  r9: 9,
  r10: 10,
  r11: 11,
  r12: 12,
  r13: 13,
  r14: 14,
  r15: 15,
} as const;

export type RegisterName = keyof typeof REG;

const STOP_NAMES: readonly StopKind[] = ["syscall", "returned", "fault", "budget"];

const FAULT_NAMES: readonly FaultName[] = [
  "none",
  "not-present",
  "write-denied",
  "exec-denied",
  "illegal-instruction",
  "divide-error",
  "out-of-frames",
  "write-xor-execute",
];

const REGION_NAMES: readonly RegionName[] = [
  "text",
  "data",
  "rodata",
  "bss",
  "input",
  "input-guard",
  "stack",
  "stack-guard",
  "code",
  "code-guard",
];

/** Load result codes, matching `LoadError` in `src/main.zig`. */
export type LoadCode = "ok" | "too-short" | "bad-elf" | "unsupported-elf" | "mapping-failed" | "too-large" | "arguments";

const LOAD_CODES: readonly LoadCode[] = ["ok", "too-short", "bad-elf", "unsupported-elf", "mapping-failed", "too-large", "arguments"];

/** One syscall, with the arguments the Linux x86-64 ABI puts in registers. */
export type SyscallRequest = {
  number: number;
  args: [bigint, bigint, bigint, bigint, bigint, bigint];
  emu: ZlEmu;
};

/**
 * A syscall reply. A number or a bigint becomes RAX. `{ exit }` ends the program the
 * way exit_group does, with the low byte of the status as the exit code.
 */
export type SyscallReply = number | bigint | { exit: number };

export type RunOptions = {
  /** Instructions per `zl_run` call. */
  budget?: number;
  /** Total instructions before the run gives up. */
  maxSteps?: number;
  /** Answers syscalls. Without one, a syscall ends the run. */
  syscall?: (request: SyscallRequest) => SyscallReply;
};

export type RunResult =
  | { kind: "returned"; result: bigint; steps: number }
  | { kind: "fault"; fault: Fault; steps: number }
  | { kind: "budget"; steps: number }
  | { kind: "exit"; code: number; steps: number }
  | { kind: "syscall"; number: number; steps: number };

type Exports = {
  memory: WebAssembly.Memory;
  zl_abi_version: () => number;
  zl_reset: () => void;
  zl_alloc: (bytes: number) => number;
  zl_load_leaf: (code: number, codeLen: number, input: number, inputLen: number) => number;
  zl_load_elf: (image: number, imageLen: number, args: number, argsLen: number) => number;
  zl_run: (steps: number) => number;
  zl_call: (entry: bigint) => void;
  zl_ret: (value: bigint) => void;
  zl_pc: () => bigint;
  zl_steps: () => bigint;
  zl_flags: () => bigint;
  zl_reg: (index: number) => bigint;
  zl_set_reg: (index: number, value: bigint) => void;
  zl_fault_kind: () => number;
  zl_fault_addr: () => bigint;
  zl_fault_ip: () => bigint;
  zl_ret_sentinel: () => bigint;
  zl_frames_used: () => number;
  zl_max_frames: () => number;
  zl_read: (address: bigint, dst: number, len: number) => number;
  zl_write: (address: bigint, src: number, len: number) => number;
  zl_peek: (address: bigint, dst: number, len: number) => number;
  zl_region_count: () => number;
  zl_region: (index: number, out: number) => number;
};

/**
 * A 64-bit value as an unsigned bigint. wasm returns i64 as a signed bigint, and every
 * register, address, and result in this ABI is unsigned, so values cross this boundary
 * through here.
 */
function u64(value: bigint): bigint {
  return BigInt.asUintN(64, value);
}

export const DEFAULT_BUDGET: number = 200_000;
export const DEFAULT_MAX_STEPS: number = 20_000_000;

export class ZlEmu {
  private readonly ex: Exports;
  private readonly memory: WebAssembly.Memory;
  /** One staging block reused by read, write, and peek, so repeated host access does not
   *  grow the module's arena by one block per call. */
  private scratch: number = 0;
  private scratchSize: number = 0;

  private constructor(ex: Exports) {
    this.ex = ex;
    this.memory = ex.memory;
  }

  /** Instantiates a module. `input` is the wasm bytes or a path or URL. */
  static async load(input: Uint8Array | ArrayBuffer | string | URL): Promise<ZlEmu> {
    const bytes: Uint8Array = await readBytes(input);
    // A plain ArrayBuffer view: the module may be a slice of a larger buffer, and
    // instantiate wants the exact bytes.
    const module: ArrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    const { instance } = await WebAssembly.instantiate(module, {});
    const ex = instance.exports as unknown as Exports;
    if (typeof ex.zl_run !== "function") {
      throw new Error("zl-emu: the module does not export zl_run");
    }
    if (ex.zl_abi_version() !== 1) {
      throw new Error(`zl-emu: unexpected ABI version ${ex.zl_abi_version()}`);
    }
    return new ZlEmu(ex);
  }

  /** Copies bytes into the module's staging arena and returns their address. */
  private stage(bytes: Uint8Array): number {
    const at: number = this.ex.zl_alloc(bytes.length);
    if (at === 0 && bytes.length !== 0) {
      throw new Error("zl-emu: the staging arena is full");
    }
    new Uint8Array(this.memory.buffer, at, bytes.length).set(bytes);
    return at;
  }

  /** Clears the machine and the staging arena. */
  reset(): void {
    this.ex.zl_reset();
    this.scratch = 0;
    this.scratchSize = 0;
  }

  /** A staging address with room for `length` bytes, reused across calls. */
  private scratchFor(length: number): number {
    if (length > this.scratchSize) {
      const at: number = this.ex.zl_alloc(length);
      if (at === 0) throw new Error("zl-emu: the staging arena is full");
      this.scratch = at;
      this.scratchSize = length;
    }
    return this.scratch;
  }

  /** Loads a raw leaf the way the Linux isolation helper does. */
  loadLeaf(code: Uint8Array, input: Uint8Array = new Uint8Array(0)): void {
    this.reset();
    const codeAt: number = this.stage(code);
    const inputAt: number = this.stage(input);
    checkLoad(this.ex.zl_load_leaf(codeAt, code.length, inputAt, input.length));
  }

  /** Loads an ELF64 image with an initial stack: argc, argv, envp, auxv. */
  loadElf(image: Uint8Array, argv: readonly string[] = []): void {
    this.reset();
    const imageAt: number = this.stage(image);
    const args: Uint8Array = encodeArgs(argv);
    const argsAt: number = this.stage(args);
    checkLoad(this.ex.zl_load_elf(imageAt, image.length, argsAt, args.length));
  }

  /**
   * Re-enters a loaded leaf, resetting the stack and the return address but keeping
   * memory, so a host can call the same routine several times.
   */
  call(entry: number | bigint = 0): void {
    this.ex.zl_call(u64(BigInt(entry)));
  }

  /** One `zl_run` call. */
  run(budget: number = DEFAULT_BUDGET): Stop {
    const code: number = this.ex.zl_run(budget);
    const kind: StopKind = STOP_NAMES[code] ?? "fault";
    const steps: number = Number(this.ex.zl_steps());
    if (kind === "syscall") {
      return { kind, number: Number(u64(this.ex.zl_reg(REG.rax))), args: this.syscallArgs(), steps };
    }
    if (kind === "returned") {
      return { kind, result: u64(this.ex.zl_reg(REG.rax)), steps };
    }
    if (kind === "budget") {
      return { kind, steps };
    }
    return { kind: "fault", fault: this.fault(), steps };
  }

  /**
   * Runs until the program returns, faults, exits, or runs out of steps, answering each
   * syscall through `options.syscall`.
   */
  runProgram(options: RunOptions = {}): RunResult {
    const budget: number = options.budget ?? DEFAULT_BUDGET;
    const maxSteps: number = options.maxSteps ?? DEFAULT_MAX_STEPS;
    const start: number = Number(this.ex.zl_steps());
    let replies: number = 0;
    for (;;) {
      // A call never runs past the caller's total limit: the core is given what is left
      // of maxSteps, so no instruction runs and no syscall is answered beyond it.
      const remaining: number = maxSteps - (Number(this.ex.zl_steps()) - start);
      if (remaining <= 0) return { kind: "budget", steps: Number(this.ex.zl_steps()) };
      const stop: Stop = this.run(Math.min(budget, remaining));
      const steps: number = stop.steps;
      if (stop.kind === "returned") return { kind: "returned", result: stop.result, steps };
      if (stop.kind === "fault") return { kind: "fault", fault: stop.fault, steps };
      if (stop.kind === "budget") {
        if (steps - start >= maxSteps) return { kind: "budget", steps };
        continue;
      }
      const handler = options.syscall;
      if (handler === undefined) return { kind: "syscall", number: stop.number, steps };
      if (++replies > maxSteps) return { kind: "budget", steps };
      const reply: SyscallReply = handler({
        number: stop.number,
        args: stop.args as [bigint, bigint, bigint, bigint, bigint, bigint],
        emu: this,
      });
      if (typeof reply === "object") {
        this.ex.zl_ret(BigInt(0));
        return { kind: "exit", code: reply.exit & 0xff, steps };
      }
      this.ex.zl_ret(u64(BigInt(reply)));
      if (steps - start >= maxSteps) return { kind: "budget", steps };
    }
  }

  /** Answers the pending syscall with a return value in RAX. */
  ret(value: number | bigint): void {
    this.ex.zl_ret(u64(BigInt(value)));
  }

  private syscallArgs(): bigint[] {
    return [
      this.reg("rdi"),
      this.reg("rsi"),
      this.reg("rdx"),
      this.reg("r10"),
      this.reg("r8"),
      this.reg("r9"),
    ];
  }

  /** The current fault, or a `none` record when the run has not faulted. */
  fault(): Fault {
    const code: number = this.ex.zl_fault_kind();
    return {
      kind: FAULT_NAMES[code] ?? "none",
      address: u64(this.ex.zl_fault_addr()),
      instruction: u64(this.ex.zl_fault_ip()),
    };
  }

  /** Copies guest bytes out through the permission check. Throws on a fault. */
  read(address: number | bigint, length: number): Uint8Array {
    const dst: number = this.scratchFor(Math.max(length, 1));
    const code: number = this.ex.zl_read(u64(BigInt(address)), dst, length);
    if (code !== 0) throw new Error(faultMessage("read", address, code));
    return new Uint8Array(this.memory.buffer, dst, length).slice();
  }

  /** Copies bytes into guest memory through the permission check. Throws on a fault. */
  write(address: number | bigint, bytes: Uint8Array): void {
    const src: number = this.scratchFor(Math.max(bytes.length, 1));
    new Uint8Array(this.memory.buffer, src, bytes.length).set(bytes);
    const code: number = this.ex.zl_write(u64(BigInt(address)), src, bytes.length);
    if (code !== 0) throw new Error(faultMessage("write", address, code));
  }

  /** Reads guest bytes with no permission check, as a debugger would. */
  peek(address: number | bigint, length: number): Uint8Array {
    const dst: number = this.scratchFor(Math.max(length, 1));
    const code: number = this.ex.zl_peek(u64(BigInt(address)), dst, length);
    if (code !== 0) throw new Error(faultMessage("peek", address, code));
    return new Uint8Array(this.memory.buffer, dst, length).slice();
  }

  reg(name: RegisterName | number): bigint {
    const index: number = typeof name === "number" ? name : REG[name];
    return u64(this.ex.zl_reg(index));
  }

  setReg(name: RegisterName | number, value: number | bigint): void {
    const index: number = typeof name === "number" ? name : REG[name];
    this.ex.zl_set_reg(index, u64(BigInt(value)));
  }

  pc(): bigint {
    return u64(this.ex.zl_pc());
  }

  steps(): number {
    return Number(this.ex.zl_steps());
  }

  flags(): bigint {
    return u64(this.ex.zl_flags());
  }

  retSentinel(): bigint {
    return u64(this.ex.zl_ret_sentinel());
  }

  framesUsed(): number {
    return this.ex.zl_frames_used();
  }

  maxFrames(): number {
    return this.ex.zl_max_frames();
  }

  /** Every mapped region, in the order the loader recorded them. */
  regions(): Region[] {
    const out: Region[] = [];
    const scratch: number = this.scratchFor(32);
    const count: number = this.ex.zl_region_count();
    for (let i = 0; i < count; i++) {
      if (this.ex.zl_region(i, scratch) === 0) continue;
      const view: DataView = new DataView(this.memory.buffer, scratch, 32);
      const name: number = Number(view.getBigUint64(0, true));
      const base: bigint = view.getBigUint64(8, true);
      const size: bigint = view.getBigUint64(16, true);
      const perms: number = Number(view.getBigUint64(24, true));
      out.push({ name: REGION_NAMES[name] ?? "text", base, size, perms: permsText(perms) });
    }
    return out;
  }
}

async function readBytes(input: Uint8Array | ArrayBuffer | string | URL): Promise<Uint8Array> {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (typeof input !== "string" && !(input instanceof URL)) {
    throw new Error("zl-emu: expected wasm bytes, a path, or a URL");
  }
  const target: string | URL = input;
  if (typeof target === "string" && !target.startsWith("file:") && !target.includes("://")) {
    const fs = await import("node:fs/promises");
    return new Uint8Array(await fs.readFile(target));
  }
  const response: Response = await fetch(target);
  if (!response.ok) throw new Error(`zl-emu: could not read the module: HTTP ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}

function encodeArgs(argv: readonly string[]): Uint8Array {
  if (argv.length === 0) return new Uint8Array(0);
  const parts: Uint8Array[] = argv.map((arg: string) => new TextEncoder().encode(arg));
  const total: number = parts.reduce((sum: number, part: Uint8Array) => sum + part.length + 1, 0);
  const out: Uint8Array = new Uint8Array(total);
  let at: number = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length + 1;
  }
  return out;
}

function permsText(perms: number): string {
  let text: string = "";
  if ((perms & 1) !== 0) text += "r";
  if ((perms & 2) !== 0) text += "w";
  if ((perms & 4) !== 0) text += "x";
  return text;
}

function faultMessage(what: string, address: number | bigint, code: number): string {
  const reason: string = code === 2 ? "the staging arena is full" : "the access faulted";
  return `zl-emu: ${what} at 0x${BigInt(address).toString(16)} failed: ${reason}`;
}

function checkLoad(code: number): void {
  if (code === 0) return;
  const name: LoadCode = LOAD_CODES[code] ?? "mapping-failed";
  throw new Error(`zl-emu: the image did not load: ${name}`);
}

/** Hex bytes, lowercase, as the reports in the docs print them. */
export function toHex(bytes: Uint8Array): string {
  let out: string = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** Parses spaced or unspaced hex into bytes. */
export function fromHex(text: string): Uint8Array {
  const clean: string = text.replace(/\s+/g, "");
  const out: Uint8Array = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}
