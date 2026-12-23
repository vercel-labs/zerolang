/**
 * End-to-end tests for zl-emu, driven through the built wasm module.
 *
 * Three groups:
 *
 *   1. `xor.elf`, the 8,256-byte static ELF64 program from the documentation's whole
 *      program walkthrough. The image is written here byte for byte, the host answers
 *      read, write, and exit_group, and the four documented input cases are checked
 *      against their documented output.
 *   2. Every merged catalog bundle, through its own `tests/public.json` cases. Each
 *      routine is loaded as a leaf, called with the case's arguments, and the
 *      documented return registers and bytes are compared.
 *   3. Negative fixtures: faults on the null page, on code written as if it were data,
 *      on the stack guard, on the input guard, on an illegal instruction, and on a
 *      divide by zero. A run that should fault is only a pass if the fault kind and
 *      address are the documented ones.
 *
 * The module is loaded from `zig-out/bin/zl-emu.wasm`; `ZL_EMU_WASM` overrides the path.
 * When it is missing and `zig` is on PATH, it is built once.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { parseHexInput } from "../../../src/verify/parse-hex.ts";
import {
  ZlEmu,
  fromHex,
  toHex,
  REG,
  type Region,
  type RegisterName,
  type RunResult,
  type SyscallReply,
} from "../ts/loader.ts";

const HERE: string = dirname(fileURLToPath(import.meta.url));
const PACKAGE: string = join(HERE, "..");
const ROOT: string = join(PACKAGE, "..", "..");
const DEFAULT_WASM: string = join(PACKAGE, "zig-out", "bin", "zl-emu.wasm");

/* ---- the module ------------------------------------------------------- */

const PAGE: number = 4096;
/** The read-only input page. With a full 4 KiB input, the buffer starts here. */
const INPUT = 0x20001000n;
/** Writable scratch inside the leaf's 64 KiB stack region. */
const SCRATCH = 0x30002000n;
/** A second writable scratch area, clear of the first: two full pages fit before it. */
const SCRATCH_B = 0x30008000n;

function wasmPath(): string {
  return process.env.ZL_EMU_WASM ?? DEFAULT_WASM;
}

let cachedBytes: Uint8Array | null = null;

function wasmBytes(): Uint8Array {
  if (cachedBytes !== null) return cachedBytes;
  const path: string = wasmPath();
  if (!existsSync(path)) {
    const built = spawnSync("zig", ["build", "-Doptimize=ReleaseSmall"], { cwd: PACKAGE, encoding: "utf8" });
    if (built.status !== 0) {
      throw new Error(
        `zl-emu: ${path} is missing and the build failed:\n${built.stderr ?? ""}${built.stdout ?? ""}`,
      );
    }
  }
  cachedBytes = new Uint8Array(readFileSync(path));
  return cachedBytes;
}

async function newEmu(): Promise<ZlEmu> {
  return await ZlEmu.load(wasmBytes());
}

/* ---- ELF image writing ------------------------------------------------ */

const IMAGE_BASE: number = 0x400000;
const CODE_VA: number = 0x401000;
const DATA_VA: number = 0x402000;
const HEADER_BYTES: number = 0x200;
const CODE_OFFSET: number = 0x1000;
const DATA_OFFSET: number = 0x2000;

type ImageOptions = {
  codeHex: string;
  dataHex?: string;
  dataWrite?: boolean;
  type?: number;
  entry?: number;
};

/** One ELF64 executable at the fixed addresses the documentation uses. */
function elfImage(options: ImageOptions): Uint8Array {
  const code: Uint8Array = fromHex(options.codeHex);
  const data: Uint8Array = fromHex(options.dataHex ?? "");
  const out: Uint8Array = new Uint8Array(Math.max(DATA_OFFSET + data.length, CODE_OFFSET + code.length));
  const view: DataView = new DataView(out.buffer);

  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; // ELFCLASS64
  out[5] = 1; // ELFDATA2LSB
  out[6] = 1; // EV_CURRENT
  view.setUint16(16, options.type ?? 2, true); // ET_EXEC
  view.setUint16(18, 62, true); // EM_X86_64
  view.setUint32(20, 1, true);
  view.setBigUint64(24, BigInt(options.entry ?? CODE_VA), true);
  view.setBigUint64(32, 64n, true); // e_phoff
  view.setBigUint64(40, 0n, true);
  view.setUint32(48, 0, true);
  view.setUint16(52, 64, true);
  view.setUint16(54, 56, true);
  view.setUint16(56, 3, true);
  view.setUint16(58, 64, true);

  const header = (index: number, flags: number, offset: number, vaddr: number, fileSize: number, memorySize: number): void => {
    const at: number = 64 + index * 56;
    view.setUint32(at, 1, true); // PT_LOAD
    view.setUint32(at + 4, flags, true);
    view.setBigUint64(at + 8, BigInt(offset), true);
    view.setBigUint64(at + 16, BigInt(vaddr), true);
    view.setBigUint64(at + 24, BigInt(vaddr), true);
    view.setBigUint64(at + 32, BigInt(fileSize), true);
    view.setBigUint64(at + 40, BigInt(memorySize), true);
    view.setBigUint64(at + 48, 0x1000n, true);
  };
  header(0, 4, 0, IMAGE_BASE, HEADER_BYTES, HEADER_BYTES);
  header(1, 5, CODE_OFFSET, CODE_VA, code.length, code.length);
  header(2, options.dataWrite === false ? 4 : 6, DATA_OFFSET, DATA_VA, data.length, data.length);

  out.set(code, CODE_OFFSET);
  out.set(data, DATA_OFFSET);
  return out;
}

/* ---- host syscalls ---------------------------------------------------- */

type HostState = {
  stdin: Uint8Array;
  cursor: number;
  stdout: Uint8Array[];
  exits: number[];
};

function host(state: HostState): (request: { number: number; args: bigint[]; emu: ZlEmu }) => SyscallReply {
  return (request: { number: number; args: bigint[]; emu: ZlEmu }): SyscallReply => {
    const [a0, a1, a2] = request.args;
    switch (request.number) {
      case 0: {
        // read(fd, buf, count)
        const count: number = Number(a2);
        const slice: Uint8Array = state.stdin.subarray(state.cursor, state.cursor + count);
        request.emu.write(a1 as bigint, slice);
        state.cursor += slice.length;
        return slice.length;
      }
      case 1: {
        // write(fd, buf, count)
        const bytes: Uint8Array = request.emu.read(a1 as bigint, Number(a2));
        state.stdout.push(bytes);
        return bytes.length;
      }
      case 60:
      case 231: {
        // exit_group / exit
        const code: number = Number(a0) & 0xff;
        state.exits.push(code);
        return { exit: code };
      }
      default:
        return -38n; // -ENOSYS
    }
  };
}

function runElf(emu: ZlEmu, image: Uint8Array, stdin: Uint8Array, argv: readonly string[] = []): RunResult & { stdout: string } {
  emu.loadElf(image, argv);
  const state: HostState = { stdin, cursor: 0, stdout: [], exits: [] };
  const result: RunResult = emu.runProgram({ syscall: host(state), maxSteps: 1_000_000 });
  const stdout: string = state.stdout.map((chunk: Uint8Array) => toHex(chunk)).join("");
  return { ...result, stdout };
}

/* ---- the documented whole program ------------------------------------- */

/**
 * `xor.elf`'s 69-byte code segment, written out in the walkthrough: read up to 64 bytes
 * into 0x402000, XOR them into al, store the byte at 0x402010, write one byte to fd 1,
 * exit 0.
 */
const XOR_CODE: string =
  "31c0" + // xor eax, eax
  "31ff" + // xor edi, edi
  "be00204000" + // mov esi, 0x402000
  "ba40000000" + // mov edx, 64
  "0f05" + // syscall (read)
  "4989c0" + // mov r8, rax
  "31c0" + // xor eax, eax
  "4d85c0" + // test r8, r8
  "740a" + // jz 0x401024
  "3206" + // xor al, [rsi]
  "48ffc6" + // inc rsi
  "49ffc8" + // dec r8
  "75f6" + // jnz 0x40101a
  "be10204000" + // mov esi, 0x402010
  "8806" + // mov [rsi], al
  "ba01000000" + // mov edx, 1
  "bf01000000" + // mov edi, 1
  "b801000000" + // mov eax, 1
  "0f05" + // syscall (write)
  "b8e7000000" + // mov eax, 231
  "31ff" + // xor edi, edi
  "0f05"; // syscall (exit_group)

test("xor.elf runs the documented whole program", async () => {
  const emu: ZlEmu = await newEmu();
  assert.equal(XOR_CODE.length / 2, 69, "the code segment is 69 bytes");
  const image: Uint8Array = elfImage({ codeHex: XOR_CODE, dataHex: "00".repeat(64) });
  assert.equal(image.length, 8256, "the image is 8,256 bytes, as the walkthrough says");
  assert.equal(image.length, 0x2040);

  const cases: readonly { name: string; stdin: string; stdout: string }[] = [
    { name: "abc", stdin: "616263", stdout: "60" },
    { name: "ab", stdin: "6162", stdout: "03" },
    { name: "zerolang", stdin: "7a65726f6c616e67", stdout: "06" },
    { name: "empty", stdin: "", stdout: "00" },
  ];
  for (const item of cases) {
    const result = runElf(emu, image, fromHex(item.stdin));
    assert.equal(result.kind, "exit", `${item.name}: ${JSON.stringify(result)}`);
    if (result.kind !== "exit") continue;
    assert.equal(result.code, 0, item.name);
    assert.equal(result.stdout, item.stdout, `xor.elf stdout for ${item.name}`);
  }
});

test("xor.elf maps the five documented regions", async () => {
  const emu: ZlEmu = await newEmu();
  emu.loadElf(elfImage({ codeHex: XOR_CODE, dataHex: "00".repeat(64) }));
  const regions: Region[] = emu.regions();
  const summary: string[] = regions.map((region: Region) => `${region.base.toString(16)} ${region.size} ${region.perms}`);
  assert.deepEqual(summary, [
    "400000 4096 r",
    "401000 4096 rx",
    "402000 4096 rw",
    "30001000 65536 rw",
    "30000000 4096 ",
  ]);
});

test("the initial stack holds argc, argv, envp, and the auxiliary vector", async () => {
  const emu: ZlEmu = await newEmu();
  // mov rax, [rsp] ; mov rbx, [rsp+8] ; mov eax, 231 ; syscall (exit_group(rax))
  emu.loadElf(elfImage({ codeHex: "488b0424488b5c2408b8e70000000f05" }), ["alpha", "beta"]);
  const result: RunResult = emu.runProgram({ maxSteps: 1000 });
  assert.equal(result.kind, "syscall");
  assert.equal(emu.reg("rax"), 231n);
  // rbx holds argv[0], which the loader sets to "image".
  const argv0: bigint = emu.reg("rbx");
  assert.equal(toHex(emu.read(argv0, 6)), "696d61676500", "argv[0] is \"image\"");
});

test("a static PIE image is relocated", async () => {
  const emu: ZlEmu = await newEmu();
  emu.loadElf(pieImage());
  const slot: Uint8Array = emu.read(0x400000 + 0x1000, 8);
  assert.equal(new DataView(slot.buffer).getBigUint64(0, true), 0x400000n + 0x1234n);
});

/**
 * A minimal ET_DYN image: one read/write PT_LOAD at 0x1000 that holds a pointer slot,
 * one Elf64_Rela with R_X86_64_RELATIVE against that slot, and a PT_DYNAMIC table that
 * names the relocation table.
 */
function pieImage(): Uint8Array {
  const out: Uint8Array = new Uint8Array(0x2000);
  const view: DataView = new DataView(out.buffer);
  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; // ELFCLASS64
  out[5] = 1; // ELFDATA2LSB
  out[6] = 1;
  view.setUint16(16, 3, true); // ET_DYN
  view.setUint16(18, 62, true); // EM_X86_64
  view.setUint32(20, 1, true);
  view.setBigUint64(24, 0x1000n, true); // entry
  view.setBigUint64(32, 64n, true); // phoff
  view.setUint16(52, 64, true);
  view.setUint16(54, 56, true);
  view.setUint16(56, 2, true); // phnum
  view.setUint16(58, 56, true);

  // PT_LOAD: read/write, one page at link address 0x1000.
  view.setUint32(64, 1, true);
  view.setUint32(68, 6, true);
  view.setBigUint64(72, 0x1000n, true); // offset
  view.setBigUint64(80, 0x1000n, true); // vaddr
  view.setBigUint64(96, 0x100n, true); // filesz
  view.setBigUint64(104, 0x100n, true); // memsz
  view.setBigUint64(112, 0x1000n, true);

  // PT_DYNAMIC at link address 0x1080.
  view.setUint32(120, 2, true);
  view.setUint32(124, 4, true);
  view.setBigUint64(128, 0x1080n, true); // offset
  view.setBigUint64(136, 0x1080n, true); // vaddr
  view.setBigUint64(152, 0x80n, true); // filesz

  // The slot that the relocation fills, at link address 0x1000.
  view.setBigUint64(0x1000, 0n, true);
  // One Elf64_Rela: r_offset 0x1000, R_X86_64_RELATIVE, addend 0x1234 -> 0x401234.
  view.setBigUint64(0x1040, 0x1000n, true);
  view.setBigUint64(0x1048, 8n, true);
  view.setBigUint64(0x1050, 0x1234n, true);
  // The dynamic table: DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL.
  view.setBigUint64(0x1080, 7n, true);
  view.setBigUint64(0x1088, 0x1040n, true);
  view.setBigUint64(0x1090, 8n, true);
  view.setBigUint64(0x1098, 24n, true);
  view.setBigUint64(0x10a0, 9n, true);
  view.setBigUint64(0x10a8, 24n, true);
  view.setBigUint64(0x10b0, 0n, true);
  return out;
}

/* ---- catalog bundles and their public cases --------------------------- */

type CaseData = Record<string, unknown>;

function num(data: CaseData, key: string): number {
  const value = data[key];
  if (typeof value !== "number") throw new Error(`case field ${key} is not a number`);
  return value;
}

function optionalNum(data: CaseData, key: string): number | null {
  const value = data[key];
  return typeof value === "number" ? value : null;
}

function text(data: CaseData, key: string): string {
  const value = data[key];
  if (typeof value !== "string") throw new Error(`case field ${key} is not a string`);
  return value;
}

function textList(data: CaseData, key: string): string[] {
  const value = data[key];
  if (!Array.isArray(value)) throw new Error(`case field ${key} is not a list`);
  return value as string[];
}

function u64Hex(value: string): bigint {
  return BigInt(`0x${value.replace(/\s+/g, "")}`);
}

/** Loads a routine as a leaf with a full read-only input page. */
function loadRoutine(emu: ZlEmu, code: Uint8Array, input: Uint8Array = new Uint8Array(0)): void {
  const page: Uint8Array = new Uint8Array(PAGE);
  page.set(input.subarray(0, PAGE));
  emu.loadLeaf(code, page);
}

/**
 * Calls the loaded routine with the given registers and returns RAX. Every call re-arms
 * the stack and the return address but keeps memory, so a driver can call a routine
 * several times in a row.
 */
function callRoutine(emu: ZlEmu, params: Record<string, number | bigint>): bigint {
  emu.call();
  for (const [name, value] of Object.entries(params)) emu.setReg(name as RegisterName, value);
  const result: RunResult = emu.runProgram({ maxSteps: 2_000_000 });
  if (result.kind !== "returned") {
    throw new Error(`routine did not return: ${describe(result)}`);
  }
  return result.result;
}

function describe(result: RunResult): string {
  switch (result.kind) {
    case "fault":
      return `fault ${result.fault.kind} at 0x${result.fault.address.toString(16)} from 0x${result.fault.instruction.toString(16)}`;
    case "budget":
      return `out of steps after ${result.steps}`;
    case "exit":
      return `exit ${result.code}`;
    case "syscall":
      return `syscall ${result.number}`;
    case "returned":
      return `returned 0x${result.result.toString(16)}`;
  }
}

type Driver = (emu: ZlEmu, data: CaseData, label: string) => void;

function expectRax(actual: bigint, expected: bigint, label: string, what: string = "rax"): void {
  // A case may write a negative number for a register that holds the two's complement
  // bit pattern, so the comparison is on the unsigned value.
  assert.equal(actual, BigInt.asUintN(64, expected), `${label}: ${what}`);
}

const DRIVERS: Record<string, Driver> = {
  "core/adler32": (emu, data, label) => {
    const buf = fromHex(text(data, "input_hex"));
    loadRoutine(emu, adlerCode(), buf);
    const rax = callRoutine(emu, { rdi: INPUT, rsi: BigInt(buf.length), rdx: BigInt(num(data, "seed")) });
    assert.equal(BigInt.asUintN(32, rax), BigInt(num(data, "expected")), `${label}: adler32`);
  },

  "core/crc32": (emu, data, label) => {
    const buf = fromHex(text(data, "input_hex"));
    loadRoutine(emu, crcCode(), buf);
    const rax = callRoutine(emu, { rdi: INPUT, rsi: BigInt(buf.length), rdx: BigInt(num(data, "seed")) });
    assert.equal(BigInt.asUintN(32, rax), BigInt(num(data, "expected")), `${label}: crc32`);
  },

  "core/find_byte": (emu, data, label) => {
    const buf = fromHex(text(data, "buf_hex"));
    loadRoutine(emu, findByteCode(), buf);
    const at = INPUT + BigInt(num(data, "buf_offset"));
    const rax = callRoutine(emu, { rdi: at, rsi: BigInt(num(data, "len")), rdx: BigInt(num(data, "needle")) });
    expectRax(rax, BigInt(num(data, "expected_rax")), label);
  },

  "core/fmt_i64_dec": (emu, data, label) => formatInteger(emu, data, label, true, 10),
  "core/fmt_u64_dec": (emu, data, label) => formatInteger(emu, data, label, false, 10),
  "core/fmt_u64_hex": (emu, data, label) => formatInteger(emu, data, label, false, 16),

  "core/fnv1a_64": (emu, data, label) => hash64(emu, data, label, fnvCode()),
  "core/hash64_fast": (emu, data, label) => hash64(emu, data, label, hash64FastCode()),

  "core/memchr": (emu, data, label) => {
    const buf = fromHex(text(data, "buf_hex"));
    loadRoutine(emu, memchrCode(), buf);
    const at = INPUT + BigInt(num(data, "buf_offset"));
    const rax = callRoutine(emu, { rdi: at, rsi: BigInt(num(data, "len")), rdx: BigInt(num(data, "byte")) });
    const offset = optionalNum(data, "expected_offset");
    const expected = offset === null ? 0n : at + BigInt(offset);
    expectRax(rax, expected, label, "found pointer");
  },

  "core/memcmp": (emu, data, label) => {
    const a = fromHex(text(data, "a_hex"));
    const b = fromHex(text(data, "b_hex"));
    loadRoutine(emu, memcmpCode());
    emu.write(SCRATCH, a);
    emu.write(SCRATCH_B, b);
    const left = SCRATCH + BigInt(num(data, "a_offset"));
    const right = SCRATCH_B + BigInt(num(data, "b_offset"));
    const rax = callRoutine(emu, { rdi: left, rsi: right, rdx: BigInt(num(data, "len")) });
    expectRax(rax, BigInt(num(data, "expected_rax")), label);
  },

  "core/memcpy": (emu, data, label) => {
    const dstInit = fromHex(text(data, "dst_init_hex"));
    const src = fromHex(text(data, "src_hex"));
    loadRoutine(emu, memcpyCode(), src);
    emu.write(SCRATCH, dstInit);
    const dst = SCRATCH + BigInt(num(data, "dst_offset"));
    const from = INPUT + BigInt(num(data, "src_offset"));
    const rax = callRoutine(emu, { rdi: dst, rsi: from, rdx: BigInt(num(data, "len")) });
    assert.equal(toHex(emu.read(SCRATCH, dstInit.length)), text(data, "expected_dst_hex"), `${label}: dst bytes`);
    if (data["return_same_as_dst"] === true) expectRax(rax, dst, label, "returned pointer");
  },

  "core/memmove": (emu, data, label) => {
    const shared = fromHex(text(data, "shared_buf_hex"));
    loadRoutine(emu, memmoveCode());
    emu.write(SCRATCH, shared);
    const dst = SCRATCH + BigInt(num(data, "dst_offset"));
    const from = SCRATCH + BigInt(num(data, "src_offset"));
    const rax = callRoutine(emu, { rdi: dst, rsi: from, rdx: BigInt(num(data, "len")) });
    assert.equal(toHex(emu.read(SCRATCH, shared.length)), text(data, "expected_buf_hex"), `${label}: buffer`);
    if (data["return_same_as_dst"] === true) expectRax(rax, dst, label, "returned pointer");
  },

  "core/memset": (emu, data, label) => {
    const dstInit = fromHex(text(data, "dst_init_hex"));
    loadRoutine(emu, memsetCode());
    emu.write(SCRATCH, dstInit);
    const dst = SCRATCH + BigInt(num(data, "dst_offset"));
    const rax = callRoutine(emu, { rdi: dst, rsi: BigInt(num(data, "byte")), rdx: BigInt(num(data, "len")) });
    assert.equal(toHex(emu.read(SCRATCH, dstInit.length)), text(data, "expected_dst_hex"), `${label}: dst bytes`);
    if (data["return_same_as_dst"] === true) expectRax(rax, dst, label, "returned pointer");
  },

  "core/parse_i64_dec": (emu, data, label) => parseNumber(emu, data, label, parseI64Code()),
  "core/parse_u64_dec": (emu, data, label) => parseNumber(emu, data, label, parseU64DecCode()),
  "core/parse_u64_hex": (emu, data, label) => parseNumber(emu, data, label, parseU64HexCode()),

  "core/sort_u64": (emu, data, label) => {
    const input = textList(data, "input_u64_hex").map((item: string) => u64Hex(item));
    loadRoutine(emu, sortU64Code());
    const bytes: Uint8Array = new Uint8Array(input.length * 8);
    const view: DataView = new DataView(bytes.buffer);
    input.forEach((value: bigint, index: number) => view.setBigUint64(index * 8, value, true));
    emu.write(SCRATCH, bytes);
    callRoutine(emu, { rdi: SCRATCH, rsi: BigInt(input.length) });
    const expected: string[] = textList(data, "expected_u64_hex");
    const out: DataView = new DataView(emu.read(SCRATCH, expected.length * 8).buffer);
    const actual: string[] = expected.map((_item: string, index: number) =>
      out.getBigUint64(index * 8, true).toString(16).padStart(16, "0"),
    );
    assert.deepEqual(actual, expected.map((item: string) => u64Hex(item).toString(16).padStart(16, "0")), `${label}: sorted`);
  },

  "core/span_eq": (emu, data, label) => {
    const a = fromHex(text(data, "a_hex"));
    const b = fromHex(text(data, "b_hex"));
    loadRoutine(emu, spanEqCode());
    emu.write(SCRATCH, a);
    emu.write(SCRATCH_B, b);
    const left = SCRATCH + BigInt(num(data, "a_offset"));
    const right = SCRATCH_B + BigInt(num(data, "b_offset"));
    const rax = callRoutine(emu, {
      rdi: left,
      rsi: BigInt(num(data, "a_len")),
      rdx: right,
      rcx: BigInt(num(data, "b_len")),
    });
    expectRax(rax, BigInt(num(data, "expected_rax")), label);
  },

  "core/strlen": (emu, data, label) => {
    const buf = fromHex(text(data, "buf_hex"));
    loadRoutine(emu, strlenCode(), buf);
    const at = INPUT + BigInt(num(data, "buf_offset"));
    const rax = callRoutine(emu, { rdi: at, rsi: BigInt(num(data, "max_len")) });
    expectRax(rax, BigInt(num(data, "expected_rax")), label);
  },

  "arena/init": (emu, data, label) => {
    const op: string = text(data, "op");
    loadRoutine(emu, arenaInitCode());
    const arena: bigint = SCRATCH;
    let base: bigint = SCRATCH + 0x1000n;
    let capacity: bigint = BigInt(optionalNum(data, "capacity") ?? 0);
    if (op === "arena_init_bad") base = BigInt(text(data, "base"));
    if (op === "arena_init_overflow") {
      base = 0xffff_ffff_ffff_f000n;
      capacity = 0x2000n;
    }
    const rax = callRoutine(emu, { rdi: arena, rsi: base, rdx: capacity });
    const expected: bigint = BigInt(num(data, "expect_ret"));
    expectRax(rax, expected, label, "status");
    const header: DataView = new DataView(emu.read(arena, 24).buffer);
    if (expected === 0n) {
      assert.equal(header.getBigUint64(0, true), base, `${label}: base`);
      assert.equal(header.getBigUint64(8, true), base, `${label}: cursor starts at base`);
      assert.equal(header.getBigUint64(16, true), BigInt.asUintN(64, base + capacity), `${label}: end`);
    } else {
      assert.equal(toHex(emu.read(arena, 24)), "00".repeat(24), `${label}: refused header is zeroed`);
    }
  },

  "arena/reset": (emu, data, label) => {
    const capacity = BigInt(num(data, "capacity"));
    loadRoutine(emu, arenaResetCode());
    const arena = SCRATCH;
    const base = SCRATCH + 0x1000n;
    emu.write(arena, arenaHeader(base, base + 0x40n, base + capacity));
    const rax = callRoutine(emu, { rdi: arena });
    expectRax(rax, 0n, label, "status");
    const header: DataView = new DataView(emu.read(arena, 24).buffer);
    assert.equal(header.getBigUint64(0, true), base, `${label}: base kept`);
    assert.equal(header.getBigUint64(8, true), base, `${label}: cursor reclaimed`);
    assert.equal(header.getBigUint64(16, true), base + capacity, `${label}: end kept`);
  },

  "arena/alloc": (emu, data, label) => arenaAlloc(emu, data, label),

  "img/fmt_ppm_header": (emu, data, label) => {
    loadRoutine(emu, ppmHeaderCode());
    const rax = callRoutine(emu, { rdi: SCRATCH, rsi: BigInt(num(data, "width")), rdx: BigInt(num(data, "height")) });
    expectRax(rax, BigInt(num(data, "expected_len")), label, "written");
    assert.equal(toHex(emu.read(SCRATCH, Number(rax))), text(data, "expected_hex"), `${label}: header bytes`);
  },

  "img/write_png_stored": (emu, data, label) => {
    const rgb = fromHex(text(data, "rgb_hex"));
    loadRoutine(emu, pngCode(), rgb);
    const rax = callRoutine(emu, {
      rdi: INPUT,
      rsi: BigInt(num(data, "width")),
      rdx: BigInt(num(data, "height")),
      rcx: SCRATCH,
    });
    expectRax(rax, BigInt(num(data, "expected_len")), label, "png length");
    assert.equal(toHex(emu.read(SCRATCH, Number(rax))), text(data, "expected_png_hex"), `${label}: png bytes`);
  },

  "sys/close": (emu, data, label) => syscallOnly(emu, data, label, closeCode(), 3, "fd"),
  "sys/exit": (emu, data, label) => syscallOnly(emu, data, label, exitCode(), 231, "status"),
  "sys/fstat": (emu, data, label) => syscallOnly(emu, data, label, fstatCode(), 5, "fd"),
  "sys/getcwd": (emu, data, label) => syscallOnly(emu, data, label, getcwdCode(), 79, null, "size"),
  "sys/getdents64": (emu, data, label) => syscallOnly(emu, data, label, getdents64Code(), 217, null, "count"),
  "sys/mmap": (emu, data, label) => syscallOnly(emu, data, label, mmapCode(), 9, null, "length"),
  "sys/munmap": (emu, data, label) => syscallOnly(emu, data, label, munmapCode(), 11, null, "length"),
  "sys/newfstatat": (emu, data, label) => syscallOnly(emu, data, label, newfstatatCode(), 262, "dirfd", null),
  "sys/open": (emu, data, label) => syscallOnly(emu, data, label, openCode(), 2, null, null),
  "sys/openat": (emu, data, label) => syscallOnly(emu, data, label, openatCode(), 257, "dirfd", null),
  "sys/read": (emu, data, label) => syscallOnly(emu, data, label, readCode(), 0, "fd", "count"),
  "sys/write": (emu, data, label) => syscallOnly(emu, data, label, writeCode(), 1, "fd", "size"),
  "sys/write_all": (emu, data, label) => writeAll(emu, data, label),
  "sys/futex_wait": (emu, data, label) => futexWait(emu, data, label),
  "sys/futex_wake": (emu, data, label) => futexWake(emu, data, label),
  "sys/spawn_worker": (emu, data, label) => spawnWorker(emu, data, label),
};

function formatInteger(emu: ZlEmu, data: CaseData, label: string, signed: boolean, base: number): void {
  const code: Uint8Array = base === 16 ? fmtHexCode() : signed ? fmtI64Code() : fmtU64Code();
  loadRoutine(emu, code);
  const rax = callRoutine(emu, { rdi: SCRATCH, rsi: u64Hex(text(data, "val_hex")) });
  expectRax(rax, BigInt(num(data, "expected_rax")), label, "written");
  assert.equal(toHex(emu.read(SCRATCH, Number(rax))), text(data, "expected_out_hex"), `${label}: text`);
}

function hash64(emu: ZlEmu, data: CaseData, label: string, code: Uint8Array): void {
  const buf = fromHex(text(data, "buf_hex"));
  loadRoutine(emu, code, buf);
  const rax = callRoutine(emu, { rdi: INPUT, rsi: BigInt(buf.length), rdx: u64Hex(text(data, "seed_hex")) });
  expectRax(rax, u64Hex(text(data, "expected_rax_hex")), label, "hash");
}

function parseNumber(emu: ZlEmu, data: CaseData, label: string, code: Uint8Array): void {
  const buf = fromHex(text(data, "input_hex"));
  loadRoutine(emu, code, buf);
  const rax = callRoutine(emu, { rdi: INPUT, rsi: BigInt(buf.length) });
  expectRax(rax, u64Hex(text(data, "expected_rax_hex")), label, "value");
  expectRax(emu.reg("rdx"), BigInt(num(data, "expected_rdx")), label, "status");
  expectRax(emu.reg("rcx"), BigInt(num(data, "expected_rcx")), label, "consumed");
}

function arenaHeader(base: bigint, cursor: bigint, end: bigint): Uint8Array {
  const bytes: Uint8Array = new Uint8Array(24);
  const view: DataView = new DataView(bytes.buffer);
  view.setBigUint64(0, base, true);
  view.setBigUint64(8, cursor, true);
  view.setBigUint64(16, end, true);
  return bytes;
}

function arenaAlloc(emu: ZlEmu, data: CaseData, label: string): void {
  loadRoutine(emu, arenaAllocCode());
  const arena: bigint = SCRATCH;
  const base: bigint = SCRATCH + 0x1000n;
  const capacity: bigint = BigInt(optionalNum(data, "capacity") ?? 0x8000);
  const op: string = text(data, "op");

  if (op === "arena_alloc_uninit") {
    // A header of zeroes: no base, no capacity, so nothing can be allocated.
    emu.write(arena, arenaHeader(0n, 0n, 0n));
    expectRax(callRoutine(emu, { rdi: arena, rsi: 1n, rdx: 1n }), 0n, label, "uninitialised arena");
    return;
  }

  if (op === "arena_alloc_overflow") {
    // The cursor is one byte from the end, so rounding up plus the size carries past it.
    emu.write(arena, arenaHeader(base, base + capacity - 1n, base + capacity));
    const rax = callRoutine(emu, { rdi: arena, rsi: 0xffff_ffff_ffff_ffffn, rdx: 1n });
    expectRax(rax, 0n, label, "overflowing size");
    return;
  }

  emu.write(arena, arenaHeader(base, base, base + capacity));

  if (op === "arena_alloc_alignments") {
    let previous: bigint = base;
    for (const alignment of textList(data, "aligns").map((item: string) => BigInt(item))) {
      const rax = callRoutine(emu, { rdi: arena, rsi: 1n, rdx: alignment });
      assert.notEqual(rax, 0n, `${label}: allocation at alignment ${alignment} succeeded`);
      assert.equal(rax % alignment, 0n, `${label}: pointer honours alignment ${alignment}`);
      assert.ok(rax >= previous, `${label}: pointers increase`);
      assert.ok(rax >= base && rax < base + capacity, `${label}: inside the arena`);
      previous = rax;
    }
    const header: DataView = new DataView(emu.read(arena, 24).buffer);
    assert.ok(header.getBigUint64(8, true) > base, `${label}: the cursor moved`);
    return;
  }

  if (op === "arena_alloc_oom") {
    expectRax(callRoutine(emu, { rdi: arena, rsi: capacity, rdx: 8n }), base, label, "first allocation");
    expectRax(callRoutine(emu, { rdi: arena, rsi: 1n, rdx: 8n }), 0n, label, "allocation past the end");
    const header: DataView = new DataView(emu.read(arena, 24).buffer);
    assert.equal(header.getBigUint64(8, true), base + capacity, `${label}: cursor held at the end`);
    return;
  }

  // A bad alignment is refused and leaves the cursor where it was.
  const rax = callRoutine(emu, { rdi: arena, rsi: 1n, rdx: BigInt(num(data, "align")) });
  expectRax(rax, 0n, label, "bad alignment");
  const header: DataView = new DataView(emu.read(arena, 24).buffer);
  assert.equal(header.getBigUint64(8, true), base, `${label}: cursor untouched`);
}

/**
 * `write_all` loops on write until the count is spent, so the driver answers each call
 * with the case's `chunk_read` and then checks the total it returns.
 */
function writeAll(emu: ZlEmu, data: CaseData, label: string): void {
  const size: number = optionalNum(data, "size") ?? 0;
  const chunk: number = optionalNum(data, "chunk_read") ?? size;
  const fd: number = optionalNum(data, "fd") ?? 1;
  const op: string = text(data, "op");
  loadRoutine(emu, writeAllCode());
  emu.call();
  emu.setReg("rdi", BigInt(fd));
  emu.setReg("rsi", SCRATCH);
  emu.setReg("rdx", BigInt(size));
  let calls: number = 0;
  let interrupted: boolean = false;
  for (;;) {
    const result: RunResult = emu.runProgram({ maxSteps: 100_000 });
    if (result.kind === "returned") {
      expectRax(result.result, BigInt(num(data, "expect_ret")), label, "written");
      return;
    }
    if (result.kind !== "syscall") throw new Error(`${label}: expected a syscall or a return, got ${describe(result)}`);
    assert.equal(result.number, 1, `${label}: write`);
    // The host's answer: a bad descriptor is EBADF, the EINTR case is interrupted once,
    // and otherwise the pipe takes `chunk` bytes at a time.
    let reply: bigint;
    if (op === "write_all_bad_fd") {
      reply = -9n;
    } else if (op === "write_all_eintr" && !interrupted) {
      interrupted = true;
      reply = -4n;
    } else {
      reply = BigInt(Math.min(chunk, Number(emu.reg("rdx"))));
    }
    emu.ret(reply);
    if (++calls > 10_000) throw new Error(`${label}: write_all did not finish`);
  }
}

function syscallOnly(
  emu: ZlEmu,
  data: CaseData,
  label: string,
  code: Uint8Array,
  expectedNumber: number,
  fdField: string | null = null,
  countField: string | null = null,
): void {
  loadRoutine(emu, code);
  const params: Record<string, number | bigint> = { rdi: INPUT, rsi: SCRATCH, rdx: 0n };
  const fd = fdField === null ? null : optionalNum(data, fdField);
  if (fd !== null) params["rdi"] = BigInt(fd);
  const count = countField === null ? null : optionalNum(data, countField);
  if (count !== null) params["rdx"] = BigInt(count);
  emu.call();
  for (const [name, value] of Object.entries(params)) emu.setReg(name as RegisterName, value);
  const result: RunResult = emu.runProgram({ maxSteps: 1000 });
  if (result.kind !== "syscall") {
    throw new Error(`${label}: expected a syscall, got ${describe(result)}`);
  }
  assert.equal(result.number, expectedNumber, `${label}: syscall number`);
  if (fd !== null) assert.equal(emu.reg("rdi"), BigInt(fd), `${label}: rdi carries the fd`);
  if (count !== null) assert.equal(emu.reg("rdx"), BigInt(count), `${label}: rdx carries the count`);
}

/** Four little-endian bytes, for a word a futex case names. */
function u32Bytes(value: number): Uint8Array {
  const out: Uint8Array = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

/**
 * `futex_wait` is one kernel request: the driver checks the registers the wrapper leaves
 * for the kernel and answers with the case's expected status, which the wrapper returns.
 */
function futexWait(emu: ZlEmu, data: CaseData, label: string): void {
  const expected: bigint = BigInt(num(data, "expected"));
  const status: bigint = BigInt(num(data, "expect_ret"));
  loadRoutine(emu, futexWaitCode());
  emu.write(SCRATCH, u32Bytes(num(data, "word")));
  emu.call();
  emu.setReg("rdi", SCRATCH);
  emu.setReg("rsi", expected);
  const request: RunResult = emu.runProgram({ maxSteps: 1000 });
  if (request.kind !== "syscall") throw new Error(`${label}: expected futex, got ${describe(request)}`);
  assert.equal(request.number, 202, `${label}: __NR_futex`);
  assert.equal(emu.reg("rsi"), 0n, `${label}: FUTEX_WAIT`);
  assert.equal(emu.reg("rdx"), expected, `${label}: expected value`);
  assert.equal(emu.reg("r10"), 0n, `${label}: no timeout`);
  assert.equal(emu.reg("r8"), 0n, `${label}: no uaddr2`);
  assert.equal(emu.reg("rdi"), SCRATCH, `${label}: uaddr stays in rdi`);
  emu.ret(status);
  const reply: RunResult = emu.runProgram({ maxSteps: 1000 });
  if (reply.kind !== "returned") throw new Error(`${label}: expected a return, got ${describe(reply)}`);
  expectRax(reply.result, status, label, "status");
}

/**
 * `futex_wake` returns 0 for a zero count without a syscall, and otherwise asks for
 * FUTEX_WAKE with the count in rdx and returns the kernel's answer.
 */
function futexWake(emu: ZlEmu, data: CaseData, label: string): void {
  const count: bigint = BigInt(num(data, "count"));
  loadRoutine(emu, futexWakeCode());
  emu.write(SCRATCH, u32Bytes(num(data, "word")));
  emu.call();
  emu.setReg("rdi", SCRATCH);
  emu.setReg("rsi", count);
  const stop: RunResult = emu.runProgram({ maxSteps: 1000 });
  if (count === 0n) {
    if (stop.kind !== "returned") throw new Error(`${label}: expected a return, got ${describe(stop)}`);
    expectRax(stop.result, 0n, label, "zero count wakes nobody");
    return;
  }
  if (stop.kind !== "syscall") throw new Error(`${label}: expected futex, got ${describe(stop)}`);
  assert.equal(stop.number, 202, `${label}: __NR_futex`);
  assert.equal(emu.reg("rsi"), 1n, `${label}: FUTEX_WAKE`);
  assert.equal(emu.reg("rdx"), count, `${label}: count`);
  assert.equal(emu.reg("r10"), 0n, `${label}: no timeout`);
  assert.equal(emu.reg("r8"), 0n, `${label}: no uaddr2`);
  const status: bigint = BigInt(num(data, "expect_ret"));
  emu.ret(status);
  const reply: RunResult = emu.runProgram({ maxSteps: 1000 });
  if (reply.kind !== "returned") throw new Error(`${label}: expected a return, got ${describe(reply)}`);
  expectRax(reply.result, status, label, "woken");
}

/**
 * `spawn_worker` reserves a guarded stack with two mapping requests and starts the child
 * with clone. The driver answers those three requests, checks each one against the
 * bundle's documented arguments, and returns a thread id, which the parent hands back.
 */
function spawnWorker(emu: ZlEmu, data: CaseData, label: string): void {
  const stackBytes: number = num(data, "stack_bytes");
  const rounded: number = Math.ceil(stackBytes / PAGE) * PAGE;
  const reserved: bigint = BigInt(rounded + 2 * PAGE);
  // The first stack page, so the child stack the routine fills in sits in memory the
  // leaf layout already maps writable.
  const guardBase: bigint = SCRATCH - BigInt(PAGE);
  const usable: bigint = guardBase + BigInt(PAGE) + BigInt(rounded);
  const worker: bigint = 0x1000n;
  const arg: bigint = BigInt(optionalNum(data, "arg") ?? 0);

  loadRoutine(emu, spawnWorkerCode());
  const calls: number = text(data, "op") === "two_workers_store_and_exit" ? 2 : 1;
  for (let call = 0; call < calls; call++) {
    emu.call();
    emu.setReg("rdi", worker);
    emu.setReg("rsi", arg);
    emu.setReg("rdx", BigInt(stackBytes));
    for (;;) {
      const stop: RunResult = emu.runProgram({ maxSteps: 1000 });
      if (stop.kind === "returned") {
        assert.ok(stop.result > 0n, `${label}: a thread id comes back`);
        break;
      }
      if (stop.kind !== "syscall") throw new Error(`${label}: expected a syscall or a return, got ${describe(stop)}`);
      if (stop.number === 9) {
        if (emu.reg("rsi") === reserved) {
          assert.equal(emu.reg("rdi"), 0n, `${label}: the guard reservation picks its own address`);
          assert.equal(emu.reg("rdx"), 0n, `${label}: PROT_NONE`);
          assert.equal(emu.reg("r10"), 0x4022n, `${label}: MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE`);
          assert.equal(emu.reg("r8"), 0xffff_ffff_ffff_ffffn, `${label}: no file`);
          assert.equal(emu.reg("r9"), 0n, `${label}: no offset`);
          const expectReserved: number | null = optionalNum(data, "expect_reserved_bytes");
          if (expectReserved !== null) {
            assert.equal(emu.reg("rsi"), BigInt(expectReserved), `${label}: the reservation size`);
          }
          emu.ret(guardBase);
        } else {
          assert.equal(emu.reg("rdi"), guardBase + BigInt(PAGE), `${label}: the usable half follows the guard`);
          assert.equal(emu.reg("rsi"), BigInt(rounded), `${label}: the page-rounded stack`);
          assert.equal(emu.reg("rdx"), 3n, `${label}: PROT_READ | PROT_WRITE`);
          assert.equal(emu.reg("r10"), 0x4032n, `${label}: MAP_FIXED on top of the reservation`);
          emu.ret(guardBase + BigInt(PAGE));
        }
        continue;
      }
      if (stop.number === 56) {
        assert.equal(emu.reg("rdi"), 0x50f00n, `${label}: the thread clone flags`);
        assert.equal(emu.reg("rsi"), usable - 32n, `${label}: the child stack ends at the usable end`);
        assert.equal(emu.reg("rdx"), 0n, `${label}: no parent tid pointer`);
        assert.equal(emu.reg("r10"), 0n, `${label}: no child tid pointer`);
        assert.equal(emu.reg("r8"), 0n, `${label}: no thread-local storage`);
        emu.ret(1n);
        continue;
      }
      throw new Error(`${label}: unexpected syscall ${stop.number}`);
    }
  }
}

/* The canonical instruction bytes for each bundle, decoded from x86_64/code.hex. */
const codeCache = new Map<string, Uint8Array>();

function routineCode(id: string): Uint8Array {
  const cached: Uint8Array | undefined = codeCache.get(id);
  if (cached !== undefined) return cached;
  const parsed = parseHexInput(readFileSync(join(ROOT, "catalog", `${id}@0.0.0`, "x86_64", "code.hex"), "utf8"));
  if (parsed.ok === false) throw new Error(`bad code.hex for ${id}: ${parsed.error.message}`);
  const bytes: Uint8Array = new Uint8Array(parsed.bytes);
  codeCache.set(id, bytes);
  return bytes;
}

const adlerCode = (): Uint8Array => routineCode("core/adler32");
const crcCode = (): Uint8Array => routineCode("core/crc32");
const findByteCode = (): Uint8Array => routineCode("core/find_byte");
const fmtI64Code = (): Uint8Array => routineCode("core/fmt_i64_dec");
const fmtU64Code = (): Uint8Array => routineCode("core/fmt_u64_dec");
const fmtHexCode = (): Uint8Array => routineCode("core/fmt_u64_hex");
const fnvCode = (): Uint8Array => routineCode("core/fnv1a_64");
const hash64FastCode = (): Uint8Array => routineCode("core/hash64_fast");
const memchrCode = (): Uint8Array => routineCode("core/memchr");
const memcmpCode = (): Uint8Array => routineCode("core/memcmp");
const memcpyCode = (): Uint8Array => routineCode("core/memcpy");
const memmoveCode = (): Uint8Array => routineCode("core/memmove");
const memsetCode = (): Uint8Array => routineCode("core/memset");
const parseI64Code = (): Uint8Array => routineCode("core/parse_i64_dec");
const parseU64DecCode = (): Uint8Array => routineCode("core/parse_u64_dec");
const parseU64HexCode = (): Uint8Array => routineCode("core/parse_u64_hex");
const sortU64Code = (): Uint8Array => routineCode("core/sort_u64");
const spanEqCode = (): Uint8Array => routineCode("core/span_eq");
const strlenCode = (): Uint8Array => routineCode("core/strlen");
const arenaInitCode = (): Uint8Array => routineCode("arena/init");
const arenaResetCode = (): Uint8Array => routineCode("arena/reset");
const arenaAllocCode = (): Uint8Array => routineCode("arena/alloc");
const ppmHeaderCode = (): Uint8Array => routineCode("img/fmt_ppm_header");
const pngCode = (): Uint8Array => routineCode("img/write_png_stored");
const closeCode = (): Uint8Array => routineCode("sys/close");
const exitCode = (): Uint8Array => routineCode("sys/exit");
const fstatCode = (): Uint8Array => routineCode("sys/fstat");
const getcwdCode = (): Uint8Array => routineCode("sys/getcwd");
const getdents64Code = (): Uint8Array => routineCode("sys/getdents64");
const mmapCode = (): Uint8Array => routineCode("sys/mmap");
const munmapCode = (): Uint8Array => routineCode("sys/munmap");
const newfstatatCode = (): Uint8Array => routineCode("sys/newfstatat");
const openCode = (): Uint8Array => routineCode("sys/open");
const openatCode = (): Uint8Array => routineCode("sys/openat");
const readCode = (): Uint8Array => routineCode("sys/read");
const writeCode = (): Uint8Array => routineCode("sys/write");
const writeAllCode = (): Uint8Array => routineCode("sys/write_all");
const futexWaitCode = (): Uint8Array => routineCode("sys/futex_wait");
const futexWakeCode = (): Uint8Array => routineCode("sys/futex_wake");
const spawnWorkerCode = (): Uint8Array => routineCode("sys/spawn_worker");

type Bundle = { id: string; cases: CaseData[] };

/**
 * Bundles this emulator has no driver for, with the reason. The list is asserted exactly,
 * so a bundle that arrives without a driver still fails the test rather than joining it.
 */
const NO_DRIVER: Record<string, string> = {
  "sys/mmap_guarded": "needs a guarded mapping the emulator's page table does not model yet",
  "sys/mprotect_guarded": "needs protection changes on a guarded mapping the emulator does not model yet",
  "sys/seccomp_install": "the emulator answers syscalls from the host and has no seccomp filter",
  "img/row_dirty_mask64": "AArch64 only, and this emulator is x86-64",
};

/**
 * A v2 case in the flat shape the per-bundle drivers read.
 *
 * The cases moved to a schema keyed by contract parameter and return names, so this adapter
 * names the same bytes and values the way each driver already asks for them: every buffer
 * under its own name, spans with their offset and length, integer returns as numbers, and
 * post images under the fields the drivers compare. A v1 case passes through unchanged.
 */
function flattenCase(item: CaseData): CaseData {
  const params = item["params"];
  if (params === null || typeof params !== "object") return item;
  const out: CaseData = { ...(item as Record<string, unknown>) };
  const buffers = (item["buffers"] as Record<string, string> | undefined) ?? {};
  for (const [name, hex] of Object.entries(buffers)) out[`${name}_hex`] = hex;
  const alias: Record<string, string[]> = {
    buf: ["input_hex", "shared_buf_hex", "rgb_hex"],
    src: ["src_hex"],
    dst: ["dst_init_hex"],
    a: ["a_hex"],
    b: ["b_hex"],
    arr: ["input_u64_hex"],
  };
  for (const [name, hex] of Object.entries(buffers)) {
    if (name.startsWith("rgb")) out["rgb_hex"] = hex;
  }
  for (const [name, targets] of Object.entries(alias)) {
    const hex = buffers[name];
    if (hex === undefined) continue;
    for (const target of targets) {
      if (target.endsWith("u64_hex")) {
        const bytes = hex.match(/../g) ?? [];
        const words: string[] = [];
        for (let i = 0; i < bytes.length; i += 8) {
          words.push(bytes.slice(i, i + 8).reverse().join(""));
        }
        out[target] = words;
      } else {
        out[target] = hex;
      }
    }
  }
  const spanOffsets = new Map<string, number>();
  for (const [name, value] of Object.entries(params as Record<string, unknown>)) {
    if (value !== null && typeof value === "object" && "buffer" in (value as Record<string, unknown>)) {
      const span = value as { buffer: string; offset: number; len: number };
      spanOffsets.set(span.buffer, span.offset);
      out[`${name}_offset`] = span.offset;
      out[`${name}_len`] = span.len;
      if (name.endsWith("_ptr")) {
        const side = name.slice(0, -4);
        out[`${side}_offset`] = span.offset;
        out[`${side}_len`] = span.len;
        out[`${side}_hex`] = buffers[span.buffer];
      }
    } else if (value !== null && typeof value === "object" && "u64" in (value as Record<string, unknown>)) {
      const raw = String((value as { u64: string }).u64).replace(/^0x/, "");
      out[name] = Number(BigInt(`0x${raw}`));
      out[`${name}_hex`] = raw;
    } else if (value !== null && typeof value === "object" && "bytes" in (value as Record<string, unknown>)) {
      out[name] = (value as { bytes: string }).bytes;
    } else if (typeof value === "number") {
      out[name] = value;
    }
  }
  const returns = (item["returns"] as Record<string, unknown> | undefined) ?? {};
  const names = Object.keys(returns);
  for (const [name, value] of Object.entries(returns)) {
    if (typeof value === "number") {
      out[`expected_${name}`] = value;
      if (name === "status") out["expected_rdx"] = value;
      if (name === "consumed") out["expected_rcx"] = value;
      if (name === "written" || name === "png_bytes" || name === "converted") out["expected_len"] = value;
      if (name === "len" || name === "dirty_mask") out["expected_rax"] = value;
      if (name === "crc" || name === "adler" || name === "val" || name === "hash" || name === "out") out["expected"] = value;
      out[`expected_${name}_hex`] = value >= 0 ? value.toString(16).padStart(16, "0") : value;
    } else if (value !== null && typeof value === "object" && "u64" in (value as Record<string, unknown>)) {
      const raw = String((value as { u64: string }).u64).replace(/^0x/, "");
      const number = Number(BigInt(`0x${raw}`));
      out[name] = number;
      out[`${name}_hex`] = raw;
      if (name === "val" || name === "seed") out[`${name}_hex`] = raw;
      out[name] = Number(BigInt(`0x${raw}`));
      out[`expected_${name}`] = Number(BigInt(`0x${raw}`));
      out[`expected_${name}_hex`] = raw;
      if (out["expected_rax_hex"] === undefined) out["expected_rax_hex"] = raw;
    } else if (value !== null && typeof value === "object" && "bytes" in (value as Record<string, unknown>)) {
      out[`expected_${name}_hex`] = (value as { bytes: string }).bytes;
    } else if (value !== null && typeof value === "object" && "offset" in (value as Record<string, unknown>)) {
      const ptr = value as { buffer: string; offset: number };
      // The v2 offset is from the buffer start; the drivers measure from the parameter start.
      out["expected_offset"] = ptr.offset - (spanOffsets.get(ptr.buffer) ?? 0);
      out[`expected_${name}_hex`] = buffers[ptr.buffer];
    }
  }
  if (names.length === 1) {
    const only = returns[names[0] as string];
    if (typeof only === "number" && out["expected_rax"] === undefined) out["expected_rax"] = only;
  }
  const posts = (item["post"] as Record<string, string> | undefined) ?? {};
  const written = returns["written"] ?? returns["png_bytes"] ?? returns["len"];
  const prefix =
    typeof written === "number" ? (posts[Object.keys(posts)[0] as string] ?? "").slice(0, written * 2) : null;
  for (const [name, hex] of Object.entries(posts)) {
    if (name === "arr") {
      const bytes = hex.match(/../g) ?? [];
      const words: string[] = [];
      for (let i = 0; i < bytes.length; i += 8) words.push(bytes.slice(i, i + 8).reverse().join(""));
      out["expected_u64_hex"] = words;
    }
    out["expected_buf_hex"] = hex;
    out["expected_dst_hex"] = hex;
    out["expected_out_hex"] = prefix ?? hex;
    if (name === "out") out["expected_png_hex"] = prefix ?? hex;
    else out["expected_hex"] = prefix ?? hex;
  }
  return out;
}


function bundles(): Bundle[] {
  const out: Bundle[] = [];
  for (const group of ["core", "arena", "sys", "img"]) {
    for (const name of readdirSync(join(ROOT, "catalog", group)).sort()) {
      const dir: string = join(ROOT, "catalog", group, name);
      const contract = JSON.parse(readFileSync(join(dir, "contract.json"), "utf8")) as { isa_profile?: string };
      // zl-emu implements integer x86-64 only; SIMD bundles declare zerolang-simd-v1.
      if (contract.isa_profile === "zerolang-simd-v1") continue;
      const suite = JSON.parse(readFileSync(join(dir, "tests", "public.json"), "utf8")) as { cases: CaseData[] };
      out.push({ id: `${group}/${name.replace(/@.*$/, "")}`, cases: suite.cases.map(flattenCase) });
    }
  }
  return out;
}

test("every merged catalog routine runs its public cases", async () => {
  const emu: ZlEmu = await newEmu();
  const all: Bundle[] = bundles();
  assert.ok(all.length >= 37, `expected at least 37 catalog bundles, found ${all.length}`);

  let cases: number = 0;
  const missing: string[] = [];
  for (const bundle of all) {
    const driver: Driver | undefined = DRIVERS[bundle.id];
    if (driver === undefined) {
      missing.push(bundle.id);
      continue;
    }
    for (const item of bundle.cases) {
      const label: string = `${bundle.id} (${String(item["name"])})`;
      driver(emu, item, label);
      cases += 1;
    }
  }
  const uncovered: string[] = Object.keys(NO_DRIVER).sort();
  assert.deepEqual(
    missing.sort(),
    uncovered,
    "every catalog bundle has a driver, apart from the ones noted here as uncovered",
  );
  const expected: number = all.reduce(
    (total: number, bundle: Bundle) => (NO_DRIVER[bundle.id] === undefined ? total + bundle.cases.length : total),
    0,
  );
  assert.equal(cases, expected, "every public case in every bundle ran");
});
/* ---- negative fixtures ------------------------------------------------ */

/**
 * Fault fixtures from the repository's own ELF tests, plus the leaf cases the
 * documentation describes. Each entry says which fault kind and address a correct
 * emulator reports, so a change that stops faulting fails here.
 */
const FAULTS: readonly {
  name: string;
  /** ELF image code, when the fixture is a whole program. */
  elf?: string;
  /** Leaf bytes, when the fixture is a raw leaf. */
  leaf?: string;
  input?: string;
  kind: string;
  address: bigint | null;
  /** Set when the address is only known to be inside this range. */
  inside?: [bigint, bigint];
}[] = [
  {
    name: "read through the null page",
    elf: "8b042500000000b8e700000031ff0f05",
    kind: "not-present",
    address: 0n,
  },
  {
    name: "write into the code segment",
    elf: "c604250010400000b8e700000031ff0f05",
    kind: "write-denied",
    address: 0x401000n,
  },
  {
    name: "write below the stack",
    elf: "4889e0482d10000100c60000b8e700000031ff0f05",
    kind: "not-present",
    address: null,
    inside: [0x30000000n, 0x30001000n],
  },
  {
    name: "ud2",
    elf: "0f0b",
    kind: "illegal-instruction",
    address: 0x401000n,
  },
  {
    name: "divide by zero",
    elf: "31d2b801000000b900000000f7f1",
    kind: "divide-error",
    address: 0x40100cn, // the div instruction, after the two movs and the zeroing
  },
  {
    name: "a rejected encoding",
    // rdtsc is outside the measured set, so the decoder refuses it.
    elf: "0f31",
    kind: "illegal-instruction",
    address: 0x401000n,
  },
  {
    name: "a leaf that reads one byte past its input",
    // movzx eax, byte [rdi+rsi] ; ret, with a three-byte input.
    leaf: "0fb60437c3",
    input: "616263",
    kind: "not-present",
    address: 0x20002000n,
  },
  {
    name: "a leaf that writes its own code page",
    leaf: "c604250000001000c3",
    kind: "write-denied",
    address: 0x10000000n,
  },
  {
    name: "a leaf that jumps into its stack",
    // mov rax, 0x30001000 ; jmp rax
    leaf: "48b80010003000000000ffe0",
    kind: "exec-denied",
    address: 0x30001000n,
  },
  {
    name: "a leaf that executes past the end of its code page",
    // The code is one page long and falls off the end: the next page is a guard.
    leaf: "90".repeat(4096),
    kind: "not-present",
    address: 0x10001000n,
  },
];

for (const fixture of FAULTS) {
  test(`fault: ${fixture.name}`, async () => {
    const emu: ZlEmu = await newEmu();
    if (fixture.elf !== undefined) {
      emu.loadElf(elfImage({ codeHex: fixture.elf, dataHex: "00".repeat(64) }));
    } else {
      emu.loadLeaf(fromHex(fixture.leaf ?? ""), fromHex(fixture.input ?? ""));
    }
    const result: RunResult = emu.runProgram({ maxSteps: 1_000_000 });
    assert.equal(result.kind, "fault", `expected a fault, got ${describe(result)}`);
    if (result.kind !== "fault") return;
    assert.equal(result.fault.kind, fixture.kind, `${fixture.name}: fault kind`);
    if (fixture.address !== null) {
      assert.equal(result.fault.address, fixture.address, `${fixture.name}: fault address`);
    }
    if (fixture.inside !== undefined) {
      const [low, high] = fixture.inside;
      assert.ok(
        result.fault.address >= low && result.fault.address < high,
        `${fixture.name}: address 0x${result.fault.address.toString(16)} is in [0x${low.toString(16)}, 0x${high.toString(16)})`,
      );
    }
  });
}

test("a program that runs longer than its budget stops as a budget stop", async () => {
  const emu: ZlEmu = await newEmu();
  emu.loadElf(elfImage({ codeHex: "ebfe" })); // jmp -2
  const result: RunResult = emu.runProgram({ budget: 100, maxSteps: 100 });
  assert.equal(result.kind, "budget");
  assert.equal(result.steps, 100);
});

test("the guest cannot see W^X through the page table", async () => {
  const emu: ZlEmu = await newEmu();
  emu.loadElf(elfImage({ codeHex: XOR_CODE, dataHex: "00".repeat(64) }));
  const regions: Region[] = emu.regions();
  for (const region of regions) {
    assert.ok(!(region.perms.includes("w") && region.perms.includes("x")), `${region.name} is not writable and executable`);
  }
});

test("cpuid advertises SSE and SSE2 only", async () => {
  const emu: ZlEmu = await newEmu();
  // mov eax, 1 ; cpuid ; mov eax, 231 ; syscall
  emu.loadElf(elfImage({ codeHex: "b8010000000fa2b8e70000000f05" }));
  const result: RunResult = emu.runProgram({ maxSteps: 1000 });
  assert.equal(result.kind, "syscall");
  const edx: bigint = emu.reg("rdx");
  const ecx: bigint = emu.reg("rcx");
  assert.equal((edx >> 25n) & 1n, 1n, "SSE");
  assert.equal((edx >> 26n) & 1n, 1n, "SSE2");
  assert.equal(ecx, 0n, "no SSE3, SSSE3, SSE4, POPCNT, or AVX");
  assert.equal((edx >> 28n) & 1n, 0n, "no AVX");
});

/* ---- the documentation's leaf examples -------------------------------- */

/**
 * Examples 1 to 4 from `docs/content/docs/examples.mdx`, with the six inputs and the
 * result each one documents. The bytes are the listings' bytes, written out here as the
 * listing prints them.
 */
const DOC_LEAVES: readonly { name: string; code: string; results: number[] }[] = [
  {
    name: "leaf_sum",
    code: "31c04885f6741131d20fb60c174801c848ffc24839f272f1c3",
    results: [0, 294, 876, 383, 0, 510],
  },
  {
    name: "leaf_max",
    code: "31c04885f6741331d20fb60c1739c10f47c148ffc24839f272efc3",
    results: [0, 99, 122, 255, 0, 255],
  },
  {
    name: "leaf_sum_walk",
    code: "31c04885f6740e0fb60f4801c848ffc748ffce75f2c3",
    results: [0, 294, 876, 383, 0, 510],
  },
  {
    name: "leaf_sum_from_end",
    code: "31c04885f674104889f10fb6540fff4801d048ffc975f3c3",
    results: [0, 294, 876, 383, 0, 510],
  },
];

const DOC_INPUTS: readonly string[] = ["", "616263", "7a65726f6c616e670a", "80ff", "00", "ffff"];

test("the documented leaf examples return their documented results", async () => {
  const emu: ZlEmu = await newEmu();
  for (const leaf of DOC_LEAVES) {
    for (let i = 0; i < DOC_INPUTS.length; i++) {
      emu.loadLeaf(fromHex(leaf.code), fromHex(DOC_INPUTS[i] ?? ""));
      const result: RunResult = emu.runProgram({ maxSteps: 100_000 });
      if (result.kind !== "returned") throw new Error(`${leaf.name}[${i}]: ${describe(result)}`);
      assert.equal(result.result, BigInt(leaf.results[i] ?? -1), `${leaf.name} on input ${i}`);
    }
  }
});

test("example 5 calls a catalog routine through a relative call", async () => {
  const emu: ZlEmu = await newEmu();
  // The walkthrough places the caller at 0x1000 and the callee at 0x2000, so the rel32
  // displacement is 0x0ff5. Here the caller sits at the leaf base 0x10000000, which puts
  // the callee one page further at 0x10001000.
  const page: Uint8Array = new Uint8Array(0x2000);
  page.set(fromHex("ba0a00000053e8f50f00005bc3"), 0);
  page.set(routineCode("core/find_byte"), 0x1000);

  const cases: readonly { input: string; index: number }[] = [
    { input: "616263", index: 3 }, // "abc": no newline, the length is returned
    { input: "61620a6364", index: 2 }, // "ab\ncd"
    { input: "0a", index: 0 },
    { input: "", index: 0 },
  ];
  for (const item of cases) {
    emu.loadLeaf(page, fromHex(item.input));
    const result: RunResult = emu.runProgram({ maxSteps: 100_000 });
    if (result.kind !== "returned") throw new Error(`leaf_find_nl on ${item.input}: ${describe(result)}`);
    assert.equal(result.result, BigInt(item.index), `leaf_find_nl on ${item.input || "empty"}`);
  }
});

/* ---- the ABI's own bounds, and a reused instance ---------------------- */

test("runProgram stops at the caller's total step limit", async () => {
  const emu: ZlEmu = await newEmu();
  // jmp $ : the guest never returns, so only the limits stop it.
  emu.loadLeaf(fromHex("ebfe"));
  const before: number = emu.steps();
  const result: RunResult = emu.runProgram({ budget: 8, maxSteps: 20 });
  assert.equal(result.kind, "budget");
  // The last call runs the 4 steps left of the limit, not a whole 8-step budget.
  assert.equal(emu.steps() - before, 20, "20 steps in total");
});

/** The module's exports, so a test can call the ABI the way a host does. */
type RawAbi = {
  memory: WebAssembly.Memory;
  zl_reset: () => void;
  zl_alloc: (bytes: number) => number;
  zl_load_leaf: (code: number, codeLen: number, input: number, inputLen: number) => number;
  zl_load_elf: (image: number, imageLen: number, args: number, argsLen: number) => number;
  zl_read: (address: bigint, dst: number, len: number) => number;
  zl_write: (address: bigint, src: number, len: number) => number;
  zl_peek: (address: bigint, dst: number, len: number) => number;
};

async function rawAbi(): Promise<RawAbi> {
  const bytes: Uint8Array = wasmBytes();
  const copy: ArrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  const { instance } = await WebAssembly.instantiate(copy, {});
  return instance.exports as unknown as RawAbi;
}

test("the staging arena refuses a count that would wrap the wasm32 bound", async () => {
  const abi: RawAbi = await rawAbi();
  abi.zl_reset();
  const codeAt: number = abi.zl_alloc(4);
  new Uint8Array(abi.memory.buffer, codeAt, 3).set(fromHex("31c0c3")); // xor eax, eax ; ret
  const padAt: number = abi.zl_alloc(16);
  assert.notEqual(padAt, 0);
  assert.equal(abi.zl_load_leaf(codeAt, 3, abi.zl_alloc(0), 0), 0);

  // A count near 4 GiB wraps `offset + count` back inside the arena, so a check written
  // as a sum compared with the arena length accepts it. Both directions are refused.
  assert.equal(abi.zl_read(0x10000000n, padAt, 0xfffffff0), 2);
  assert.equal(abi.zl_write(0x30002000n, padAt, 0xfffffff0), 2);
  assert.equal(abi.zl_peek(0x10000000n, padAt, 0xfffffff0), 2);

  // A reservation the arena cannot hold fails rather than wrapping the used count back to
  // a smaller value than it already is.
  assert.equal(abi.zl_alloc(0xfffff000), 0);
  abi.zl_reset();
  assert.notEqual(abi.zl_alloc(16), 0);
});

test("a loaded image whose segment file range wraps is refused", async () => {
  const emu: ZlEmu = await newEmu();
  const image: Uint8Array = elfImage({ codeHex: "31c0c3" });
  const view: DataView = new DataView(image.buffer);
  // The code segment's p_offset, near 2^64, makes offset + filesize wrap to a small
  // value. The loader must reject the image instead of copying from outside it.
  view.setBigUint64(64 + 56 + 8, 0xffff_ffff_ffff_fffEn, true);
  assert.throws(() => emu.loadElf(image), /unsupported-elf/);
});

test("a second image in the same instance cannot see the first image's pages", async () => {
  const emu: ZlEmu = await newEmu();
  emu.loadElf(elfImage({ codeHex: "31c0c3", dataHex: "aabbccdd" }));
  assert.equal(toHex(emu.peek(DATA_VA, 4)), "aabbccdd");
  // The second image maps the header page and the code page and nothing at DATA_VA. The
  // page table it builds reuses the table the first image filled, so an entry the second
  // image never made must not resolve to the frame that still holds its bytes.
  emu.loadElf(elfImage({ codeHex: "31c0c3" }));
  assert.throws(() => emu.peek(DATA_VA, 4), /failed/);
  assert.equal(toHex(emu.peek(CODE_VA, 3)), "31c0c3");
});
