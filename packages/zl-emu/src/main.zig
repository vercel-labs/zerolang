//! The wasm entry points: a freestanding module that runs one x86-64 program at a time.
//!
//! The module has no imports. The host stages bytes in the module's own linear memory
//! (`zl_alloc`), asks for an image to be loaded, and then calls `zl_run` with a step
//! budget. `zl_run` returns as soon as the guest reaches a syscall, returns to the
//! sentinel, faults, or spends the budget, so the host keeps every decision that needs
//! an operating system: a syscall is answered by writing RAX with `zl_ret` and calling
//! `zl_run` again.
//!
//! Guest memory is one sparse page table with 4 KiB pages. A leaf gets the layout the
//! Linux isolation helper uses: code at 0x10000000 with a guard page below it, the input
//! in one read-only page at 0x20001000 ending at a guard page, and a 64 KiB stack at
//! 0x30001000 with a guard page below it. A whole program gets the addresses its ELF
//! segments name and a SysV AMD64 stack: argc, argv, a null envp, and the auxiliary
//! vector.

const std = @import("std");
const cpu = @import("cpu.zig");
const mmu = @import("mmu.zig");
const decode = @import("decode.zig");
const exec = @import("exec.zig");
const elf = @import("elf.zig");

pub const CODE_BASE: u64 = 0x1000_0000;
pub const CODE_GUARD: u64 = CODE_BASE - mmu.PAGE_SIZE;
/// Where a leaf's `ret` lands. It is past the largest accepted leaf, so no leaf body
/// can overlap it.
pub const RET_SENTINEL: u64 = CODE_BASE + 0x1_0000;
pub const MAX_CODE: u32 = 0x1_0000;
pub const INPUT_BASE: u64 = 0x2000_0000;
pub const INPUT_PAGE: u64 = INPUT_BASE + mmu.PAGE_SIZE;
pub const MAX_INPUT: u32 = mmu.PAGE_SIZE;
pub const STACK_BASE: u64 = 0x3000_0000;
pub const STACK_PAGE: u64 = STACK_BASE + mmu.PAGE_SIZE;
pub const STACK_SIZE: u64 = 64 * 1024;
pub const MAX_ARGS: u32 = 32;

pub const LoadError = enum(u32) {
    ok = 0,
    too_short = 1,
    bad_elf = 2,
    unsupported_elf = 3,
    mapping_failed = 4,
    too_large = 5,
    arguments = 6,
};

/// The whole machine lives in linear memory's zeroed BSS: a comptime aggregate
/// initializer here would be emitted as a 2 MiB data segment. `zl_reset` initializes
/// every field that is not already zero before the first run.
var machine: exec.Machine = undefined;
var heap: [96 * 1024]u8 = @splat(0);
var heap_used: usize = 0;

fn heapBase() usize {
    return @intFromPtr(&heap[0]);
}

pub export fn zl_abi_version() u32 {
    return 1;
}

pub export fn zl_reset() void {
    machine.reset();
    heap_used = 0;
}

/// Reserves `bytes` in the staging arena and returns its offset in linear memory.
///
/// Both bounds are written as subtraction from the arena length. On wasm32 `usize` is
/// 32 bits wide, so `heap_used + bytes` wraps for a request near 4 GiB and would pass a
/// sum-then-compare check on an arena of a few kilobytes.
pub export fn zl_alloc(bytes: u32) usize {
    const aligned: usize = (heap_used + 15) & ~@as(usize, 15);
    if (aligned > heap.len) return 0;
    if (bytes > heap.len - aligned) return 0;
    heap_used = aligned + bytes;
    return aligned + @intFromPtr(&heap[0]);
}

fn staging(ptr: usize, len: u32) ?[]const u8 {
    const base = heapBase();
    if (len == 0) return &[_]u8{};
    if (ptr < base) return null;
    const offset: usize = ptr - base;
    if (offset > heap.len) return null;
    if (len > heap.len - offset) return null;
    return heap[offset..][0..len];
}

fn setReturnValue(value: u64) void {
    machine.cpu.regs[cpu.RAX] = value;
}

pub export fn zl_run(steps: u32) u32 {
    const stop = machine.run(steps);
    return @intFromEnum(stop);
}

pub export fn zl_ret(value: u64) void {
    setReturnValue(value);
}

pub export fn zl_pc() u64 {
    return machine.cpu.rip;
}

pub export fn zl_steps() u64 {
    return machine.cpu.steps;
}

pub export fn zl_reg(index: u32) u64 {
    if (index >= 16) return 0;
    return machine.cpu.regs[index];
}

pub export fn zl_set_reg(index: u32, value: u64) void {
    if (index >= 16) return;
    machine.cpu.regs[index] = value;
}

pub export fn zl_flags() u64 {
    return machine.cpu.flags;
}

pub export fn zl_fault_kind() u32 {
    return @intFromEnum(machine.cpu.fault);
}

pub export fn zl_fault_addr() u64 {
    return machine.cpu.fault_addr;
}

pub export fn zl_fault_ip() u64 {
    return machine.cpu.fault_ip;
}

pub export fn zl_ret_sentinel() u64 {
    return RET_SENTINEL;
}

pub export fn zl_frames_used() u32 {
    return machine.mem.framesUsed();
}

pub export fn zl_max_frames() u32 {
    return mmu.MAX_FRAMES;
}

/// Copies `len` guest bytes to a host staging address. Returns 0 on success.
pub export fn zl_read(va: u64, dst: usize, len: u32) u32 {
    const out = staging(dst, len) orelse return 2;
    const slice: []u8 = @constCast(out);
    machine.mem.read(va, slice) catch return 1;
    return 0;
}

/// Copies host staging bytes into guest memory through the permission check.
pub export fn zl_write(va: u64, src: usize, len: u32) u32 {
    const bytes = staging(src, len) orelse return 2;
    machine.mem.write(va, bytes) catch return 1;
    return 0;
}

/// Reads guest bytes with no permission check, which is what a debugger sees.
pub export fn zl_peek(va: u64, dst: usize, len: u32) u32 {
    const out = staging(dst, len) orelse return 2;
    var i: u32 = 0;
    while (i < len) : (i += 1) {
        const byte = machine.mem.fetchByte(va + i) catch blk: {
            break :blk machine.mem.readByte(va + i) catch return 1;
        };
        const slice: []u8 = @constCast(out);
        slice[i] = byte;
    }
    return 0;
}

pub export fn zl_region_count() u32 {
    return machine.mem.regionCount();
}

/// Writes one region record at `out`: name, base, size, perms, eight bytes each.
/// Returns 1 when the index exists.
pub export fn zl_region(index: u32, out: usize) u32 {
    const region = machine.mem.regionAt(index) orelse return 0;
    const dst = staging(out, 32) orelse return 0;
    put64(dst, 0, @intFromEnum(region.name));
    put64(dst, 8, region.base);
    put64(dst, 16, region.size);
    put64(dst, 24, region.perms);
    return 1;
}

fn put64(dst: []const u8, at: usize, value: u64) void {
    const slice: []u8 = @constCast(dst);
    var i: usize = 0;
    while (i < 8) : (i += 1) slice[at + i] = @truncate(value >> @intCast(i * 8));
}

const MapError = error{ TooLarge, MappingFailed };

fn codeOf(err: MapError) LoadError {
    return switch (err) {
        error.TooLarge => .too_large,
        error.MappingFailed => .mapping_failed,
    };
}

fn mapLeafRegions(m: *exec.Machine, code: []const u8, input: []const u8) MapError!void {
    if (code.len == 0) return error.TooLarge;
    if (code.len > MAX_CODE or input.len > MAX_INPUT) return error.TooLarge;

    // Code: read and execute, with the page below it left unmapped.
    var page: u64 = CODE_BASE;
    while (page < CODE_BASE + code.len) : (page += mmu.PAGE_SIZE) {
        m.mem.map(page, mmu.PERM_R | mmu.PERM_X) catch return error.MappingFailed;
    }
    m.mem.load(CODE_BASE, code) catch return error.MappingFailed;
    m.mem.addRegion(.code, CODE_BASE, mmu.PAGE_SIZE, mmu.PERM_R | mmu.PERM_X);
    m.mem.addRegion(.code_guard, CODE_GUARD, mmu.PAGE_SIZE, 0);

    // Input: one read-only page, right-aligned so buf[len] is the guard page.
    const buf: u64 = INPUT_PAGE + mmu.PAGE_SIZE - input.len;
    if (input.len != 0) {
        m.mem.map(INPUT_PAGE, mmu.PERM_R) catch return error.MappingFailed;
        m.mem.load(buf, input) catch return error.MappingFailed;
        m.mem.addRegion(.input, INPUT_PAGE, mmu.PAGE_SIZE, mmu.PERM_R);
    }
    m.mem.addRegion(.input_guard, INPUT_PAGE + mmu.PAGE_SIZE, mmu.PAGE_SIZE, 0);

    // Stack: 64 KiB, with a guard page below it.
    var at: u64 = STACK_PAGE;
    while (at < STACK_PAGE + STACK_SIZE) : (at += mmu.PAGE_SIZE) {
        m.mem.map(at, mmu.PERM_R | mmu.PERM_W) catch return error.MappingFailed;
    }
    m.mem.addRegion(.stack, STACK_PAGE, STACK_SIZE, mmu.PERM_R | mmu.PERM_W);
    m.mem.addRegion(.stack_guard, STACK_BASE, mmu.PAGE_SIZE, 0);
}

/// Re-enters a loaded leaf at `entry` (0 means the leaf base) without touching memory:
/// the stack is reset, the return sentinel pushed, and any earlier fault cleared. A host
/// that calls a routine several times, such as an arena's allocate-reset-allocate
/// sequence, uses this between calls.
pub export fn zl_call(entry: u64) void {
    const target: u64 = if (entry == 0) CODE_BASE else entry;
    const stack_top: u64 = STACK_PAGE + STACK_SIZE;
    machine.cpu.rip = target;
    machine.cpu.fault = .none;
    machine.cpu.fault_addr = 0;
    machine.cpu.fault_ip = 0;
    machine.mem.storeValue(stack_top - 8, 8, RET_SENTINEL) catch {};
    machine.cpu.regs[cpu.RSP] = stack_top - 8;
    machine.ret_sentinel = RET_SENTINEL;
}

/// Loads a raw leaf the way the Linux isolation helper does: rdi is the input buffer,
/// rsi is its length, the stack holds a return address that stops the run.
pub export fn zl_load_leaf(code_ptr: usize, code_len: u32, input_ptr: usize, input_len: u32) u32 {
    const code = staging(code_ptr, code_len) orelse return @intFromEnum(LoadError.too_large);
    const input = staging(input_ptr, input_len) orelse return @intFromEnum(LoadError.too_large);
    machine.reset();
    mapLeafRegions(&machine, code, input) catch |err| return @intFromEnum(codeOf(err));

    const buf: u64 = INPUT_PAGE + mmu.PAGE_SIZE - input.len;
    const stack_top: u64 = STACK_PAGE + STACK_SIZE;
    machine.mem.storeValue(stack_top - 8, 8, RET_SENTINEL) catch return @intFromEnum(LoadError.mapping_failed);
    machine.ret_sentinel = RET_SENTINEL;
    machine.cpu.rip = CODE_BASE;
    machine.cpu.regs[cpu.RDI] = buf;
    machine.cpu.regs[cpu.RSI] = input.len;
    machine.cpu.regs[cpu.RSP] = stack_top - 8;
    return @intFromEnum(LoadError.ok);
}

/// Loads an ELF64 image and builds the SysV AMD64 initial stack. `args` holds the
/// arguments after argv[0] as NUL-separated strings, matching the helper's `--argv`.
pub export fn zl_load_elf(ptr: usize, len: u32, args_ptr: usize, args_len: u32) u32 {
    const data = staging(ptr, len) orelse return @intFromEnum(LoadError.too_large);
    const args = staging(args_ptr, args_len) orelse return @intFromEnum(LoadError.too_large);
    machine.reset();
    const loaded = elf.load(&machine.mem, data) catch |err| {
        return switch (err) {
            error.TooShort, error.BadMagic, error.BadClass, error.BadMachine, error.BadType, error.BadHeader => @intFromEnum(LoadError.bad_elf),
            error.BadSegment, error.TooManySegments, error.BadDynamic, error.UnsupportedReloc => @intFromEnum(LoadError.unsupported_elf),
            error.MappingFailed => @intFromEnum(LoadError.mapping_failed),
        };
    };
    const sp = buildStack(&machine, &loaded, args) catch return @intFromEnum(LoadError.arguments);
    machine.cpu.rip = loaded.entry;
    machine.cpu.regs[cpu.RSP] = sp;
    machine.ret_sentinel = 0;
    return @intFromEnum(LoadError.ok);
}

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AUX_PAIRS: u64 = 14;
const IMAGE_ARGV0: []const u8 = "image";

fn buildStack(m: *exec.Machine, loaded: *const elf.Loaded, args: []const u8) !u64 {
    var top: u64 = STACK_PAGE + STACK_SIZE;
    var pages: u64 = STACK_PAGE;
    while (pages < top) : (pages += mmu.PAGE_SIZE) {
        try m.mem.map(pages, mmu.PERM_R | mmu.PERM_W);
    }
    m.mem.addRegion(.stack, STACK_PAGE, STACK_SIZE, mmu.PERM_R | mmu.PERM_W);
    m.mem.addRegion(.stack_guard, STACK_BASE, mmu.PAGE_SIZE, 0);

    var pointers: [MAX_ARGS]u64 = undefined;
    var argc: u32 = 0;
    pointers[argc] = try pushString(m, &top, IMAGE_ARGV0);
    argc += 1;
    var cursor: u32 = 0;
    while (cursor < args.len) {
        if (argc >= MAX_ARGS) return error.arguments;
        const end = std.mem.indexOfScalarPos(u8, args, cursor, 0) orelse args.len;
        pointers[argc] = try pushString(m, &top, args[cursor..end]);
        argc += 1;
        cursor = @intCast(end + 1);
    }

    if (top < STACK_PAGE + 16 + 64) return error.arguments;
    top -= 16;
    const random: u64 = top;
    try m.mem.storeValue(random, 8, 0);
    try m.mem.storeValue(random + 8, 8, 0);

    top &= ~@as(u64, 15);
    const words: u64 = 1 + argc + 1 + 1 + 2 * AUX_PAIRS;
    if (top < STACK_PAGE + (words + 2) * 8) return error.arguments;
    var sp: u64 = top - words * 8;
    if ((sp & 15) != 0) sp -= 8;
    if (sp < STACK_PAGE + 64) return error.arguments;

    var at: u64 = sp;
    at = try pushWord(m, at, argc);
    var i: u32 = 0;
    while (i < argc) : (i += 1) at = try pushWord(m, at, pointers[i]);
    at = try pushWord(m, at, 0); // end of argv
    at = try pushWord(m, at, 0); // envp is empty
    at = try pushAux(m, at, AT_PHENT, mmu.PAGE_SIZE);
    at = try pushAux(m, at, AT_PHNUM, loaded.phnum);
    at = try pushAux(m, at, AT_PHDR, loaded.phdr);
    at = try pushAux(m, at, AT_PAGESZ, mmu.PAGE_SIZE);
    at = try pushAux(m, at, AT_ENTRY, loaded.entry);
    at = try pushAux(m, at, AT_BASE, 0);
    at = try pushAux(m, at, AT_FLAGS, 0);
    at = try pushAux(m, at, AT_UID, 0);
    at = try pushAux(m, at, AT_EUID, 0);
    at = try pushAux(m, at, AT_GID, 0);
    at = try pushAux(m, at, AT_EGID, 0);
    at = try pushAux(m, at, AT_SECURE, 0);
    at = try pushAux(m, at, AT_RANDOM, random);
    at = try pushAux(m, at, AT_NULL, 0);
    return sp;
}

fn pushString(m: *exec.Machine, top: *u64, bytes: []const u8) !u64 {
    const size = bytes.len + 1;
    if (top.* < STACK_PAGE + size + 64) return error.arguments;
    top.* -= size;
    m.mem.storeValue(top.*, 1, 0) catch return error.arguments;
    var i: usize = 0;
    while (i < bytes.len) : (i += 1) {
        try m.mem.storeValue(top.* + i, 1, bytes[i]);
    }
    return top.*;
}

fn pushWord(m: *exec.Machine, at: u64, value: u64) !u64 {
    try m.mem.storeValue(at, 8, value);
    return at + 8;
}

fn pushAux(m: *exec.Machine, at: u64, tag: u64, value: u64) !u64 {
    const next = try pushWord(m, at, tag);
    return pushWord(m, next, value);
}
