//! ELF64 loader for ET_EXEC images and for static-PIE ET_DYN images.
//!
//! Only PT_LOAD segments are mapped, each at the address the image names, rounded out
//! to whole 4 KiB pages. Bytes covered by a segment's file size are copied in; bytes
//! between the file size and the memory size are BSS, registered as demand-zero so the
//! guest gets a fresh zeroed page the first time it touches one. A segment that asks to
//! be both writable and executable is refused, so a loaded image can never rewrite its
//! own code.
//!
//! A static PIE gets one treatment beyond mapping: R_X86_64_RELATIVE relocations, the
//! only kind a position-independent image needs when it carries no dynamic linker.
//! Anything else is refused rather than guessed at.

const std = @import("std");
const cpu = @import("cpu.zig");
const mmu = @import("mmu.zig");

pub const Error = error{
    TooShort,
    BadMagic,
    BadClass,
    BadMachine,
    BadType,
    BadHeader,
    BadSegment,
    TooManySegments,
    BadDynamic,
    UnsupportedReloc,
    MappingFailed,
};

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const MAX_SEGMENTS: u32 = 16;
/// Where a static PIE is placed. It is page aligned and clear of the leaf regions.
pub const PIE_BASE: u64 = 0x400000;

pub const Segment = struct {
    vaddr: u64,
    memsize: u64,
    filesize: u64,
    offset: u64,
    perms: u8,
};

pub const Loaded = struct {
    entry: u64,
    base: u64,
    phoff: u64,
    phnum: u16,
    /// Guest address of the program headers, for AT_PHDR.
    phdr: u64,
    segments: u32,
};

fn u16at(data: []const u8, at: usize) u16 {
    return @as(u16, data[at + 1]) << 8 | data[at];
}

fn u32at(data: []const u8, at: usize) u32 {
    return @as(u32, u16at(data, at + 2)) << 16 | u16at(data, at);
}

fn u64at(data: []const u8, at: usize) u64 {
    return @as(u64, u32at(data, at + 4)) << 32 | u32at(data, at);
}

fn alignDown(value: u64) u64 {
    return value & ~(mmu.PAGE_SIZE - 1);
}

fn alignUp(value: u64) u64 {
    return (value + mmu.PAGE_SIZE - 1) & ~(mmu.PAGE_SIZE - 1);
}

/// Adds two lengths, returning null when the sum would wrap. Every range an image names
/// goes through here: a wrapping sum would otherwise pass a compare against the image
/// or the guest limit and let the loader slice or map outside it.
fn sum(a: u64, b: u64) ?u64 {
    const total, const overflow = @addWithOverflow(a, b);
    if (overflow != 0) return null;
    return total;
}

/// True when `[start, start + len)` lies inside `0..limit` without wrapping.
fn within(start: u64, len: u64, limit: u64) bool {
    const end = sum(start, len) orelse return false;
    return end <= limit;
}

/// Maps the image into `mem` and returns where it was placed. The caller owns the stack,
/// the argument vector, and the register state.
pub fn load(mem: *mmu.Mmu, data: []const u8) Error!Loaded {
    if (data.len < 64) return error.TooShort;
    if (data[0] != 0x7f or data[1] != 'E' or data[2] != 'L' or data[3] != 'F') return error.BadMagic;
    if (data[4] != 2) return error.BadClass;
    if (data[5] != 1) return error.BadClass;
    if (u16at(data, 18) != EM_X86_64) return error.BadMachine;
    const etype = u16at(data, 16);
    if (etype != ET_EXEC and etype != ET_DYN) return error.BadType;
    const entry_offset = u64at(data, 24);
    const phoff = u64at(data, 32);
    const phentsize = u16at(data, 54);
    const phnum = u16at(data, 56);
    if (phentsize != 56) return error.BadHeader;
    if (phnum == 0 or phnum > MAX_SEGMENTS) return error.TooManySegments;
    if (!within(phoff, @as(u64, phentsize) * phnum, data.len)) return error.BadHeader;

    const base: u64 = if (etype == ET_DYN) PIE_BASE else 0;

    var segments: [MAX_SEGMENTS]Segment = undefined;
    var count: u32 = 0;
    var loaded: u32 = 0;
    var dynamic_offset: u64 = 0;
    var dynamic_size: u64 = 0;

    var index: u32 = 0;
    while (index < phnum) : (index += 1) {
        const at: usize = @intCast(phoff + @as(u64, index) * phentsize);
        const ptype = u32at(data, at);
        if (ptype == PT_DYNAMIC) {
            dynamic_offset = u64at(data, at + 8);
            dynamic_size = u64at(data, at + 32);
            continue;
        }
        if (ptype != PT_LOAD) continue;
        const flags = u32at(data, at + 4);
        const offset = u64at(data, at + 8);
        const vaddr = u64at(data, at + 16);
        const filesz = u64at(data, at + 32);
        const memsz = u64at(data, at + 40);
        if (filesz > memsz) return error.BadSegment;
        if (!within(offset, filesz, data.len)) return error.BadSegment;
        var perms: u8 = 0;
        if (flags & 4 != 0) perms |= mmu.PERM_R;
        if (flags & 2 != 0) perms |= mmu.PERM_W;
        if (flags & 1 != 0) perms |= mmu.PERM_X;
        if ((perms & mmu.PERM_W) != 0 and (perms & mmu.PERM_X) != 0) return error.BadSegment;
        const start = sum(vaddr, base) orelse return error.BadSegment;
        if (!within(start, memsz, mmu.GUEST_LIMIT)) return error.BadSegment;
        segments[count] = .{
            .vaddr = start,
            .memsize = memsz,
            .filesize = filesz,
            .offset = offset,
            .perms = perms,
        };
        count += 1;
        if (memsz != 0) loaded += 1;
    }
    if (loaded == 0) return error.BadSegment;

    index = 0;
    while (index < count) : (index += 1) {
        const segment = segments[index];
        if (segment.memsize == 0) continue;
        // The file-backed part of the segment, page by page.
        var page: u64 = alignDown(segment.vaddr);
        const data_end: u64 = segment.vaddr + segment.filesize;
        while (page < alignUp(data_end)) : (page += mmu.PAGE_SIZE) {
            mem.map(page, segment.perms) catch return error.MappingFailed;
        }
        if (segment.filesize != 0) {
            const bytes = data[@intCast(segment.offset)..@intCast(segment.offset + segment.filesize)];
            mem.load(segment.vaddr, bytes) catch return error.MappingFailed;
        }
        // The BSS tail faults in a zeroed page on first touch.
        const zero_start = alignUp(data_end);
        const zero_end = alignUp(segment.vaddr + segment.memsize);
        if (zero_end > zero_start) {
            mem.mapZero(zero_start, zero_end - zero_start, segment.perms) catch return error.MappingFailed;
        }
    }

    if (etype == ET_DYN and dynamic_offset != 0) {
        try relocate(mem, data, base, dynamic_offset, dynamic_size, segments[0..count]);
    }

    index = 0;
    while (index < count) : (index += 1) {
        const segment = segments[index];
        if (segment.memsize == 0) continue;
        const name: mmu.RegionName = if (segment.perms & mmu.PERM_X != 0)
            .text
        else if (segment.perms & mmu.PERM_W != 0)
            .data
        else
            .rodata;
        mem.addRegion(name, segment.vaddr, alignUp(segment.memsize), segment.perms);
    }

    const entry = sum(base, entry_offset) orelse return error.BadHeader;
    if (entry >= mmu.GUEST_LIMIT) return error.BadHeader;
    // The program header table is named by a file offset. Its guest address is the one
    // the segment holding those bytes maps, as the kernel computes it, so an ET_EXEC
    // image does not read a bare file offset as an address. A table inside no file-backed
    // segment keeps the plain base plus offset, which is the kernel's answer too.
    const phdr = segmentAddress(segments[0..count], phoff) orelse sum(base, phoff) orelse return error.BadHeader;
    return .{
        .entry = entry,
        .base = base,
        .phoff = phoff,
        .phnum = phnum,
        .phdr = phdr,
        .segments = count,
    };
}

/// Converts a file offset inside the image to the guest address that holds it.
fn segmentAddress(segments: []const Segment, offset: u64) ?u64 {
    for (segments) |segment| {
        if (offset >= segment.offset and offset < segment.offset + segment.filesize) {
            return segment.vaddr + (offset - segment.offset);
        }
    }
    return null;
}

/// Converts a guest address inside the image to an offset into the file.
fn fileOffset(segments: []const Segment, vaddr: u64) ?u64 {
    for (segments) |segment| {
        if (vaddr >= segment.vaddr and vaddr < segment.vaddr + segment.filesize) {
            return segment.offset + (vaddr - segment.vaddr);
        }
    }
    return null;
}

const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const R_X86_64_NONE: u32 = 0;
const R_X86_64_RELATIVE: u32 = 8;

fn relocate(
    mem: *mmu.Mmu,
    data: []const u8,
    base: u64,
    dynamic_offset: u64,
    dynamic_size: u64,
    segments: []const Segment,
) Error!void {
    if (!within(dynamic_offset, dynamic_size, data.len)) return error.BadDynamic;
    var rela: u64 = 0;
    var rela_size: u64 = 0;
    var rela_ent: u64 = 24;
    var at: u64 = dynamic_offset;
    const end = sum(dynamic_offset, dynamic_size) orelse return error.BadDynamic;
    while (at + 16 <= end) : (at += 16) {
        const tag = u64at(data, @intCast(at));
        const value = u64at(data, @intCast(at + 8));
        switch (tag) {
            DT_NULL => break,
            DT_RELA => rela = value,
            DT_RELASZ => rela_size = value,
            DT_RELAENT => rela_ent = value,
            else => {},
        }
    }
    if (rela == 0 or rela_size == 0) return;
    if (rela_ent != 24) return error.BadDynamic;
    const rela_vaddr = sum(base, rela) orelse return error.BadDynamic;
    const rela_offset = fileOffset(segments, rela_vaddr) orelse return error.BadDynamic;
    if (!within(rela_offset, rela_size, data.len)) return error.BadDynamic;
    var cursor: u64 = 0;
    while (cursor + 24 <= rela_size) : (cursor += 24) {
        const entry: usize = @intCast(rela_offset + cursor);
        const r_offset = u64at(data, entry);
        const r_info = u64at(data, entry + 8);
        const r_addend = u64at(data, entry + 16);
        const kind: u32 = @truncate(r_info);
        switch (kind) {
            R_X86_64_NONE => {},
            R_X86_64_RELATIVE => {
                const target = sum(base, r_offset) orelse return error.UnsupportedReloc;
                const value = sum(base, r_addend) orelse return error.UnsupportedReloc;
                tryPlace(mem, target, value) catch return error.UnsupportedReloc;
            },
            else => return error.UnsupportedReloc,
        }
    }
}

fn tryPlace(mem: *mmu.Mmu, vaddr: u64, value: u64) mmu.AccessError!void {
    try mem.storeValue(vaddr, 8, value);
}
