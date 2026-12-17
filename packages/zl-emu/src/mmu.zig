//! A sparse two-level page table over 4 KiB guest pages.
//!
//! Guest virtual addresses are 32 bits wide. Each 4 KiB guest page either has an entry
//! that names a host frame and a permission set, or has none, and a missing entry is a
//! guard page: the smallest possible fault, with no separate record to keep in sync.
//!
//! Three properties are enforced here rather than trusted from the caller:
//!
//!   - W^X. A page is never writable and executable at the same time, and a mapping or
//!     protection request that would produce one is refused, so no code page can be
//!     rewritten while a program runs.
//!   - Guard pages. The pages a loader leaves out are unmapped and fault on any access,
//!     including the page below the stack, the page below the code, and the page after
//!     the input.
//!   - Demand-zero. A range registered with `mapZero` gets no frame until the guest
//!     touches it, and the frame it then gets is already zero, which is where BSS
//!     bytes come from.

const cpu = @import("cpu.zig");

pub const PAGE_SHIFT = 12;
pub const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
/// Guest space: 4 GiB, the whole 32-bit range.
pub const GUEST_LIMIT: u64 = 1 << 32;
pub const ADDR_LEVEL1: u32 = 1024;
pub const ADDR_LEVEL2: u32 = 1024;
pub const MAX_FRAMES: u32 = 512;
pub const MAX_L2: u32 = 32;
pub const MAX_ZERO_RANGES: u32 = 16;
pub const MAX_REGIONS: u32 = 24;

pub const PERM_R: u8 = 1;
pub const PERM_W: u8 = 2;
pub const PERM_X: u8 = 4;

const PTE_PRESENT: u32 = 1;
const PTE_PERM_SHIFT: u5 = 1;
const PTE_FRAME_SHIFT: u5 = 4;

pub const AccessError = error{
    NotPresent,
    WriteDenied,
    ExecDenied,
    OutOfFrames,
    OutOfRange,
    WriteExecute,
    Invalid,
};

/// Names for the region table, so a host can print what was mapped.
pub const RegionName = enum(u8) {
    text = 0,
    data = 1,
    rodata = 2,
    bss = 3,
    input = 4,
    input_guard = 5,
    stack = 6,
    stack_guard = 7,
    code = 8,
    code_guard = 9,
};

pub const Region = struct {
    name: RegionName,
    base: u64,
    size: u64,
    perms: u8,
};

const ZeroRange = struct {
    start: u64,
    end: u64,
    perms: u8,
};

pub const Mmu = struct {
    l1: [ADDR_LEVEL1]u16 = @splat(0),
    l2: [MAX_L2 * ADDR_LEVEL2]u32 = @splat(0),
    l2_used: u32 = 0,
    frames: [MAX_FRAMES * PAGE_SIZE]u8 = @splat(0),
    frame_used: u32 = 0,
    zero: [MAX_ZERO_RANGES]ZeroRange = @splat(.{ .start = 0, .end = 0, .perms = 0 }),
    zero_used: u32 = 0,
    regions: [MAX_REGIONS]Region = @splat(.{ .name = .text, .base = 0, .size = 0, .perms = 0 }),
    region_used: u32 = 0,
    /// Set when a mapping was refused below the guest limit; the loader reports it.
    last_error: AccessError = error.Invalid,

    pub fn reset(self: *Mmu) void {
        self.l1 = @splat(0);
        // The level-two tables are reused: `l2_used` starts again at zero, so the table a
        // new mapping takes is one a previous image filled. Clearing them here keeps a
        // later image from finding a present entry it never made, which would alias a
        // frame that still holds the previous guest's bytes.
        self.l2 = @splat(0);
        self.l2_used = 0;
        self.frame_used = 0;
        self.zero_used = 0;
        self.region_used = 0;
        self.last_error = error.Invalid;
    }

    pub fn addRegion(self: *Mmu, name: RegionName, base: u64, size: u64, perms: u8) void {
        if (self.region_used >= MAX_REGIONS) return;
        self.regions[self.region_used] = .{ .name = name, .base = base, .size = size, .perms = perms };
        self.region_used += 1;
    }

    pub fn regionAt(self: *const Mmu, index: u32) ?Region {
        if (index >= self.region_used) return null;
        return self.regions[index];
    }

    pub fn regionCount(self: *const Mmu) u32 {
        return self.region_used;
    }

    fn table(self: *Mmu, one_index: u32, create: bool) AccessError!?[*]u32 {
        const slot: u16 = self.l1[one_index];
        if (slot != 0) return @ptrCast(&self.l2[@as(usize, slot - 1) * ADDR_LEVEL2]);
        if (!create) return null;
        if (self.l2_used >= MAX_L2) return error.OutOfFrames;
        const index: u32 = self.l2_used;
        self.l2_used += 1;
        self.l1[one_index] = @intCast(index + 1);
        
        return self.l2[@as(usize, index) * ADDR_LEVEL2 ..][0..ADDR_LEVEL2].ptr;
    }

    fn matches(self: *Mmu, va: u64) ?*u32 {
        if (va >= GUEST_LIMIT) return null;
        const one: u32 = @intCast((va >> 22) & (ADDR_LEVEL1 - 1));
        const two: u32 = @intCast((va >> PAGE_SHIFT) & (ADDR_LEVEL2 - 1));
        const slot: u16 = self.l1[one];
        if (slot == 0) return null;
        const entry: *u32 = &self.l2[@as(usize, slot - 1) * ADDR_LEVEL2 + two];
        if (entry.* & PTE_PRESENT == 0) return null;
        return entry;
    }

    /// The host bytes of one frame.
    fn parts(self: *Mmu, frame: u32) []u8 {
        const base: usize = @as(usize, frame) * @as(usize, PAGE_SIZE);
        return self.frames[base .. base + @as(usize, PAGE_SIZE)];
    }

    fn frameFor(self: *Mmu) AccessError!u32 {
        if (self.frame_used >= MAX_FRAMES) return error.OutOfFrames;
        const frame = self.frame_used;
        self.frame_used += 1;
        // A frame is zeroed whenever it is handed out, so one a previous image filled
        // carries none of its bytes into the next image.
        @memset(self.parts(frame), 0);
        return frame;
    }

    fn install(self: *Mmu, va: u64, frame: u32, perms: u8) AccessError!void {
        if (va >= GUEST_LIMIT) return error.OutOfRange;
        const one: u32 = @intCast((va >> 22) & (ADDR_LEVEL1 - 1));
        const two: u32 = @intCast((va >> PAGE_SHIFT) & (ADDR_LEVEL2 - 1));
        const level = try self.table(one, true) orelse return error.Invalid;
        level[two] = PTE_PRESENT | (@as(u32, perms & 7) << PTE_PERM_SHIFT) | (frame << PTE_FRAME_SHIFT);
    }

    fn checkPerms(perms: u8, need: u8) AccessError!void {
        if (need & PERM_W != 0 and perms & PERM_W == 0) return error.WriteDenied;
        if (need & PERM_X != 0 and perms & PERM_X == 0) return error.ExecDenied;
        if (need & PERM_R != 0 and perms & PERM_R == 0) return error.NotPresent;
    }

    /// Allocates a zeroed frame for one page and maps it. Refuses W+X.
    pub fn map(self: *Mmu, va: u64, perms: u8) AccessError!void {
        if ((perms & PERM_W) != 0 and (perms & PERM_X) != 0) return error.WriteExecute;
        if (va >= GUEST_LIMIT) return error.OutOfRange;
        const frame = try self.frameFor();
        try self.install(va, frame, perms);
    }

    /// Maps a page onto a frame that is already allocated.
    pub fn mapFrame(self: *Mmu, va: u64, frame: u32, perms: u8) AccessError!void {
        if ((perms & PERM_W) != 0 and (perms & PERM_X) != 0) return error.WriteExecute;
        if (frame >= self.frame_used) return error.Invalid;
        try self.install(va, frame, perms);
    }

    pub fn mapRange(self: *Mmu, base: u64, len: u64, perms: u8) AccessError!void {
        var at: u64 = base & ~(PAGE_SIZE - 1);
        const end: u64 = base + len;
        while (at < end) : (at += PAGE_SIZE) try self.map(at, perms);
    }

    /// Registers a range whose pages fault in zeroed on first touch.
    pub fn mapZero(self: *Mmu, base: u64, len: u64, perms: u8) AccessError!void {
        if (len == 0) return;
        if ((perms & PERM_W) != 0 and (perms & PERM_X) != 0) return error.WriteExecute;
        if (self.zero_used >= MAX_ZERO_RANGES) return error.OutOfFrames;
        const start: u64 = base & ~(PAGE_SIZE - 1);
        const end: u64 = (base + len + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
        if (end > GUEST_LIMIT) return error.OutOfRange;
        self.zero[self.zero_used] = .{ .start = start, .end = end, .perms = perms };
        self.zero_used += 1;
    }

    pub fn protect(self: *Mmu, base: u64, len: u64, perms: u8) AccessError!void {
        if ((perms & PERM_W) != 0 and (perms & PERM_X) != 0) return error.WriteExecute;
        var at: u64 = base & ~(PAGE_SIZE - 1);
        const end: u64 = base + len;
        while (at < end) : (at += PAGE_SIZE) {
            const entry = self.matches(at) orelse return error.NotPresent;
            entry.* = (entry.* & ~@as(u32, 7 << PTE_PERM_SHIFT)) | (@as(u32, perms & 7) << PTE_PERM_SHIFT);
        }
    }

    pub fn unmap(self: *Mmu, va: u64) void {
        const entry = self.matches(va) orelse return;
        entry.* = 0;
    }

    /// The frame and permissions behind one guest page, if it is resident.
    pub const Page = struct { frame: u32, perms: u8 };

    pub fn page(self: *Mmu, va: u64) ?Page {
        const entry = self.matches(va) orelse return null;
        const perms: u8 = @intCast((entry.* >> PTE_PERM_SHIFT) & 7);
        return .{ .frame = entry.* >> PTE_FRAME_SHIFT, .perms = perms };
    }

    /// The host byte for a guest address after permission checks.
    fn bytePtr(self: *Mmu, va: u64, need: u8) AccessError!*u8 {
        if (va >= GUEST_LIMIT) return error.OutOfRange;
        const entry = self.matches(va);
        if (entry) |present| {
            const perms: u8 = @intCast((present.* >> PTE_PERM_SHIFT) & 7);
            try checkPerms(perms, need);
            return &self.parts(present.* >> PTE_FRAME_SHIFT)[@intCast(va & (PAGE_SIZE - 1))];
        }
        const zero_perms = try self.zeroPerms(va);
        if (zero_perms == null) return error.NotPresent;
        try checkPerms(zero_perms.?, need);
        const frame = try self.frameFor();
        try self.install(va & ~(PAGE_SIZE - 1), frame, zero_perms.?);
        return &self.parts(frame)[@intCast(va & (PAGE_SIZE - 1))];
    }

    fn zeroPerms(self: *const Mmu, va: u64) AccessError!?u8 {
        var i: u32 = 0;
        while (i < self.zero_used) : (i += 1) {
            const range = self.zero[i];
            if (va >= range.start and va < range.end) return range.perms;
        }
        return null;
    }

    pub fn readByte(self: *Mmu, va: u64) AccessError!u8 {
        return (try self.bytePtr(va, PERM_R)).*;
    }

    pub fn writeByte(self: *Mmu, va: u64, value: u8) AccessError!void {
        (try self.bytePtr(va, PERM_W)).* = value;
    }

    /// Fetches one instruction byte, which requires execute permission on the page.
    pub fn fetchByte(self: *Mmu, va: u64) AccessError!u8 {
        return (try self.bytePtr(va, PERM_X)).*;
    }

    pub fn readValue(self: *Mmu, va: u64, size: u8) AccessError!u64 {        var value: u64 = 0;
        var i: u8 = 0;
        while (i < size) : (i += 1) {
            value |= @as(u64, try self.readByte(va + i)) << @intCast(i * 8);
        }
        return value;
    }

    pub fn writeValue(self: *Mmu, va: u64, size: u8, value: u64) AccessError!void {
        var i: u8 = 0;
        while (i < size) : (i += 1) {
            try self.writeByte(va + i, @truncate(value >> @intCast(i * 8)));
        }
    }

    /// Writes without a permission check, for the loader: relocation entries land in
    /// pages a running program could never write.
    pub fn storeValue(self: *Mmu, va: u64, size: u8, value: u64) AccessError!void {
        var i: u8 = 0;
        while (i < size) : (i += 1) try self.storeByte(va + i, @truncate(value >> @intCast(i * 8)));
    }

    fn storeByte(self: *Mmu, va: u64, value: u8) AccessError!void {
        if (va >= GUEST_LIMIT) return error.OutOfRange;
        var entry = self.matches(va);
        if (entry == null) {
            const perms = try self.zeroPerms(va) orelse return error.NotPresent;
            const frame = try self.frameFor();
            try self.install(va & ~(PAGE_SIZE - 1), frame, perms);
            entry = self.matches(va);
        }
        const present = entry orelse return error.NotPresent;
        self.parts(present.* >> PTE_FRAME_SHIFT)[@intCast(va & (PAGE_SIZE - 1))] = value;
    }

    pub fn read(self: *Mmu, va: u64, dst: []u8) AccessError!void {
        var at: u64 = va;
        var done: u32 = 0;
        while (done < dst.len) {
            const offset: u32 = @intCast(at & (PAGE_SIZE - 1));
            const chunk: u32 = @min(@as(u32, @intCast(PAGE_SIZE)) - offset, @as(u32, @intCast(dst.len)) - done);
            var i: u32 = 0;
            while (i < chunk) : (i += 1) dst[done + i] = try self.readByte(at + i);
            at += chunk;
            done += chunk;
        }
    }

    pub fn write(self: *Mmu, va: u64, src: []const u8) AccessError!void {
        var at: u64 = va;
        var done: u32 = 0;
        while (done < src.len) {
            const offset: u32 = @intCast(at & (PAGE_SIZE - 1));
            const chunk: u32 = @min(@as(u32, @intCast(PAGE_SIZE)) - offset, @as(u32, @intCast(src.len)) - done);
            var i: u32 = 0;
            while (i < chunk) : (i += 1) try self.writeByte(at + i, src[done + i]);
            at += chunk;
            done += chunk;
        }
    }

    /// Copies bytes in without permission checks on the destination: the loader's path.
    pub fn load(self: *Mmu, va: u64, src: []const u8) AccessError!void {
        var at: u64 = va;
        var done: u32 = 0;
        while (done < src.len) {
            const offset: u32 = @intCast(at & (PAGE_SIZE - 1));
            const chunk: u32 = @min(@as(u32, @intCast(PAGE_SIZE)) - offset, @as(u32, @intCast(src.len)) - done);
            const entry = self.matches(at) orelse return error.NotPresent;
            const frame: u32 = entry.* >> PTE_FRAME_SHIFT;
            @memcpy(self.parts(frame)[offset .. offset + chunk], src[done .. done + chunk]);
            at += chunk;
            done += chunk;
        }
    }

    /// True when the page holding `va` is resident.
    pub fn resident(self: *Mmu, va: u64) bool {
        if (va >= GUEST_LIMIT) return false;
        return self.matches(va) != null;
    }

    pub fn framesUsed(self: *const Mmu) u32 {
        return self.frame_used;
    }

    pub fn cpuFault(self: *const Mmu, err: AccessError) cpu.Fault {
        _ = self;
        return switch (err) {
            error.NotPresent, error.OutOfRange, error.Invalid => .not_present,
            error.WriteDenied => .write_denied,
            error.ExecDenied => .exec_denied,
            error.OutOfFrames => .out_of_frames,
            error.WriteExecute => .write_xor_execute,
        };
    }
};
