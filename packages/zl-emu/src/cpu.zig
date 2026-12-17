//! Register file, flags, and stop reasons for the x86-64 integer core.
//!
//! The CPU keeps the sixteen general-purpose registers, RIP, and the six arithmetic
//! flags that the measured instruction set reads. Every value is 64 bits wide; a
//! narrower operation masks its result and its flag inputs to the operation width.

const std = @import("std");

pub const RAX: u4 = 0;
pub const RCX: u4 = 1;
pub const RDX: u4 = 2;
pub const RBX: u4 = 3;
pub const RSP: u4 = 4;
pub const RBP: u4 = 5;
pub const RSI: u4 = 6;
pub const RDI: u4 = 7;
pub const R8: u4 = 8;
pub const R9: u4 = 9;
pub const R10: u4 = 10;
pub const R11: u4 = 11;
pub const R12: u4 = 12;
pub const R13: u4 = 13;
pub const R14: u4 = 14;
pub const R15: u4 = 15;

/// Flag bits, in the positions RFLAGS uses, so a trace can print them unchanged.
pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const OF: u64 = 1 << 11;
/// Bit 1 reads as one on every x86-64 part.
pub const RESERVED: u64 = 1 << 1;
/// Bits the host reports for a guest that has not run yet.
pub const FLAGS_INIT: u64 = RESERVED | (1 << 9);

/// Why `zl_run` returned to the host. The numbers are the wasm ABI.
pub const Stop = enum(u32) {
    /// The guest executed `syscall`; RAX holds the number and the argument registers
    /// hold the arguments. The host answers with `zl_ret` and calls `zl_run` again.
    syscall = 0,
    /// The guest returned to the sentinel address the loader pushed on the stack.
    returned = 1,
    /// A memory or execution fault; see `Fault` and the fault address.
    fault = 2,
    /// The step budget ran out with the guest still running.
    budget = 3,
};

/// Fault kinds, in the order the wasm ABI numbers them.
pub const Fault = enum(u32) {
    none = 0,
    /// The page is not mapped: a guard page, an address outside every region, or an
    /// address past the 32-bit guest space.
    not_present = 1,
    /// A store into a page without write permission.
    write_denied = 2,
    /// Instruction fetch from a page without execute permission.
    exec_denied = 3,
    /// A byte sequence the decoder does not accept.
    illegal_instruction = 4,
    /// Division by zero, or a quotient that does not fit the destination.
    divide_error = 5,
    /// The frame pool is exhausted, or a mapping request was invalid.
    out_of_frames = 6,
    /// A mapping request that would make one page writable and executable.
    write_xor_execute = 7,
};

pub const MAX_INSN: u32 = 15;

pub const Cpu = struct {
    regs: [16]u64 = @splat(0),
    rip: u64 = 0,
    flags: u64 = FLAGS_INIT,
    steps: u64 = 0,
    fault: Fault = .none,
    fault_addr: u64 = 0,
    fault_ip: u64 = 0,

    pub fn reset(self: *Cpu, entry: u64) void {
        self.* = .{ .rip = entry };
    }

    pub fn reg(self: *const Cpu, index: u4) u64 {
        return self.regs[index];
    }

    pub fn setReg(self: *Cpu, index: u4, value: u64) void {
        self.regs[index] = value;
    }

    pub fn rsp(self: *const Cpu) u64 {
        return self.regs[RSP];
    }

    pub fn flag(self: *const Cpu, bit: u64) bool {
        return (self.flags & bit) != 0;
    }

    pub fn setFlag(self: *Cpu, bit: u64, on: bool) void {
        if (on) {
            self.flags |= bit;
        } else {
            self.flags &= ~bit;
        }
    }

    pub fn setFlags(self: *Cpu, mask: u64, value: u64) void {
        self.flags = (self.flags & ~mask) | (value & mask);
    }
};

/// The result mask for an operation width in bytes.
pub inline fn maskFor(size: u8) u64 {
    return switch (size) {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        else => 0xffff_ffff_ffff_ffff,
    };
}

/// The sign bit for an operation width in bytes.
pub inline fn signBit(size: u8) u64 {
    return maskFor(size) & ~(maskFor(size) >> 1);
}

/// Sign-extends the low `size` bytes of `value` to 64 bits.
pub inline fn signExtend(value: u64, size: u8) u64 {
    return switch (size) {
        1 => @as(u64, @bitCast(@as(i64, @as(i8, @bitCast(@as(u8, @truncate(value))))))),
        2 => @as(u64, @bitCast(@as(i64, @as(i16, @bitCast(@as(u16, @truncate(value))))))),
        4 => @as(u64, @bitCast(@as(i64, @as(i32, @bitCast(@as(u32, @truncate(value))))))),
        else => value,
    };
}

/// Sign-extends the low `size` bytes of `value` to a signed 64-bit value.
pub inline fn signExtendI(value: u64, size: u8) i64 {
    return @bitCast(signExtend(value, size));
}

pub inline fn parityEven(value: u64) bool {
    const low: u8 = @truncate(value);
    const bits: u8 = low ^ (low >> 4);
    const folded: u8 = bits ^ (bits >> 2);
    const pair: u8 = folded ^ (folded >> 1);
    return (pair & 1) == 0;
}
