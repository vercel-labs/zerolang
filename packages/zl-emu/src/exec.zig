//! Execution of decoded instructions against the machine state.
//!
//! Every operation is width-aware: the operands are masked to 1, 2, 4, or 8 bytes, the
//! arithmetic wraps at that width, and the six flags are computed from the masked
//! inputs, which is what the hardware does. Writes to a 32-bit register clear the top
//! half of the 64-bit register, as they do on x86-64.

const std = @import("std");
const cpu = @import("cpu.zig");
const mmu = @import("mmu.zig");
const decode = @import("decode.zig");

pub const Outcome = enum { next, syscall, fault };

pub const DEFAULT_STEP_BUDGET: u64 = 100_000_000;

pub const Machine = struct {
    cpu: cpu.Cpu = .{},
    mem: mmu.Mmu = .{},
    /// The address a leaf returns to. A `ret` that pops this value stops the run and
    /// reports `returned`, which is how the host learns that a routine finished.
    ret_sentinel: u64 = 0,
    /// The address the most recent operand access used, so a fault names the byte the
    /// instruction touched and not the instruction.
    last_ea: u64 = 0,

    pub fn reset(self: *Machine) void {
        self.cpu = .{};
        self.mem.reset();
        self.ret_sentinel = 0;
    }

    pub fn fault(self: *Machine, kind: cpu.Fault, addr: u64) void {
        if (self.cpu.fault == .none) {
            self.cpu.fault = kind;
            self.cpu.fault_addr = addr;
            self.cpu.fault_ip = self.cpu.rip;
        }
    }

    fn fail(self: *Machine, err: mmu.AccessError, addr: u64) Outcome {
        self.fault(self.mem.cpuFault(err), addr);
        return .fault;
    }

    /// Reports a fault at the byte the failing operand touched.
    fn failOperand(self: *Machine, err: mmu.AccessError) Outcome {
        return self.fail(err, self.last_ea);
    }

    fn pushValue(self: *Machine, value: u64) mmu.AccessError!void {
        const at = self.cpu.regs[cpu.RSP] -% 8;
        self.last_ea = at;
        try self.mem.writeValue(at, 8, value);
        self.cpu.regs[cpu.RSP] = at;
    }

    fn popValue(self: *Machine) mmu.AccessError!u64 {
        const at = self.cpu.regs[cpu.RSP];
        self.last_ea = at;
        const value = try self.mem.readValue(at, 8);
        self.cpu.regs[cpu.RSP] = at +% 8;
        return value;
    }

    /// Reads up to `dst.len` code bytes, stopping early at a page that refuses the fetch.
    fn fetch(self: *Machine, at: u64, dst: []u8) struct { count: u32, err: ?mmu.AccessError } {
        var n: u32 = 0;
        while (n < dst.len) {
            dst[n] = self.mem.fetchByte(at + n) catch |err| return .{ .count = n, .err = err };
            n += 1;
            if (at + n >= mmu.GUEST_LIMIT) break;
        }
        return .{ .count = n, .err = null };
    }

    fn effective(self: *Machine, insn: decode.Insn, operand: decode.Operand) u64 {
        var addr: u64 = 0;
        if (operand.rip) {
            addr = self.cpu.rip +% insn.len +% @as(u64, @bitCast(operand.disp));
        } else {
            if (operand.base >= 0) addr +%= self.cpu.regs[@intCast(operand.base)];
            if (operand.index >= 0) {
                addr +%= self.cpu.regs[@intCast(operand.index)] *% @as(u64, operand.scale);
            }
            addr +%= @as(u64, @bitCast(operand.disp));
        }
        if (operand.addr == 4) addr &= 0xffff_ffff;
        self.last_ea = addr;
        return addr;
    }

    /// The operand's register value at the operand's own width. A 64-bit read gives the
    /// whole register, a narrower one its low bytes, and AH, CH, DH, and BH their second
    /// byte.
    fn readReg(self: *Machine, operand: decode.Operand) u64 {
        if (operand.high) return (self.cpu.regs[operand.reg - 4] >> 8) & 0xff;
        return self.cpu.regs[operand.reg] & cpu.maskFor(operand.size);
    }

    fn readOp(self: *Machine, insn: decode.Insn, operand: decode.Operand) mmu.AccessError!u64 {
        return switch (operand.kind) {
            .none => 0,
            .reg => self.readReg(operand),
            .mem => self.mem.readValue(self.effective(insn, operand), operand.size),
        };
    }

    fn writeOp(self: *Machine, insn: decode.Insn, operand: decode.Operand, value: u64) mmu.AccessError!void {
        switch (operand.kind) {
            .none => {},
            .reg => {
                const size = operand.size;
                if (operand.high) {
                    const at = operand.reg - 4;
                    self.cpu.regs[at] = (self.cpu.regs[at] & ~@as(u64, 0xff00)) | ((value & 0xff) << 8);
                } else if (size == 8) {
                    self.cpu.regs[operand.reg] = value;
                } else if (size == 4) {
                    // A 32-bit write clears the top half of the 64-bit register.
                    self.cpu.regs[operand.reg] = value & 0xffff_ffff;
                } else {
                    const mask = cpu.maskFor(size);
                    self.cpu.regs[operand.reg] = (self.cpu.regs[operand.reg] & ~mask) | (value & mask);
                }
            },
            .mem => try self.mem.writeValue(self.effective(insn, operand), operand.size, value),
        }
    }

    /// The immediate as the instruction sees it: sign-extended from its own width, then
    /// masked to the operation width.
    fn immValue(insn: decode.Insn) u64 {
        const value = cpu.signExtend(@bitCast(insn.imm), insn.imm_size);
        return value & cpu.maskFor(insn.size);
    }

    /// The immediate sign-extended from its own width to 64 bits. A signed operation
    /// needs this: masking to the operation width would turn -1 into 4294967295.
    fn immSigned(insn: decode.Insn) u64 {
        return cpu.signExtend(@bitCast(insn.imm), insn.imm_size);
    }

    fn setLogicFlags(self: *Machine, result: u64, size: u8) void {
        const r = result & cpu.maskFor(size);
        var flags = self.cpu.flags & ~(cpu.CF | cpu.OF | cpu.SF | cpu.ZF | cpu.PF | cpu.AF);
        if (r & cpu.signBit(size) != 0) flags |= cpu.SF;
        if (r == 0) flags |= cpu.ZF;
        if (cpu.parityEven(r)) flags |= cpu.PF;
        self.cpu.flags = flags;
    }

    fn setAddFlags(self: *Machine, a: u64, b: u64, carry: u64, result: u64, size: u8) void {
        const mask = cpu.maskFor(size);
        const sign = cpu.signBit(size);
        const r = result & mask;
        var flags = self.cpu.flags & ~(cpu.CF | cpu.OF | cpu.SF | cpu.ZF | cpu.PF | cpu.AF);
        const wide: u128 = @as(u128, a & mask) + @as(u128, b & mask) + @as(u128, carry);
        if (wide > mask) flags |= cpu.CF;
        if (((a ^ r) & (b ^ r) & sign) != 0) flags |= cpu.OF;
        if (((a ^ b ^ r) & 0x10) != 0) flags |= cpu.AF;
        if (r & sign != 0) flags |= cpu.SF;
        if (r == 0) flags |= cpu.ZF;
        if (cpu.parityEven(r)) flags |= cpu.PF;
        self.cpu.flags = flags;
    }

    fn setSubFlags(self: *Machine, a: u64, b: u64, borrow: u64, result: u64, size: u8) void {
        const mask = cpu.maskFor(size);
        const sign = cpu.signBit(size);
        const r = result & mask;
        var flags = self.cpu.flags & ~(cpu.CF | cpu.OF | cpu.SF | cpu.ZF | cpu.PF | cpu.AF);
        const wide: u128 = @as(u128, b & mask) + @as(u128, borrow);
        if (@as(u128, a & mask) < wide) flags |= cpu.CF;
        if (((a ^ b) & (a ^ r) & sign) != 0) flags |= cpu.OF;
        if (((a ^ b ^ r) & 0x10) != 0) flags |= cpu.AF;
        if (r & sign != 0) flags |= cpu.SF;
        if (r == 0) flags |= cpu.ZF;
        if (cpu.parityEven(r)) flags |= cpu.PF;
        self.cpu.flags = flags;
    }

    fn setSzp(self: *Machine, result: u64, size: u8) void {
        const r = result & cpu.maskFor(size);
        var flags = self.cpu.flags & ~(cpu.SF | cpu.ZF | cpu.PF);
        if (r & cpu.signBit(size) != 0) flags |= cpu.SF;
        if (r == 0) flags |= cpu.ZF;
        if (cpu.parityEven(r)) flags |= cpu.PF;
        self.cpu.flags = flags;
    }

    pub fn step(self: *Machine) Outcome {
        var buffer: [cpu.MAX_INSN]u8 = undefined;
        const fetched = self.fetch(self.cpu.rip, &buffer);
        if (fetched.count == 0) return self.fail(fetched.err.?, self.cpu.rip);
        const insn = decode.decode(buffer[0..fetched.count]) catch |err| {
            if (err == error.Truncated and fetched.err != null) {
                return self.fail(fetched.err.?, self.cpu.rip + fetched.count);
            }
            self.fault(.illegal_instruction, self.cpu.rip);
            return .fault;
        };
        self.cpu.steps += 1;
        return self.execute(insn);
    }

    fn execute(self: *Machine, insn: decode.Insn) Outcome {
        const start = self.cpu.rip;
        const next = start +% insn.len;
        const size = insn.size;
        const mask = cpu.maskFor(size);
        var new_ip: u64 = next;

        switch (insn.op) {
            .invalid => {
                self.fault(.illegal_instruction, start);
                return .fault;
            },
            .nop => {},
            .mov => {
                const value = if (insn.imm_size != 0) cpu.signExtend(@bitCast(insn.imm), insn.imm_size) else self.readOp(insn, insn.src) catch |err| return self.failOperand(err);
                self.writeOp(insn, insn.dst, value) catch |err| return self.failOperand(err);
            },
            .movzx, .movsx => {
                const raw = self.readOp(insn, insn.src) catch |err| return self.failOperand(err);
                const value = if (insn.op == .movzx) raw else cpu.signExtend(raw, insn.src.size);
                self.writeOp(insn, insn.dst, value & cpu.maskFor(insn.dst.size)) catch |err| return self.fail(err, start);
            },
            .movsxd => {
                const raw = self.readOp(insn, insn.src) catch |err| return self.failOperand(err);
                self.writeOp(insn, insn.dst, cpu.signExtend(raw, 4)) catch |err| return self.fail(err, start);
            },
            .lea => {
                self.writeOp(insn, insn.dst, self.effective(insn, insn.src)) catch |err| return self.fail(err, start);
            },
            .xchg => {
                // Compute the effective address before mutating any register, and write memory
                // before registers so `xchg reg, [reg]` writes to the original address and a
                // write fault leaves registers unchanged.
                if (insn.dst.kind == .mem) {
                    const addr = self.effective(insn, insn.dst);
                    const a = self.mem.readValue(addr, insn.dst.size) catch |err| return self.failOperand(err);
                    const b = self.readOp(insn, insn.src) catch |err| return self.failOperand(err);
                    self.mem.writeValue(addr, insn.dst.size, b) catch |err| return self.failOperand(err);
                    self.writeOp(insn, insn.src, a) catch |err| return self.fail(err, start);
                } else if (insn.src.kind == .mem) {
                    const addr = self.effective(insn, insn.src);
                    const a = self.readOp(insn, insn.dst) catch |err| return self.failOperand(err);
                    const b = self.mem.readValue(addr, insn.src.size) catch |err| return self.failOperand(err);
                    self.mem.writeValue(addr, insn.src.size, a) catch |err| return self.failOperand(err);
                    self.writeOp(insn, insn.dst, b) catch |err| return self.fail(err, start);
                } else {
                    const a = self.readOp(insn, insn.dst) catch |err| return self.failOperand(err);
                    const b = self.readOp(insn, insn.src) catch |err| return self.failOperand(err);
                    self.writeOp(insn, insn.dst, b) catch |err| return self.fail(err, start);
                    self.writeOp(insn, insn.src, a) catch |err| return self.fail(err, start);
                }
            },
            .push => {
                const value = if (insn.imm_size != 0) cpu.signExtend(@bitCast(insn.imm), insn.imm_size) else self.readOp(insn, insn.dst) catch |err| return self.failOperand(err);
                self.pushValue(value) catch |err| return self.failOperand(err);
            },
            .pop => {
                const value = self.popValue() catch |err| return self.failOperand(err);
                self.writeOp(insn, insn.dst, value) catch |err| return self.failOperand(err);
            },
            .cdqe => {
                switch (size) {
                    8 => self.cpu.regs[cpu.RAX] = cpu.signExtend(self.cpu.regs[cpu.RAX], 4),
                    4 => self.cpu.regs[cpu.RAX] = cpu.signExtend(self.cpu.regs[cpu.RAX], 2) & 0xffff_ffff,
                    else => self.cpu.regs[cpu.RAX] = (self.cpu.regs[cpu.RAX] & 0xffff_0000) | (cpu.signExtend(self.cpu.regs[cpu.RAX], 1) & 0xffff),
                }
            },
            .cdq => {
                switch (size) {
                    8 => self.cpu.regs[cpu.RDX] = if ((self.cpu.regs[cpu.RAX] >> 63) != 0) ~@as(u64, 0) else 0,
                    4 => {
                        const sign: u32 = if ((self.cpu.regs[cpu.RAX] & 0x8000_0000) != 0) 0xffff_ffff else 0;
                        self.cpu.regs[cpu.RDX] = sign;
                    },
                    else => {
                        const sign: u16 = if ((self.cpu.regs[cpu.RAX] & 0x8000) != 0) 0xffff else 0;
                        self.cpu.regs[cpu.RDX] = (self.cpu.regs[cpu.RDX] & 0xffff_0000) | sign;
                    },
                }
            },
            .add, .adc, .sub, .sbb, .cmp => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const b = if (insn.imm_size != 0)
                    immValue(insn)
                else
                    (self.readOp(insn, insn.src) catch |err| return self.failOperand(err)) & mask;
                const carry: u64 = if (insn.op == .adc or insn.op == .sbb) @intFromBool(self.cpu.flag(cpu.CF)) else 0;
                switch (insn.op) {
                    .add, .adc => {
                        const r = (a +% b +% carry) & mask;
                        self.setAddFlags(a, b, carry, r, size);
                        self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
                    },
                    .sub, .sbb => {
                        const r = (a -% b -% carry) & mask;
                        self.setSubFlags(a, b, carry, r, size);
                        self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
                    },
                    else => {
                        // cmp computes the subtraction for the flags alone.
                        const r = (a -% b -% carry) & mask;
                        self.setSubFlags(a, b, carry, r, size);
                    },
                }
            },
            .and_, .or_, .xor_ => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const b = if (insn.imm_size != 0) immValue(insn) else (self.readOp(insn, insn.src) catch |err| return self.failOperand(err)) & mask;
                const r = switch (insn.op) {
                    .and_ => a & b,
                    .or_ => a | b,
                    else => a ^ b,
                } & mask;
                self.setLogicFlags(r, size);
                self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
            },
            .test_ => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const b = if (insn.imm_size != 0) immValue(insn) else (self.readOp(insn, insn.src) catch |err| return self.failOperand(err)) & mask;
                self.setLogicFlags(a & b, size);
            },
            .inc, .dec => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const carry = @intFromBool(self.cpu.flag(cpu.CF));
                var r: u64 = undefined;
                if (insn.op == .inc) {
                    r = (a +% 1) & mask;
                    self.setAddFlags(a, 1, 0, r, size);
                } else {
                    r = (a -% 1) & mask;
                    self.setSubFlags(a, 1, 0, r, size);
                }
                if (carry != 0) self.cpu.flags |= cpu.CF else self.cpu.flags &= ~cpu.CF;
                self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
            },
            .neg => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const r = (0 -% a) & mask;
                self.setSubFlags(0, a, 0, r, size);
                self.cpu.setFlag(cpu.CF, a != 0);
                self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
            },
            .not_ => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                self.writeOp(insn, insn.dst, ~a & mask) catch |err| return self.fail(err, start);
            },
            .mul => {
                const a = self.cpu.regs[cpu.RAX] & mask;
                const b = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const product: u128 = @as(u128, a) * @as(u128, b);
                const high = product >> @intCast(size * 8);
                const overflow = high != 0;
                self.cpu.setFlag(cpu.CF, overflow);
                self.cpu.setFlag(cpu.OF, overflow);
                self.writeProduct(product, size);
            },
            .imul => {
                if (insn.src.kind == .none) {
                    // One-operand form: RDX:RAX = RAX * r/m, or AX = AL * r/m for a byte.
                    const a = cpu.signExtend(self.cpu.regs[cpu.RAX], size);
                    const b = cpu.signExtend(self.readOp(insn, insn.dst) catch |err| return self.failOperand(err), size);
                    const product: i128 = @as(i128, @as(i64, @bitCast(a))) * @as(i128, @as(i64, @bitCast(b)));
                    const low: u64 = @truncate(@as(u128, @bitCast(product)));
                    const fits = product == @as(i128, @as(i64, @bitCast(cpu.signExtend(low, size))));
                    self.cpu.setFlag(cpu.CF, !fits);
                    self.cpu.setFlag(cpu.OF, !fits);
                    self.writeProduct(@bitCast(product), size);
                } else {
                    const left = if (insn.imm_size != 0)
                        cpu.signExtend(self.readOp(insn, insn.src) catch |err| return self.failOperand(err), size)
                    else
                        cpu.signExtend(self.readOp(insn, insn.dst) catch |err| return self.failOperand(err), size);
                    const right = if (insn.imm_size != 0)
                        immSigned(insn)
                    else
                        cpu.signExtend(self.readOp(insn, insn.src) catch |err| return self.failOperand(err), size);
                    const product: i128 = @as(i128, @as(i64, @bitCast(left))) * @as(i128, @as(i64, @bitCast(right)));
                    const low: u64 = @truncate(@as(u128, @bitCast(product)));
                    const fits = product == @as(i128, @as(i64, @bitCast(cpu.signExtend(low, size))));
                    self.cpu.setFlag(cpu.CF, !fits);
                    self.cpu.setFlag(cpu.OF, !fits);
                    self.writeOp(insn, insn.dst, low) catch |err| return self.failOperand(err);
                }
            },
            .div, .idiv => {
                const divisor = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                if (divisor == 0) {
                    self.fault(.divide_error, start);
                    return .fault;
                }
                const bits: u8 = size * 8;
                // A byte divide takes its dividend from AX alone, not from DX:AX.
                const pair: u128 = if (size == 1)
                    self.cpu.regs[cpu.RAX] & 0xffff
                else
                    (@as(u128, self.cpu.regs[cpu.RDX] & mask) << @intCast(bits)) | (self.cpu.regs[cpu.RAX] & mask);
                if (insn.op == .div) {
                    const quotient = pair / divisor;
                    const remainder = pair % divisor;
                    if (quotient > mask) {
                        self.fault(.divide_error, start);
                        return .fault;
                    }
                    self.writeDividend(@intCast(quotient), @intCast(remainder), size);
                } else {
                    // The dividend is signed at two operand widths, so the pair is sign
                    // extended from that width and not read as a positive 128-bit value.
                    const dividend: i128 = if (size == 8)
                        @bitCast(pair)
                    else
                        cpu.signExtendI(@truncate(pair), 2 * size);
                    const divisor_signed: i128 = cpu.signExtendI(divisor, size);
                    // Guard against signed i128 MIN / -1 before @divTrunc so safety-checked
                    // builds report a guest divide_error fault instead of trapping.
                    if (dividend == std.math.minInt(i128) and divisor_signed == -1) {
                        self.fault(.divide_error, start);
                        return .fault;
                    }
                    const quotient = @divTrunc(dividend, divisor_signed);
                    const remainder = dividend - quotient * divisor_signed;
                    const low: i128 = -(@as(i128, 1) << @intCast(bits - 1));
                    const high: i128 = (@as(i128, 1) << @intCast(bits - 1)) - 1;
                    if (quotient < low or quotient > high) {
                        self.fault(.divide_error, start);
                        return .fault;
                    }
                    self.writeSignedDividend(quotient, remainder, size);
                }
            },
            .shl, .shr, .sar => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const raw_count: u64 = if (insn.count_cl) self.cpu.regs[cpu.RCX] & mask else immValue(insn);
                const limit: u64 = if (size == 8) 63 else 31;
                const count: u64 = raw_count & limit;
                if (count != 0) {
                    const bits: u64 = @as(u64, size) * 8;
                    const sign = cpu.signBit(size);
                    var r: u64 = undefined;
                    switch (insn.op) {
                        .shl => {
                            if (count >= bits) {
                                r = 0;
                                self.cpu.setFlag(cpu.CF, false);
                            } else {
                                r = (a << @intCast(count)) & mask;
                                self.cpu.setFlag(cpu.CF, ((a >> @intCast(bits - count)) & 1) != 0);
                            }
                            if (count == 1) self.cpu.setFlag(cpu.OF, ((r & sign) != 0) != self.cpu.flag(cpu.CF));
                        },
                        .shr => {
                            if (count >= bits) {
                                r = 0;
                                self.cpu.setFlag(cpu.CF, false);
                            } else {
                                r = (a >> @intCast(count)) & mask;
                                self.cpu.setFlag(cpu.CF, ((a >> @intCast(count - 1)) & 1) != 0);
                            }
                            if (count == 1) self.cpu.setFlag(cpu.OF, (a & sign) != 0);
                        },
                        else => {
                            if (count >= bits) {
                                r = if ((a & sign) != 0) mask else 0;
                                self.cpu.setFlag(cpu.CF, (a & sign) != 0);
                            } else {
                                const signed: i64 = @bitCast(cpu.signExtend(a, size));
                                r = @as(u64, @bitCast(signed >> @intCast(count))) & mask;
                                self.cpu.setFlag(cpu.CF, ((a >> @intCast(count - 1)) & 1) != 0);
                            }
                            if (count == 1) self.cpu.setFlag(cpu.OF, false);
                        },
                    }
                    self.setSzp(r, size);
                    self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
                }
            },
            .rol, .ror => {
                const a = (self.readOp(insn, insn.dst) catch |err| return self.failOperand(err)) & mask;
                const bits: u64 = @as(u64, size) * 8;
                const raw_count: u64 = if (insn.count_cl) self.cpu.regs[cpu.RCX] & mask else immValue(insn);
                const count: u64 = raw_count % bits;
                if (count == 0) {
                    // No write and no flag change.
                } else {
                    var r: u64 = undefined;
                    if (insn.op == .rol) {
                        r = ((a << @intCast(count)) | (a >> @intCast(bits - count))) & mask;
                        self.cpu.setFlag(cpu.CF, (r & 1) != 0);
                        if (count == 1) self.cpu.setFlag(cpu.OF, ((r & cpu.signBit(size)) != 0) != self.cpu.flag(cpu.CF));
                    } else {
                        r = ((a >> @intCast(count)) | (a << @intCast(bits - count))) & mask;
                        self.cpu.setFlag(cpu.CF, (r & cpu.signBit(size)) != 0);
                        if (count == 1) {
                            const below = (r & (cpu.signBit(size) >> 1)) != 0;
                            self.cpu.setFlag(cpu.OF, below != self.cpu.flag(cpu.CF));
                        }
                    }
                    self.writeOp(insn, insn.dst, r) catch |err| return self.failOperand(err);
                }
            },
            .cmov => {
                if (decode.condHolds(insn.cond, self.cpu.flags)) {
                    const value = self.readOp(insn, insn.src) catch |err| return self.failOperand(err);
                    self.writeOp(insn, insn.dst, value) catch |err| return self.failOperand(err);
                }
            },
            .jmp => {
                if (insn.imm_size != 0) {
                    new_ip = next +% @as(u64, @bitCast(insn.imm));
                } else {
                    new_ip = self.readOp(insn, insn.dst) catch |err| return self.failOperand(err);
                }
            },
            .jcc => {
                if (decode.condHolds(insn.cond, self.cpu.flags)) {
                    new_ip = next +% @as(u64, @bitCast(insn.imm));
                }
            },
            .call => {
                const target = if (insn.imm_size != 0) next +% @as(u64, @bitCast(insn.imm)) else self.readOp(insn, insn.dst) catch |err| return self.failOperand(err);
                self.pushValue(next) catch |err| return self.failOperand(err);
                new_ip = target;
            },
            .ret => {
                const target = self.popValue() catch |err| return self.failOperand(err);
                if (insn.imm_size != 0) self.cpu.regs[cpu.RSP] +%= @as(u64, @intCast(insn.imm));
                new_ip = target;
            },
            .leave => {
                self.cpu.regs[cpu.RSP] = self.cpu.regs[cpu.RBP];
                self.cpu.regs[cpu.RBP] = self.popValue() catch |err| return self.failOperand(err);
            },
            .syscall => {
                self.cpu.rip = next;
                return .syscall;
            },
            .cpuid => {
                self.cpuid();
            },
            .int3, .ud2 => {
                self.fault(.illegal_instruction, start);
                return .fault;
            },
        }

        self.cpu.rip = new_ip;
        return .next;
    }

    /// Writes a quotient and a remainder at the operand width. A byte divide answers in
    /// AX, with the quotient in AL and the remainder in AH, and leaves RDX alone. A
    /// 16-bit one writes AX and DX and keeps their upper halves. A wider one writes RAX
    /// and RDX whole, and the 32-bit form clears the top half of each, as every 32-bit
    /// register write does.
    fn writeDividend(self: *Machine, quotient: u64, remainder: u64, size: u8) void {
        if (size == 1) {
            self.cpu.regs[cpu.RAX] = (self.cpu.regs[cpu.RAX] & ~@as(u64, 0xffff)) |
                ((quotient & 0xff) | ((remainder & 0xff) << 8));
            return;
        }
        if (size == 8 or size == 4) {
            self.cpu.regs[cpu.RAX] = quotient & cpu.maskFor(size);
            self.cpu.regs[cpu.RDX] = remainder & cpu.maskFor(size);
            return;
        }
        const mask = cpu.maskFor(size);
        self.cpu.regs[cpu.RAX] = (self.cpu.regs[cpu.RAX] & ~mask) | (quotient & mask);
        self.cpu.regs[cpu.RDX] = (self.cpu.regs[cpu.RDX] & ~mask) | (remainder & mask);
    }

    fn writeSignedDividend(self: *Machine, quotient: i128, remainder: i128, size: u8) void {
        self.writeDividend(
            @truncate(@as(u128, @bitCast(quotient))),
            @truncate(@as(u128, @bitCast(remainder))),
            size,
        );
    }

    /// Writes an implicit multiply result. A byte product fills AX and leaves RDX alone.
    /// A 16-bit one keeps the upper halves of RAX and RDX. A 32-bit one clears them.
    fn writeProduct(self: *Machine, product: u128, size: u8) void {
        if (size == 1) {
            self.cpu.regs[cpu.RAX] = (self.cpu.regs[cpu.RAX] & ~@as(u64, 0xffff)) | (@as(u64, @truncate(product)) & 0xffff);
            return;
        }
        const mask: u128 = cpu.maskFor(size);
        const low: u64 = @intCast(product & mask);
        const high: u64 = @intCast((product >> @intCast(size * 8)) & mask);
        if (size == 8 or size == 4) {
            self.cpu.regs[cpu.RAX] = low;
            self.cpu.regs[cpu.RDX] = high;
            return;
        }
        const m = cpu.maskFor(size);
        self.cpu.regs[cpu.RAX] = (self.cpu.regs[cpu.RAX] & ~m) | low;
        self.cpu.regs[cpu.RDX] = (self.cpu.regs[cpu.RDX] & ~m) | high;
    }

    /// CPUID advertises the integer baseline: SSE and SSE2, and nothing newer.
    fn cpuid(self: *Machine) void {
        const leaf: u32 = @truncate(self.cpu.regs[cpu.RAX]);
        var eax: u32 = 0;
        var ebx: u32 = 0;
        var ecx: u32 = 0;
        var edx: u32 = 0;
        switch (leaf) {
            0 => {
                eax = 1;
                ebx = 0x756e6547; // "Genu"
                edx = 0x49656e69; // "ineI"
                ecx = 0x6c65746e; // "ntel"
            },
            1 => {
                eax = 0x0000_0630; // family 6, model 3, stepping 0
                ebx = 0;
                ecx = 0; // no SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, AVX, FMA, or XSAVE
                edx = 1 << 0 | // FPU
                    1 << 8 | // CX8
                    1 << 15 | // CMOV
                    1 << 24 | // FXSR
                    1 << 25 | // SSE
                    1 << 26; // SSE2
            },
            0x8000_0000 => {
                eax = 0x8000_0001;
            },
            0x8000_0001 => {
                edx = 1 << 20 | // NX
                    1 << 29; // long mode
            },
            else => {},
        }
        self.cpu.regs[cpu.RAX] = eax;
        self.cpu.regs[cpu.RBX] = ebx;
        self.cpu.regs[cpu.RCX] = ecx;
        self.cpu.regs[cpu.RDX] = edx;
    }

    /// Runs until a stop condition or the step budget. The sentinel check comes before
    /// the fetch, so a `ret` into the sentinel reports `returned` and not a fault.
    pub fn run(self: *Machine, budget: u64) cpu.Stop {
        var executed: u64 = 0;
        while (executed < budget) : (executed += 1) {
            if (self.ret_sentinel != 0 and self.cpu.rip == self.ret_sentinel) return .returned;
            switch (self.step()) {
                .next => {},
                .syscall => return .syscall,
                .fault => return .fault,
            }
        }
        if (self.ret_sentinel != 0 and self.cpu.rip == self.ret_sentinel) return .returned;
        return .budget;
    }
};
