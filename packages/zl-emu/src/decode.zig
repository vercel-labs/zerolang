//! Decoder for the x86-64 integer subset the emulator executes.
//!
//! The subset is what the catalog routines and the documentation examples contain:
//! the ALU block, moves, lea, test, shifts, inc/dec/neg/not, mul/imul/div/idiv, the
//! conditional moves, the jump family, push/pop/call/ret/leave, syscall, cpuid, and
//! the sign and zero extensions. Anything outside it is refused as an illegal
//! instruction, which is the same answer a faulting part gives, so a program that
//! decodes here runs the same instructions it would on hardware.
//!
//! Encoding support: operand-size and address-size prefixes, a REX prefix, ModRM,
//! SIB, the rip-relative form, and both the one-byte and the 0F two-byte opcode maps.

const std = @import("std");
const cpu = @import("cpu.zig");

pub const Kind = enum(u8) { none, reg, mem };

/// One operand. `size` is the width the operand is read or written at.
pub const Operand = struct {
    kind: Kind = .none,
    reg: u4 = 0,
    /// Base register index, or -1 when the address has no base.
    base: i8 = -1,
    /// Index register index, or -1 when the address has no index.
    index: i8 = -1,
    scale: u8 = 1,
    rip: bool = false,
    disp: i64 = 0,
    size: u8 = 8,
    /// Set for AH, CH, DH, and BH: the byte operand sits in the high half of the register
    /// `reg` names four lower. Only a byte operand without a REX prefix can be one.
    high: bool = false,
    /// Address size in bytes: 8, or 4 with the 0x67 prefix.
    addr: u8 = 8,
};

pub const Op = enum(u8) {
    invalid,
    mov,
    movzx,
    movsx,
    movsxd,
    lea,
    push,
    pop,
    xchg,
    cdqe,
    cdq,
    add,
    or_,
    adc,
    sbb,
    and_,
    sub,
    xor_,
    cmp,
    test_,
    inc,
    dec,
    neg,
    not_,
    mul,
    imul,
    div,
    idiv,
    rol,
    ror,
    shl,
    shr,
    sar,
    jmp,
    jcc,
    call,
    ret,
    leave,
    nop,
    syscall,
    cpuid,
    int3,
    ud2,
    cmov,
};

pub const Insn = struct {
    op: Op = .invalid,
    /// Operation width in bytes for the destination and the flags.
    size: u8 = 8,
    dst: Operand = .{},
    src: Operand = .{},
    imm: i64 = 0,
    imm_size: u8 = 0,
    /// Shift count comes from CL when set, from `imm` otherwise.
    count_cl: bool = false,
    cond: u4 = 0,
    len: u8 = 0,
};

pub const Error = error{ Truncated, Illegal, Unsupported };

const Cursor = struct {
    bytes: [*]const u8,
    len: u8,
    at: u8 = 0,

    fn take(self: *Cursor) Error!u8 {
        if (self.at >= self.len) return error.Truncated;
        const value = self.bytes[self.at];
        self.at += 1;
        return value;
    }

    fn peek(self: *const Cursor) ?u8 {
        if (self.at >= self.len) return null;
        return self.bytes[self.at];
    }

    fn take16(self: *Cursor) Error!u16 {
        const lo = try self.take();
        const hi = try self.take();
        return @as(u16, hi) << 8 | lo;
    }

    fn take32(self: *Cursor) Error!u32 {
        const a = try self.take16();
        const b = try self.take16();
        return @as(u32, b) << 16 | a;
    }

    fn take64(self: *Cursor) Error!u64 {
        const a = try self.take32();
        const b = try self.take32();
        return @as(u64, b) << 32 | a;
    }

    fn take8s(self: *Cursor) Error!i8 {
        return @bitCast(try self.take());
    }

    fn take32s(self: *Cursor) Error!i32 {
        return @bitCast(try self.take32());
    }
};

fn regOperand(index: u4, size: u8, rex: u8) Operand {
    // Without a REX prefix a byte operand in the index range 4 to 7 names the second
    // byte of RAX, RCX, RDX, or RBX: AH, CH, DH, or BH, not SPL, BPL, SIL, or DIL.
    const high = size == 1 and rex == 0 and index >= 4 and index <= 7;
    return .{ .kind = .reg, .reg = index, .size = size, .high = high };
}

/// Decodes the ModRM byte and any SIB or displacement bytes. Returns the register
/// field, the raw three-bit group selector, and the r/m operand at the given width.
///
/// `reg` is the register number, which REX.R extends. `selector` is the three bits of
/// the field alone: an opcode group reads it as a /digit, and REX.R never turns /2 into
/// /10, so a group table stays eight entries long whatever the guest puts in REX.R.
const ModRm = struct { reg: u4, selector: u4, rm: Operand };

fn decodeModRm(c: *Cursor, rex: u8, size: u8, addr: u8) Error!ModRm {
    const byte = try c.take();
    const mod: u8 = byte >> 6;
    const reg_field: u8 = (byte >> 3) & 7;
    const rm_field: u8 = byte & 7;
    const reg: u4 = @intCast(reg_field | ((rex >> 2) & 1) << 3);

    if (mod == 3) {
        const index: u4 = @intCast(rm_field | (rex & 1) << 3);
        return .{ .reg = reg, .selector = @intCast(reg_field), .rm = regOperand(index, size, rex) };
    }

    var operand = Operand{ .kind = .mem, .size = size, .addr = addr };

    if (rm_field == 4) {
        const sib = try c.take();
        const scale_bits: u8 = sib >> 6;
        const index_field: u8 = (sib >> 3) & 7;
        const base_field: u8 = sib & 7;
        const index_index: u8 = index_field | ((rex >> 1) & 1) << 3;
        const base_index: u8 = base_field | (rex & 1) << 3;
        operand.scale = @as(u8, 1) << @intCast(scale_bits);
        // Index 4 with REX.X clear means "no index".
        if (!(index_field == 4 and ((rex >> 1) & 1) == 0)) operand.index = @intCast(index_index);
        if (mod == 0 and base_field == 5) {
            operand.disp = try c.take32s();
        } else {
            operand.base = @intCast(base_index);
            if (mod == 1) {
                operand.disp = try c.take8s();
            } else if (mod == 2) {
                operand.disp = try c.take32s();
            }
        }
        return .{ .reg = reg, .selector = @intCast(reg_field), .rm = operand };
    }

    if (mod == 0 and rm_field == 5) {
        operand.rip = true;
        operand.disp = try c.take32s();
        return .{ .reg = reg, .selector = @intCast(reg_field), .rm = operand };
    }

    operand.base = @intCast(rm_field | (rex & 1) << 3);
    if (mod == 1) {
        operand.disp = try c.take8s();
    } else if (mod == 2) {
        operand.disp = try c.take32s();
    }
    return .{ .reg = reg, .selector = @intCast(reg_field), .rm = operand };
}

const alu_ops = [_]Op{ .add, .or_, .adc, .sbb, .and_, .sub, .xor_, .cmp };
const shift_ops = [_]Op{ .rol, .ror, .invalid, .invalid, .shl, .shr, .shl, .sar };

/// Decodes one instruction from the first bytes at `code`. `len` in the result is how
/// many bytes the instruction occupies.
pub fn decode(code: []const u8) Error!Insn {
    const limit: u8 = @intCast(@min(code.len, cpu.MAX_INSN));
    var c = Cursor{ .bytes = code.ptr, .len = limit };
    var rex: u8 = 0;
    var width: u8 = 4;
    var addr: u8 = 8;

    prefix: while (true) {
        const byte = c.peek() orelse return error.Truncated;
        switch (byte) {
            0x66 => {
                width = 2;
                c.at += 1;
            },
            0x67 => {
                addr = 4;
                c.at += 1;
            },
            0x40...0x4f => {
                rex = byte;
                c.at += 1;
            },
            0xf0, 0xf2, 0xf3 => return error.Unsupported,
            else => break :prefix,
        }
        if (c.at >= limit) return error.Truncated;
    }

    const op_size: u8 = if ((rex & 8) != 0) 8 else width;
    const opcode = try c.take();
    var insn = Insn{ .size = op_size };

    if (opcode == 0x0f) return decodeTwoByte(&c, rex, op_size, addr, insn);

    if (opcode < 0x40) {
        const alu = alu_ops[opcode >> 3];
        insn.op = alu;
        switch (opcode & 7) {
            0 => {
                const m = try decodeModRm(&c, rex, 1, addr);
                insn.dst = m.rm;
                insn.src = regOperand(m.reg, 1, rex);
                insn.size = 1;
            },
            1 => {
                const m = try decodeModRm(&c, rex, op_size, addr);
                insn.dst = m.rm;
                insn.src = regOperand(m.reg, op_size, rex);
                insn.size = op_size;
            },
            2 => {
                const m = try decodeModRm(&c, rex, 1, addr);
                insn.dst = regOperand(m.reg, 1, rex);
                insn.src = m.rm;
                insn.size = 1;
            },
            3 => {
                const m = try decodeModRm(&c, rex, op_size, addr);
                insn.dst = regOperand(m.reg, op_size, rex);
                insn.src = m.rm;
                insn.size = op_size;
            },
            4 => {
                insn.dst = regOperand(cpu.RAX, 1, rex);
                insn.imm = try c.take8s();
                insn.imm_size = 1;
                insn.size = 1;
            },
            else => {
                insn.dst = regOperand(cpu.RAX, op_size, rex);
                if (op_size == 2) {
                    insn.imm = @as(i16, @bitCast(try c.take16()));
                    insn.imm_size = 2;
                } else {
                    insn.imm = try c.take32s();
                    insn.imm_size = 4;
                }
            },
        }
        insn.len = c.at;
        return insn;
    }

    switch (opcode) {
        0x50...0x57 => {
            insn.op = .push;
            insn.dst = regOperand(@intCast((opcode & 7) | (rex & 1) << 3), 8, rex);
            insn.size = 8;
        },
        0x58...0x5f => {
            insn.op = .pop;
            insn.dst = regOperand(@intCast((opcode & 7) | (rex & 1) << 3), 8, rex);
            insn.size = 8;
        },
        0x63 => {
            const m = try decodeModRm(&c, rex, 4, addr);
            insn.op = .movsxd;
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            insn.src.size = 4;
        },
        0x68 => {
            insn.op = .push;
            insn.imm = try c.take32s();
            insn.imm_size = 4;
            insn.size = 8;
        },
        0x6a => {
            insn.op = .push;
            insn.imm = try c.take8s();
            insn.imm_size = 1;
            insn.size = 8;
        },
        0x69, 0x6b => {
            const m = try decodeModRm(&c, rex, op_size, addr);
            insn.op = .imul;
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            if (opcode == 0x69) {
                insn.imm = if (op_size == 2) @as(i16, @bitCast(try c.take16())) else try c.take32s();
                insn.imm_size = 4;
            } else {
                insn.imm = try c.take8s();
                insn.imm_size = 1;
            }
        },
        0x70...0x7f => {
            insn.op = .jcc;
            insn.cond = @intCast(opcode & 15);
            insn.imm = try c.take8s();
            insn.imm_size = 1;
            insn.size = 8;
        },
        0x80, 0x81, 0x83 => {
            const rm_size: u8 = if (opcode == 0x80) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = alu_ops[m.selector];
            insn.dst = m.rm;
            insn.size = rm_size;
            if (opcode == 0x81) {
                if (rm_size == 2) {
                    insn.imm = @as(i16, @bitCast(try c.take16()));
                    insn.imm_size = 2;
                } else {
                    insn.imm = try c.take32s();
                    insn.imm_size = 4;
                }
            } else {
                insn.imm = try c.take8s();
                insn.imm_size = 1;
            }
        },
        0x84, 0x85 => {
            const rm_size: u8 = if (opcode == 0x84) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = .test_;
            insn.dst = m.rm;
            insn.src = regOperand(m.reg, rm_size, rex);
            insn.size = rm_size;
        },
        0x86, 0x87 => {
            const rm_size: u8 = if (opcode == 0x86) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = .xchg;
            insn.dst = regOperand(m.reg, rm_size, rex);
            insn.src = m.rm;
            insn.size = rm_size;
        },
        0x88, 0x89 => {
            const rm_size: u8 = if (opcode == 0x88) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = .mov;
            insn.dst = m.rm;
            insn.src = regOperand(m.reg, rm_size, rex);
            insn.size = rm_size;
        },
        0x8a, 0x8b => {
            const rm_size: u8 = if (opcode == 0x8a) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = .mov;
            insn.dst = regOperand(m.reg, rm_size, rex);
            insn.src = m.rm;
            insn.size = rm_size;
        },
        0x8d => {
            const m = try decodeModRm(&c, rex, op_size, addr);
            insn.op = .lea;
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            insn.src.size = op_size;
        },
        0x8f => {
            const m = try decodeModRm(&c, rex, 8, addr);
            if (m.selector != 0) return error.Unsupported;
            insn.op = .pop;
            insn.dst = m.rm;
            insn.dst.size = 8;
            insn.size = 8;
        },
        0x90 => {
            insn.op = .nop;
            insn.size = op_size;
        },
        0x91...0x97 => {
            insn.op = .xchg;
            insn.dst = regOperand(cpu.RAX, op_size, rex);
            insn.src = regOperand(@intCast((opcode & 7) | (rex & 1) << 3), op_size, rex);
            insn.size = op_size;
        },
        0x98 => {
            insn.op = .cdqe;
            insn.dst = regOperand(cpu.RAX, op_size, rex);
            insn.size = op_size;
        },
        0x99 => {
            insn.op = .cdq;
            insn.dst = regOperand(cpu.RDX, op_size, rex);
            insn.size = op_size;
        },
        0xa8, 0xa9 => {
            const test_size: u8 = if (opcode == 0xa8) 1 else op_size;
            insn.op = .test_;
            insn.dst = regOperand(cpu.RAX, test_size, rex);
            insn.size = test_size;
            if (opcode == 0xa8) {
                insn.imm = try c.take8s();
                insn.imm_size = 1;
            } else if (op_size == 2) {
                insn.imm = @as(i16, @bitCast(try c.take16()));
                insn.imm_size = 2;
            } else {
                insn.imm = try c.take32s();
                insn.imm_size = 4;
            }
        },
        0xb0...0xb7 => {
            insn.op = .mov;
            insn.dst = regOperand(@intCast((opcode & 7) | (rex & 1) << 3), 1, rex);
            insn.imm = try c.take8s();
            insn.imm_size = 1;
            insn.size = 1;
        },
        0xb8...0xbf => {
            const mov_size: u8 = if ((rex & 8) != 0) 8 else width;
            insn.op = .mov;
            insn.dst = regOperand(@intCast((opcode & 7) | (rex & 1) << 3), mov_size, rex);
            insn.size = mov_size;
            if (mov_size == 8) {
                insn.imm = @bitCast(try c.take64());
                insn.imm_size = 8;
            } else if (mov_size == 2) {
                insn.imm = @as(i16, @bitCast(try c.take16()));
                insn.imm_size = 2;
            } else {
                insn.imm = @as(i32, @bitCast(try c.take32()));
                insn.imm_size = 4;
            }
        },
        0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3 => {
            const rm_size: u8 = if (opcode == 0xc0 or opcode == 0xd0 or opcode == 0xd2) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = shift_ops[m.selector];
            if (insn.op == .invalid) return error.Unsupported;
            insn.dst = m.rm;
            insn.size = rm_size;
            if (opcode == 0xc0 or opcode == 0xc1) {
                insn.imm = @as(i8, @bitCast(try c.take()));
                insn.imm_size = 1;
            } else if (opcode == 0xd2 or opcode == 0xd3) {
                insn.count_cl = true;
            } else {
                insn.imm = 1;
                insn.imm_size = 1;
            }
        },
        0xc2 => {
            insn.op = .ret;
            insn.imm = try c.take16();
            insn.imm_size = 2;
            insn.size = 8;
        },
        0xc3 => {
            insn.op = .ret;
            insn.size = 8;
        },
        0xc6, 0xc7 => {
            const rm_size: u8 = if (opcode == 0xc6) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            if (m.selector != 0) return error.Unsupported;
            insn.op = .mov;
            insn.dst = m.rm;
            insn.size = rm_size;
            if (rm_size == 1) {
                insn.imm = try c.take8s();
                insn.imm_size = 1;
            } else if (rm_size == 2) {
                insn.imm = @as(i16, @bitCast(try c.take16()));
                insn.imm_size = 2;
            } else {
                insn.imm = try c.take32s();
                insn.imm_size = 4;
            }
        },
        0xc9 => {
            insn.op = .leave;
            insn.size = 8;
        },
        0xcc => {
            insn.op = .int3;
            insn.size = 8;
        },
            0xe8 => {
            insn.op = .call;
            insn.imm = try c.take32s();
            insn.imm_size = 4;
            insn.size = 8;
        },
        0xe9 => {
            insn.op = .jmp;
            insn.imm = try c.take32s();
            insn.imm_size = 4;
            insn.size = 8;
        },
        0xeb => {
            insn.op = .jmp;
            insn.imm = try c.take8s();
            insn.imm_size = 1;
            insn.size = 8;
        },
        0xf6, 0xf7 => {
            const rm_size: u8 = if (opcode == 0xf6) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            insn.op = switch (m.selector) {
                0, 1 => .test_,
                2 => .not_,
                3 => .neg,
                4 => .mul,
                5 => .imul,
                6 => .div,
                7 => .idiv,
                else => unreachable,
            };
            insn.dst = m.rm;
            insn.size = rm_size;
            if (insn.op == .test_) {
                if (rm_size == 1) {
                    insn.imm = try c.take8s();
                    insn.imm_size = 1;
                } else if (rm_size == 2) {
                    insn.imm = @as(i16, @bitCast(try c.take16()));
                    insn.imm_size = 2;
                } else {
                    insn.imm = try c.take32s();
                    insn.imm_size = 4;
                }
            }
        },
        0xfe, 0xff => {
            // Opcode FE holds the byte forms of INC and DEC alone: its operand is one
            // byte wide whatever the operand-size prefix says, and the register numbers
            // 2 to 7 name no instruction.
            const rm_size: u8 = if (opcode == 0xfe) 1 else op_size;
            const m = try decodeModRm(&c, rex, rm_size, addr);
            if (opcode == 0xfe and m.selector > 1) return error.Illegal;
            switch (m.selector) {
                0 => {
                    insn.op = .inc;
                    insn.dst = m.rm;
                    insn.size = m.rm.size;
                },
                1 => {
                    insn.op = .dec;
                    insn.dst = m.rm;
                    insn.size = m.rm.size;
                },
                2 => {
                    insn.op = .call;
                    insn.dst = m.rm;
                    insn.dst.size = 8;
                    insn.size = 8;
                },
                4 => {
                    insn.op = .jmp;
                    insn.dst = m.rm;
                    insn.dst.size = 8;
                    insn.size = 8;
                },
                6 => {
                    insn.op = .push;
                    insn.dst = m.rm;
                    insn.dst.size = 8;
                    insn.size = 8;
                },
                else => return error.Unsupported,
            }
        },
        else => return error.Illegal,
    }
    insn.len = c.at;
    return insn;
}

fn decodeTwoByte(c: *Cursor, rex: u8, op_size: u8, addr: u8, base: Insn) Error!Insn {
    var insn = base;
    const opcode = try c.take();
    switch (opcode) {
        0x05 => {
            insn.op = .syscall;
            insn.size = 8;
        },
        0x0b => {
            insn.op = .ud2;
            insn.size = 8;
        },
        0x1f => {
            const m = try decodeModRm(c, rex, op_size, addr);
            _ = m;
            insn.op = .nop;
            insn.size = op_size;
        },
        0x40...0x4f => {
            const m = try decodeModRm(c, rex, op_size, addr);
            insn.op = .cmov;
            insn.cond = @intCast(opcode & 15);
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            insn.size = op_size;
        },
        0x80...0x8f => {
            insn.op = .jcc;
            insn.cond = @intCast(opcode & 15);
            insn.imm = try c.take32s();
            insn.imm_size = 4;
            insn.size = 8;
        },
        0xa2 => {
            insn.op = .cpuid;
            insn.size = 8;
        },
        0xaf => {
            const m = try decodeModRm(c, rex, op_size, addr);
            insn.op = .imul;
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            insn.size = op_size;
        },
        0xb6, 0xb7 => {
            const src_size: u8 = if (opcode == 0xb6) 1 else 2;
            const m = try decodeModRm(c, rex, src_size, addr);
            insn.op = .movzx;
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            insn.src.size = src_size;
            insn.size = op_size;
        },
        0xbe, 0xbf => {
            const src_size: u8 = if (opcode == 0xbe) 1 else 2;
            const m = try decodeModRm(c, rex, src_size, addr);
            insn.op = .movsx;
            insn.dst = regOperand(m.reg, op_size, rex);
            insn.src = m.rm;
            insn.src.size = src_size;
            insn.size = op_size;
        },
        else => return error.Illegal,
    }
    insn.len = c.at;
    return insn;
}

pub fn condHolds(cond: u4, flags: u64) bool {
    const cf = (flags & cpu.CF) != 0;
    const zf = (flags & cpu.ZF) != 0;
    const sf = (flags & cpu.SF) != 0;
    const of = (flags & cpu.OF) != 0;
    const pf = (flags & cpu.PF) != 0;
    return switch (cond & 15) {
        0x0 => of, // o
        0x1 => !of, // no
        0x2 => cf, // b, c, nae
        0x3 => !cf, // ae, nb, nc
        0x4 => zf, // e, z
        0x5 => !zf, // ne, nz
        0x6 => cf or zf, // be, na
        0x7 => !cf and !zf, // a, nbe
        0x8 => sf, // s
        0x9 => !sf, // ns
        0xa => pf, // p, pe
        0xb => !pf, // np, po
        0xc => sf != of, // l, nge
        0xd => sf == of, // ge, nl
        0xe => zf or (sf != of), // le, ng
        0xf => !zf and (sf == of), // g, nle
    };
}
