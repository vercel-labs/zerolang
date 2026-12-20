//! Unit tests for the decoder, the executor, the page table, and the loader ABI.
//!
//! These run on the host under `zig build test`. The end-to-end suites (catalog
//! routines, the ELF example, and the fault fixtures) live in `test/core.test.ts` and
//! drive the built wasm module from Node.

const std = @import("std");
const testing = std.testing;

const cpu = @import("cpu.zig");
const mmu = @import("mmu.zig");
const decode = @import("decode.zig");
const exec = @import("exec.zig");
const elf = @import("elf.zig");
const abi = @import("main.zig");

fn le16(out: []u8, at: usize, value: u16) void {
    out[at] = @truncate(value);
    out[at + 1] = @truncate(value >> 8);
}

fn le32(out: []u8, at: usize, value: u32) void {
    var i: usize = 0;
    while (i < 4) : (i += 1) out[at + i] = @truncate(value >> @intCast(i * 8));
}

fn le64(out: []u8, at: usize, value: u64) void {
    var i: usize = 0;
    while (i < 8) : (i += 1) out[at + i] = @truncate(value >> @intCast(i * 8));
}

// ---------------------------------------------------------------- decode ----

test "decode: zeroing idioms and returns" {
    const a = try decode.decode(&[_]u8{ 0x31, 0xc0, 0xc3 });
    try testing.expectEqual(decode.Op.xor_, a.op);
    try testing.expectEqual(@as(u8, 2), a.len);
    try testing.expectEqual(cpu.RAX, a.dst.reg);
    try testing.expectEqual(cpu.RAX, a.src.reg);

    const b = try decode.decode(&[_]u8{0xc3});
    try testing.expectEqual(decode.Op.ret, b.op);
    try testing.expectEqual(@as(u8, 1), b.len);
}

test "decode: memory operands, sib, and rip-relative" {
    // movzx ecx, byte [rdi+rdx]
    const a = try decode.decode(&[_]u8{ 0x0f, 0xb6, 0x0c, 0x17 });
    try testing.expectEqual(decode.Op.movzx, a.op);
    try testing.expectEqual(@as(u8, 4), a.len);
    try testing.expectEqual(@as(u8, 1), a.src.size);
    try testing.expectEqual(@as(u8, 4), a.dst.size);
    try testing.expectEqual(cpu.RDI, a.src.base);
    try testing.expectEqual(cpu.RDX, a.src.index);

    // mov eax, [rip+0x10]
    const b = try decode.decode(&[_]u8{ 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00 });
    try testing.expectEqual(decode.Op.mov, b.op);
    try testing.expect(b.src.rip);
    try testing.expectEqual(@as(i64, 0x10), b.src.disp);

    // movabs rax, 0x1122334455667788
    const c = try decode.decode(&[_]u8{ 0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 });
    try testing.expectEqual(decode.Op.mov, c.op);
    try testing.expectEqual(@as(u8, 10), c.len);
    try testing.expectEqual(@as(u8, 8), c.imm_size);
}

test "decode: branches, cmov, and the two-byte map" {
    // jb -14
    const a = try decode.decode(&[_]u8{ 0x72, 0xf2 });
    try testing.expectEqual(decode.Op.jcc, a.op);
    try testing.expectEqual(@as(u4, 0x2), a.cond);
    try testing.expectEqual(@as(i64, -14), a.imm);

    // jne rel32
    const b = try decode.decode(&[_]u8{ 0x0f, 0x85, 0x00, 0x01, 0x00, 0x00 });
    try testing.expectEqual(decode.Op.jcc, b.op);
    try testing.expectEqual(@as(u4, 0x5), b.cond);
    try testing.expectEqual(@as(u8, 6), b.len);

    // cmovae rax, rcx
    const c = try decode.decode(&[_]u8{ 0x48, 0x0f, 0x43, 0xc1 });
    try testing.expectEqual(decode.Op.cmov, c.op);
    try testing.expectEqual(@as(u4, 0x3), c.cond);
    try testing.expectEqual(cpu.RCX, c.src.reg);

    // imul rax, rcx
    const d = try decode.decode(&[_]u8{ 0x48, 0x0f, 0xaf, 0xc1 });
    try testing.expectEqual(decode.Op.imul, d.op);

    // syscall, cpuid
    try testing.expectEqual(decode.Op.syscall, (try decode.decode(&[_]u8{ 0x0f, 0x05 })).op);
    try testing.expectEqual(decode.Op.cpuid, (try decode.decode(&[_]u8{ 0x0f, 0xa2 })).op);
}

test "decode: shifts, sign extension, and refusals" {
    const a = try decode.decode(&[_]u8{ 0x48, 0xc1, 0xe0, 0x03 }); // shl rax, 3
    try testing.expectEqual(decode.Op.shl, a.op);
    try testing.expectEqual(@as(i64, 3), a.imm);

    const b = try decode.decode(&[_]u8{ 0x48, 0xd3, 0xe8 }); // shr rax, cl
    try testing.expectEqual(decode.Op.shr, b.op);
    try testing.expect(b.count_cl);

    const c = try decode.decode(&[_]u8{ 0x48, 0x63, 0xc7 }); // movsxd rax, edi
    try testing.expectEqual(decode.Op.movsxd, c.op);
    try testing.expectEqual(@as(u8, 4), c.src.size);

    // A rep prefix is outside the measured set.
    try testing.expectError(error.Unsupported, decode.decode(&[_]u8{ 0xf3, 0xa4 }));
    // 0x0F 0x31 (rdtsc) is outside it too.
    try testing.expectError(error.Illegal, decode.decode(&[_]u8{ 0x0f, 0x31 }));
    try testing.expectError(error.Truncated, decode.decode(&[_]u8{0x48}));
}

test "decode: a byte register without a REX prefix names the high byte" {
    // mov al, ah
    const a = try decode.decode(&[_]u8{ 0x88, 0xe0 });
    try testing.expectEqual(@as(u4, cpu.RAX), a.dst.reg);
    try testing.expectEqual(@as(u4, 4), a.src.reg);
    try testing.expect(a.src.high);
    try testing.expect(!a.dst.high);

    // The same number under a REX prefix is SPL, the low byte of RSP.
    const b = try decode.decode(&[_]u8{ 0x40, 0x88, 0xe0 });
    try testing.expectEqual(@as(u4, cpu.RSP), b.src.reg);
    try testing.expect(!b.src.high);

    // mov eax, esp: a wider operand at the same number is never a high byte.
    const c = try decode.decode(&[_]u8{ 0x89, 0xe0 });
    try testing.expectEqual(@as(u4, cpu.RSP), c.src.reg);
    try testing.expect(!c.src.high);

    // inc ah
    const d = try decode.decode(&[_]u8{ 0xfe, 0xc4 });
    try testing.expectEqual(@as(u4, 4), d.dst.reg);
    try testing.expect(d.dst.high);
}

test "decode: opcode FE is the byte form of inc and dec" {
    const a = try decode.decode(&[_]u8{ 0xfe, 0xc0 }); // inc al
    try testing.expectEqual(decode.Op.inc, a.op);
    try testing.expectEqual(@as(u8, 1), a.size);
    try testing.expectEqual(@as(u8, 1), a.dst.size);

    // The operand-size prefix does not widen the byte form.
    const b = try decode.decode(&[_]u8{ 0x66, 0xfe, 0xc8 }); // dec al
    try testing.expectEqual(decode.Op.dec, b.op);
    try testing.expectEqual(@as(u8, 1), b.size);

    const c = try decode.decode(&[_]u8{ 0xff, 0xc0 }); // inc eax
    try testing.expectEqual(@as(u8, 4), c.size);

    // FE holds INC and DEC alone: the register numbers 2 to 7 are not instructions.
    try testing.expectError(error.Illegal, decode.decode(&[_]u8{ 0xfe, 0xd0 }));
}

test "decode: a group selector is the low three bits, whatever REX.R holds" {
    // 44 81 c0 01 00 00 00: REX.R with group 1 /0 is `add`, not a ninth table entry.
    const a = try decode.decode(&[_]u8{ 0x44, 0x81, 0xc0, 0x01, 0x00, 0x00, 0x00 });
    try testing.expectEqual(decode.Op.add, a.op);

    // 44 f7 c0 01 00 00 00: REX.R with group 3 /0 is `test`.
    const b = try decode.decode(&[_]u8{ 0x44, 0xf7, 0xc0, 0x01, 0x00, 0x00, 0x00 });
    try testing.expectEqual(decode.Op.test_, b.op);

    // 44 d1 e0: REX.R with group 2 /4 is `shl`.
    const c = try decode.decode(&[_]u8{ 0x44, 0xd1, 0xe0 });
    try testing.expectEqual(decode.Op.shl, c.op);

    // 44 fe c0: REX.R with FE /0 is still the byte increment.
    const d = try decode.decode(&[_]u8{ 0x44, 0xfe, 0xc0 });
    try testing.expectEqual(decode.Op.inc, d.op);
    try testing.expectEqual(@as(u8, 1), d.size);

    // A selector the group table leaves empty is refused, not indexed past the table:
    // D1 /2 is no shift, with or without REX.R.
    try testing.expectError(error.Unsupported, decode.decode(&[_]u8{ 0xd1, 0xd0 }));
    try testing.expectError(error.Unsupported, decode.decode(&[_]u8{ 0x44, 0xd1, 0xd0 }));

    // Outside a group, REX.R still extends the register: 44 01 c0 is add eax, r8d.
    const e = try decode.decode(&[_]u8{ 0x44, 0x01, 0xc0 });
    try testing.expectEqual(decode.Op.add, e.op);
    try testing.expectEqual(@as(u4, 8), e.src.reg);
}

// ------------------------------------------------------------------ exec ---

const Harness = struct {
    machine: exec.Machine = .{},

    fn init(self: *Harness) !void {
        self.machine.reset();
        try self.machine.mem.map(0x1000, mmu.PERM_R | mmu.PERM_W);
        try self.machine.mem.map(0x2000, mmu.PERM_R | mmu.PERM_W);
        try self.machine.mem.map(0x3000, mmu.PERM_R | mmu.PERM_X);
    }

    fn load(self: *Harness, at: u64, bytes: []const u8) !void {
        try self.machine.mem.load(at, bytes);
    }

    fn runAt(self: *Harness, at: u64, budget: u64) cpu.Stop {
        self.machine.cpu.rip = at;
        return self.machine.run(budget);
    }
};

test "exec: arithmetic flags for add, sub, and carry" {
    var h = Harness{};
    try h.init();
    // mov eax, 0xffffffff ; add eax, 1 ; ret   -> CF=1, ZF=1
    try h.load(0x3000, &[_]u8{ 0xb8, 0xff, 0xff, 0xff, 0xff, 0x83, 0xc0, 0x01, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0), h.machine.cpu.regs[cpu.RAX]);
    try testing.expect(h.machine.cpu.flag(cpu.CF));
    try testing.expect(h.machine.cpu.flag(cpu.ZF));
}

test "exec: xchg reg, [reg] uses the pre-exchange address for the memory write" {
    var h = Harness{};
    try h.init();
    // xchg rax, [rax] ; ret
    try h.load(0x3000, &[_]u8{ 0x48, 0x87, 0x00, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    h.machine.cpu.regs[cpu.RAX] = 0x2000;
    try h.machine.mem.storeValue(0x2000, 8, 0x1122_3344_5566_7788);
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0x1122_3344_5566_7788), h.machine.cpu.regs[cpu.RAX]);
    try testing.expectEqual(@as(u64, 0x2000), try h.machine.mem.readValue(0x2000, 8));
}

test "exec: shifts set carry from the last bit out" {
    var h = Harness{};
    try h.init();
    // mov eax, 0x80000000 ; shl eax, 1 ; ret
    try h.load(0x3000, &[_]u8{ 0xb8, 0x00, 0x00, 0x00, 0x80, 0xd1, 0xe0, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0), h.machine.cpu.regs[cpu.RAX]);
    try testing.expect(h.machine.cpu.flag(cpu.CF));
    try testing.expect(h.machine.cpu.flag(cpu.ZF));
}

test "exec: imul two-operand sets overflow only when the product does not fit" {
    var h = Harness{};
    try h.init();
    // mov eax, 0x10000 ; imul eax, eax ; ret
    try h.load(0x3000, &[_]u8{ 0xb8, 0x00, 0x00, 0x01, 0x00, 0x0f, 0xaf, 0xc0, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0), h.machine.cpu.regs[cpu.RAX]);
    try testing.expect(h.machine.cpu.flag(cpu.OF));
}

test "exec: div faults on a zero divisor" {
    var h = Harness{};
    try h.init();
    // xor edx, edx ; mov eax, 10 ; mov ecx, 0 ; div ecx
    try h.load(0x3000, &[_]u8{ 0x31, 0xd2, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0xb9, 0x00, 0x00, 0x00, 0x00, 0xf7, 0xf1 });
    try testing.expectEqual(cpu.Stop.fault, h.runAt(0x3000, 100));
    try testing.expectEqual(cpu.Fault.divide_error, h.machine.cpu.fault);
}

test "exec: a high byte register reads and writes the second byte" {
    var h = Harness{};
    try h.init();
    // mov al, 0x12 ; mov ah, 0x34 ; movzx ebx, ah ; ret
    try h.load(0x3000, &[_]u8{ 0xb0, 0x12, 0xb4, 0x34, 0x0f, 0xb6, 0xdc, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    // AX holds both bytes, and the movzx takes AH alone, not the rest of RAX.
    try testing.expectEqual(@as(u64, 0x3412), h.machine.cpu.regs[cpu.RAX]);
    try testing.expectEqual(@as(u64, 0x34), h.machine.cpu.regs[cpu.RBX]);
}

test "exec: a byte mul fills AX and leaves RDX alone" {
    var h = Harness{};
    try h.init();
    // mov al, 0x0f ; mov cl, 0x0f ; mul cl ; ret
    try h.load(0x3000, &[_]u8{ 0xb0, 0x0f, 0xb1, 0x0f, 0xf6, 0xe1, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    h.machine.cpu.regs[cpu.RDX] = 0x1111_2222_3333_4444;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0xe1), h.machine.cpu.regs[cpu.RAX]);
    try testing.expectEqual(@as(u64, 0x1111_2222_3333_4444), h.machine.cpu.regs[cpu.RDX]);
    try testing.expect(!h.machine.cpu.flag(cpu.CF));

    // A byte product that overflows AL sets CF and OF: 0xff * 0xff = 0xfe01.
    var g = Harness{};
    try g.init();
    try g.load(0x3000, &[_]u8{ 0xb0, 0xff, 0xb1, 0xff, 0xf6, 0xe1, 0xc3 });
    g.machine.cpu.regs[cpu.RSP] = 0x1800;
    try g.machine.mem.storeValue(0x1800, 8, 0xdead);
    g.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, g.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0xfe01), g.machine.cpu.regs[cpu.RAX]);
    try testing.expect(g.machine.cpu.flag(cpu.CF));
    try testing.expect(g.machine.cpu.flag(cpu.OF));
}

test "exec: a byte div takes its dividend from AX" {
    var h = Harness{};
    try h.init();
    // mov ax, 0x0100 ; mov cl, 0x10 ; div cl ; ret
    try h.load(0x3000, &[_]u8{ 0x66, 0xb8, 0x00, 0x01, 0xb1, 0x10, 0xf6, 0xf1, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    h.machine.cpu.regs[cpu.RDX] = 0x1111_2222_3333_4444;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    // AL holds the quotient and AH the remainder, and DX takes no part.
    try testing.expectEqual(@as(u64, 0x0010), h.machine.cpu.regs[cpu.RAX] & 0xffff);
    try testing.expectEqual(@as(u64, 0x1111_2222_3333_4444), h.machine.cpu.regs[cpu.RDX]);
}

test "exec: a 32-bit product clears the top halves" {
    var h = Harness{};
    try h.init();
    // mov rax, -1 ; mov ecx, 1 ; mul ecx ; ret
    try h.load(0x3000, &[_]u8{ 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xf7, 0xe1, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    h.machine.cpu.regs[cpu.RDX] = 0xffff_ffff_ffff_ffff;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0xffff_ffff), h.machine.cpu.regs[cpu.RAX]);
    try testing.expectEqual(@as(u64, 0), h.machine.cpu.regs[cpu.RDX]);
}

test "exec: idiv sign extends the dividend from twice the operand width" {
    var h = Harness{};
    try h.init();
    // mov eax, -42 ; cdq ; mov ecx, 5 ; idiv ecx ; ret
    try h.load(0x3000, &[_]u8{ 0xb8, 0xd6, 0xff, 0xff, 0xff, 0x99, 0xb9, 0x05, 0x00, 0x00, 0x00, 0xf7, 0xf9, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    // -42 / 5 is -8 with a remainder of -2, both 32-bit writes.
    try testing.expectEqual(@as(u64, 0xffff_fff8), h.machine.cpu.regs[cpu.RAX]);
    try testing.expectEqual(@as(u64, 0xffff_fffe), h.machine.cpu.regs[cpu.RDX]);

    // The 16-bit form divides DX:AX, whose top bit makes the dividend negative.
    var g = Harness{};
    try g.init();
    // mov ax, -42 ; cwd ; mov cx, 5 ; idiv cx ; ret
    try g.load(0x3000, &[_]u8{ 0x66, 0xb8, 0xd6, 0xff, 0x66, 0x99, 0x66, 0xb9, 0x05, 0x00, 0x66, 0xf7, 0xf9, 0xc3 });
    g.machine.cpu.regs[cpu.RSP] = 0x1800;
    try g.machine.mem.storeValue(0x1800, 8, 0xdead);
    g.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, g.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0xfff8), g.machine.cpu.regs[cpu.RAX] & 0xffff);
    try testing.expectEqual(@as(u64, 0xfffe), g.machine.cpu.regs[cpu.RDX] & 0xffff);
}

test "exec: idiv handles negative divisors and i128 MIN / -1 without trapping safety-checked builds" {
    // 1. 64-bit idiv with RDX:RAX = minInt(i128), RCX = -1 -> must report guest divide_error fault.
    var h = Harness{};
    try h.init();
    // idiv rcx (48 f7 f9) ; ret (c3)
    try h.load(0x3000, &[_]u8{ 0x48, 0xf7, 0xf9, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    h.machine.cpu.regs[cpu.RDX] = 0x8000_0000_0000_0000;
    h.machine.cpu.regs[cpu.RAX] = 0;
    h.machine.cpu.regs[cpu.RCX] = 0xffff_ffff_ffff_ffff;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.fault, h.runAt(0x3000, 100));
    try testing.expectEqual(cpu.Fault.divide_error, h.machine.cpu.fault);

    // 2. 32-bit idiv with negative divisor (-42 / -5 = 8 rem -2) must not trap on @rem.
    var g = Harness{};
    try g.init();
    // mov eax, -42 ; cdq ; mov ecx, -5 ; idiv ecx ; ret
    try g.load(0x3000, &[_]u8{ 0xb8, 0xd6, 0xff, 0xff, 0xff, 0x99, 0xb9, 0xfb, 0xff, 0xff, 0xff, 0xf7, 0xf9, 0xc3 });
    g.machine.cpu.regs[cpu.RSP] = 0x1800;
    try g.machine.mem.storeValue(0x1800, 8, 0xdead);
    g.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, g.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 8), g.machine.cpu.regs[cpu.RAX]);
    try testing.expectEqual(@as(u64, 0xffff_fffe), g.machine.cpu.regs[cpu.RDX]);
}

test "exec: imul reads a negative operand as a negative number" {
    var h = Harness{};
    try h.init();
    // mov ecx, 3 ; imul eax, ecx, -5 ; ret
    try h.load(0x3000, &[_]u8{ 0xb9, 0x03, 0x00, 0x00, 0x00, 0x6b, 0xc1, 0xfb, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0xffff_fff1), h.machine.cpu.regs[cpu.RAX]);

    // One-operand byte form: AL = -1 times CL = 2 is -2, in AX.
    var g = Harness{};
    try g.init();
    // mov al, 0xff ; mov cl, 2 ; imul cl ; ret
    try g.load(0x3000, &[_]u8{ 0xb0, 0xff, 0xb1, 0x02, 0xf6, 0xe9, 0xc3 });
    g.machine.cpu.regs[cpu.RSP] = 0x1800;
    try g.machine.mem.storeValue(0x1800, 8, 0xdead);
    g.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, g.runAt(0x3000, 100));
    try testing.expectEqual(@as(u64, 0xfffe), g.machine.cpu.regs[cpu.RAX]);
    // The product fits AL when read as a signed byte, so OF stays clear.
    try testing.expect(!g.machine.cpu.flag(cpu.OF));
}

test "exec: cpuid advertises SSE and SSE2 and nothing newer" {
    var h = Harness{};
    try h.init();
    // mov eax, 1 ; cpuid ; ret
    try h.load(0x3000, &[_]u8{ 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0xa2, 0xc3 });
    h.machine.cpu.regs[cpu.RSP] = 0x1800;
    try h.machine.mem.storeValue(0x1800, 8, 0xdead);
    h.machine.ret_sentinel = 0xdead;
    try testing.expectEqual(cpu.Stop.returned, h.runAt(0x3000, 100));
    const edx = h.machine.cpu.regs[cpu.RDX];
    try testing.expect(edx & (1 << 25) != 0); // SSE
    try testing.expect(edx & (1 << 26) != 0); // SSE2
    const ecx = h.machine.cpu.regs[cpu.RCX];
    try testing.expectEqual(@as(u64, 0), ecx); // no SSE3, SSSE3, SSE4, POPCNT, AVX
    try testing.expect(edx & (1 << 28) == 0); // no AVX
}

test "exec: step budget stops a loop" {
    var h = Harness{};
    try h.init();
    // xor eax, eax ; inc rax ; jmp -3
    try h.load(0x3000, &[_]u8{ 0x31, 0xc0, 0x48, 0xff, 0xc0, 0xeb, 0xfb });
    try testing.expectEqual(cpu.Stop.budget, h.runAt(0x3000, 1000));
    try testing.expectEqual(@as(u64, 1000), h.machine.cpu.steps);
}

// -------------------------------------------------------------------- mmu ---

test "mmu: guard pages fault and demand-zero pages allocate on touch" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    try mem.map(0x4000, mmu.PERM_R | mmu.PERM_X);
    try testing.expectError(error.NotPresent, mem.readByte(0x3000)); // guard below
    try testing.expectError(error.NotPresent, mem.readByte(0x5000)); // guard above
    try testing.expectError(error.OutOfRange, mem.readByte(0x2000_0000_0000)); // past 4 GiB

    const before = mem.framesUsed();
    try mem.mapZero(0x9000, 0x3000, mmu.PERM_R | mmu.PERM_W);
    try testing.expectEqual(before, mem.framesUsed());
    try testing.expectEqual(@as(u8, 0), try mem.readByte(0xa500));
    try testing.expectEqual(before + 1, mem.framesUsed());
}

test "mmu: write to a code page is denied and W+X is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    try mem.map(0x4000, mmu.PERM_R | mmu.PERM_X);
    try testing.expectError(error.WriteDenied, mem.writeByte(0x4000, 0));
    try testing.expectError(error.ExecDenied, blk: {
        try mem.map(0x8000, mmu.PERM_R | mmu.PERM_W);
        break :blk mem.fetchByte(0x8000);
    });
    try testing.expectError(error.WriteExecute, mem.map(0x9000, mmu.PERM_W | mmu.PERM_X));
    try testing.expectError(error.WriteExecute, mem.protect(0x4000, mmu.PAGE_SIZE, mmu.PERM_W | mmu.PERM_X));
}

test "mmu: values round-trip little endian" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    try mem.map(0x4000, mmu.PERM_R | mmu.PERM_W);
    try mem.writeValue(0x4ff8, 8, 0x1122334455667788);
    try testing.expectEqual(@as(u8, 0x88), try mem.readByte(0x4ff8));
    try testing.expectEqual(@as(u8, 0x11), try mem.readByte(0x4fff));
    try testing.expectEqual(@as(u64, 0x1122334455667788), try mem.readValue(0x4ff8, 8));
}

test "mmu: reset leaves no mapping behind in a reused level-two table" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    try mem.map(0x401000, mmu.PERM_R | mmu.PERM_W);
    try mem.writeByte(0x401fff, 0x5a);
    mem.reset();
    // A second image maps a different page in the same level-one slot, so its table is
    // the one the first image filled. The untouched entry beside it must be absent, not
    // the page the first image mapped through the frame the second image now uses.
    try mem.map(0x402000, mmu.PERM_R | mmu.PERM_W);
    try testing.expect(!mem.resident(0x401000));
    try testing.expectError(error.NotPresent, mem.readByte(0x401000));
    try testing.expectEqual(@as(u8, 0), try mem.readByte(0x402000));
}

// -------------------------------------------------------------------- elf ---

fn buildElf(out: []u8, code: []const u8, bss: u64) void {
    @memset(out, 0);
    out[0] = 0x7f;
    out[1] = 'E';
    out[2] = 'L';
    out[3] = 'F';
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    le16(out, 16, elf.ET_EXEC);
    le16(out, 18, 62);
    le32(out, 20, 1);
    le64(out, 24, 0x401000); // entry
    le64(out, 32, 64); // phoff
    le16(out, 52, 64);
    le16(out, 54, 56);
    le16(out, 56, 2);
    le16(out, 58, 56);
    // Program header 0: the header page, read-only.
    le32(out, 64, elf.PT_LOAD);
    le32(out, 64 + 4, 4);
    le64(out, 64 + 8, 0);
    le64(out, 64 + 16, 0x400000);
    le64(out, 64 + 32, 0x200);
    le64(out, 64 + 40, 0x200);
    le64(out, 64 + 48, 0x1000);
    // Program header 1: code and writable data, read/write/execute is refused by the
    // loader only when both are set on one segment, so use two flags per segment here.
    le32(out, 120, elf.PT_LOAD);
    le32(out, 124, 5);
    le64(out, 128, 0x1000);
    le64(out, 136, 0x401000);
    le64(out, 152, code.len);
    le64(out, 160, code.len + bss);
    le64(out, 168, 0x1000);
    @memcpy(out[0x1000 .. 0x1000 + code.len], code);
}

test "elf: segments map at their addresses and BSS is demand-zero" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{ 0x31, 0xc0, 0xc3 }, 0x1000);
    const loaded = try elf.load(&mem, &image);
    try testing.expectEqual(@as(u64, 0x401000), loaded.entry);
    try testing.expectEqual(@as(u32, 2), loaded.segments);
    try testing.expectEqual(@as(u8, 0x31), try mem.fetchByte(0x401000));
    const before = mem.framesUsed();
    try testing.expectEqual(@as(u8, 0), try mem.readByte(0x402100));
    try testing.expectEqual(before + 1, mem.framesUsed());
}

test "elf: a program header address comes from the segment that holds it" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{ 0x31, 0xc0, 0xc3 }, 0);
    // The table sits at file offset 64, inside the first segment, which maps vaddr
    // 0x400000 from file offset 0: the guest address is 0x400040, not 64.
    const loaded = try elf.load(&mem, &image);
    try testing.expectEqual(@as(u64, 0x400040), loaded.phdr);
    try testing.expectEqual(@as(u64, 64), loaded.phoff);
}

test "elf: a writable and executable segment is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{0xc3}, 0);
    le32(&image, 124, 7); // R|W|X on the code segment
    try testing.expectError(error.BadSegment, elf.load(&mem, &image));
}

test "elf: a non-ELF buffer is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    const garbage: [128]u8 = @splat(0);
    try testing.expectError(error.BadMagic, elf.load(&mem, &garbage));
}

test "elf: a segment whose file range wraps is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{ 0x31, 0xc0, 0xc3 }, 0);
    // An offset near 2^64 makes offset+filesize wrap past the image length. A sum that
    // wraps must not be what decides whether the bytes are inside the image.
    le64(&image, 128, 0xffff_ffff_ffff_f000);
    try testing.expectError(error.BadSegment, elf.load(&mem, &image));
    le64(&image, 128, 0xffff_ffff_ffff_fff8);
    le64(&image, 152, 0x10);
    le64(&image, 160, 0x10);
    try testing.expectError(error.BadSegment, elf.load(&mem, &image));
}

test "elf: a segment whose memory range wraps is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{ 0x31, 0xc0, 0xc3 }, 0);
    le64(&image, 160, 0xffff_ffff_ffff_ffff);
    try testing.expectError(error.BadSegment, elf.load(&mem, &image));
}

test "elf: an entry address that wraps is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{ 0x31, 0xc0, 0xc3 }, 0);
    le64(&image, 24, 0xffff_ffff_ffff_ffff);
    try testing.expectError(error.BadHeader, elf.load(&mem, &image));
}

test "elf: a dynamic segment whose range wraps is refused" {
    var mem = mmu.Mmu{};
    defer mem.reset();
    var image: [0x2000]u8 = @splat(0);
    buildElf(&image, &[_]u8{ 0x31, 0xc0, 0xc3 }, 0);
    // Turn the second program header into PT_DYNAMIC with a range past the image.
    le32(&image, 120, elf.PT_DYNAMIC);
    le64(&image, 128, 0xffff_ffff_ffff_f000);
    le64(&image, 152, 0x2000);
    le16(&image, 16, elf.ET_DYN);
    try testing.expectError(error.BadDynamic, elf.load(&mem, &image));
}

// ------------------------------------------------------- loader ABI (wasm) ---

test "abi: a raw leaf runs with rdi, rsi, and a stack the helper provides" {
    abi.zl_reset();
    // movzx eax, byte [rdi] ; ret  -- reads the first input byte and returns it.
    const code = [_]u8{ 0x0f, 0xb6, 0x07, 0xc3 };
    const input = [_]u8{ 0x41, 0x42, 0x43 };
    const code_at = abi.zl_alloc(code.len);
    const input_at = abi.zl_alloc(input.len);
    @memcpy(stagingBytes(code_at, code.len), &code);
    @memcpy(stagingBytes(input_at, input.len), &input);
    try testing.expectEqual(@as(u32, 0), abi.zl_load_leaf(code_at, code.len, input_at, input.len));
    try testing.expectEqual(@as(u32, 1), abi.zl_run(1000)); // returned
    try testing.expectEqual(@as(u64, 0x41), abi.zl_reg(cpu.RAX));
}

test "abi: the input buffer ends at the guard page" {
    abi.zl_reset();
    // movzx eax, byte [rdi+rsi] ; ret  -- one byte past the last input byte.
    const code = [_]u8{ 0x0f, 0xb6, 0x04, 0x37, 0xc3 };
    const input = [_]u8{ 0x61, 0x62, 0x63 };
    const code_at = abi.zl_alloc(code.len);
    const input_at = abi.zl_alloc(input.len);
    @memcpy(stagingBytes(code_at, code.len), &code);
    @memcpy(stagingBytes(input_at, input.len), &input);
    try testing.expectEqual(@as(u32, 0), abi.zl_load_leaf(code_at, code.len, input_at, input.len));
    try testing.expectEqual(@as(u32, 2), abi.zl_run(1000)); // fault
    try testing.expectEqual(@as(u32, @intFromEnum(cpu.Fault.not_present)), abi.zl_fault_kind());
    try testing.expectEqual(abi.INPUT_PAGE + mmu.PAGE_SIZE, abi.zl_fault_addr());
}

test "abi: a leaf that writes its own code page faults" {
    abi.zl_reset();
    // mov byte [0x10000000], 0 ; ret
    const code = [_]u8{ 0xc6, 0x04, 0x25, 0x00, 0x00, 0x00, 0x10, 0x00, 0xc3 };
    const code_at = abi.zl_alloc(code.len);
    @memcpy(stagingBytes(code_at, code.len), &code);
    try testing.expectEqual(@as(u32, 0), abi.zl_load_leaf(code_at, code.len, abi.zl_alloc(0), 0));
    try testing.expectEqual(@as(u32, 2), abi.zl_run(1000));
    try testing.expectEqual(@as(u32, @intFromEnum(cpu.Fault.write_denied)), abi.zl_fault_kind());
}

test "abi: a whole program gets argc, argv, and an auxiliary vector" {
    abi.zl_reset();
    var image: [0x2000]u8 = @splat(0);
    // mov rdi, [rsp] ; mov eax, 231 ; syscall -- exit_group(argc)
    buildElf(&image, &[_]u8{ 0x48, 0x8b, 0x3c, 0x24, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05 }, 0);
    const image_at = abi.zl_alloc(image.len);
    @memcpy(stagingBytes(image_at, image.len), &image);
    const args = "one\x00two\x00";
    const args_at = abi.zl_alloc(args.len);
    @memcpy(stagingBytes(args_at, args.len), args);
    try testing.expectEqual(@as(u32, 0), abi.zl_load_elf(image_at, image.len, args_at, args.len));
    try testing.expectEqual(@as(u32, 0), abi.zl_run(1000)); // syscall
    try testing.expectEqual(@as(u64, 231), abi.zl_reg(cpu.RAX));
    try testing.expectEqual(@as(u64, 3), abi.zl_reg(cpu.RDI));
}

test "abi: a whole program that exits through a syscall yields to the host" {
    abi.zl_reset();
    var image: [0x2000]u8 = @splat(0);
    // mov eax, 231 ; mov edi, 42 ; syscall
    buildElf(&image, &[_]u8{ 0xb8, 0xe7, 0x00, 0x00, 0x00, 0xbf, 0x2a, 0x00, 0x00, 0x00, 0x0f, 0x05 }, 0);
    const image_at = abi.zl_alloc(image.len);
    @memcpy(stagingBytes(image_at, image.len), &image);
    try testing.expectEqual(@as(u32, 0), abi.zl_load_elf(image_at, image.len, abi.zl_alloc(0), 0));
    try testing.expectEqual(@as(u32, 0), abi.zl_run(1000)); // syscall
    try testing.expectEqual(@as(u64, 231), abi.zl_reg(cpu.RAX));
    try testing.expectEqual(@as(u64, 42), abi.zl_reg(cpu.RDI));
}

fn stagingBytes(at: usize, len: u32) []u8 {
    const base: usize = at;
    const memory: [*]u8 = @ptrFromInt(base);
    return memory[0..len];
}
