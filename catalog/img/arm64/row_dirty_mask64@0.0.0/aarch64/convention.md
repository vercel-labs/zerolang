# img/row_dirty_mask64@0.0.0

Advanced SIMD row damage mask for `linux-aarch64`.

## Metadata

- Target: `linux-aarch64`
- ISA profile: `zerolang-neon-arm64-v1`
- Verification mode: `self_verified`
- Code size: 84 bytes (21 instructions, 1 loop, 16-byte-aligned header)
- Side-effect class: `pure`
- Stack bytes: 0 (alignment: 16)
- Termination: `bounded_loop`, at most 256 iterations

## Register Partition

- Params: `x0` (`a`, read-only span of `x2` bytes, alignment 1), `x1` (`b`, read-only span of `x2` bytes, alignment 1), `x2` (`nbytes`, `0..4096`)
- Returns: `x0` (`dirty_mask`, 64-bit unsigned)
- Locals: `x3` (block offset), `x4` (`limit = nbytes & ~15`), `x5` (difference byte), `x9` (mask), `x10` (segment index), `x11` (segment bit)
- Clobbers: `x0`, `x3`, `x4`, `x5`, `x9`, `x10`, `x11`, `v0`, `v1`, `flags`
- Preserves: `x1`, `x2`, `x6`, `x7`, `x8`, `x12`, `x13`, `x14`, `x15`, `x16`, `x17`, `x18`, `x19`, `x20`, `x21`, `x22`, `x23`, `x24`, `x25`, `x26`, `x27`, `x28`, `x29`, `x30`, `v2`, `v3`, `v4`, `v5`, `v6`, `v7`, `v8`, `v9`, `v10`, `v11`, `v12`, `v13`, `v14`, `v15`, `v16`, `v17`, `v18`, `v19`, `v20`, `v21`, `v22`, `v23`, `v24`, `v25`, `v26`, `v27`, `v28`, `v29`, `v30`, `v31`, `sp`

## Shape

- `and x4, x2, #0xfffffffffffffff0` rounds the length down to the 16-byte-aligned prefix, so the strided `ldr q` pair at `[x0, x3]` and `[x1, x3]` can never read past the span.
- `eor v0.16b, v0.16b, v1.16b` then `umaxv b0, v0.16b` reduces the 16 difference bytes to one byte, and `umov w5, v0.b[0]` moves it to a GPR: `w5 != 0` means the block differs.
- `lsr x10, x3, #6` names the 64-byte segment, and `csel x11, x11, xzr, ne` turns that segment bit into zero for an identical block, which keeps the loop body straight-line and leaves one back edge.
- `nop` at `0x0c` aligns the loop header to 16 bytes.
