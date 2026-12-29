# macho/sizeofcmds_le64@0.0.0

## x86_64

Read the little-endian 32-bit `sizeofcmds` load-command byte size at `buf[20..24]` from a valid 32-byte `mach_header_64` (`MH_MAGIC_64`), or return `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = sz` (`-1` or `u32`).
- Edge cases: `<32` bytes -> `-1`; wrong magic -> `-1`; valid header with `sizeofcmds=2048` -> `2048`.

## arm64

Read the little-endian 32-bit `sizeofcmds` load-command byte size at `buf[20..24]` from a valid 32-byte `mach_header_64` (`MH_MAGIC_64`), or return `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = sz` (`-1` or `u32`).
- Edge cases: `<32` bytes -> `-1`; wrong magic -> `-1`; valid header with `sizeofcmds=2048` -> `2048`.
