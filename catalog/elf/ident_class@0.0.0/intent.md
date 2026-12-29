# elf/ident_class@0.0.0

## x86_64

Return the ELF `EI_CLASS` byte (`1`=ELF32, `2`=ELF64) from `buf[4]` if `len >= 16` and magic matches `"\x7fELF"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = cls` (`0 | 1 | 2`).
- Edge cases: ELF32 -> `1`; ELF64 -> `2`; `EI_CLASS == 0` or `3` -> `0`; `<16` bytes or bad magic -> `0`.

## arm64

Return the ELF `EI_CLASS` byte (`1`=ELF32, `2`=ELF64) from `buf[4]` if `len >= 16` and magic matches `"\x7fELF"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = cls` (`0 | 1 | 2`).
- Edge cases: ELF32 -> `1`; ELF64 -> `2`; `EI_CLASS == 0` or `3` -> `0`; `<16` bytes or bad magic -> `0`.
