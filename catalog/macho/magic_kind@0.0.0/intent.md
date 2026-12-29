# macho/magic_kind@0.0.0

## x86_64

Classify an Apple Mach-O or Universal Fat binary magic when `len >= 8`: `1`=32-bit LE (`ce fa ed fe`), `2`=32-bit BE (`fe ed fa ce`), `3`=64-bit LE (`cf fa ed fe`), `4`=64-bit BE (`fe ed fa cf`), `5`=Fat 32 (`ca fe ba be`), `6`=Fat 64 (`ca fe ba bf`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..6`).
- Edge cases: 7 bytes -> `0`; all 6 Mach-O/Fat magics -> `1..6`; ELF magic -> `0`.

## arm64

Classify an Apple Mach-O or Universal Fat binary magic when `len >= 8`: `1`=32-bit LE (`ce fa ed fe`), `2`=32-bit BE (`fe ed fa ce`), `3`=64-bit LE (`cf fa ed fe`), `4`=64-bit BE (`fe ed fa cf`), `5`=Fat 32 (`ca fe ba be`), `6`=Fat 64 (`ca fe ba bf`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..6`).
- Edge cases: 7 bytes -> `0`; all 6 Mach-O/Fat magics -> `1..6`; ELF magic -> `0`.
