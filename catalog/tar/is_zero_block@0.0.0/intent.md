# tar/is_zero_block@0.0.0

## x86_64

Return `1` if `len == 512` and all 512 bytes of `[blk, blk + 512)` are `0x00` (POSIX tar end-of-archive sentinel block), else `0`.

- ABI: `rdi = blk` (readable, span `rsi`), `rsi = len` -> `rax = is_zero` (`0 | 1`).
- Edge cases: 511 zeros -> `0`; 512 zeros -> `1`; non-zero byte at index 0 or 511 -> `0`; 513 bytes -> `0`.

## arm64

Return `1` if `len == 512` and all 512 bytes of `[blk, blk + 512)` are `0x00` (POSIX tar end-of-archive sentinel block), else `0`.

- ABI: `x0 = blk` (readable, span `x1`), `x1 = len` -> `x0 = is_zero` (`0 | 1`).
- Edge cases: 511 zeros -> `0`; 512 zeros -> `1`; non-zero byte at index 0 or 511 -> `0`; 513 bytes -> `0`.
