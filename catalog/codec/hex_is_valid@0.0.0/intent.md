# codec/hex_is_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` has even length and consists solely of ASCII hexadecimal digits (`0-9`, `A-F`, `a-f`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.

## arm64

Return `1` if `[buf, buf + len)` has even length and consists solely of ASCII hexadecimal digits (`0-9`, `A-F`, `a-f`), else `0`.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `valid`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 76 bytes.
- Parity counterpart of `codec/hex_is_valid@0.0.0`.
