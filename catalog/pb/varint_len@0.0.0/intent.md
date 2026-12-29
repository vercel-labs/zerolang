# pb/varint_len@0.0.0

## x86_64

Return the byte length (`1..10`) of a complete 64-bit Protocol Buffers base-128 varint at `[buf, buf + len)` (requiring the 10th byte `<= 1` to reject 64-bit overflow), or `0` if empty, truncated, or overlong.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = vlen` (`0..10`).
- Edge cases: `00` -> `1`; `7f` -> `1`; `96 01` (150) -> `2`; max u64 (`ff*9 01`) -> `10`; overflow 10th byte (`ff*9 02`) -> `0`; 11 bytes (`80*10 00`) -> `0`; truncated (`80 80`) -> `0`.

## arm64

Return the byte length (`1..10`) of a complete 64-bit Protocol Buffers base-128 varint at `[buf, buf + len)` (requiring the 10th byte `<= 1` to reject 64-bit overflow), or `0` if empty, truncated, or overlong.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = vlen` (`0..10`).
- Edge cases: `00` -> `1`; `7f` -> `1`; `96 01` (150) -> `2`; max u64 (`ff*9 01`) -> `10`; overflow 10th byte (`ff*9 02`) -> `0`; 11 bytes (`80*10 00`) -> `0`; truncated (`80 80`) -> `0`.
