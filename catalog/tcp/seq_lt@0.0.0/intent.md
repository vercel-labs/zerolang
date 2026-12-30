# tcp/seq_lt@0.0.0

## x86_64

RFC 793 / RFC 1982 modular 32-bit TCP sequence-number less-than comparison: return `1` iff `(int32_t)(a - b) < 0` (i.e., `((a - b) >> 31) & 1 == 1`), else `0`.

- ABI: `rdi = a` (`0..4294967295`), `rsi = b` (`0..4294967295`) -> `rax = lt` (`0 | 1`).

## arm64

RFC 793 / RFC 1982 modular 32-bit TCP sequence-number less-than comparison: return `1` iff `(int32_t)(a - b) < 0`, else `0`.

- ABI: `x0 = a` (`0..4294967295`), `x1 = b` (`0..4294967295`) -> `x0 = lt` (`0 | 1`).

## wasm32

RFC 793 / RFC 1982 modular 32-bit TCP sequence-number less-than comparison: return `1` iff `((a - b) >>> 31) == 1`, else `0`.
