# cli/parse_u64_hex@0.0.0

## x86_64

Parse a CLI hexadecimal u64 argument `[arg, arg + len)` accepting an optional `"0x"` / `"0X"` prefix and `1+` hex digits `[0-9A-Fa-f]` with exact overflow detection. Status: `0` OK, `1` empty/`0x`-only, `2` invalid digit, `3` overflow (`val = 0` on error).

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = val`, `rdx = status` (`0..3`).
- Edge cases: `""` -> `(0, 1)`; `"0x"` -> `(0, 1)`; `"0x401000"` -> `(0x401000, 0)`; `"deadBEEF"` -> `(0xdeadbeef, 0)`; `"0xFFFFFFFFFFFFFFFF"` -> `(UINT64_MAX, 0)`; `"0x10000000000000000"` -> `(0, 3)`.

## arm64

Parse a CLI hexadecimal u64 argument `[arg, arg + len)` accepting an optional `"0x"` / `"0X"` prefix and `1+` hex digits `[0-9A-Fa-f]` with exact overflow detection. Status: `0` OK, `1` empty/`0x`-only, `2` invalid digit, `3` overflow (`val = 0` on error).

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = val`, `x1 = status` (`0..3`).
- Edge cases: `""` -> `(0, 1)`; `"0x"` -> `(0, 1)`; `"0x401000"` -> `(0x401000, 0)`; `"deadBEEF"` -> `(0xdeadbeef, 0)`; `"0xFFFFFFFFFFFFFFFF"` -> `(UINT64_MAX, 0)`; `"0x10000000000000000"` -> `(0, 3)`.
