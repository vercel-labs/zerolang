# cli/parse_u64_dec@0.0.0

## x86_64

Strictly parse an ASCII unsigned decimal integer `[arg, arg + len)` into a 64-bit unsigned integer with exact overflow detection against `UINT64_MAX` (`18446744073709551615`). Status: `0` = OK, `1` = empty input, `2` = invalid non-digit byte, `3` = u64 overflow (`val = 0` on any error).

- ABI: `rdi = arg` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax` = parsed `u64` (`0` on error), `rdx` = status (`0` OK, `1` empty, `2` invalid digit, `3` overflow).
- Edge cases: `""` -> `(0, 1)`; `"0"` -> `(0, 0)`; `"00042"` -> `(42, 0)`; `"18446744073709551615"` -> `(0xffffffffffffffff, 0)`; `"18446744073709551616"` -> `(0, 3)`; `"+1"`/`"-1"`/`"12a"` -> `(0, 2)`.

## arm64

Strictly parse an ASCII unsigned decimal integer `[arg, arg + len)` into a 64-bit unsigned integer with exact overflow detection against `UINT64_MAX` (`18446744073709551615`). Status: `0` = OK, `1` = empty input, `2` = invalid non-digit byte, `3` = u64 overflow (`val = 0` on any error).

- ABI: `x0 = arg` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0` = parsed `u64` (`0` on error), `x1` = status (`0` OK, `1` empty, `2` invalid digit, `3` overflow).
- Edge cases: `""` -> `(0, 1)`; `"0"` -> `(0, 0)`; `"00042"` -> `(42, 0)`; `"18446744073709551615"` -> `(0xffffffffffffffff, 0)`; `"18446744073709551616"` -> `(0, 3)`; `"+1"`/`"-1"`/`"12a"` -> `(0, 2)`.
