# sh/single_quote_end@0.0.0

## x86_64

Starting at `buf[0] == '\''`, scan a POSIX §2.2.2 single-quoted string (where backslashes have no special meaning) and return the byte offset of the first closing `'\''`, or `-1` if invalid/unclosed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or `1..len-1`).
- Edge cases: `"''"` -> `1`; `"'hello' rest"` -> `6`; `"'\\'"` (literal backslash does NOT escape quote!) -> `2`; `"'unclosed"` -> `-1`; `"abc"` -> `-1`.

## arm64

Starting at `buf[0] == '\''`, scan a POSIX §2.2.2 single-quoted string (where backslashes have no special meaning) and return the byte offset of the first closing `'\''`, or `-1` if invalid/unclosed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or `1..len-1`).
- Edge cases: `"''"` -> `1`; `"'hello' rest"` -> `6`; `"'\\'"` (literal backslash does NOT escape quote!) -> `2`; `"'unclosed"` -> `-1`; `"abc"` -> `-1`.
