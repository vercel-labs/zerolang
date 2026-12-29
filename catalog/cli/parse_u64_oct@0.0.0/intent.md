# cli/parse_u64_oct@0.0.0

## x86_64

Parse a CLI octal u64 argument `[arg, arg + len)` (e.g. POSIX file modes) accepting an optional `"0o"` / `"0O"` prefix and `1+` octal digits `'0'..'7'` with exact overflow detection. Status: `0` OK, `1` empty/`0o`-only, `2` invalid digit, `3` overflow.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = val`, `rdx = status` (`0..3`).
- Edge cases: `""` -> `(0, 1)`; `"0o"` -> `(0, 1)`; `"0755"` -> `(493, 0)`; `"0o644"` -> `(420, 0)`; `"1777777777777777777777"` -> `(UINT64_MAX, 0)`; `"2000000000000000000000"` -> `(0, 3)`; `"08"` -> `(0, 2)`.

## arm64

Parse a CLI octal u64 argument `[arg, arg + len)` (e.g. POSIX file modes) accepting an optional `"0o"` / `"0O"` prefix and `1+` octal digits `'0'..'7'` with exact overflow detection. Status: `0` OK, `1` empty/`0o`-only, `2` invalid digit, `3` overflow.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = val`, `x1 = status` (`0..3`).
- Edge cases: `""` -> `(0, 1)`; `"0o"` -> `(0, 1)`; `"0755"` -> `(493, 0)`; `"0o644"` -> `(420, 0)`; `"1777777777777777777777"` -> `(UINT64_MAX, 0)`; `"2000000000000000000000"` -> `(0, 3)`; `"08"` -> `(0, 2)`.
