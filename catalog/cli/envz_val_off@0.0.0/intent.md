# cli/envz_val_off@0.0.0

## x86_64

Return the 0-based byte offset where the value begins immediately after the first `'='` (`0x3D`) in an environment entry `[entry, entry + len)` (requiring a non-empty NUL-free prefix before `'='`), or `-1` if absent or malformed.

- ABI: `rdi = entry` (readable, span `rsi`), `rsi = len` -> `rax = val_off` (`-1` or `2..len`).
- Edge cases: `""` -> `-1`; `"=1"` -> `-1`; `"NOEQ"` -> `-1`; `"A="` -> `2`; `"PATH=/bin"` -> `5`; `"A\0=1"` -> `-1`.

## arm64

Return the 0-based byte offset where the value begins immediately after the first `'='` (`0x3D`) in an environment entry `[entry, entry + len)` (requiring a non-empty NUL-free prefix before `'='`), or `-1` if absent or malformed.

- ABI: `x0 = entry` (readable, span `x1`), `x1 = len` -> `x0 = val_off` (`-1` or `2..len`).
- Edge cases: `""` -> `-1`; `"=1"` -> `-1`; `"NOEQ"` -> `-1`; `"A="` -> `2`; `"PATH=/bin"` -> `5`; `"A\0=1"` -> `-1`.
