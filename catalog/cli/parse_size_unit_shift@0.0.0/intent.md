# cli/parse_size_unit_shift@0.0.0

## x86_64

Parse a CLI binary size-unit suffix `[arg, arg + len)` case-insensitively into its left-shift count: `""`/`"b"` -> `0`, `k`/`kb`/`kib` -> `10`, `m`/`mb`/`mib` -> `20`, `g`/`gb`/`gib` -> `30`, `t`/`tb`/`tib` -> `40`, or `-1` if invalid.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = shift` (`-1`, `0`, `10`, `20`, `30`, or `40`).
- Edge cases: `""` -> `0`; `"B"` -> `0`; `"k"`/`"KB"`/`"KiB"` -> `10`; `"MiB"` -> `20`; `"GB"` -> `30`; `"t"`/`"TiB"` -> `40`; `"bb"`, `"bib"`, `"ki"`, `"kibb"` -> `-1`.

## arm64

Parse a CLI binary size-unit suffix `[arg, arg + len)` case-insensitively into its left-shift count: `""`/`"b"` -> `0`, `k`/`kb`/`kib` -> `10`, `m`/`mb`/`mib` -> `20`, `g`/`gb`/`gib` -> `30`, `t`/`tb`/`tib` -> `40`, or `-1` if invalid.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = shift` (`-1`, `0`, `10`, `20`, `30`, or `40`).
- Edge cases: `""` -> `0`; `"B"` -> `0`; `"k"`/`"KB"`/`"KiB"` -> `10`; `"MiB"` -> `20`; `"GB"` -> `30`; `"t"`/`"TiB"` -> `40`; `"bb"`, `"bib"`, `"ki"`, `"kibb"` -> `-1`.
