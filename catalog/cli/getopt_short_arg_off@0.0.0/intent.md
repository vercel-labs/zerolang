# cli/getopt_short_arg_off@0.0.0

## x86_64

Locate target `flag` byte inside a single-hyphen argument bundle `[arg, arg + len)` (`len >= 2`, `arg[0] == '-'`, `arg[1] != '-'`): return the byte offset of the attached inline payload if trailing bytes follow, `0` if `flag` is the last byte (next argv holds payload), or `-1` if absent.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len`, `rdx = flag` (`0..255`) -> `rax = arg_off` (`-1`, `0`, or `2..len-1`).
- Edge cases: `"-ofile"` `'o'` -> `2`; `"-vofoo"` `'o'` -> `3`; `"-o"` `'o'` -> `0`; `"-vo"` `'o'` -> `0`; `"-v"` `'o'` -> `-1`; `"--o"` `'o'` -> `-1`; `"-"` `'o'` -> `-1`; `""` `'o'` -> `-1`.

## arm64

Locate target `flag` byte inside a single-hyphen argument bundle `[arg, arg + len)` (`len >= 2`, `arg[0] == '-'`, `arg[1] != '-'`): return the byte offset of the attached inline payload if trailing bytes follow, `0` if `flag` is the last byte (next argv holds payload), or `-1` if absent.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len`, `x2 = flag` (`0..255`) -> `x0 = arg_off` (`-1`, `0`, or `2..len-1`).
- Edge cases: `"-ofile"` `'o'` -> `2`; `"-vofoo"` `'o'` -> `3`; `"-o"` `'o'` -> `0`; `"-vo"` `'o'` -> `0`; `"-v"` `'o'` -> `-1`; `"--o"` `'o'` -> `-1`; `"-"` `'o'` -> `-1`; `""` `'o'` -> `-1`.
