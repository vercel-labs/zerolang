# cli/csv_list_next_off@0.0.0

## x86_64

Advance one item in a comma-delimited CLI list argument `[arg, arg + len)`: return the byte offset immediately after the first `','` (`0x2C`), or `len` if no comma appears.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `","` -> `1`; `"a,b"` -> `2`; `"foo,bar,baz"` -> `4`; `"single"` -> `6`.

## arm64

Advance one item in a comma-delimited CLI list argument `[arg, arg + len)`: return the byte offset immediately after the first `','` (`0x2C`), or `len` if no comma appears.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `","` -> `1`; `"a,b"` -> `2`; `"foo,bar,baz"` -> `4`; `"single"` -> `6`.
