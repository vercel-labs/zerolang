# cli-arm64/csv_list_count@0.0.0

Count items in a comma-delimited CLI list argument `[arg, arg + len)` (`0` if empty, otherwise `1 + number of ',' bytes`).

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = count`.
- Edge cases: `""` -> `0`; `"a"` -> `1`; `"a,b,c"` -> `3`; `","` -> `2`; `"a,,b"` -> `3`; `"a,"` -> `2`.
