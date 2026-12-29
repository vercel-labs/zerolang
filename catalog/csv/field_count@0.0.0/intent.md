# csv/field_count@0.0.0

## x86_64

Count RFC 4180 CSV fields in a single record `[row, row + len)`: return `0` for an empty record, `1 +` the number of unquoted commas (respecting quoted fields and `""` escapes), or `-1` if the record ends with an unclosed double-quote.

- ABI: `rdi = row` (readable, span `rsi`), `rsi = len` -> `rax = fields` (`-1`, `0`, or field count).
- Edge cases: `""` -> `0`; `"a"` -> `1`; `"a,b,c"` -> `3`; `"\"a,b\"\"c,d\",e"` -> `2`; `"a,"` -> `2`; `"\"unclosed"` -> `-1`.

## arm64

Count RFC 4180 CSV fields in a single record `[row, row + len)`: return `0` for an empty record, `1 +` the number of unquoted commas (respecting quoted fields and `""` escapes), or `-1` if the record ends with an unclosed double-quote.

- ABI: `x0 = row` (readable, span `x1`), `x1 = len` -> `x0 = fields` (`-1`, `0`, or field count).
- Edge cases: `""` -> `0`; `"a"` -> `1`; `"a,b,c"` -> `3`; `"\"a,b\"\"c,d\",e"` -> `2`; `"a,"` -> `2`; `"\"unclosed"` -> `-1`.
