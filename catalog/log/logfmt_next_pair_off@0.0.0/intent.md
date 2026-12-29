# log/logfmt_next_pair_off@0.0.0

## x86_64

Advance one `logfmt` `key=val` pair in `[line, line + len)` (ignoring spaces/tabs inside double-quoted values and handling `\"`/`\\` escapes) plus any following SP/HTAB separators, returning the 0-based byte offset of the next pair or `len`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"level=info msg=ok"` -> `11`; `"msg=\"hi there\" k=1"` -> `15`; `"msg=\"a \\\"b\\\"\" k=1"` -> `14`; `"only=1"` -> `6`; `"a=1   \t b=2"` -> `8`.

## arm64

Advance one `logfmt` `key=val` pair in `[line, line + len)` (ignoring spaces/tabs inside double-quoted values and handling `\"`/`\\` escapes) plus any following SP/HTAB separators, returning the 0-based byte offset of the next pair or `len`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"level=info msg=ok"` -> `11`; `"msg=\"hi there\" k=1"` -> `15`; `"msg=\"a \\\"b\\\"\" k=1"` -> `14`; `"only=1"` -> `6`; `"a=1   \t b=2"` -> `8`.
