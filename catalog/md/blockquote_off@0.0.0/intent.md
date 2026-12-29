# md/blockquote_off@0.0.0

## x86_64

Return the byte offset of blockquote content after a CommonMark §5.1 marker (`0..3` leading spaces, `'>'`, and at most one optional ASCII space), or `-1` if `[line, line + len)` is not a blockquote line.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = content_off` (`-1` or `1..5`).
- Edge cases: `"> hi"` -> `2`; `">  two spaces"` -> `2`; `">hi"` -> `1`; `"   > x"` -> `5`; `">"` -> `1`; `"    > code"` (4 spaces) -> `-1`.

## arm64

Return the byte offset of blockquote content after a CommonMark §5.1 marker (`0..3` leading spaces, `'>'`, and at most one optional ASCII space), or `-1` if `[line, line + len)` is not a blockquote line.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = content_off` (`-1` or `1..5`).
- Edge cases: `"> hi"` -> `2`; `">  two spaces"` -> `2`; `">hi"` -> `1`; `"   > x"` -> `5`; `">"` -> `1`; `"    > code"` (4 spaces) -> `-1`.
