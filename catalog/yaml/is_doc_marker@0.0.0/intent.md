# yaml/is_doc_marker@0.0.0

## x86_64

Classify a YAML 1.2 §9.1.2 document boundary marker at the start of `[line, line + len)`: return `1` for `"---"` (document start) or `2` for `"..."` (document end) when followed by EOF, SP, HTAB, CR, or LF; else `0`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = marker` (`0 | 1 | 2`).
- Edge cases: `"---"`, `"--- # comment"`, `"---\n"` -> `1`; `"..."`, `"...\r\n"` -> `2`; `"----"`, `"---foo"`, `"...bar"`, `"--"` -> `0`.

## arm64

Classify a YAML 1.2 §9.1.2 document boundary marker at the start of `[line, line + len)`: return `1` for `"---"` (document start) or `2` for `"..."` (document end) when followed by EOF, SP, HTAB, CR, or LF; else `0`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = marker` (`0 | 1 | 2`).
- Edge cases: `"---"`, `"--- # comment"`, `"---\n"` -> `1`; `"..."`, `"...\r\n"` -> `2`; `"----"`, `"---foo"`, `"...bar"`, `"--"` -> `0`.
