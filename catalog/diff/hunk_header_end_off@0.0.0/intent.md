# diff/hunk_header_end_off@0.0.0

## x86_64

Given a unified diff hunk header `[line, line + len)` starting with `"@@ "`, return the byte offset of the closing `" @@"` delimiter (starting at offset `>= 3`), or `-1` if missing or malformed.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`-1` or `3..len-3`).
- Edge cases: `"@@ -1,3 +1,4 @@ fn main()"` -> `12`; `"@@ -1 +1 @@"` -> `8`; `"@@ -1 +1  @@"` -> `9`; `"@@ -1 +1"` -> `-1`; `"-1 +1 @@"` -> `-1`; `""` -> `-1`.

## arm64

Given a unified diff hunk header `[line, line + len)` starting with `"@@ "`, return the byte offset of the closing `" @@"` delimiter (starting at offset `>= 3`), or `-1` if missing or malformed.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `3..len-3`).
- Edge cases: `"@@ -1,3 +1,4 @@ fn main()"` -> `12`; `"@@ -1 +1 @@"` -> `8`; `"@@ -1 +1  @@"` -> `9`; `"@@ -1 +1"` -> `-1`; `"-1 +1 @@"` -> `-1`; `""` -> `-1`.
