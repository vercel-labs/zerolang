# diff/hunk_new_start@0.0.0

## x86_64

Parse the new-file starting line number (`0..999999999`) after `" +"` in a unified diff hunk header `[line, line + len)` beginning with `"@@ -"`, followed by `','` or `' '`, or return `-1` if malformed or >9 digits.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = start_line` (`-1` or `0..999999999`).
- Edge cases: `"@@ -42,7 +45,9 @@"` -> `45`; `"@@ -1,3 +0,0 @@"` -> `0`; `"@@ -1 +12 @@"` -> `12`; `"@@ -1 +999999999,1 @@"` -> `999999999`; `"@@ -1 +1000000000 @@"` -> `-1`; `"@@ -1 -2 @@"` -> `-1`.

## arm64

Parse the new-file starting line number (`0..999999999`) after `" +"` in a unified diff hunk header `[line, line + len)` beginning with `"@@ -"`, followed by `','` or `' '`, or return `-1` if malformed or >9 digits.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = start_line` (`-1` or `0..999999999`).
- Edge cases: `"@@ -42,7 +45,9 @@"` -> `45`; `"@@ -1,3 +0,0 @@"` -> `0`; `"@@ -1 +12 @@"` -> `12`; `"@@ -1 +999999999,1 @@"` -> `999999999`; `"@@ -1 +1000000000 @@"` -> `-1`; `"@@ -1 -2 @@"` -> `-1`.
