# diff/hunk_old_start@0.0.0

## x86_64

Parse the old-file starting line number (`0..999999999`) from a unified diff hunk header `[line, line + len)` beginning with `"@@ -<num>"` followed by `','` or `' '`, or return `-1` if malformed or >9 digits.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = start_line` (`-1` or `0..999999999`).
- Edge cases: `"@@ -42,7 +45,9 @@"` -> `42`; `"@@ -0,0 +1,3 @@"` -> `0`; `"@@ -1 +1 @@"` -> `1`; `"@@ -999999999,1 +1 @@"` -> `999999999`; `"@@ -1000000000,1 +1 @@"` -> `-1`; `"@@ -a +1 @@"` -> `-1`.

## arm64

Parse the old-file starting line number (`0..999999999`) from a unified diff hunk header `[line, line + len)` beginning with `"@@ -<num>"` followed by `','` or `' '`, or return `-1` if malformed or >9 digits.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = start_line` (`-1` or `0..999999999`).
- Edge cases: `"@@ -42,7 +45,9 @@"` -> `42`; `"@@ -0,0 +1,3 @@"` -> `0`; `"@@ -1 +1 @@"` -> `1`; `"@@ -999999999,1 +1 @@"` -> `999999999`; `"@@ -1000000000,1 +1 @@"` -> `-1`; `"@@ -a +1 @@"` -> `-1`.
