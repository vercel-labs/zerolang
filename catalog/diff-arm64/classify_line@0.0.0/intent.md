# diff-arm64/classify_line@0.0.0

Classify a unified diff line `[line, line + len)`: `0`=other/metadata, `1`=context (`' '`), `2`=addition (`'+'`, excluding `"+++ "`), `3`=deletion (`'-'`, excluding `"--- "`), `4`=hunk header (`"@@ "`), `5`=file header (`"--- "` or `"+++ "`), `6`=no-newline marker (`"\\ "`).

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..6`).
- Edge cases: `""` -> `0`; `" ctx"` -> `1`; `"+add"` -> `2`; `"+++foo"` -> `2`; `"+++ b/f"` -> `5`; `"-del"` -> `3`; `"--- a/f"` -> `5`; `"@@ -1 +1 @@"` -> `4`; `"\\ No newline"` -> `6`; `"index abc"` -> `0`.
