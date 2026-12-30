# diff/is_file_mode_line@0.0.0

Classify a Git extended diff file-mode metadata header line `[line, line + len)`:

- `1`: `"old mode "` (9 bytes) or `"new mode "` (9 bytes)
- `2`: `"new file mode "` (14 bytes)
- `3`: `"deleted file mode "` (18 bytes)
- `0`: any other line

Straight-line, zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
