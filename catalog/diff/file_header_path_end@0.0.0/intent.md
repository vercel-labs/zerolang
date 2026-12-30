# diff/file_header_path_end@0.0.0

Given a unified diff file header line `[line, line + len)` beginning with `"--- "` or `"+++ "` (`len >= 5`), return the 0-based byte offset of the end of the file path (stopping before `'\t'`, `'\r'`, `'\n'`, or `len`), or `-1` if not a file header or if the path is empty (`end == 4`).

- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
