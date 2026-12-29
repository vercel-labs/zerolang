# hash-arm64/fletcher16@0.0.0

Computes the RFC 1146 Fletcher-16 checksum `(s2 << 8) | s1` (mod `255`, branch-subtract without division) over `buf[0..len)` (`len <= 4096`), returning `0..65535`.

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
