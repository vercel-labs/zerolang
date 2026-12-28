# tar/is_ustar_magic@0.0.0

Return `1` if `len >= 512` and `hdr[257..263]` matches POSIX ustar (`"ustar\0"`) or GNU tar (`"ustar "`), else `0`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<512` bytes -> `0`; POSIX `"ustar\0"` -> `1`; GNU `"ustar "` -> `1`; `"ustarX"` -> `0`; all-zero block -> `0`.
