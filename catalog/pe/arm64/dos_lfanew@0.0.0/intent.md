# pe-arm64/dos_lfanew@0.0.0

Read and validate `e_lfanew` (`u32le` at `buf[60..64]`, required in `64..0x7fffffff`) from a valid 64-byte MZ DOS header, or return `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `64..0x7fffffff`).
- Edge cases: `<64` bytes or non-MZ -> `-1`; `e_lfanew=64` or `128` -> `64`/`128`; `e_lfanew=63` (overlaps DOS header) -> `-1`; `0x80000000` (negative signed) -> `-1`.
