# sqlite/page_size_valid@0.0.0

## x86_64

Return `1` if `ps` (`u32`) is a valid SQLite 3 database page size (a power of two in `512..65536`), else `0`.

- ABI: `rdi = ps` (`u32`) -> `rax = valid` (`0 | 1`).
- Edge cases: `512`, `4096`, `32768`, `65536` -> `1`; `0`, `256`, `1000`, `131072` -> `0`.

## arm64

Return `1` if `ps` (`u32`) is a valid SQLite 3 database page size (a power of two in `512..65536`), else `0`.

- ABI: `x0 = ps` (`u32`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `512`, `4096`, `32768`, `65536` -> `1`; `0`, `256`, `1000`, `131072` -> `0`.
