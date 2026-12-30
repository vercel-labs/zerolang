# arena/pages_for_bytes@0.0.0

Computes `ceil(bytes / (1 << page_shift))` without overflow (e.g. `page_shift=12` for 4 KiB OS pages, `page_shift=16` for 64 KiB Wasm linear-memory pages). Returns `0xffffffffffffffff` (`UINT64_MAX`) if `page_shift == 0`, `page_shift > 30`, or `bytes + ((1 << page_shift) - 1)` overflows 64 bits.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
