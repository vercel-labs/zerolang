AAPCS64 `zerolang-leaf-arm64-v1`: `x0` = `buf`, `x1` = `len` -> `x0` = `chunk_size`. Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`. Parity counterpart of `http/chunk_size_parse@0.0.0`.
