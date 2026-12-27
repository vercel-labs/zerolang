AAPCS64 `zerolang-leaf-arm64-v1`: `x0` = `buf`, `x1` = `len` -> `x0` = `hdr_len`. Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`. Parity counterpart of `compress/zlib_hdr_valid@0.0.0`.
