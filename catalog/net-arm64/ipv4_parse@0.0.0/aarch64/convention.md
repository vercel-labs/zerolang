AAPCS64 `zerolang-leaf-arm64-v1`: `x0` = `buf`, `x1` = `len` -> `x0` = `ipv4_be32`. Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`. Parity counterpart of `net/ipv4_parse@0.0.0`.
