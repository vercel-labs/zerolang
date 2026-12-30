# ansi/is_csi_inter@0.0.0

Return `1` if byte `ch` (`0..255`) is an ECMA-48 §5.4 CSI intermediate byte (`0x20..0x2f`, `' '..'/'`), else `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
