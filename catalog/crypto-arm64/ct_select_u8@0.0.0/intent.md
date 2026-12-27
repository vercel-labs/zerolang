# crypto-arm64/ct_select_u8@0.0.0

Constant-time branchless byte select: returns `(a & 0xff)` when `cond != 0`, else `(b & 0xff)` (`0..255`).

- Pure, straight-line, branchless constant-time leaf, 0 stack bytes, 0 callee-saved registers modified.
