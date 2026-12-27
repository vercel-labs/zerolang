# crypto-arm64/rotl32@0.0.0

Branchless constant-time 32-bit left rotation: returns `((u32(x) << (k & 31)) | (u32(x) >>> ((32 - k) & 31)))` zero-extended to 64 bits.

- Pure, straight-line, branchless constant-time leaf, 0 stack bytes, 0 callee-saved registers modified.
