# nanoid-arm64/alphabet_mask@0.0.0

Computes NanoID's rejection-sampling bitmask `(1 << ceil(log2(alpha_len))) - 1` (`1..255`) for a custom alphabet size `alpha_len` in `[2, 256]`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
