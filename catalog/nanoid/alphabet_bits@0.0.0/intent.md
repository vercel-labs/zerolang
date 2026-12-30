# nanoid/alphabet_bits@0.0.0

Computes the minimum bit width `ceil(log2(alpha_len))` (`1..8`) needed to index a custom NanoID alphabet of size `alpha_len` in `[2, 256]`, satisfying `(1 << bits) - 1 == alphabet_mask(alpha_len)`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
