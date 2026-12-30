# nanoid/entropy_bits_url@0.0.0

Computes the exact Shannon entropy in bits (`id_len * 6`) for a URL-safe (64-character) NanoID of length `id_len` (`0..1024`), returning `0..6144` (e.g. default 21 characters = 126 bits).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
