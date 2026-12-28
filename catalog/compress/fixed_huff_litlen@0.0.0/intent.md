# fixed_huff_litlen@0.0.0

Decode one RFC 1951 §3.2.6 fixed Huffman literal/length symbol (`0..285`) from a 9-bit LSB-first lookahead window `bits9` (`0..511`). Returns packed `(symbol << 8) | code_len` (`code_len` in `{7, 8, 9}`), or `-1` for invalid codes `286..287` or `bits9 > 511`.
