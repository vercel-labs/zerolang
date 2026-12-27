# codec-arm64/hex_encode@0.0.0

Encodes `src[0..len)` (`len <= 2048`) as lowercase ASCII hexadecimal into disjoint writable `dst[0..len*2)`, returning `len * 2` (`0..4096`).

- 0 stack bytes, 0 callee-saved registers modified, table-free.
