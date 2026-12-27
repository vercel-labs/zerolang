# hash-arm64/djb2_64@0.0.0

Computes the 64-bit DJB2 hash (`h = 5381; h = h * 33 + byte` mod `2^64`) over byte span `buf[0..len)`.

- Pure, 0 stack bytes, 0 callee-saved registers modified.
