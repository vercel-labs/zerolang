# hash/fnv1a_64@0.0.0

Computes the 64-bit FNV-1a hash (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`: XOR byte then multiply mod `2^64`) over byte span `buf[0..len)`.

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
