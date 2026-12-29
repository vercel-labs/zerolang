# font-arm64/ttc_has_magic@0.0.0

Detect OpenType Font Collection (TTC) header magic.

Checks whether `buf[0..len)` is at least 12 bytes and begins with ASCII `ttcf` (`74 74 63 66`).
