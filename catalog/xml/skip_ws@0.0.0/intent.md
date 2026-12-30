# xml/skip_ws@0.0.0

Skip leading XML 1.0 §2.3 whitespace bytes (`0x20`, `0x09`, `0x0a`, `0x0d`) in `[buf, buf + len)` and return the offset (`0..len`) of the first non-whitespace byte (or `len`).
