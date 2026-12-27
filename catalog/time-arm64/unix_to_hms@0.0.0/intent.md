# time-arm64/unix_to_hms@0.0.0

Splits seconds since midnight (`0..86399`) into packed `(hour << 16) | (minute << 8) | second`.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
