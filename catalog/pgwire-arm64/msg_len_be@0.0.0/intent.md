# pgwire-arm64/msg_len_be@0.0.0

Decode PostgreSQL v3 typed message big-endian u32 length.

Decodes the big-endian u32 message length at `buf[1..5]` when `len >= 5` and `msg_len >= 4`, returning `0` on short buffers or invalid lengths `< 4`.
