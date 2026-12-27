# nanoid-arm64/url_char_from_idx@0.0.0

Maps a 6-bit index `idx` (`0..63`) to the URL-safe NanoID alphabet (`0..25 -> 'A'..'Z'`, `26..51 -> 'a'..'z'`, `52..61 -> '0'..'9'`, `62 -> '-'`, `63 -> '_'`), returning the ASCII byte (`45..122`).

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
