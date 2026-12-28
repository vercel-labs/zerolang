# mpack-arm64/fixstr_len@0.0.0

Return the inline payload byte length (`0..31`) if MessagePack format byte `b` (`0..255`) is a `fixstr` (`0xa0..0xbf`), else `-1`.

- ABI: `x0 = b` (`0..255`) -> `x0 = slen` (`-1` or `0..31`).
- Edge cases: `0xa0` -> `0`; `0xa5` -> `5`; `0xbf` -> `31`; `0x9f`, `0xc0` -> `-1`.
