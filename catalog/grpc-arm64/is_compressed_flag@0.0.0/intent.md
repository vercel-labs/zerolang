# grpc-arm64/is_compressed_flag@0.0.0

Validate the 1-byte gRPC Length-Prefixed-Message compression flag `b0` (`0..255`): returns `0` (uncompressed), `1` (compressed), or `-1` for reserved invalid values `2..255`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = flag` (`-1 | 0 | 1`).
- Edge cases: `0`->`0`; `1`->`1`; `2`, `0x80`, `0xff` -> `-1`.
