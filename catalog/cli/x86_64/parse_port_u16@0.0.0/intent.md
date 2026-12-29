# cli/parse_port_u16@0.0.0

Parse a TCP/UDP CLI port string `[arg, arg + len)` (`1..65535`, ASCII digits only, leading zeros allowed), returning the port number or `-1` if invalid or out of range.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = port` (`-1` or `1..65535`).
- Edge cases: `""` -> `-1`; `"0"` -> `-1`; `"1"` -> `1`; `"0080"` -> `80`; `"8080"` -> `8080`; `"65535"` -> `65535`; `"65536"` -> `-1`; `"+80"` -> `-1`; `"80a"` -> `-1`.
