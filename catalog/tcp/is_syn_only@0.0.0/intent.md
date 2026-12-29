# tcp/is_syn_only@0.0.0

## x86_64

Return `1` if `(flags & 0x3f) == 0x02` (TCP SYN set, FIN/RST/PSH/ACK/URG clear), else `0`.

- ABI: `rdi = flags` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0x02` (SYN), `0xc2` (SYN+ECE+CWR) -> `1`; `0x12` (SYN+ACK), `0x03` (SYN+FIN), `0x10` (ACK) -> `0`.

## arm64

Return `1` if `(flags & 0x3f) == 0x02` (TCP SYN set, FIN/RST/PSH/ACK/URG clear), else `0`.

- ABI: `x0 = flags` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0x02` (SYN), `0xc2` (SYN+ECE+CWR) -> `1`; `0x12` (SYN+ACK), `0x03` (SYN+FIN), `0x10` (ACK) -> `0`.
