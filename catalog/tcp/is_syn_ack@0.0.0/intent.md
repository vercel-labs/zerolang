# tcp/is_syn_ack@0.0.0

Return `1` if `(flags & 0x3f) == 0x12` (TCP SYN+ACK set, FIN/RST/PSH/URG clear), else `0`.

- ABI: `rdi = flags` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0x12` (SYN+ACK), `0x52` (SYN+ACK+ECE) -> `1`; `0x02` (SYN), `0x10` (ACK), `0x16` (SYN+ACK+RST) -> `0`.
