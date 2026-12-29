# tcp/flags_of@0.0.0

## x86_64

Extract the 6 standard RFC 9293 §3.1 TCP control flags (`buf[13] & 0x3f`: FIN, SYN, RST, PSH, ACK, URG) when `len >= 20`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = flags` (`-1 | 0..63`).
- Edge cases: `len=19`->`-1`; SYN (`0x02`)->`2`; SYN+ACK+ECE+CWR (`0xd2`)->`0x12` (`18`); all 6 set (`0xff`)->`63`.

## arm64

Extract the 6 standard RFC 9293 §3.1 TCP control flags (`buf[13] & 0x3f`: FIN, SYN, RST, PSH, ACK, URG) when `len >= 20`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = flags` (`-1 | 0..63`).
- Edge cases: `len=19`->`-1`; SYN (`0x02`)->`2`; SYN+ACK+ECE+CWR (`0xd2`)->`0x12` (`18`); all 6 set (`0xff`)->`63`.
