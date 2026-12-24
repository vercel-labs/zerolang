# sort/bsearch_u8

Overflow-safe `O(log N)` binary search over sorted unsigned bytes `[buf, buf + len)`, returning an index where `buf[index] == target`, or `-1` if absent.

- ABI: `rdi = buf`, `rsi = len (<= 65536)`, `rdx = target (u8)` -> `rax = index (-1 | 0..len-1)`.
