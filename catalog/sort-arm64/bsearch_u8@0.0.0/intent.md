# sort-arm64/bsearch_u8

Overflow-safe `O(log N)` binary search over sorted unsigned bytes `[buf, buf + len)`, returning an index where `buf[index] == target`, or `-1` if absent.

- ABI: `x0 = buf`, `x1 = len (<= 65536)`, `x2 = target (u8)` -> `x0 = index (-1 | 0..len-1)`.
