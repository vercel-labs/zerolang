# utf8/lossy_copy@0.0.0

Copy `[src, src + src_len)` into disjoint `[dst, dst + dst_cap)`, preserving every valid RFC 3629 UTF-8 sequence verbatim and replacing each maximal subpart of an ill-formed subsequence (Unicode Standard §3.9 / WHATWG Encoding) with U+FFFD (`EF BF BD`).

- Returns the total number of bytes written (`0..dst_cap`) on success, or `-1` if `dst_cap` is insufficient.
- Pure memory write to `[dst, dst + dst_cap)` only, single bounded loop (`<= src_len` iterations), zero backtracking, zero stack bytes.
