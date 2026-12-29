# jpeg-arm64/seg_total_len@0.0.0

Validate a 4-byte JPEG variable-length marker segment prefix `[buf, buf + len)` (`buf[0]==0xff`, `buf[1]` in `0x02..0xfe` excluding standalone `0xd0..0xd9`, BE `seglen >= 2`) and return total segment bytes `seglen + 2` (`4..65537`), or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `4..65537`).
- Edge cases: `<4` bytes -> `-1`; APP0 `ff e0 00 10` -> `18`; min `seglen=2` -> `4`; max `0xffff` -> `65537`; `seglen=1` -> `-1`; standalone SOI `ff d8 ...` or fill `ff ff ...` -> `-1`.
