# chan-arm64/is_closed_empty@0.0.0

Return `1` if a bounded channel is closed (`closed != 0`) AND drained (`head == tail`), else `0`.

- ABI: `x0 = head`, `x1 = tail`, `x2 = closed` (`u32`) -> `x0 = eof` (`0 | 1`).
- Edge cases: open & empty -> `0`; closed with buffered items (`head != tail`) -> `0`; closed & empty -> `1`.
