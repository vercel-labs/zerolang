# chan/is_closed_empty@0.0.0

## x86_64

Return `1` if a bounded channel is closed (`closed != 0`) AND drained (`head == tail`), else `0`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = closed` (`u32`) -> `rax = eof` (`0 | 1`).
- Edge cases: open & empty -> `0`; closed with buffered items (`head != tail`) -> `0`; closed & empty -> `1`.

## arm64

Return `1` if a bounded channel is closed (`closed != 0`) AND drained (`head == tail`), else `0`.

- ABI: `x0 = head`, `x1 = tail`, `x2 = closed` (`u32`) -> `x0 = eof` (`0 | 1`).
- Edge cases: open & empty -> `0`; closed with buffered items (`head != tail`) -> `0`; closed & empty -> `1`.

## wasm32

Return `1` if `closed != 0 && head == tail`, else `0`.

- ABI: `(head: i32, tail: i32, closed: i32) -> eof: i32`.
