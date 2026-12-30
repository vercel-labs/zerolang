# time/tzif_lookup_utc_offset@0.0.0

## x86_64

Look up the active local time type (`utoff`, `isdst`, `abbr_idx`) for a signed 64-bit Unix timestamp `unix_sec` in an RFC 8536 TZif v2/v3 data block `[buf, buf + len)` starting at the v2/v3 `"TZif"` header (as located by `time/tzif_v2_offset`). Validates the v2/v3 header, count invariants, and section bounds, performs an O(log N) binary search over up to 65,535 sorted 64-bit big-endian transition times (applying `ttinfo[0]` when `timecnt == 0` or `unix_sec < transition[0]` per RFC 8536 §3.2), validates `ttype < typecnt`, `isdst <= 1`, and `abbr_idx < charcnt`, writes 12 little-endian bytes `[i32 utoff, u32 isdst, u32 abbr_idx]` to `out_info`, and returns `0` (or `-1` on invalid/corrupt/truncated input, leaving `out_info` untouched).

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len`, `rdx = unix_sec` (`i64`), `rcx = out_info` (write, 12 bytes, align 4) -> `rax = status` (`0 | -1`).

## arm64

Look up `[i32 utoff, u32 isdst, u32 abbr_idx]` for `unix_sec` in an RFC 8536 TZif v2/v3 block.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len`, `x2 = unix_sec`, `x3 = out_info` (write, 12 bytes, align 4) -> `x0 = status` (`0 | -1`).

## wasm32

Look up `[i32 utoff, u32 isdst, u32 abbr_idx]` for `unix_sec` in an RFC 8536 TZif v2/v3 block.

- ABI: `(buf: i32, len: i32, unix_sec: i64, out_info: i32) -> status: i32` (`0 | -1`).
