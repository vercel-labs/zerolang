# ntp/frac_to_ns@0.0.0

## x86_64

Convert a 32-bit RFC 5905 NTP fractional second (`frac / 2^32` s) to nanoseconds: `((u64)frac * 1_000_000_000) >> 32` (`0..999_999_999`).

- ABI: `rdi = frac` (`u32`) -> `rax = ns` (`0..999999999`).

## arm64

- ABI: `x0 = frac` -> `x0 = ns`.

## wasm32

- ABI: `(frac: i32) -> ns: i32`.
