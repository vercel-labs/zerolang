# timer/us_to_ns_sat@0.0.0

## x86_64

Convert unsigned 64-bit microseconds `us` to nanoseconds with saturation at `u64::MAX` (`us > 18446744073709551`).

- ABI: `rdi = us` (`u64`) -> `rax = ns` (`u64`).

## arm64

- ABI: `x0 = us` -> `x0 = ns`.

## wasm32

- ABI: `(us: i64) -> ns: i64`.
