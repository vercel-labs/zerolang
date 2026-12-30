# timer/ms_to_ns_sat@0.0.0

## x86_64

Convert unsigned 64-bit milliseconds `ms` to nanoseconds with saturation at `u64::MAX` (`ms > 18446744073709`).

- ABI: `rdi = ms` (`u64`) -> `rax = ns` (`u64`).

## arm64

- ABI: `x0 = ms` -> `x0 = ns`.

## wasm32

- ABI: `(ms: i64) -> ns: i64`.
