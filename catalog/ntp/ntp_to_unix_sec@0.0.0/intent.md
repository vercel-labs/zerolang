# ntp/ntp_to_unix_sec@0.0.0

## x86_64

Convert RFC 5905 NTP seconds (`1900-01-01`) to Unix epoch seconds (`1970-01-01`), saturating at `0` for pre-1970 timestamps.

- ABI: `rdi = ntp_sec` (`u64`) -> `rax = unix_sec` (`u64`).

## arm64

- ABI: `x0 = ntp_sec` -> `x0 = unix_sec`.

## wasm32

- ABI: `(ntp_sec: i64) -> unix_sec: i64`.
