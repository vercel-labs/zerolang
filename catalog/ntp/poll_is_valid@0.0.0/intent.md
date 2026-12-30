# ntp/poll_is_valid@0.0.0

## x86_64

Return `1` if `poll` is within RFC 5905 §7.3 standard NTP poll exponent bounds (`4..17`), else `0`.

- ABI: `rdi = poll` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = poll` -> `x0 = valid`.

## wasm32

- ABI: `(poll: i32) -> valid: i32`.
